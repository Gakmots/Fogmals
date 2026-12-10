package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInvalidUnicodeNamesNeverResolveOrSign(t *testing.T) {
	c := httpConfig()
	enableHTTPS(t, &c)
	h, resolver := newHandler(t, c)
	signer := &countingAuthority{certificateAuthority: h.connect.ca}
	h.connect.ca = signer
	for _, name := range []string{"İ.eth", "İ.ETH.", "İ.sns", "İ.ton", "İ.bnb"} {
		t.Run(name, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodConnect} {
				target := "http://" + name + "/"
				if method == http.MethodConnect {
					target = name + ":443"
				}
				r := httptest.NewRequest(method, target, nil)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("%s invalid name returned %d: %s", method, w.Code, w.Body.String())
				}
			}
		})
	}
	entry := socksEntry(t, h)
	dial := socksDialer(t, entry)
	for _, target := range []string{"İ.eth:80", "İ.eth:443", "İ.sns:443", "İ.ton:443", "İ.bnb:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := dial.DialContext(ctx, "tcp", target)
		cancel()
		if conn != nil {
			conn.Close()
		}
		if err == nil {
			t.Fatalf("SOCKS accepted invalid name %q", target)
		}
	}
	if resolver.calls.Load() != 0 || signer.calls.Load() != 0 {
		t.Fatalf("invalid names performed work: resolutions=%d signatures=%d", resolver.calls.Load(), signer.calls.Load())
	}
}

func TestBoundAuthorityDoesNotFoldUnicodeIntoASCII(t *testing.T) {
	called := false
	h := boundRequestHandler("i.eth", 443, "https", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	for _, name := range []string{"İ.eth", "İ.ETH."} {
		r := httptest.NewRequest(http.MethodGet, "https://"+name+"/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusMisdirectedRequest || called {
			t.Fatalf("Unicode authority escaped binding: status=%d called=%v", w.Code, called)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "https://I.ETH./", nil)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !called {
		t.Fatal("ordinary ASCII case folding stopped working")
	}
}
