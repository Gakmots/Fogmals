package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dwebproxy/internal/content"
)

func TestSelectedGatewayOwnsURLHostAndRedirectMapping(t *testing.T) {
	for _, tc := range []struct {
		kind       content.Kind
		id, prefix string
	}{
		{content.IPFS, cidV0, ""},
		{content.IPNS, cidV0, ""},
		{content.Arweave, strings.Repeat("A", 43), "/" + strings.Repeat("A", 43)},
		{content.Swarm, strings.Repeat("ab", 32), "/bzz/" + strings.Repeat("ab", 32)},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			root, err := content.Parse(tc.kind, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			var firstCalls, secondCalls atomic.Int32
			const query = "x=1&x=2&escaped=%2f&plus=+"
			check := func(r *http.Request) {
				if r.URL.EscapedPath() != tc.prefix+"/a%20b" || r.URL.RawQuery != query {
					t.Errorf("selected URL changed: %s", r.RequestURI)
				}
				if tc.prefix == "" && !strings.HasPrefix(r.Host, root.ID+"."+string(tc.kind)+".localhost:") {
					t.Errorf("selected content Host lost: %s", r.Host)
				}
				for _, header := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Forwarded-Host"} {
					if r.Header.Get(header) != "" {
						t.Errorf("credential/header leaked: %s", header)
					}
				}
			}
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				firstCalls.Add(1)
				check(r)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer first.Close()
			second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				secondCalls.Add(1)
				check(r)
				w.Header().Set("Location", r.URL.EscapedPath()+"/?"+r.URL.RawQuery)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			defer second.Close()
			p, err := New([]string{localhost(first.URL), localhost(second.URL)}, time.Second, logger(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			r := httptest.NewRequest(http.MethodGet, "https://alice.eth/a%20b?"+query, nil)
			for _, header := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Forwarded-Host"} {
				r.Header.Set(header, "private")
			}
			original := r.URL.String()
			w := httptest.NewRecorder()
			p.Serve(w, r, root)
			if w.Code != 307 || w.Header().Get("Location") != "https://alice.eth/a%20b/?"+query {
				t.Fatalf("failover redirect used wrong root: %d %s", w.Code, w.Header().Get("Location"))
			}
			if firstCalls.Load() != 1 || secondCalls.Load() != 1 || r.URL.String() != original || r.Host != "alice.eth" {
				t.Fatalf("gateway selection mutated ingress or skipped an attempt: %d/%d URL=%s", firstCalls.Load(), secondCalls.Load(), r.URL)
			}
		})
	}
}
