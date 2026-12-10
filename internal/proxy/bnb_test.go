package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBNBHTTPAndSOCKSIngressWithHTTPSH2(t *testing.T) {
	for _, ingress := range []string{"http", "socks5"} {
		t.Run(ingress, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.Host, ".ipfs.localhost:") || r.URL.RequestURI() != "/docs?x=1&x=2&escaped=%2f" {
					t.Errorf("BNB gateway mapping: %s %s", r.Host, r.RequestURI)
				}
				io.WriteString(w, "BNB content")
			}))
			defer up.Close()
			c := httpConfig()
			roots := enableHTTPS(t, &c)
			c.IPFSGateways = []string{strings.Replace(up.URL, "127.0.0.1", "localhost", 1)}
			h, resolver := newHandler(t, c)
			var client *http.Client
			if ingress == "http" {
				entry := httptest.NewServer(h)
				defer entry.Close()
				client = httpsClient(entry.URL, roots, true)
			} else {
				client = socksClient(t, socksEntry(t, h), roots, true)
			}
			defer client.CloseIdleConnections()
			for _, scheme := range []string{"http", "https"} {
				resp, err := client.Get(scheme + "://example.bnb/docs?x=1&x=2&escaped=%2f")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != "BNB content" {
					t.Fatalf("%s: %d %q %v", scheme, resp.StatusCode, body, err)
				}
				if scheme == "https" && resp.ProtoMajor != 2 {
					t.Fatal("BNB HTTPS did not negotiate h2")
				}
			}
			if resolver.calls.Load() != 2 {
				t.Fatal("BNB did not take content route")
			}
		})
	}
}
