package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"dwebproxy/internal/config"
	"dwebproxy/internal/netutil"
)

func TestRPCGatewaysAndNextHopsUseInjectedDialPolicy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "shared policy")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	var mu sync.Mutex
	seen := make(map[string]int)
	dial := netutil.DialContextFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		seen[address]++
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, u.Host)
	})
	c := httpConfig()
	c.IPFSGateways = []string{"http://gateway.invalid:8080"}
	c.TONProxy, c.FallbackProxy = "http://ton-hop.invalid:8081", "http://fallback-hop.invalid:8082"
	// If Handler constructs another policy, this unreachable proxy breaks the test.
	c.ProgramProxy = config.ProgramProxy{Enabled: true, URL: "http://unused-proxy.invalid:1080"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, err := New(c, &fakeResolver{}, logger, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	client := netutil.Client(time.Second, dial)
	defer client.CloseIdleConnections()
	response, err := client.Get("http://rpc.invalid:8545/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	for _, target := range []string{"http://alice.eth/file", "http://alice.ton/path", "http://ordinary.invalid/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != 200 || w.Body.String() != "shared policy" {
			t.Fatalf("%s did not use supplied policy: %d %s", target, w.Code, w.Body.String())
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, address := range []string{"rpc.invalid:8545", "gateway.invalid:8080", "ton-hop.invalid:8081", "fallback-hop.invalid:8082"} {
		if seen[address] != 1 {
			t.Errorf("dial policy calls for %s = %d", address, seen[address])
		}
	}
	if _, err := New(c, &fakeResolver{}, logger, nil); err == nil {
		t.Fatal("missing runtime policy silently replaced with another dialer")
	}
}
