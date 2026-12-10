package resolve

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dwebproxy/internal/content"
	"dwebproxy/internal/netutil"
	"dwebproxy/internal/records"
	ens "github.com/ensdomains/go-ens/v4"
)

type ensFixture struct {
	resolver      *ENS
	probes, calls atomic.Int32
}

func newENSFixture(t *testing.T, chain func(context.Context, int32) (string, error)) *ensFixture {
	t.Helper()
	f := new(ensFixture)
	response := ensContentResponse(t, append(binary.AppendUvarint(nil, 0xb29910), make([]byte, 32)...))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		result := response
		switch req.Method {
		case "eth_chainId":
			var err error
			result, err = chain(r.Context(), f.probes.Add(1))
			if err != nil {
				return
			}
		case "eth_call":
			f.calls.Add(1)
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	client := netutil.Client(3*time.Second, nil)
	t.Cleanup(client.CloseIdleConnections)
	var err error
	f.resolver, err = NewENS(server.URL, client, nil, records.Default().ENS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.resolver.Close)
	return f
}

func resolveManyENS(t *testing.T, r *ENS) {
	t.Helper()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			target, err := r.Resolve(ctx, fmt.Sprintf("site%d.eth", i))
			if err != nil || target.Kind != content.Arweave {
				t.Errorf("resolution failed: %v %v", target, err)
			}
		}()
	}
	wg.Wait()
}

func TestENSInitializesLazilyAndReusesAcrossConcurrentNames(t *testing.T) {
	f := newENSFixture(t, func(context.Context, int32) (string, error) { return "0x1", nil })
	if f.probes.Load() != 0 || f.calls.Load() != 0 {
		t.Fatal("constructor contacted RPC")
	}
	resolveManyENS(t, f.resolver)
	resolveManyENS(t, f.resolver)
	if f.probes.Load() != 1 || f.calls.Load() != 32 {
		t.Fatalf("resolver was rebuilt or content was cached in ENS: probes=%d calls=%d", f.probes.Load(), f.calls.Load())
	}
}

func TestENSFailedInitializationCanRetry(t *testing.T) {
	f := newENSFixture(t, func(_ context.Context, n int32) (string, error) {
		if n == 1 {
			return "0x2", nil
		} // SDK rejects a chain without canonical UR.
		return "0x1", nil
	})
	_, err := f.resolver.Resolve(context.Background(), "first.eth")
	var unknown *ens.UnknownChainError
	if !errors.As(err, &unknown) || f.calls.Load() != 0 {
		t.Fatalf("failed initialization was hidden: %v", err)
	}
	resolveManyENS(t, f.resolver)
	if f.probes.Load() != 2 || f.calls.Load() != 16 {
		t.Fatalf("successful retry not reused: probes=%d calls=%d", f.probes.Load(), f.calls.Load())
	}
}

func TestENSInitializationWaiterCancellationAndRetry(t *testing.T) {
	entered := make(chan struct{})
	f := newENSFixture(t, func(ctx context.Context, n int32) (string, error) {
		if n == 1 {
			close(entered)
			<-ctx.Done()
			return "", ctx.Err()
		}
		return "0x1", nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := f.resolver.Resolve(ctx, "first.eth"); done <- err }()
	<-entered
	wait, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	if _, err := f.resolver.Resolve(wait, "waiter.eth"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initialization waiter did not cancel independently: %v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("waiter canceled the initializing request: %v", err)
	default:
	}
	if f.probes.Load() != 1 {
		t.Fatal("waiter started a second concurrent probe")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	resolveManyENS(t, f.resolver)
	if f.probes.Load() != 2 || f.calls.Load() != 16 {
		t.Fatalf("canceled initialization blocked retry: probes=%d calls=%d", f.probes.Load(), f.calls.Load())
	}
}
