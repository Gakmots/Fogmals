package resolve

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dwebproxy/internal/content"
	"dwebproxy/internal/netutil"
	"dwebproxy/internal/records"
	ens "github.com/ensdomains/go-ens/v4"
	registryContract "github.com/ensdomains/go-ens/v4/contracts/registry"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ipfs/go-cid"
)

type bnbRPCOptions struct {
	missing        bool
	fail, offchain string
	malformed      bool
}

type bnbFixture struct {
	server                                     *httptest.Server
	chain, probes, registryCalls, contentCalls atomic.Int32
}

func newBNBFixture(t *testing.T, hash []byte, opts bnbRPCOptions) *bnbFixture {
	t.Helper()
	f := new(bnbFixture)
	f.chain.Store(56)
	registryABI, err := abi.JSON(strings.NewReader(registryContract.ContractABI))
	if err != nil {
		t.Fatal(err)
	}
	address := common.HexToAddress("0x1234") // Deliberately not the public resolver.
	if opts.missing {
		address = common.Address{}
	}
	registryOutput, err := registryABI.Methods["resolver"].Outputs.Pack(address)
	if err != nil {
		t.Fatal(err)
	}
	output := contenthashOutput(t, hash)
	if opts.malformed {
		output = []byte{1, 2, 3}
	}
	node, err := ens.NameHash("sub.example.bnb")
	if err != nil {
		t.Fatal(err)
	}
	var revert string
	if opts.offchain != "" {
		revert = offchainLookupRevert(t, address, opts.offchain)
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		var result string
		var rpcError any
		switch req.Method {
		case "eth_chainId":
			f.probes.Add(1)
			result = "0x" + hex.EncodeToString([]byte{byte(f.chain.Load())})
		case "eth_call":
			var call map[string]string
			if len(req.Params) == 0 {
				t.Error("missing call params")
				return
			}
			if err := json.Unmarshal(req.Params[0], &call); err != nil {
				t.Error(err)
				return
			}
			data := call["input"]
			if data == "" {
				data = call["data"]
			}
			var stage string
			if strings.EqualFold(call["to"], bnbRegistryAddress) {
				stage = "registry"
				f.registryCalls.Add(1)
				if data != "0x0178b8bf"+hex.EncodeToString(node[:]) {
					t.Errorf("wrong registry namehash/call: %s", data)
				}
				result = "0x" + hex.EncodeToString(registryOutput)
			} else if strings.EqualFold(call["to"], address.Hex()) {
				stage = "content"
				n := f.contentCalls.Add(1)
				if n == 1 || opts.offchain == "" {
					if data != "0xbc1c58d1"+hex.EncodeToString(node[:]) {
						t.Errorf("wrong contenthash call (legacy fallback?): %s", data)
					}
				} else if !strings.HasPrefix(data, "0x01020304") {
					t.Errorf("CCIP callback not used: %s", data)
				}
				result = "0x" + hex.EncodeToString(output)
				if opts.offchain != "" && n == 1 {
					rpcError = map[string]any{"code": 3, "message": "execution reverted", "data": revert}
				}
			} else {
				t.Errorf("unexpected BNB contract: %v", call)
				return
			}
			if opts.fail == stage {
				rpcError = map[string]any{"code": 3, "message": "execution reverted", "data": "0xdeadbeef"}
			}
			if opts.fail == "stall-"+stage {
				<-r.Context().Done()
				return
			}
		default:
			t.Errorf("unexpected RPC: %s", req.Method)
		}
		if rpcError != nil {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": rpcError})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func fixtureBNB(t *testing.T, f *bnbFixture, endpoint string, dial netutil.DialContextFunc, ccip *http.Client) *BNB {
	t.Helper()
	client := netutil.Client(time.Second, dial)
	t.Cleanup(client.CloseIdleConnections)
	r, err := NewBNB(endpoint, client, ccip, records.Default().BNB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	if f.probes.Load() != 0 {
		t.Fatal("BNB constructor contacted RPC")
	}
	return r
}

func TestBNBRegistryContenthashProtocolsAndFailures(t *testing.T) {
	c, _ := cid.Decode(testCID)
	c = cid.NewCidV1(c.Type(), c.Hash())
	swarm, _ := hex.DecodeString("e40101fa011b20d1de9994b4d039f6548d191eb26786769f580809256b4685ef316805265ea162")
	ipfs := append(binary.AppendUvarint(nil, 0xe3), c.Bytes()...)
	for _, tc := range []struct {
		name    string
		hash    []byte
		opts    bnbRPCOptions
		kind    content.Kind
		want    error
		invalid bool
	}{
		{name: "IPFS", hash: ipfs, kind: content.IPFS},
		{name: "IPNS", hash: append(binary.AppendUvarint(nil, 0xe5), cid.NewCidV1(cid.Libp2pKey, c.Hash()).Bytes()...), kind: content.IPNS},
		{name: "Arweave", hash: append(binary.AppendUvarint(nil, 0xb29910), make([]byte, 32)...), kind: content.Arweave},
		{name: "Swarm", hash: swarm, kind: content.Swarm},
		{name: "no resolver", opts: bnbRPCOptions{missing: true}, want: ErrNotFound},
		{name: "empty record", want: ErrNotFound},
		{name: "unsupported codec", hash: binary.AppendUvarint(nil, 0x999), want: content.ErrUnsupported},
		{name: "invalid hash", hash: []byte{0xe3, 1, 0}, invalid: true},
		{name: "invalid ABI", opts: bnbRPCOptions{malformed: true}, invalid: true},
		{name: "registry RPC error", opts: bnbRPCOptions{fail: "registry"}, invalid: true},
		{name: "content RPC error", opts: bnbRPCOptions{fail: "content"}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBNBFixture(t, tc.hash, tc.opts)
			r := fixtureBNB(t, f, f.server.URL, nil, nil)
			got, err := r.Resolve(context.Background(), "SUB.Example.BNB.")
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v; want %v", err, tc.want)
				}
			} else if tc.invalid {
				if err == nil || errors.Is(err, ErrNotFound) {
					t.Fatalf("invalid record/RPC error was hidden: %v", err)
				}
			} else if err != nil || got.Kind != tc.kind {
				t.Fatalf("%v %v", got, err)
			}
			if tc.opts.missing && f.contentCalls.Load() != 0 {
				t.Fatal("queried a missing resolver")
			}
		})
	}
}

func TestBNBChainValidationRetryAndConcurrentReuse(t *testing.T) {
	hash := append(binary.AppendUvarint(nil, 0xb29910), make([]byte, 32)...)
	f := newBNBFixture(t, hash, bnbRPCOptions{})
	r := fixtureBNB(t, f, f.server.URL, nil, nil)
	f.chain.Store(1)
	if _, err := r.Resolve(context.Background(), "sub.example.bnb"); err == nil || f.registryCalls.Load() != 0 {
		t.Fatalf("wrong chain accepted: %v", err)
	}
	f.chain.Store(56)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Resolve(context.Background(), "sub.example.bnb"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.probes.Load() != 2 || f.registryCalls.Load() != 16 || f.contentCalls.Load() != 16 {
		t.Fatalf("unexpected counts: probes=%d registry=%d content=%d", f.probes.Load(), f.registryCalls.Load(), f.contentCalls.Load())
	}
}

func TestBNBDisabledInvalidAndCancellation(t *testing.T) {
	f := newBNBFixture(t, nil, bnbRPCOptions{})
	client := netutil.Client(time.Second, nil)
	defer client.CloseIdleConnections()
	for _, endpoint := range []string{"", f.server.URL} {
		order := records.Default().BNB
		if endpoint != "" {
			order = []records.Type{}
		}
		r, err := NewBNB(endpoint, client, nil, order)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := r.Resolve(context.Background(), "sub.example.bnb"); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	}
	if _, err := NewBNB(f.server.URL, client, nil, []records.Type{records.IPFS}); err == nil {
		t.Fatal("invalid BNB priority accepted")
	}
	r := fixtureBNB(t, f, f.server.URL, nil, nil)
	for _, name := range []string{"example.eth", "İ.bnb", "example.bnb.evil", "a..bnb"} {
		if _, err := r.Resolve(context.Background(), name); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(ctx, "sub.example.bnb"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if f.probes.Load() != 0 || f.registryCalls.Load() != 0 {
		t.Fatal("disabled/invalid/canceled input contacted RPC")
	}
	stalled := newBNBFixture(t, nil, bnbRPCOptions{fail: "stall-registry"})
	r2 := fixtureBNB(t, stalled, stalled.server.URL, nil, nil)
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if _, err := r2.Resolve(ctx, "sub.example.bnb"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("call lost context: %v", err)
	}
}

func TestBNBProgramProxyAndLocalBypass(t *testing.T) {
	for _, local := range []bool{false, true} {
		f := newBNBFixture(t, append(binary.AppendUvarint(nil, 0xb29910), make([]byte, 32)...), bnbRPCOptions{})
		dial, p := proxiedRPC(t, "http", f.server.URL)
		endpoint := "http://bnb-rpc.invalid"
		if local {
			endpoint = f.server.URL
		}
		r := fixtureBNB(t, f, endpoint, dial, nil)
		if _, err := r.Resolve(context.Background(), "sub.example.bnb"); err != nil {
			t.Fatal(err)
		}
		if local && len(p.Requests) != 0 || !local && len(p.Requests) == 0 {
			t.Fatalf("BNB proxy routing: local=%v requests=%d", local, len(p.Requests))
		}
	}
}

func TestBNBCCIPUsesSharedHTTPPolicy(t *testing.T) {
	for _, mode := range []string{"enabled", "disabled", "private URL"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"data": "0x1234"})
			}))
			defer gateway.Close()
			f := newBNBFixture(t, append(binary.AppendUvarint(nil, 0xb29910), make([]byte, 32)...), bnbRPCOptions{offchain: gateway.URL + "/{data}"})
			ccip := gateway.Client()
			if mode != "enabled" {
				ccip = netutil.CCIPClient(mode != "disabled", time.Second, nil)
			}
			defer ccip.CloseIdleConnections()
			r := fixtureBNB(t, f, f.server.URL, nil, ccip)
			_, err := r.Resolve(context.Background(), "sub.example.bnb")
			if mode == "enabled" {
				if err != nil || hits.Load() != 1 || f.contentCalls.Load() != 2 {
					t.Fatalf("CCIP callback: hits=%d calls=%d err=%v", hits.Load(), f.contentCalls.Load(), err)
				}
			} else if err == nil || hits.Load() != 0 {
				t.Fatalf("unsafe/disabled CCIP escaped policy: %v", err)
			}
		})
	}
}

func TestBNBNamehashMatchesSpaceIDSDK(t *testing.T) {
	b, err := os.ReadFile("testdata/bnb-sdk.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Registry string
		Rows     []struct{ Input, Normalized, Node string }
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(fixture.Registry, bnbRegistryAddress) {
		t.Fatal("registry differs from official SDK")
	}
	for _, row := range fixture.Rows {
		n, err := Normalize(row.Input)
		if err != nil || n != row.Normalized {
			t.Fatalf("normalization %q: %q %v", row.Input, n, err)
		}
		node, err := ens.NameHash(n)
		if err != nil || "0x"+hex.EncodeToString(node[:]) != row.Node {
			t.Fatalf("namehash %s: %x %v", n, node, err)
		}
	}
}
