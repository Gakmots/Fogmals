package resolve

import (
	"context"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	"dwebproxy/internal/content"
	"dwebproxy/internal/records"
	ens "github.com/ensdomains/go-ens/v4"
	"github.com/ensdomains/go-ens/v4/ccipread"
	registryContract "github.com/ensdomains/go-ens/v4/contracts/registry"
	resolverContract "github.com/ensdomains/go-ens/v4/contracts/resolver"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

// SPACE ID's BSC mainnet registry; each name selects its own resolver.
// Source: @siddomains/sidjs 0.1.29 getSidAddress(56), Space-ID/sidjs.
const bnbRegistryAddress = "0x08CEd32a7f3eeC915Ba84415e9C07a7286977956"

type BNB struct {
	client   *ethclient.Client
	ccip     *http.Client
	registry *lazyValue[registryContract.ContractCaller]
	abi      *abi.ABI
}

func NewBNB(endpoint string, client, ccip *http.Client, order []records.Type) (*BNB, error) {
	definitions, err := records.ForBNB(order)
	if err != nil {
		return nil, err
	}
	if endpoint == "" || len(definitions) == 0 {
		return nil, nil
	}
	contractABI, err := resolverContract.ContractMetaData.GetAbi()
	if err != nil {
		return nil, err
	}
	rpcClient, err := rpc.DialOptions(context.Background(), endpoint, rpc.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	chain := ethclient.NewClient(rpcClient)
	r := &BNB{client: chain, ccip: ccip, abi: contractABI}
	r.registry = newLazyValue(func(ctx context.Context) (*registryContract.ContractCaller, error) {
		id, err := chain.ChainID(ctx)
		if err != nil {
			return nil, fmt.Errorf("BNB chain ID: %w", err)
		}
		if id.Cmp(big.NewInt(56)) != 0 {
			return nil, fmt.Errorf("BNB requires BSC mainnet chain ID 56, got %s", id)
		}
		return registryContract.NewContractCaller(common.HexToAddress(bnbRegistryAddress), chain)
	})
	return r, nil
}

func (r *BNB) Close() {
	if r != nil {
		r.client.Close()
	}
}

func (r *BNB) Resolve(ctx context.Context, name string) (content.Target, error) {
	if r == nil {
		return content.Target{}, ErrUnavailable
	}
	n, err := Normalize(name)
	if err != nil || !strings.HasSuffix(n, ".bnb") {
		return content.Target{}, ErrInvalid
	}
	node, err := ens.NameHash(n)
	if err != nil {
		return content.Target{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	contract, err := r.registry.get(ctx)
	if err != nil {
		return content.Target{}, err
	}
	address, err := contract.Resolver(&bind.CallOpts{Context: ctx}, node)
	if err != nil {
		return content.Target{}, fmt.Errorf("BNB registry: %w", err)
	}
	if address == (common.Address{}) {
		return content.Target{}, ErrNotFound
	}
	input, err := r.abi.Pack("contenthash", node)
	if err != nil {
		return content.Target{}, err
	}
	// Reuse the ENS SDK's ERC-3668 implementation and the runtime's protected
	// CCIP HTTP client; no legacy content/text/URL fallback is attempted.
	output, err := ccipread.Call(ctx, r.client, address, input, &ccipread.Options{HTTPClient: r.ccip, MaxRedirects: 4})
	if err != nil {
		return content.Target{}, fmt.Errorf("BNB contenthash: %w", err)
	}
	values, err := r.abi.Unpack("contenthash", output)
	if err != nil {
		return content.Target{}, fmt.Errorf("BNB contenthash result: %w", err)
	}
	if len(values) != 1 {
		return content.Target{}, fmt.Errorf("invalid BNB contenthash result")
	}
	raw, ok := values[0].([]byte)
	if !ok {
		return content.Target{}, fmt.Errorf("invalid BNB contenthash type")
	}
	if len(raw) == 0 {
		return content.Target{}, ErrNotFound
	}
	return content.DecodeHash(raw)
}
