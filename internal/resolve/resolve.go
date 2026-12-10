package resolve

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"dwebproxy/internal/content"
	"dwebproxy/internal/netutil"
	ens "github.com/ensdomains/go-ens/v4"
)

var (
	ErrNotFound    = errors.New("name or content record not found")
	ErrInvalid     = errors.New("invalid domain name")
	ErrUnavailable = errors.New("resolver not configured")
	ErrStale       = errors.New("SNS V2 record is stale or unverified")
	ErrBusy        = errors.New("too many concurrent resolutions")
)

type Resolver interface {
	Resolve(context.Context, string) (content.Target, error)
}

// Normalize is chain-specific. Browser IDNA decoding is intentionally not
// applied globally: ENSIP-15 is not IDNA and does not decode punycode.
func Normalize(name string) (string, error) {
	canonical := netutil.CanonicalHost(name)
	// SPACE ID's Web3 Name SDK also uses ENSIP-15 and standard namehash.
	if strings.HasSuffix(canonical, ".eth") || strings.HasSuffix(canonical, ".bnb") {
		n, err := ens.Normalize(strings.TrimSuffix(name, "."))
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return n, nil
	}
	name = canonical
	if strings.HasSuffix(name, ".sns") || strings.HasSuffix(name, ".ton") {
		if !netutil.ValidASCIIHostname(name) {
			return "", ErrInvalid
		}
		if strings.HasSuffix(name, ".sns") && strings.Count(name, ".") > 2 {
			return "", fmt.Errorf("%w: SNS supports one subdomain level", ErrInvalid)
		}
		return name, nil
	}
	return "", ErrInvalid
}

type BySuffix struct{ ENS, SNS, BNB Resolver }

func (r BySuffix) Resolve(ctx context.Context, name string) (content.Target, error) {
	var next Resolver
	switch {
	case strings.HasSuffix(name, ".eth"):
		next = r.ENS
	case strings.HasSuffix(name, ".sns"):
		next = r.SNS
	case strings.HasSuffix(name, ".bnb"):
		next = r.BNB
	}
	if next == nil {
		return content.Target{}, ErrUnavailable
	}
	return next.Resolve(ctx, name)
}
