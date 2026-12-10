package netutil

import (
	"net/netip"
	"strings"
)

// CanonicalHost folds ASCII case and removes a single DNS root dot. Repeated
// trailing dots stay invalid rather than being peeled away by successive calls.
// Unicode stays intact for chain-specific normalization; strings.ToLower can turn an
// invalid ENS name (for example U+0130) into a different valid name.
func CanonicalHost(name string) string {
	if !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}

// IsLocalhost is shared by config self-reference checks and dial routing.
func IsLocalhost(host string) bool {
	host = CanonicalHost(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func IsLoopbackHost(host string) bool {
	host = CanonicalHost(host)
	if IsLocalhost(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ValidASCIIHostname checks canonical lowercase DNS labels. Callers retain
// their own suffix, normalization and chain-specific naming policies.
func ValidASCIIHostname(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
