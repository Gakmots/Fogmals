package netutil

import (
	"strings"
	"testing"
)

func TestCanonicalASCIIHostname(t *testing.T) {
	longest := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".ton"
	for _, name := range []string{"localhost", "example.eth", "sub.example.sns", "a-b.ton", "0.ton", longest} {
		if !ValidASCIIHostname(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"", ".eth", "a..eth", "example.eth.", "Example.eth", "-a.ton", "a-.ton", "a_b.eth", "*.eth", "é.eth", "a\x00.ton", "a/b.ton", strings.Repeat("a", 64) + ".eth", strings.TrimSuffix(longest, ".ton") + "a.ton"} {
		if ValidASCIIHostname(name) {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestCanonicalHostPreservesUnicode(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"EXAMPLE.ETH.", "example.eth"},
		{"İ.ETH.", "İ.eth"},
		{"ẞ.eth", "ẞ.eth"},
		{"Σ.ETH", "Σ.eth"},
		{"é.eth", "é.eth"},
		{"example.eth..", "example.eth.."},
	} {
		if got := CanonicalHost(tc.input); got != tc.want {
			t.Errorf("CanonicalHost(%q) = %q; want %q", tc.input, got, tc.want)
		}
		if got := CanonicalHost(CanonicalHost(tc.input)); got != tc.want {
			t.Errorf("canonicalization is not idempotent for %q: %q", tc.input, got)
		}
	}
}

func TestLocalhostRules(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST.", "assets.localhost", "a.B.LOCALHOST."} {
		if !IsLocalhost(host) || !IsLoopbackHost(host) || !localName(host) {
			t.Errorf("localhost classifiers disagree for %q", host)
		}
	}
	for _, host := range []string{"localhost.example", "notlocalhost", "localhostx", "localhoſt", "host.local", "127.0.0.1", "localhost.."} {
		if IsLocalhost(host) {
			t.Errorf("non-localhost name matched: %q", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.1.", "127.0.0.2", "::1", "::FFFF:127.0.0.1"} {
		if !IsLoopbackHost(host) {
			t.Errorf("loopback IP rejected: %q", host)
		}
	}
	for _, host := range []string{"10.0.0.1", "::", "example.invalid", "localhost.example"} {
		if IsLoopbackHost(host) {
			t.Errorf("non-loopback host matched: %q", host)
		}
	}
}
