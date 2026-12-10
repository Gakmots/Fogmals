package proxy

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"dwebproxy/internal/netutil"
	"dwebproxy/internal/resolve"
)

type routeKind uint8

const (
	routeContent routeKind = iota
	routeTON
	routeFallback
)

type route struct {
	kind routeKind
	name string
}

// routeRequest is the sole destination-routing entrypoint. Clients send every
// HTTP request to the same listener; no client-side routing script is involved.
// A matched name remains on its route even when its resolver/upstream fails.
func routeRequest(r *http.Request) (route, error) {
	name, err := requestName(r)
	if err != nil {
		return route{}, err
	}
	destination, err := classifyName(name)
	if err != nil {
		return route{}, err
	}
	if destination.kind != routeFallback {
		port := "80"
		if r.URL.Scheme == "https" {
			port = "443"
		}
		if r.URL.Port() != "" && r.URL.Port() != port {
			return route{}, fmt.Errorf("special domain requires port %s", port)
		}
	}
	return destination, nil
}

func classifyName(name string) (route, error) {
	name = netutil.CanonicalHost(name)
	kind := routeFallback
	switch {
	case strings.HasSuffix(name, ".eth"), strings.HasSuffix(name, ".sns"), strings.HasSuffix(name, ".bnb"):
		kind = routeContent
	case strings.HasSuffix(name, ".ton"):
		kind = routeTON
	}
	if kind != routeFallback {
		var err error
		name, err = resolve.Normalize(name)
		if err != nil {
			return route{}, fmt.Errorf("invalid domain name")
		}
	}
	return route{kind: kind, name: name}, nil
}

func requestName(r *http.Request) (string, error) {
	secure := r.URL.Scheme == "https" && r.Context().Value(tlsAuthorityKey{}) != nil
	if !r.URL.IsAbs() || (r.URL.Scheme != "http" && !secure) || r.URL.Opaque != "" || r.URL.User != nil || r.URL.Fragment != "" {
		return "", fmt.Errorf("expected an absolute http proxy URL")
	}
	if !strings.EqualFold(r.URL.Host, r.Host) {
		return "", fmt.Errorf("URL and Host disagree")
	}
	if port := r.URL.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid target port")
		}
	}
	host := netutil.CanonicalHost(r.URL.Hostname())
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid target hostname")
	}
	return host, nil
}
