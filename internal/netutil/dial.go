package netutil

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

type DialContextFunc func(context.Context, string, string) (net.Conn, error)

func (f DialContextFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// Dial also implements x/net/proxy.Dialer; SOCKS5 uses DialContext when available.
func (f DialContextFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

func directDialer() DialContextFunc {
	return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
}

// NewDialer bypasses the program proxy for local/private upstreams. A nil
// endpoint uses direct TCP throughout. Proxy failures never trigger direct TCP.
// A nonempty listen address protects the actual listener from self connections;
// callers without a listener (for example standalone client tests) pass "".
func NewDialer(endpoint *url.URL, listen string) (DialContextFunc, error) {
	direct, err := avoidListener(directDialer(), listen)
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return direct, nil
	}
	if _, err := EndpointAddress(endpoint); err != nil {
		return nil, err
	}
	local := interfaceIPs()
	var dial DialContextFunc
	if IsSOCKS(endpoint) {
		socks, err := SOCKSDialer(endpoint, direct)
		if err != nil {
			return nil, err
		}
		dial = socks.DialContext
	} else {
		dial = func(ctx context.Context, _ string, target string) (net.Conn, error) {
			return HTTPConnect(ctx, endpoint, target, direct, nil)
		}
	}
	dial = bypassLocal(direct, dial, net.DefaultResolver.LookupNetIP, local)
	return func(ctx context.Context, network, target string) (_ net.Conn, err error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		conn, err := dial(ctx, network, target)
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("program proxy: %w", context.Cause(ctx))
		}
		return conn, err
	}, nil
}

// HTTPConnect is shared by the program proxy and HTTP(S) TON/fallback tunnels.
// Dial connects to the proxy, never the target, and may itself use a proxy.
func HTTPConnect(ctx context.Context, endpoint *url.URL, target string, dial DialContextFunc, settings *tls.Config) (_ net.Conn, err error) {
	address, err := EndpointAddress(endpoint)
	if err != nil {
		return nil, err
	}
	c, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("upstream CONNECT: %w", context.Cause(ctx))
		}
	}()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	var conn net.Conn = c
	if endpoint.Scheme == "https" {
		config := &tls.Config{MinVersion: tls.VersionTLS12}
		if settings != nil {
			config = settings.Clone()
		}
		config.ServerName = endpoint.Hostname()
		config.NextProtos = []string{"http/1.1"}
		secured := tls.Client(c, config)
		if err = secured.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = secured
	}
	r := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	if err = r.Write(conn); err != nil {
		return nil, err
	}
	// Limit the handshake only. ReadResponse may read ahead into the tunnel;
	// the buffered bytes and the remaining socket must both stay readable.
	limited := &io.LimitedReader{R: conn, N: maxResponseHeaderBytes + 1}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, r)
	headerBytes := maxResponseHeaderBytes + 1 - limited.N - int64(reader.Buffered())
	if (err != nil && limited.N == 0) || headerBytes > maxResponseHeaderBytes {
		return nil, fmt.Errorf("upstream CONNECT response header exceeds %d bytes", maxResponseHeaderBytes)
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		if resp.StatusCode == http.StatusGatewayTimeout {
			return nil, fmt.Errorf("upstream CONNECT returned %d: %w", resp.StatusCode, context.DeadlineExceeded)
		}
		return nil, fmt.Errorf("upstream CONNECT returned %d", resp.StatusCode)
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return &BufferedConn{Conn: conn, Reader: io.MultiReader(reader, conn)}, nil
}

var ErrSelfProxy = errors.New("upstream points back to the proxy listener")

// avoidListener checks the actual TCP peer before any proxy/RPC/HTTP bytes are
// sent. This catches DNS aliases without a second lookup or a rebinding race,
// and also protects connections to the outer program proxy itself.
func avoidListener(dial DialContextFunc, listen string) (DialContextFunc, error) {
	if listen == "" {
		return dial, nil
	}
	listener, err := netip.ParseAddrPort(listen)
	if err != nil {
		return nil, fmt.Errorf("invalid listener address: %w", err)
	}
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		conn, err := dial(ctx, network, target)
		if err != nil {
			return nil, err
		}
		if peer, ok := conn.RemoteAddr().(*net.TCPAddr); ok &&
			peer.AddrPort().Addr().Unmap() == listener.Addr().Unmap() &&
			peer.AddrPort().Port() == listener.Port() {
			conn.Close()
			return nil, ErrSelfProxy
		}
		return conn, nil
	}, nil
}

// BufferedConn preserves read-ahead bytes across protocol handoffs and forwards
// TCP half-close capability through both HTTP CONNECT and SOCKS5 adapters.
type BufferedConn struct {
	net.Conn
	Reader io.Reader
}

func (c *BufferedConn) Read(b []byte) (int, error) { return c.Reader.Read(b) }
func (c *BufferedConn) CloseWrite() error {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return c.Conn.Close()
}
