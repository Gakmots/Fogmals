package netutil

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

type peerConn struct {
	net.Conn
	peer *net.TCPAddr
}

func (c peerConn) RemoteAddr() net.Addr { return c.peer }

func TestListenerGuardUsesConnectedPeerNotDNSName(t *testing.T) {
	for _, tc := range []struct {
		peer string
		self bool
	}{
		{"127.0.0.1:18080", true},
		{"[::ffff:127.0.0.1]:18080", true},
		{"127.0.0.1:8080", false},
		{"127.0.0.2:18080", false},
		{"192.168.1.1:18080", false},
	} {
		t.Run(tc.peer, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			peer, err := net.ResolveTCPAddr("tcp", tc.peer)
			if err != nil {
				t.Fatal(err)
			}
			dial, err := avoidListener(func(context.Context, string, string) (net.Conn, error) {
				return peerConn{left, peer}, nil
			}, "127.0.0.1:018080")
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dial(context.Background(), "tcp", "unrelated-alias.invalid:18080")
			if tc.self {
				if conn != nil || !errors.Is(err, ErrSelfProxy) {
					t.Fatalf("self connection escaped: conn=%v err=%v", conn, err)
				}
				right.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := right.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("rejected connection left open: %v", err)
				}
			} else if err != nil || conn == nil {
				t.Fatalf("independent peer rejected: %v", err)
			}
		})
	}
	if _, err := NewDialer(nil, "not-an-address"); err == nil {
		t.Fatal("accepted invalid listener address")
	}
}

func TestAllDialPathsRejectOwnListenerBeforeSendingBytes(t *testing.T) {
	for _, scheme := range []string{"", "http", "https", "socks5", "socks5h"} {
		t.Run("proxy="+scheme, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			received := make(chan []byte, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(time.Second))
				b, _ := io.ReadAll(conn)
				received <- b
			}()
			_, port, _ := net.SplitHostPort(listener.Addr().String())
			target := "localhost:" + port
			var endpoint *url.URL
			if scheme != "" {
				endpoint, _ = url.Parse(scheme + "://localhost:" + port)
				target = "203.0.113.1:443"
			}
			dial, err := NewDialer(endpoint, listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := dial(ctx, "tcp", target)
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, ErrSelfProxy) {
				t.Fatalf("self connection was not rejected: %v", err)
			}
			select {
			case b := <-received:
				if len(b) != 0 {
					t.Fatalf("sent %d bytes to own listener", len(b))
				}
			case <-ctx.Done():
				t.Fatal("self connection was not closed")
			}
		})
	}
}
