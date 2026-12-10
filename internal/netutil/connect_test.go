package netutil

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func connectResponse(t *testing.T, response string) (net.Conn, error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		defer server.Close()
		if _, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
			io.WriteString(server, response)
		}
	}()
	endpoint, _ := url.Parse("http://proxy.invalid")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return HTTPConnect(ctx, endpoint, "site.invalid:443", func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}, nil)
}

func TestCONNECTResponseHeaderSizeBoundary(t *testing.T) {
	const prefix = "HTTP/1.1 200 Connection Established\r\nX-Pad: "
	const suffix = "\r\n\r\n"
	for _, delta := range []int{-1, 0, 1} {
		size := maxResponseHeaderBytes + delta
		response := prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
		conn, err := connectResponse(t, response)
		if delta > 0 {
			if conn != nil || err == nil || !strings.Contains(err.Error(), "response header exceeds") {
				t.Fatalf("oversized header accepted: %v", err)
			}
		} else {
			if err != nil {
				t.Fatalf("header of %d bytes rejected: %v", size, err)
			}
			conn.Close()
		}
	}
}

func TestCONNECTRejectsOversizedSingleAndAggregateHeaders(t *testing.T) {
	for _, headers := range []string{
		"X-Pad: " + strings.Repeat("x", 2*maxResponseHeaderBytes) + "\r\n",
		strings.Repeat("X-Pad: "+strings.Repeat("x", 1000)+"\r\n", 2000),
	} {
		conn, err := connectResponse(t, "HTTP/1.1 200 Connection Established\r\n"+headers+"\r\n")
		if conn != nil || err == nil || !strings.Contains(err.Error(), "response header exceeds") {
			t.Fatalf("oversized header accepted: %v", err)
		}
	}
}

func TestCONNECTHeaderLimitDoesNotLimitTunnelOrLoseReadAhead(t *testing.T) {
	payload := strings.Repeat("tunnel bytes\x00", maxResponseHeaderBytes/4)
	conn, err := connectResponse(t, "HTTP/1.1 200 Connection Established\r\n\r\n"+payload)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != payload {
		t.Fatalf("tunnel data changed or limited: bytes=%d want=%d err=%v", len(got), len(payload), err)
	}
}
