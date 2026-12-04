package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseAndMask(t *testing.T) {
	proxy, err := Parse("socks5h://user:secret@example.com:1080")
	if err != nil {
		t.Fatal(err)
	}
	if !proxy.IsSOCKS() || !proxy.RemoteDNS || proxy.User != "user" || proxy.Pass != "secret" || proxy.Addr() != "example.com:1080" {
		t.Fatalf("unexpected proxy: %+v", proxy)
	}
	if masked := Mask(proxy.Raw); strings.Contains(masked, "secret") || !strings.Contains(masked, "user:***@") {
		t.Fatalf("password was not masked: %q", masked)
	}
	direct, err := Parse("")
	if err != nil || direct != nil {
		t.Fatalf("empty proxy should mean direct: %v %+v", err, direct)
	}
	if _, err := Parse("ftp://example.com"); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected unsupported scheme, got %v", err)
	}
}

func TestSOCKS5HHandshakeUsesRemoteDomain(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type handshakeResult struct {
		atyp byte
		host string
		port int
	}
	resultCh := make(chan handshakeResult, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		head := make([]byte, 2)
		if _, err := io.ReadFull(conn, head); err != nil {
			errCh <- err
			return
		}
		methods := make([]byte, int(head[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			errCh <- err
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			errCh <- err
			return
		}
		requestHead := make([]byte, 4)
		if _, err := io.ReadFull(conn, requestHead); err != nil {
			errCh <- err
			return
		}
		var host string
		switch requestHead[3] {
		case 0x01:
			buf := make([]byte, 4)
			io.ReadFull(conn, buf)
			host = net.IP(buf).String()
		case 0x03:
			length := []byte{0}
			io.ReadFull(conn, length)
			buf := make([]byte, int(length[0]))
			io.ReadFull(conn, buf)
			host = string(buf)
		case 0x04:
			buf := make([]byte, 16)
			io.ReadFull(conn, buf)
			host = net.IP(buf).String()
		}
		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, portBuf); err != nil {
			errCh <- err
			return
		}
		port := int(portBuf[0])<<8 | int(portBuf[1])
		resultCh <- handshakeResult{atyp: requestHead[3], host: host, port: port}
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		time.Sleep(20 * time.Millisecond)
	}()
	proxy, err := Parse("socks5h://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	select {
	case result := <-resultCh:
		if result.atyp != 0x03 || result.host != "example.com" || result.port != 443 {
			t.Fatalf("unexpected CONNECT target: %+v", result)
		}
	case err := <-errCh:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SOCKS handshake")
	}
}

func TestSOCKSProxyFailureDoesNotFallBackDirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	deadListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadListener.Addr().String()
	_ = deadListener.Close()
	client, err := Client("socks5h://"+deadAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err == nil {
		t.Fatal("request unexpectedly succeeded through a dead SOCKS proxy")
	}
}
