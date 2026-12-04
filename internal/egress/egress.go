// Package egress builds pure-stdlib HTTP egress paths for direct, HTTP(S),
// SOCKS5, and SOCKS5H proxies. SOCKS5 is implemented directly from RFC 1928
// and RFC 1929 so pi-codex has no third-party dependencies.
package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupportedScheme is returned for proxy URL schemes outside the supported set.
var ErrUnsupportedScheme = errors.New("egress: unsupported scheme (want http, https, socks5, or socks5h)")

// Proxy is a parsed egress URL.
type Proxy struct {
	Raw       string
	Scheme    string
	Host      string
	Port      string
	User      string
	Pass      string
	RemoteDNS bool
}

// Parse parses a proxy URL. An empty URL returns nil, meaning direct egress.
func Parse(raw string) (*Proxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		// url.Parse errors can echo the raw URL, including userinfo. Never
		// expose that attacker/operator-supplied credential material.
		return nil, errors.New("egress: malformed proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	p := &Proxy{Raw: trimmed, Scheme: scheme}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("egress: proxy URL may contain only scheme, credentials, host, and port")
	}
	switch scheme {
	case "http", "https":
	case "socks5", "socks5h":
		p.RemoteDNS = scheme == "socks5h"
	default:
		return nil, fmt.Errorf("%w (got %q)", ErrUnsupportedScheme, scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, fmt.Errorf("egress: %q is missing a host", Mask(trimmed))
	}
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			port = "1080"
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return nil, fmt.Errorf("egress: %q has an invalid port", Mask(trimmed))
	}
	p.Host, p.Port = host, port
	if u.User != nil {
		p.User = u.User.Username()
		p.Pass, _ = u.User.Password()
	}
	return p, nil
}

// IsSOCKS reports whether this is a SOCKS5-family proxy.
func (p *Proxy) IsSOCKS() bool {
	return p != nil && (p.Scheme == "socks5" || p.Scheme == "socks5h")
}

// Addr returns the proxy listener address.
func (p *Proxy) Addr() string {
	if p == nil {
		return ""
	}
	return net.JoinHostPort(p.Host, p.Port)
}

// Mask redacts the password in a proxy URL for logs and API responses.
func Mask(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return "[invalid proxy]"
	}
	if u.User == nil {
		return trimmed
	}
	if _, hasPass := u.User.Password(); !hasPass {
		return trimmed
	}
	return u.Scheme + "://" + u.User.Username() + ":***@" + u.Host
}

// ErrRedirect is returned whenever a credential-bearing endpoint attempts a redirect.
var ErrRedirect = errors.New("egress: redirects are not followed")

// RejectRedirect is an http.Client CheckRedirect policy that never follows redirects.
func RejectRedirect(_ *http.Request, _ []*http.Request) error { return ErrRedirect }

// ClientWithRedirectRejection returns a shallow copy of client whose redirect
// policy is fail-closed. The transport is intentionally shared.
func ClientWithRedirectRejection(client *http.Client) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	copy := *client
	copy.CheckRedirect = RejectRedirect
	return &copy
}

// IsLoopbackHost reports whether host is localhost or an IP loopback. host may
// optionally include a port.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateEndpointURL requires HTTPS for credential-bearing endpoints. Plain
// HTTP is accepted only for loopback httptest/local development endpoints.
func ValidateEndpointURL(raw, name string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("egress: %s URL is empty", name)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("egress: %s URL is malformed", name)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && IsLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("egress: %s URL must use HTTPS outside loopback", name)
}

// IsMaskedProxy reports whether raw is a display-masked proxy rather than a
// live credential-bearing proxy URL.
func IsMaskedProxy(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, ":***@") {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User == nil {
		return false
	}
	password, ok := u.User.Password()
	return ok && strings.Contains(password, "***")
}

// BaseTransport returns the shared transport settings used for all egresses.
func BaseTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// Transport returns a transport bound to this proxy. It never silently falls
// back to direct egress when the configured proxy cannot be used.
func (p *Proxy) Transport(base *http.Transport) (*http.Transport, error) {
	if base == nil {
		base = BaseTransport()
	}
	if p == nil {
		return base, nil
	}
	transport := base.Clone()
	if !p.IsSOCKS() {
		u, err := url.Parse(p.Raw)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(u)
		return transport, nil
	}
	transport.Proxy = nil
	transport.DialContext = p.DialContext
	transport.DialTLSContext = nil
	return transport, nil
}

// Client constructs an HTTP client for a proxy URL. A zero timeout is valid
// and is appropriate for long-lived SSE responses.
func Client(proxyURL string, timeout time.Duration) (*http.Client, error) {
	proxy, err := Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	transport, err := proxy.Transport(BaseTransport())
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: RejectRedirect}, nil
}

// DialContext establishes a TCP connection through a SOCKS5 proxy.
func (p *Proxy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !p.IsSOCKS() {
		return nil, errors.New("egress: DialContext supports only socks5/socks5h")
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("egress: unsupported network %q", network)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", p.Addr())
	if err != nil {
		return nil, fmt.Errorf("egress: connect proxy %s: %w", p.Addr(), err)
	}
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := p.handshake(ctx, conn, addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Streaming responses can live far longer than the connect handshake, so
	// the handshake deadline must not leak into the caller's reads.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (p *Proxy) handshake(ctx context.Context, conn net.Conn, addr string) error {
	methods := []byte{0x00}
	if p.User != "" {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("egress: write SOCKS greeting: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("egress: read SOCKS greeting reply: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("egress: unexpected SOCKS version 0x%02x", reply[0])
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if p.User == "" {
			return errors.New("egress: proxy requires username/password authentication")
		}
		if err := p.authenticate(conn); err != nil {
			return err
		}
	case 0xff:
		return errors.New("egress: proxy accepts no offered authentication methods")
	default:
		return fmt.Errorf("egress: proxy selected unsupported auth method 0x%02x", reply[1])
	}

	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("egress: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("egress: invalid target port %q", portText)
	}
	request := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		request = append(request, 0x01)
		request = append(request, ip.To4()...)
	case ip != nil:
		request = append(request, 0x04)
		request = append(request, ip.To16()...)
	case p.RemoteDNS:
		if len(host) > 255 {
			return fmt.Errorf("egress: target host name %q is too long", host)
		}
		request = append(request, 0x03, byte(len(host)))
		request = append(request, []byte(host)...)
	default:
		addresses, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(addresses) == 0 {
			return fmt.Errorf("egress: local DNS resolution for %q failed: %w", host, err)
		}
		ip = net.ParseIP(addresses[0])
		if ip == nil {
			return fmt.Errorf("egress: local DNS resolution for %q returned an invalid address", host)
		}
		if ip.To4() != nil {
			request = append(request, 0x01)
			request = append(request, ip.To4()...)
		} else {
			request = append(request, 0x04)
			request = append(request, ip.To16()...)
		}
	}
	request = append(request, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(request); err != nil {
		return fmt.Errorf("egress: write SOCKS connect request: %w", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("egress: read SOCKS connect reply: %w", err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("egress: unexpected SOCKS reply version 0x%02x", head[0])
	}
	if head[1] != 0x00 {
		return fmt.Errorf("egress: SOCKS connect rejected: %s", replyMessage(head[1]))
	}
	var addressLength int
	switch head[3] {
	case 0x01:
		addressLength = 4
	case 0x04:
		addressLength = 16
	case 0x03:
		length := []byte{0}
		if _, err := io.ReadFull(conn, length); err != nil {
			return fmt.Errorf("egress: read SOCKS bound host length: %w", err)
		}
		addressLength = int(length[0])
	default:
		return fmt.Errorf("egress: unknown SOCKS bound address type 0x%02x", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, addressLength+2)); err != nil {
		return fmt.Errorf("egress: read SOCKS bound address: %w", err)
	}
	return nil
}

func (p *Proxy) authenticate(conn net.Conn) error {
	if len(p.User) > 255 || len(p.Pass) > 255 {
		return errors.New("egress: SOCKS username or password is too long")
	}
	buf := []byte{0x01, byte(len(p.User))}
	buf = append(buf, []byte(p.User)...)
	buf = append(buf, byte(len(p.Pass)))
	buf = append(buf, []byte(p.Pass)...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("egress: write SOCKS credentials: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("egress: read SOCKS auth reply: %w", err)
	}
	if reply[1] != 0x00 {
		return errors.New("egress: SOCKS username or password rejected")
	}
	return nil
}

func replyMessage(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown reply 0x%02x", code)
	}
}
