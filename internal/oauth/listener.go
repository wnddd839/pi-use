package oauth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CallbackListener is the automatic loopback OAuth redirect receiver.
type CallbackListener struct {
	addr      string
	server    *http.Server
	listeners []net.Listener
	done      chan error
}

// StartCallbackListener binds addr synchronously so callers can distinguish a
// port conflict from a later serving failure and continue in manual-paste mode.
// When addr targets IPv4 loopback (127.0.0.1:<port>), a best-effort IPv6
// loopback listener ([::1]:<port>) is also opened so callbacks targeting
// localhost:<port> work instantaneously on dual-stack Windows/macOS hosts.
func StartCallbackListener(addr string, manager *Manager) (*CallbackListener, error) {
	primary, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	listeners := []net.Listener{primary}
	if host, port, splitErr := net.SplitHostPort(strings.TrimSpace(addr)); splitErr == nil && port != "" {
		switch strings.ToLower(strings.Trim(host, "[]")) {
		case "127.0.0.1":
			if secondary, err6 := net.Listen("tcp6", net.JoinHostPort("::1", port)); err6 == nil {
				listeners = append(listeners, secondary)
			}
		case "::1":
			if secondary, err4 := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port)); err4 == nil {
				listeners = append(listeners, secondary)
			}
		}
	}
	server := &http.Server{
		Handler:           manager.CallbackHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	l := &CallbackListener{addr: primary.Addr().String(), server: server, listeners: listeners, done: make(chan error, 1)}
	var wg sync.WaitGroup
	errCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		wg.Add(1)
		go func(listener net.Listener) {
			defer wg.Done()
			serveErr := server.Serve(listener)
			if errors.Is(serveErr, http.ErrServerClosed) {
				serveErr = nil
			}
			errCh <- serveErr
		}(ln)
	}
	go func() {
		wg.Wait()
		close(errCh)
		var firstErr error
		for serveErr := range errCh {
			if serveErr != nil && firstErr == nil {
				firstErr = serveErr
			}
		}
		l.done <- firstErr
	}()
	return l, nil
}

// Addr returns the bound listener address.
func (l *CallbackListener) Addr() string {
	if l == nil {
		return ""
	}
	return l.addr
}

// Err returns a serving error after the listener exits.
func (l *CallbackListener) Err() <-chan error { return l.done }

// Close gracefully shuts the listener down.
func (l *CallbackListener) Close(ctx context.Context) error {
	if l == nil || l.server == nil {
		return nil
	}
	return l.server.Shutdown(ctx)
}
