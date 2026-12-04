package oauth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// CallbackListener is the automatic loopback OAuth redirect receiver.
type CallbackListener struct {
	addr   string
	server *http.Server
	done   chan error
}

// StartCallbackListener binds addr synchronously so callers can distinguish a
// port conflict from a later serving failure and continue in manual-paste mode.
func StartCallbackListener(addr string, manager *Manager) (*CallbackListener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           manager.CallbackHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	l := &CallbackListener{addr: listener.Addr().String(), server: server, done: make(chan error, 1)}
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		l.done <- err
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
