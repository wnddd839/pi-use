// pi-codex is a zero-dependency OpenAI-compatible gateway backed by official
// Sign in with ChatGPT subscription OAuth accounts.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"pi-codex/internal/admin"
	"pi-codex/internal/config"
	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/quota"
	"pi-codex/internal/server"
	"pi-codex/internal/upstream"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	accountPool, err := pool.OpenWithClock(cfg.StatePath, cfg.SessionTTL, time.Now)
	if err != nil {
		return fmt.Errorf("open account pool: %w", err)
	}

	tokenClient := oauth.NewHTTPTokenClient(cfg.TokenURL)
	oauthManager := oauth.NewManager(oauth.ManagerConfig{
		AuthorizeURL: cfg.AuthorizeURL,
		Resource:     cfg.OAuthResource,
		RedirectURI:  cfg.OAuthRedirectURI,
		AgentName:    cfg.AgentNameHint,
		HostID:       accountPool.HostID(),
		Tokens:       tokenClient,
	})
	oauthManager.OnComplete = func(ctx context.Context, completion oauth.Completion) (string, error) {
		return accountPool.UpsertOAuth(completion)
	}

	var callbackActive atomic.Bool
	callbackListener, err := oauth.StartCallbackListener(cfg.OAuthCallbackAddr, oauthManager)
	if err != nil {
		log.Printf("pi-codex: OAuth callback listener unavailable on %s; manual callback paste remains available: %v", cfg.OAuthCallbackAddr, err)
	} else {
		callbackActive.Store(true)
		go func() {
			if serveErr := <-callbackListener.Err(); serveErr != nil {
				callbackActive.Store(false)
				log.Printf("pi-codex: OAuth callback listener stopped: %v", serveErr)
			}
		}()
	}

	refresh := func(ctx context.Context, account pool.AccountSnapshot) (oauth.TokenSet, error) {
		return tokenClient.Refresh(ctx, oauth.RefreshRequest{
			ClientID:     account.ClientID,
			RefreshToken: account.RefreshToken,
			Resource:     cfg.OAuthResource,
			Proxy:        account.Proxy,
		})
	}
	upstreamClient := upstream.NewClient(cfg.UpstreamBaseURL)
	gatewayService := gateway.NewService(accountPool, upstreamClient, refresh, cfg.RetryBudget, cfg.ModelsCacheTTL)
	gatewayService.UpstreamIdleTimeout = cfg.UpstreamIdleTimeout
	adminHandler := &admin.Handler{
		Pool:          accountPool,
		OAuth:         oauthManager,
		Quota:         quota.NewClient(cfg.UsageURL),
		Gateway:       gatewayService,
		AdminPassword: cfg.AdminPassword,
		ConfigInfo:    cfg.Public(),
		MaxBodyBytes:  cfg.MaxBodyBytes,
		CallbackListening: func() bool {
			return callbackActive.Load()
		},
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           server.NewHandler(cfg, gatewayService, adminHandler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// WriteTimeout is deliberately zero: Responses SSE streams are long-lived
		// and must not be cut off by a whole-response write deadline.
		WriteTimeout: 0,
		IdleTimeout:  90 * time.Second,
	}

	if len(cfg.APIKeys) == 0 {
		log.Printf("pi-codex: WARNING downstream API authentication is disabled because PI_CODEX_API_KEYS is empty")
	}
	if cfg.AdminPassword == "" {
		log.Printf("pi-codex: WARNING admin API authentication is disabled because PI_CODEX_ADMIN_PASSWORD is empty")
	}
	log.Printf("pi-codex: listening on http://%s (state %s)", cfg.ListenAddr, cfg.StatePath)

	signals, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	errCh := make(chan error, 1)
	go func() {
		err := httpServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()
	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-signals.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	var shutdownWG sync.WaitGroup
	shutdownErr := make(chan error, 1)
	if callbackListener != nil {
		shutdownWG.Add(1)
		go func() {
			defer shutdownWG.Done()
			_ = callbackListener.Close(shutdownCtx)
		}()
	}
	shutdownWG.Add(1)
	go func() {
		defer shutdownWG.Done()
		shutdownErr <- httpServer.Shutdown(shutdownCtx)
	}()
	shutdownWG.Wait()
	upstreamClient.CloseIdleConnections()
	poolCloseErr := accountPool.Close()
	if serveErr != nil {
		return serveErr
	}
	if err := <-shutdownErr; err != nil {
		return err
	}
	if poolCloseErr != nil {
		return poolCloseErr
	}
	return nil
}
