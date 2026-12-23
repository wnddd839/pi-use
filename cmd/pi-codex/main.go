// pi-codex is a zero-dependency OpenAI-compatible gateway backed by official
// Sign in with ChatGPT subscription OAuth accounts.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"pi-codex/internal/admin"
	"pi-codex/internal/apikeys"
	"pi-codex/internal/config"
	"pi-codex/internal/gateway"
	"pi-codex/internal/oauth"
	"pi-codex/internal/pool"
	"pi-codex/internal/proxies"
	"pi-codex/internal/quota"
	"pi-codex/internal/server"
	"pi-codex/internal/upstream"
	"pi-codex/internal/usage"
)

func main() {
	if err := run(); err != nil {
		if launchedByDoubleClick() {
			fmt.Fprintf(os.Stderr, "pi-codex: %v\nPress Enter to exit...", err)
			_, _ = fmt.Scanln()
			os.Exit(1)
		}
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	generatedKey := false
	if len(cfg.APIKeys) == 0 {
		key, keyErr := config.GenerateAPIKey()
		if keyErr != nil {
			return keyErr
		}
		if _, keyErr = cfg.PersistAPIKeys([]string{key}); keyErr != nil {
			return keyErr
		}
		cfg.APIKeys = []string{key}
		generatedKey = true
	}
	accountPool, err := pool.OpenWithClock(cfg.StatePath, cfg.SessionTTL, time.Now)
	if err != nil {
		return fmt.Errorf("open account pool: %w", err)
	}
	proxyStore := proxies.Open(filepath.Join(filepath.Dir(cfg.StatePath), "proxies.json"))
	subKeys, err := apikeys.Open(filepath.Join(filepath.Dir(cfg.StatePath), "api-keys.json"))
	if err != nil {
		_ = accountPool.Close()
		return fmt.Errorf("open sub API keys: %w", err)
	}
	runtimeCfg := config.NewRuntime(cfg)

	tokenClient := oauth.NewHTTPTokenClient(cfg.TokenURL)
	oauthManager := oauth.NewManager(oauth.ManagerConfig{
		AuthorizeURL: cfg.AuthorizeURL,
		Resource:     cfg.OAuthResource,
		RedirectURI:  cfg.OAuthRedirectURI,
		AgentName:    cfg.AgentNameHint,
		HostID:       accountPool.HostID(),
		AdminURL:     adminBaseURL(cfg.ListenAddr),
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
	journal, err := usage.Open(filepath.Join(filepath.Dir(cfg.StatePath), "usage.json"))
	if err != nil {
		log.Printf("pi-codex: request journal unreadable, keeping this session in memory only: %v", err)
		journal, _ = usage.Open("")
	}
	gatewayService.Journal = journal
	quotaClient := quota.NewClient(cfg.UsageURL)
	quotaClient.SessionURL = cfg.SessionURL
	adminHandler := &admin.Handler{
		Pool:          accountPool,
		OAuth:         oauthManager,
		Quota:         quotaClient,
		Gateway:       gatewayService,
		AdminPassword: cfg.AdminPassword,
		ConfigInfo:    cfg.Public(),
		MaxBodyBytes:  cfg.MaxBodyBytes,
		Runtime:       runtimeCfg,
		Proxies:       proxyStore,
		SubKeys:       subKeys,
		CallbackListening: func() bool {
			return callbackActive.Load()
		},
	}
	gatewayService.RefreshQuota = adminHandler.CalibrateAccountQuota

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           server.NewHandlerWithRuntime(runtimeCfg, gatewayService, adminHandler),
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
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		if callbackListener != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
			_ = callbackListener.Close(closeCtx)
			cancel()
		}
		_ = accountPool.Close()
		return fmt.Errorf("bind %s: %w", cfg.ListenAddr, err)
	}
	gatewayService.StartCooldownRecovery()
	fmt.Printf("pi-codex ready\n  Admin:     http://%s/admin/\n  API base:  http://%s/v1\n  State:     %s\n  Proxies:   %s\n  Env file:  %s\n", cfg.ListenAddr, cfg.ListenAddr, cfg.StatePath, proxyStore.Path(), cfg.EnvFilePath())
	if generatedKey {
		fmt.Printf("  First-run API key generated and saved; view/copy it in Admin > Access & Security.\n")
	}
	if launchedByDoubleClick() {
		openAdminBrowser(cfg.ListenAddr)
	}

	signals, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	errCh := make(chan error, 1)
	go func() {
		err := httpServer.Serve(listener)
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
	gatewayService.Close()
	upstreamClient.CloseIdleConnections()
	if err := journal.Close(); err != nil {
		log.Printf("pi-codex: request journal flush failed: %v", err)
	}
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

func adminBaseURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "/admin/"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/admin/"
}
