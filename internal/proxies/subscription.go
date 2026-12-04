package proxies

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"pi-codex/internal/egress"
)

const MaxSubscriptionBytes = 4 << 20
const DefaultSubscriptionTimeout = 20 * time.Second

func FetchSubscription(ctx context.Context, subURL, fetchProxy string, opts ParseOptions) (ParseResult, error) {
	empty := result()
	if err := ValidateSubscriptionURL(subURL); err != nil {
		return empty, err
	}
	if fetchProxy != "" {
		if egress.IsMaskedProxy(fetchProxy) {
			return empty, fmt.Errorf("proxies: masked fetch proxy is not a live credential")
		}
		if _, err := egress.Parse(fetchProxy); err != nil {
			return empty, err
		}
	}
	proxy, _ := egress.Parse(fetchProxy)
	transport, err := proxy.Transport(egress.BaseTransport())
	if err != nil {
		return empty, err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   DefaultSubscriptionTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("proxies: too many subscription redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("proxies: unsupported redirect scheme")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return empty, err
	}
	req.Header.Set("User-Agent", "pi-codex/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return empty, fmt.Errorf("proxies: subscription fetch failed: %s", RedactSecrets(err.Error(), subURL, fetchProxy))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return empty, fmt.Errorf("proxies: subscription HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSubscriptionBytes+1))
	if err != nil {
		return empty, fmt.Errorf("proxies: subscription read failed: %s", RedactSecrets(err.Error(), subURL, fetchProxy))
	}
	if len(body) > MaxSubscriptionBytes {
		return empty, fmt.Errorf("subscription response exceeds 4 MiB limit")
	}
	parsed, err := ParsePayload(string(body), opts)
	if err != nil {
		err = fmt.Errorf("%s", RedactSecrets(err.Error(), subURL, fetchProxy))
	}
	return parsed, err
}
