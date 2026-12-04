package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const ProbeEndpoint = "https://api.ipify.org?format=json"

type ProbeResult struct {
	OK        bool   `json:"ok"`
	IP        string `json:"ip,omitempty"`
	ElapsedMS int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
}

func Probe(ctx context.Context, proxyURL string) ProbeResult {
	return ProbeEndpointURL(ctx, proxyURL, ProbeEndpoint)
}

func ProbeEndpointURL(ctx context.Context, proxyURL, endpoint string) ProbeResult {
	started := time.Now()
	finish := func(ip string, err error) ProbeResult {
		result := ProbeResult{OK: err == nil, IP: ip, ElapsedMS: time.Since(started).Milliseconds()}
		if err != nil {
			result.Error = redactProbeError(err.Error(), proxyURL)
		}
		return result
	}
	if err := ValidateEndpointURL(endpoint, "probe endpoint"); err != nil {
		return finish("", err)
	}
	if IsMaskedProxy(proxyURL) {
		return finish("", fmt.Errorf("egress: masked proxy display strings are not live credentials"))
	}
	proxy, err := Parse(proxyURL)
	if err != nil {
		return finish("", err)
	}
	transport, err := proxy.Transport(BaseTransport())
	if err != nil {
		return finish("", err)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: RejectRedirect}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return finish("", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return finish("", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return finish("", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return finish("", fmt.Errorf("probe endpoint HTTP %d", response.StatusCode))
	}
	text := strings.TrimSpace(string(body))
	var payload struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &payload) == nil {
		text = payload.IP
	}
	if net.ParseIP(text) == nil {
		return finish("", fmt.Errorf("probe endpoint did not return an IP address"))
	}
	return finish(text, nil)
}

func redactProbeError(message, proxyURL string) string {
	if proxyURL != "" {
		message = strings.ReplaceAll(message, proxyURL, Mask(proxyURL))
		if proxy, err := Parse(proxyURL); err == nil && proxy != nil && proxy.Pass != "" {
			message = strings.ReplaceAll(message, proxy.Pass, "[redacted]")
		}
	}
	if len(message) > 240 {
		message = message[:240]
	}
	return message
}
