package admin

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/egress"
	"pi-codex/internal/proxies"
)

func (h *Handler) resolveProxyInput(w http.ResponseWriter, raw, proxyID string) (string, bool) {
	raw, proxyID = strings.TrimSpace(raw), strings.TrimSpace(proxyID)
	if raw != "" && proxyID != "" {
		writeError(w, http.StatusBadRequest, "proxy and proxyId are mutually exclusive")
		return "", false
	}
	if egress.IsMaskedProxy(raw) {
		writeError(w, http.StatusBadRequest, "masked proxy display strings are not live credentials")
		return "", false
	}
	if proxyID != "" {
		if h.Proxies == nil {
			writeError(w, http.StatusBadRequest, "proxy pool is unavailable")
			return "", false
		}
		entry, found, err := h.Proxies.Find(proxyID)
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "proxy entry not found")
			return "", false
		}
		return entry.URL, true
	}
	if _, err := egress.Parse(raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	return raw, true
}

func (h *Handler) proxyAction(w http.ResponseWriter, r *http.Request, path string) {
	if h.Proxies == nil {
		writeError(w, http.StatusServiceUnavailable, "proxy pool unavailable")
		return
	}
	switch {
	case path == "/proxies" && r.Method == http.MethodGet:
		h.listProxies(w, r)
	case path == "/proxies" && r.Method == http.MethodPost:
		h.addProxy(w, r)
	case path == "/proxies/import" && r.Method == http.MethodPost:
		h.importProxies(w, r)
	case path == "/proxies/clear" && r.Method == http.MethodPost:
		h.clearProxies(w, r)
	case path == "/proxies/probe" && r.Method == http.MethodPost:
		h.probeProxies(w, r)
	case path == "/proxies/assign" && r.Method == http.MethodPost:
		h.assignProxies(w, r)
	case path == "/proxies/subscriptions" && r.Method == http.MethodPost:
		h.addSubscription(w, r)
	case strings.HasPrefix(path, "/proxies/subscriptions/"):
		h.subscriptionAction(w, r, strings.TrimPrefix(path, "/proxies/subscriptions/"))
	case strings.HasPrefix(path, "/proxies/") && r.Method == http.MethodDelete:
		h.deleteProxy(w, r, strings.TrimPrefix(path, "/proxies/"))
	default:
		writeError(w, http.StatusNotFound, "proxy endpoint not found")
	}
}

func (h *Handler) proxyUsage() (map[string][]map[string]any, int, int) {
	usage := map[string][]map[string]any{}
	direct := 0
	for _, account := range h.Pool.List() {
		item := map[string]any{"id": account.ID, "label": account.Label, "email": account.Email, "enabled": account.Enabled}
		if account.Proxy == "" {
			direct++
			continue
		}
		id := proxies.ID(account.Proxy)
		usage[id] = append(usage[id], item)
	}
	shared := 0
	for _, accounts := range usage {
		if len(accounts) > 1 {
			shared++
		}
	}
	return usage, direct, shared
}

func (h *Handler) listProxies(w http.ResponseWriter, _ *http.Request) {
	store, err := h.Proxies.Read()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	usage, direct, shared := h.proxyUsage()
	type row struct {
		proxies.PublicEntry
		AccountCount int              `json:"accountCount"`
		Accounts     []map[string]any `json:"accounts"`
	}
	rows := make([]row, 0, len(store.Proxies))
	for _, entry := range proxies.PublicEntries(store.Proxies) {
		accounts := usage[entry.ID]
		rows = append(rows, row{entry, len(accounts), accounts})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows, "subscriptions": proxies.PublicSubscriptions(store.Subscriptions), "usage": usage, "directCount": direct, "sharedProxyCount": shared, "totalAccounts": len(h.Pool.List()), "proxiesPath": h.Proxies.Path()})
}

func (h *Handler) addProxy(w http.ResponseWriter, r *http.Request) {
	var input struct{ URL, Label string }
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy JSON")
		return
	}
	entry, _, err := h.Proxies.Add(input.URL, input.Label, "manual")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry.URL = egress.Mask(entry.URL)
	writeJSON(w, http.StatusOK, map[string]any{"entry": entry})
}

func (h *Handler) importProxies(w http.ResponseWriter, r *http.Request) {
	var input struct{ Text, DefaultScheme, LabelPrefix string }
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid import JSON")
		return
	}
	parsed, err := proxies.ParsePayload(input.Text, proxies.ParseOptions{DefaultScheme: input.DefaultScheme, LabelPrefix: input.LabelPrefix})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	summary, store, err := h.Proxies.UpsertBatch(parsed.Proxies, "manual", false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary.Skipped += parsed.Skipped
	writeJSON(w, http.StatusOK, map[string]any{"added": summary.Added, "updated": summary.Updated, "skipped": summary.Skipped, "unsupportedSchemes": parsed.UnsupportedSchemes, "total": len(parsed.Proxies), "entries": proxies.PublicEntries(store.Proxies)})
}

func (h *Handler) clearProxies(w http.ResponseWriter, r *http.Request) {
	var input struct {
		OnlyFailed bool `json:"onlyFailed"`
	}
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid clear JSON")
		return
	}
	removed, store, err := h.Proxies.Clear(input.OnlyFailed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed, "entries": proxies.PublicEntries(store.Proxies)})
}

func (h *Handler) deleteProxy(w http.ResponseWriter, _ *http.Request, id string) {
	removed, _, err := h.Proxies.Remove(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		writeError(w, http.StatusNotFound, "proxy entry not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

func (h *Handler) probeOne(ctx context.Context, proxyURL string) egress.ProbeResult {
	endpoint := h.ProbeEndpoint
	if endpoint == "" {
		endpoint = egress.ProbeEndpoint
	}
	return egress.ProbeEndpointURL(ctx, proxyURL, endpoint)
}

func (h *Handler) probeProxies(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID, URL, AccountID string
		Compare            *bool    `json:"compare"`
		All                bool     `json:"all"`
		IDs                []string `json:"ids"`
	}
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid probe JSON")
		return
	}
	if input.All || len(input.IDs) > 0 {
		store, err := h.Proxies.Read()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		wanted := map[string]bool{}
		for _, id := range input.IDs {
			wanted[id] = true
		}
		targets := make([]proxies.Entry, 0)
		for _, entry := range store.Proxies {
			if input.All || wanted[entry.ID] {
				targets = append(targets, entry)
			}
		}
		type result struct {
			ID     string             `json:"id"`
			Result egress.ProbeResult `json:"result"`
		}
		results := make([]result, len(targets))
		sem := make(chan struct{}, 6)
		var wg sync.WaitGroup
		for i, entry := range targets {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int, entry proxies.Entry) {
				defer wg.Done()
				defer func() { <-sem }()
				res := h.probeOne(r.Context(), entry.URL)
				_, _, _ = h.Proxies.RecordProbe(entry.ID, res, time.Now())
				results[i] = result{entry.ID, res}
			}(i, entry)
		}
		wg.Wait()
		healthy, failed := 0, 0
		for _, res := range results {
			if res.Result.OK {
				healthy++
			} else {
				failed++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": results, "healthy": healthy, "failed": failed, "total": len(results)})
		return
	}
	count := 0
	for _, value := range []string{input.ID, input.URL, input.AccountID} {
		if value != "" {
			count++
		}
	}
	if count > 1 {
		writeError(w, http.StatusBadRequest, "provide at most one probe target")
		return
	}
	proxyURL := input.URL
	if input.ID != "" {
		entry, found, err := h.Proxies.Find(input.ID)
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "proxy entry not found")
			return
		}
		proxyURL = entry.URL
	}
	if input.AccountID != "" {
		account, found := h.Pool.Get(input.AccountID)
		if !found {
			writeError(w, http.StatusNotFound, "account not found")
			return
		}
		proxyURL = account.Proxy
	}
	if egress.IsMaskedProxy(proxyURL) {
		writeError(w, http.StatusBadRequest, "masked proxy display strings are not live credentials")
		return
	}
	result := h.probeOne(r.Context(), proxyURL)
	if input.ID != "" {
		_, _, _ = h.Proxies.RecordProbe(input.ID, result, time.Now())
	}
	compare := input.Compare != nil && *input.Compare || input.Compare == nil && proxyURL != ""
	response := map[string]any{"result": result}
	if compare {
		response["direct"] = h.probeOne(r.Context(), "")
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *Handler) assignProxies(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Mode                                         string `json:"mode"`
		AccountIDs, ProxyIDs                         []string
		OnlyEnabled                                  *bool `json:"onlyEnabled"`
		OnlyUnassigned, AllowReuse, IncludeUnhealthy bool
	}
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid assignment JSON")
		return
	}
	if input.Mode == "" {
		input.Mode = "distinct"
	}
	if input.Mode != "distinct" && input.Mode != "balance" {
		writeError(w, http.StatusBadRequest, "mode must be distinct or balance")
		return
	}
	onlyEnabled := input.OnlyEnabled == nil || *input.OnlyEnabled
	store, err := h.Proxies.Read()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wanted := map[string]bool{}
	for _, id := range input.ProxyIDs {
		wanted[id] = true
	}
	candidates := make([]proxies.Entry, 0)
	for _, entry := range store.Proxies {
		if len(wanted) > 0 && !wanted[entry.ID] {
			continue
		}
		if !input.IncludeUnhealthy && entry.LastProbeOK != nil && !*entry.LastProbeOK {
			continue
		}
		candidates = append(candidates, entry)
	}
	if len(candidates) == 0 {
		writeError(w, http.StatusBadRequest, "no proxy candidates available")
		return
	}
	accounts := h.Pool.List()
	targets := make([]string, 0)
	selected := map[string]bool{}
	for _, id := range input.AccountIDs {
		selected[id] = true
	}
	for _, account := range accounts {
		if len(selected) > 0 && !selected[account.ID] {
			continue
		}
		if onlyEnabled && !account.Enabled {
			continue
		}
		if input.OnlyUnassigned && account.Proxy != "" {
			continue
		}
		targets = append(targets, account.ID)
	}
	assignments := map[string]string{}
	warning := ""
	if input.Mode == "distinct" {
		used := map[string]bool{}
		for _, account := range accounts {
			if account.Proxy != "" {
				isTarget := false
				for _, id := range targets {
					if id == account.ID {
						isTarget = true
					}
				}
				if !isTarget {
					used[proxies.ID(account.Proxy)] = true
				}
			}
		}
		unused := make([]proxies.Entry, 0)
		for _, entry := range candidates {
			if !used[entry.ID] {
				unused = append(unused, entry)
			}
		}
		poolList := unused
		if len(poolList) == 0 && input.AllowReuse {
			poolList = candidates
		}
		limit := len(targets)
		if len(poolList) < len(targets) && !input.AllowReuse {
			limit = len(poolList)
			warning = "not enough unused distinct proxies; some accounts were left unassigned"
		}
		for i := 0; i < limit; i++ {
			assignments[targets[i]] = poolList[i%len(poolList)].URL
		}
	} else {
		for i, id := range targets {
			assignments[id] = candidates[i%len(candidates)].URL
		}
	}
	assigned, err := h.Pool.AssignProxies(assignments)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "one or more accounts were not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assigned": assigned, "unassignedCount": len(targets) - len(assignments), "warning": warning})
}

func (h *Handler) syncSubscription(ctx context.Context, sub proxies.Subscription) (proxies.Subscription, error) {
	parsed, err := proxies.FetchSubscription(ctx, sub.URL, sub.FetchProxy, proxies.ParseOptions{DefaultScheme: sub.DefaultScheme})
	report := proxies.SyncResult{At: time.Now()}
	if err == nil {
		summary, _, err2 := h.Proxies.UpsertBatch(parsed.Proxies, "sub:"+sub.ID, sub.ReplaceOnSync)
		report.Added, report.Updated, report.Total, report.Skipped = summary.Added, summary.Updated, len(parsed.Proxies), parsed.Skipped+summary.Skipped
		report.UnsupportedSchemes = parsed.UnsupportedSchemes
		err = err2
	}
	if err != nil {
		report.Error = proxies.RedactSecrets(err.Error(), sub.URL, sub.FetchProxy)
	}
	updated, _, storeErr := h.Proxies.UpdateSubscriptionSync(sub.ID, report)
	if storeErr != nil {
		return sub, storeErr
	}
	return updated, err
}

func (h *Handler) addSubscription(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name, URL, FetchProxy, FetchProxyID, DefaultScheme string
		ReplaceOnSync                                      bool  `json:"replaceOnSync"`
		SyncNow                                            *bool `json:"syncNow"`
	}
	if err := h.decodeBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid subscription JSON")
		return
	}
	fetchProxy := strings.TrimSpace(input.FetchProxy)
	if fetchProxy != "" && strings.TrimSpace(input.FetchProxyID) != "" {
		writeError(w, http.StatusBadRequest, "fetchProxy and fetchProxyId are mutually exclusive")
		return
	}
	if input.FetchProxyID != "" {
		entry, found, err := h.Proxies.Find(input.FetchProxyID)
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "fetch proxy entry not found")
			return
		}
		fetchProxy = entry.URL
	}
	sub, _, err := h.Proxies.AddSubscription(proxies.Subscription{Name: input.Name, URL: input.URL, FetchProxy: fetchProxy, DefaultScheme: input.DefaultScheme, ReplaceOnSync: input.ReplaceOnSync})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	syncNow := input.SyncNow == nil || *input.SyncNow
	syncError := ""
	if syncNow {
		var err error
		sub, err = h.syncSubscription(r.Context(), sub)
		if err != nil {
			syncError = proxies.RedactSecrets(err.Error(), sub.URL, sub.FetchProxy)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscription": proxies.PublicSubscriptions([]proxies.Subscription{sub})[0], "syncError": syncError})
}

func (h *Handler) subscriptionAction(w http.ResponseWriter, r *http.Request, remainder string) {
	parts := strings.Split(strings.Trim(remainder, "/"), "/")
	if len(parts) == 1 && r.Method == http.MethodDelete {
		removed, _, err := h.Proxies.RemoveSubscription(parts[0], r.URL.Query().Get("removeEntries") == "true")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !removed {
			writeError(w, http.StatusNotFound, "subscription not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"removed": true})
		return
	}
	if len(parts) == 2 && parts[1] == "sync" && r.Method == http.MethodPost {
		sub, found, err := h.Proxies.FindSubscription(parts[0])
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "subscription not found")
			return
		}
		updated, syncErr := h.syncSubscription(r.Context(), sub)
		status := http.StatusOK
		if syncErr != nil {
			status = http.StatusBadGateway
		}
		writeJSON(w, status, map[string]any{"subscription": proxies.PublicSubscriptions([]proxies.Subscription{updated})[0], "error": updated.LastError})
		return
	}
	writeError(w, http.StatusNotFound, "subscription endpoint not found")
}
