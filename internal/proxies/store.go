package proxies

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/atomicwrite"
	"pi-codex/internal/egress"
)

func Canonicalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("proxies: empty proxy URL")
	}
	if egress.IsMaskedProxy(raw) {
		return "", errors.New("proxies: masked proxy display strings are not live credentials")
	}
	proxy, err := egress.Parse(raw)
	if err != nil || proxy == nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("proxies: malformed proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme == "socks" || u.Scheme == "socks5" {
		u.Scheme = "socks5h"
	}
	u.Path, u.RawQuery, u.Fragment, u.Opaque = "", "", "", ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

func ID(raw string) string {
	canonical, err := Canonicalize(raw)
	if err == nil {
		raw = canonical
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:12]
}

func MaskSubscriptionURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "[invalid subscription url]"
	}
	if u.User != nil {
		name := u.User.Username()
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(name, "***")
		} else {
			u.User = url.User(name)
		}
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, url.QueryEscape(key)+"=***")
	}
	u.RawQuery = strings.Join(parts, "&")
	return strings.ReplaceAll(u.String(), "%2A%2A%2A", "***")
}

func RedactSecrets(message string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		masked := MaskSubscriptionURL(secret)
		if proxy, err := egress.Parse(secret); err == nil && proxy != nil {
			masked = egress.Mask(secret)
		}
		message = strings.ReplaceAll(message, secret, masked)
		if proxy, err := egress.Parse(secret); err == nil && proxy != nil && proxy.Pass != "" {
			message = strings.ReplaceAll(message, proxy.Pass, "[redacted]")
		}
		if u, err := url.Parse(secret); err == nil {
			for _, values := range u.Query() {
				for _, value := range values {
					if value != "" {
						message = strings.ReplaceAll(message, value, "[redacted]")
					}
				}
			}
		}
	}
	if len(message) > 240 {
		message = message[:240]
	}
	return message
}

type Entry struct {
	ID            string    `json:"id"`
	URL           string    `json:"url"`
	Label         string    `json:"label,omitempty"`
	Source        string    `json:"source,omitempty"`
	AddedAt       time.Time `json:"addedAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	LastProbeAt   time.Time `json:"lastProbeAt,omitempty"`
	LastProbeOK   *bool     `json:"lastProbeOk,omitempty"`
	LastExitIP    string    `json:"lastExitIp,omitempty"`
	LastLatencyMS int64     `json:"lastLatencyMs,omitempty"`
	LastError     string    `json:"lastError,omitempty"`
}

type Subscription struct {
	ID                     string         `json:"id"`
	Name                   string         `json:"name,omitempty"`
	URL                    string         `json:"url"`
	FetchProxy             string         `json:"fetchProxy,omitempty"`
	DefaultScheme          string         `json:"defaultScheme,omitempty"`
	ReplaceOnSync          bool           `json:"replaceOnSync"`
	CreatedAt              time.Time      `json:"createdAt"`
	LastSyncAt             time.Time      `json:"lastSyncAt,omitempty"`
	LastAdded              int            `json:"lastAdded,omitempty"`
	LastUpdated            int            `json:"lastUpdated,omitempty"`
	LastTotal              int            `json:"lastTotal,omitempty"`
	LastSkipped            int            `json:"lastSkipped,omitempty"`
	LastError              string         `json:"lastError,omitempty"`
	LastUnsupportedSchemes map[string]int `json:"lastUnsupportedSchemes,omitempty"`
}

type PublicEntry struct {
	Entry
	URL string `json:"url"`
}

type PublicSubscription struct {
	Subscription
	URL        string `json:"url"`
	FetchProxy string `json:"fetchProxy,omitempty"`
}

type Store struct {
	Version       int            `json:"version"`
	Proxies       []Entry        `json:"proxies"`
	Subscriptions []Subscription `json:"subscriptions,omitempty"`
}

type BatchSummary struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
	Skipped int `json:"skipped"`
	Total   int `json:"total"`
}

type SyncResult struct {
	Added, Updated, Total, Skipped int
	Error                          string
	UnsupportedSchemes             map[string]int
	At                             time.Time
}

type File struct {
	path string
	mu   sync.Mutex
}

func Open(path string) *File { return &File{path: path} }
func (f *File) Path() string {
	if f == nil {
		return ""
	}
	return f.path
}

func (f *File) Read() (Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readLocked()
}

func (f *File) readLocked() (Store, error) {
	raw, err := os.ReadFile(f.path)
	if os.IsNotExist(err) {
		return Store{Version: 1, Proxies: []Entry{}}, nil
	}
	if err != nil {
		return Store{}, err
	}
	var store Store
	if err := json.Unmarshal(raw, &store); err != nil {
		return Store{}, fmt.Errorf("proxies: parse %s: %w", f.path, err)
	}
	if store.Version == 0 {
		store.Version = 1
	}
	return store, nil
}

func (f *File) writeLocked(store Store) error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return atomicwrite.Write(f.path, append(raw, '\n'), 0o600)
}

func PublicEntries(entries []Entry) []PublicEntry {
	out := make([]PublicEntry, 0, len(entries))
	for _, entry := range entries {
		entry.URL = egress.Mask(entry.URL)
		out = append(out, PublicEntry{Entry: entry, URL: entry.URL})
	}
	return out
}

func PublicSubscriptions(subs []Subscription) []PublicSubscription {
	out := make([]PublicSubscription, 0, len(subs))
	for _, sub := range subs {
		fetch := ""
		if sub.FetchProxy != "" {
			fetch = egress.Mask(sub.FetchProxy)
		}
		out = append(out, PublicSubscription{Subscription: sub, URL: MaskSubscriptionURL(sub.URL), FetchProxy: fetch})
	}
	return out
}

func (f *File) Find(id string) (Entry, bool, error) {
	store, err := f.Read()
	if err != nil {
		return Entry{}, false, err
	}
	for _, entry := range store.Proxies {
		if entry.ID == id {
			return entry, true, nil
		}
	}
	return Entry{}, false, nil
}

func (f *File) Add(rawURL, label, source string) (Entry, Store, error) {
	canonical, err := Canonicalize(rawURL)
	if err != nil {
		return Entry{}, Store{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return Entry{}, Store{}, err
	}
	id, now := ID(canonical), time.Now().UTC()
	for i := range store.Proxies {
		if store.Proxies[i].ID == id {
			store.Proxies[i].URL, store.Proxies[i].UpdatedAt = canonical, now
			if label != "" {
				store.Proxies[i].Label = label
			}
			if source != "" {
				store.Proxies[i].Source = source
			}
			entry := store.Proxies[i]
			err = f.writeLocked(store)
			return entry, store, err
		}
	}
	entry := Entry{ID: id, URL: canonical, Label: label, Source: firstNonEmpty(source, "manual"), AddedAt: now, UpdatedAt: now}
	store.Proxies = append(store.Proxies, entry)
	err = f.writeLocked(store)
	return entry, store, err
}

func (f *File) UpsertBatch(items []ParsedProxy, source string, replaceSource bool) (BatchSummary, Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return BatchSummary{}, Store{}, err
	}
	var summary BatchSummary
	present := make(map[string]bool)
	for _, item := range items {
		canonical, err := Canonicalize(item.URL)
		if err != nil {
			summary.Skipped++
			continue
		}
		summary.Total++
		id := ID(canonical)
		present[id] = true
		found := -1
		for i := range store.Proxies {
			if store.Proxies[i].ID == id {
				found = i
				break
			}
		}
		if found >= 0 {
			store.Proxies[found].URL, store.Proxies[found].UpdatedAt = canonical, time.Now().UTC()
			if item.Label != "" {
				store.Proxies[found].Label = item.Label
			}
			if source != "" {
				store.Proxies[found].Source = source
			}
			summary.Updated++
		} else {
			now := time.Now().UTC()
			store.Proxies = append(store.Proxies, Entry{ID: id, URL: canonical, Label: item.Label, Source: firstNonEmpty(source, "manual"), AddedAt: now, UpdatedAt: now})
			summary.Added++
		}
	}
	if replaceSource && source != "" {
		kept := store.Proxies[:0]
		for _, entry := range store.Proxies {
			if entry.Source != source || present[entry.ID] {
				kept = append(kept, entry)
			}
		}
		store.Proxies = kept
	}
	err = f.writeLocked(store)
	return summary, store, err
}

func (f *File) Remove(id string) (bool, Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return false, Store{}, err
	}
	removed := false
	kept := store.Proxies[:0]
	for _, entry := range store.Proxies {
		if entry.ID == id {
			removed = true
		} else {
			kept = append(kept, entry)
		}
	}
	store.Proxies = kept
	if removed {
		err = f.writeLocked(store)
	}
	return removed, store, err
}

func (f *File) Clear(onlyFailed bool) (int, Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return 0, Store{}, err
	}
	removed := 0
	kept := store.Proxies[:0]
	for _, entry := range store.Proxies {
		failed := entry.LastProbeOK != nil && !*entry.LastProbeOK
		if !onlyFailed || failed {
			removed++
		} else {
			kept = append(kept, entry)
		}
	}
	store.Proxies = kept
	if removed > 0 {
		err = f.writeLocked(store)
	}
	return removed, store, err
}

func (f *File) RecordProbe(id string, result egress.ProbeResult, at time.Time) (Entry, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return Entry{}, false, err
	}
	for i := range store.Proxies {
		if store.Proxies[i].ID == id {
			ok := result.OK
			store.Proxies[i].LastProbeAt, store.Proxies[i].LastProbeOK = at.UTC(), &ok
			store.Proxies[i].LastExitIP, store.Proxies[i].LastLatencyMS, store.Proxies[i].LastError = result.IP, result.ElapsedMS, result.Error
			entry := store.Proxies[i]
			err = f.writeLocked(store)
			return entry, true, err
		}
	}
	return Entry{}, false, nil
}
func randomID(prefix string) string {
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}

func ValidateSubscriptionURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("proxies: subscription URL must be http or https with a host")
	}
	return nil
}

func (f *File) AddSubscription(sub Subscription) (Subscription, Store, error) {
	if err := ValidateSubscriptionURL(sub.URL); err != nil {
		return Subscription{}, Store{}, err
	}
	if sub.FetchProxy != "" {
		if egress.IsMaskedProxy(sub.FetchProxy) {
			return Subscription{}, Store{}, errors.New("proxies: masked fetch proxy is not a live credential")
		}
		if _, err := egress.Parse(sub.FetchProxy); err != nil {
			return Subscription{}, Store{}, err
		}
	}
	if sub.ID == "" {
		sub.ID = randomID("sub_")
	}
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = time.Now().UTC()
	}
	sub.DefaultScheme = normalizeDefaultScheme(sub.DefaultScheme)
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return Subscription{}, Store{}, err
	}
	for i := range store.Subscriptions {
		if store.Subscriptions[i].ID == sub.ID {
			store.Subscriptions[i] = sub
			err = f.writeLocked(store)
			return sub, store, err
		}
	}
	store.Subscriptions = append(store.Subscriptions, sub)
	err = f.writeLocked(store)
	return sub, store, err
}

func (f *File) FindSubscription(id string) (Subscription, bool, error) {
	store, err := f.Read()
	if err != nil {
		return Subscription{}, false, err
	}
	for _, sub := range store.Subscriptions {
		if sub.ID == id {
			return sub, true, nil
		}
	}
	return Subscription{}, false, nil
}

func (f *File) UpdateSubscriptionSync(id string, report SyncResult) (Subscription, Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return Subscription{}, Store{}, err
	}
	for i := range store.Subscriptions {
		if store.Subscriptions[i].ID == id {
			if report.At.IsZero() {
				report.At = time.Now().UTC()
			}
			store.Subscriptions[i].LastSyncAt, store.Subscriptions[i].LastAdded, store.Subscriptions[i].LastUpdated = report.At.UTC(), report.Added, report.Updated
			store.Subscriptions[i].LastTotal, store.Subscriptions[i].LastSkipped, store.Subscriptions[i].LastError = report.Total, report.Skipped, report.Error
			store.Subscriptions[i].LastUnsupportedSchemes = report.UnsupportedSchemes
			sub := store.Subscriptions[i]
			err = f.writeLocked(store)
			return sub, store, err
		}
	}
	return Subscription{}, Store{}, os.ErrNotExist
}

func (f *File) RemoveSubscription(id string, removeEntries bool) (bool, Store, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	store, err := f.readLocked()
	if err != nil {
		return false, Store{}, err
	}
	removed := false
	subs := store.Subscriptions[:0]
	for _, sub := range store.Subscriptions {
		if sub.ID == id {
			removed = true
		} else {
			subs = append(subs, sub)
		}
	}
	store.Subscriptions = subs
	if removed && removeEntries {
		entries := store.Proxies[:0]
		for _, entry := range store.Proxies {
			if entry.Source != "sub:"+id {
				entries = append(entries, entry)
			}
		}
		store.Proxies = entries
	}
	if removed {
		err = f.writeLocked(store)
	}
	return removed, store, err
}
