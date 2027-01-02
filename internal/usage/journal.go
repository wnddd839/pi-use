// Package usage keeps a request journal (recent entries plus hourly and daily
// aggregates) of every downstream request and the parameters actually pushed
// upstream. Conversation content is never recorded.
package usage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"pi-codex/internal/atomicwrite"
)

const (
	defaultCapacity = 1000
	dayRetention    = 90
	hourRetention   = 72
	flushInterval   = 5 * time.Second
	dayLayout       = "2006-01-02"
	hourLayout      = "2006-01-02T15"
	journalVersion  = 2 // First-token timing measures streamed response text only.
)

// Failover is one failed attempt before the request moved to another account.
type Failover struct {
	AccountID    string `json:"accountId"`
	AccountLabel string `json:"accountLabel,omitempty"`
	Kind         string `json:"kind"`
	Status       int    `json:"status,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// Entry is one downstream request and what was sent upstream for it.
type Entry struct {
	ID       string `json:"id"`
	At       int64  `json:"at"`
	Endpoint string `json:"endpoint"`
	Stream   bool   `json:"stream"`
	Model    string `json:"model"`
	// UpstreamModel is the model name echoed in the upstream response object.
	UpstreamModel string `json:"upstreamModel,omitempty"`
	// RequestedEffort is the effort the client asked for; SentEffort is the
	// reasoning.effort actually pushed upstream; DefaultEffort is the model's
	// catalog default used when nothing was sent; EchoEffort is what the
	// upstream response object reports it ran with.
	RequestedEffort string     `json:"requestedEffort,omitempty"`
	SentEffort      string     `json:"sentEffort,omitempty"`
	SentSummary     string     `json:"sentSummary,omitempty"`
	DefaultEffort   string     `json:"defaultEffort,omitempty"`
	EchoEffort      string     `json:"echoEffort,omitempty"`
	Verbosity       string     `json:"verbosity,omitempty"`
	ServiceTier     string     `json:"serviceTier,omitempty"`
	ToolCount       int        `json:"toolCount"`
	ToolTypes       []string   `json:"toolTypes,omitempty"`
	DroppedTools    []string   `json:"droppedTools,omitempty"`
	StrippedFields  []string   `json:"strippedFields,omitempty"`
	InputItems      int        `json:"inputItems"`
	Images          int        `json:"images,omitempty"`
	RequestBytes    int        `json:"requestBytes"`
	PromptCacheKey  bool       `json:"promptCacheKey,omitempty"`
	Session         string     `json:"session,omitempty"`
	ClientUA        string     `json:"clientUa,omitempty"`
	KeyID           string     `json:"keyId,omitempty"`
	KeyName         string     `json:"keyName,omitempty"`
	KeyStrategy     string     `json:"keyStrategy,omitempty"`
	AccountID       string     `json:"accountId,omitempty"`
	AccountLabel    string     `json:"accountLabel,omitempty"`
	Attempts        int        `json:"attempts"`
	Failovers       []Failover `json:"failovers,omitempty"`
	// Status is ok, incomplete, client, quota, auth, transient, account,
	// no_account, canceled, or error.
	Status          string `json:"status"`
	HTTPStatus      int    `json:"httpStatus"`
	Error           string `json:"error,omitempty"`
	InputTokens     int64  `json:"inputTokens"`
	CachedTokens    int64  `json:"cachedTokens"`
	OutputTokens    int64  `json:"outputTokens"`
	ReasoningTokens int64  `json:"reasoningTokens"`
	TotalTokens     int64  `json:"totalTokens"`
	FirstTokenMs    *int64 `json:"firstTokenMs,omitzero"`
	DurationMs      int64  `json:"durationMs"`
}

// OK reports whether the request produced a usable upstream answer.
func (e Entry) OK() bool { return e.Status == "ok" || e.Status == "incomplete" }

// EffortKey groups entries by the effort that actually applied: the upstream
// echo when available (it can differ from the catalog default when nothing
// was sent), then the sent value, then the catalog default.
func (e Entry) EffortKey() string {
	if e.EchoEffort != "" {
		return e.EchoEffort
	}
	if e.SentEffort != "" {
		return e.SentEffort
	}
	if e.DefaultEffort != "" {
		return "default:" + e.DefaultEffort
	}
	return "default"
}

// Counter accumulates totals for one bucket or breakdown key.
type Counter struct {
	Requests        int64 `json:"requests"`
	Failed          int64 `json:"failed"`
	InputTokens     int64 `json:"inputTokens"`
	CachedTokens    int64 `json:"cachedTokens"`
	OutputTokens    int64 `json:"outputTokens"`
	ReasoningTokens int64 `json:"reasoningTokens"`
	DurationMs      int64 `json:"durationMs"`
	FirstTokenMs    int64 `json:"firstTokenMs"`
	FirstTokenCount int64 `json:"firstTokenCount"`
}

func (c *Counter) add(e Entry) {
	c.Requests++
	if !e.OK() {
		c.Failed++
	}
	c.InputTokens += e.InputTokens
	c.CachedTokens += e.CachedTokens
	c.OutputTokens += e.OutputTokens
	c.ReasoningTokens += e.ReasoningTokens
	c.DurationMs += e.DurationMs
	if e.FirstTokenMs != nil {
		c.FirstTokenMs += *e.FirstTokenMs
		c.FirstTokenCount++
	}
}

func (c *Counter) merge(o Counter) {
	c.Requests += o.Requests
	c.Failed += o.Failed
	c.InputTokens += o.InputTokens
	c.CachedTokens += o.CachedTokens
	c.OutputTokens += o.OutputTokens
	c.ReasoningTokens += o.ReasoningTokens
	c.DurationMs += o.DurationMs
	c.FirstTokenMs += o.FirstTokenMs
	c.FirstTokenCount += o.FirstTokenCount
}

// Bucket is one hour or day of aggregates with per-key breakdowns.
type Bucket struct {
	Counter
	ByModel   map[string]*Counter `json:"byModel,omitempty"`
	ByAccount map[string]*Counter `json:"byAccount,omitempty"`
	ByEffort  map[string]*Counter `json:"byEffort,omitempty"`
	ByKey     map[string]*Counter `json:"byKey,omitempty"`
}

func newBucket() *Bucket {
	return &Bucket{ByModel: map[string]*Counter{}, ByAccount: map[string]*Counter{}, ByEffort: map[string]*Counter{}, ByKey: map[string]*Counter{}}
}

func addKey(m map[string]*Counter, key string, e Entry) {
	c := m[key]
	if c == nil {
		c = &Counter{}
		m[key] = c
	}
	c.add(e)
}

func (b *Bucket) add(e Entry) {
	b.Counter.add(e)
	addKey(b.ByModel, e.Model, e)
	addKey(b.ByAccount, e.AccountID, e)
	addKey(b.ByEffort, e.EffortKey(), e)
	addKey(b.ByKey, e.KeyID, e)
}

type persisted struct {
	Version   int                `json:"version"`
	Entries   []Entry            `json:"entries"`
	Days      map[string]*Bucket `json:"days"`
	Hours     map[string]*Bucket `json:"hours"`
	Labels    map[string]string  `json:"labels,omitempty"`
	KeyLabels map[string]string  `json:"keyLabels,omitempty"`
}

// Journal is safe for concurrent use. A nil *Journal ignores every call.
type Journal struct {
	path     string
	capacity int
	now      func() time.Time

	mu        sync.Mutex
	flushMu   sync.Mutex
	entries   []Entry
	days      map[string]*Bucket
	hours     map[string]*Bucket
	labels    map[string]string
	keyLabels map[string]string
	dirty     bool

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// Open loads path (if present) and starts the debounced persistence loop.
// An empty path keeps the journal in memory only.
func Open(path string) (*Journal, error) {
	j := &Journal{
		path:      path,
		capacity:  defaultCapacity,
		now:       time.Now,
		days:      map[string]*Bucket{},
		hours:     map[string]*Bucket{},
		labels:    map[string]string{},
		keyLabels: map[string]string{},
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			var state persisted
			if err := json.Unmarshal(data, &state); err != nil {
				return nil, err
			}
			j.entries = state.Entries
			for key, bucket := range state.Days {
				j.days[key] = normalizeBucket(bucket)
			}
			for key, bucket := range state.Hours {
				j.hours[key] = normalizeBucket(bucket)
			}
			for id, label := range state.Labels {
				j.labels[id] = label
			}
			for id, label := range state.KeyLabels {
				j.keyLabels[id] = label
			}
			if state.Version < journalVersion {
				// Previous timings included tool and reasoning events and
				// cannot be converted into text timings.
				for i := range j.entries {
					j.entries[i].FirstTokenMs = nil
				}
				for _, buckets := range []map[string]*Bucket{j.days, j.hours} {
					for _, bucket := range buckets {
						bucket.FirstTokenMs, bucket.FirstTokenCount = 0, 0
						for _, group := range []map[string]*Counter{bucket.ByModel, bucket.ByAccount, bucket.ByEffort, bucket.ByKey} {
							for _, c := range group {
								if c != nil {
									c.FirstTokenMs, c.FirstTokenCount = 0, 0
								}
							}
						}
					}
				}
				j.dirty = true
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	go j.loop()
	return j, nil
}

func normalizeBucket(b *Bucket) *Bucket {
	if b == nil {
		return newBucket()
	}
	if b.ByModel == nil {
		b.ByModel = map[string]*Counter{}
	}
	if b.ByAccount == nil {
		b.ByAccount = map[string]*Counter{}
	}
	if b.ByEffort == nil {
		b.ByEffort = map[string]*Counter{}
	}
	if b.ByKey == nil {
		b.ByKey = map[string]*Counter{}
	}
	return b
}

// Record appends one finished request and updates its hour and day buckets.
func (j *Journal) Record(e Entry) {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if e.At == 0 {
		e.At = j.now().UnixMilli()
	}
	at := time.UnixMilli(e.At)
	j.entries = append(j.entries, e)
	if overflow := len(j.entries) - j.capacity; overflow > 0 {
		j.entries = append([]Entry(nil), j.entries[overflow:]...)
	}
	for _, target := range []struct {
		buckets map[string]*Bucket
		key     string
	}{{j.days, at.Format(dayLayout)}, {j.hours, at.Format(hourLayout)}} {
		bucket := target.buckets[target.key]
		if bucket == nil {
			bucket = newBucket()
			target.buckets[target.key] = bucket
		}
		bucket.add(e)
	}
	if e.AccountID != "" && e.AccountLabel != "" {
		j.labels[e.AccountID] = e.AccountLabel
	}
	if e.KeyID != "" && e.KeyName != "" {
		j.keyLabels[e.KeyID] = e.KeyName
	}
	j.pruneLocked()
	j.dirty = true
}

func (j *Journal) pruneLocked() {
	now := j.now()
	dayCutoff := now.AddDate(0, 0, -dayRetention).Format(dayLayout)
	for key := range j.days {
		if key < dayCutoff {
			delete(j.days, key)
		}
	}
	hourCutoff := now.Add(-hourRetention * time.Hour).Format(hourLayout)
	for key := range j.hours {
		if key < hourCutoff {
			delete(j.hours, key)
		}
	}
}

func (j *Journal) loop() {
	defer close(j.done)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = j.Flush()
		case <-j.stop:
			return
		}
	}
}

// Flush persists the journal if anything changed since the last write.
func (j *Journal) Flush() error {
	if j == nil || j.path == "" {
		return nil
	}
	j.flushMu.Lock()
	defer j.flushMu.Unlock()
	j.mu.Lock()
	if !j.dirty {
		j.mu.Unlock()
		return nil
	}
	data, err := json.Marshal(persisted{Version: journalVersion, Entries: j.entries, Days: j.days, Hours: j.hours, Labels: j.labels, KeyLabels: j.keyLabels})
	j.dirty = false
	j.mu.Unlock()
	if err == nil {
		err = os.MkdirAll(filepath.Dir(j.path), 0o700)
	}
	if err == nil {
		err = atomicwrite.Write(j.path, data, 0o600)
	}
	if err != nil {
		j.mu.Lock()
		j.dirty = true
		j.mu.Unlock()
	}
	return err
}

// Close stops the persistence loop and writes pending changes.
func (j *Journal) Close() error {
	if j == nil {
		return nil
	}
	j.closeOnce.Do(func() {
		close(j.stop)
		<-j.done
	})
	return j.Flush()
}

// Query selects a range and optional request-list filters.
type Query struct {
	Range   string
	Account string
	Model   string
	Status  string
	Limit   int
	Offset  int
}

// Summary is the derived headline view of a Counter.
type Summary struct {
	Counter
	TotalTokens     int64   `json:"totalTokens"`
	SuccessRate     float64 `json:"successRate"`
	CacheHitRate    float64 `json:"cacheHitRate"`
	AvgDurationMs   int64   `json:"avgDurationMs"`
	AvgFirstTokenMs *int64  `json:"avgFirstTokenMs"`
}

func summarize(c Counter) Summary {
	s := Summary{Counter: c, TotalTokens: c.InputTokens + c.OutputTokens}
	if c.Requests > 0 {
		s.SuccessRate = float64(c.Requests-c.Failed) / float64(c.Requests)
		s.AvgDurationMs = c.DurationMs / c.Requests
	}
	if c.InputTokens > 0 {
		s.CacheHitRate = float64(c.CachedTokens) / float64(c.InputTokens)
	}
	if c.FirstTokenCount > 0 {
		s.AvgFirstTokenMs = new(c.FirstTokenMs / c.FirstTokenCount)
	}
	return s
}

// TodaySummary returns today's downstream request totals without copying logs.
func (j *Journal) TodaySummary() Summary {
	if j == nil {
		return Summary{}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if bucket := j.days[j.now().Format(dayLayout)]; bucket != nil {
		return summarize(bucket.Counter)
	}
	return Summary{}
}

// Point is one bucket on the trend chart.
type Point struct {
	Counter
	At    int64  `json:"at"`
	Label string `json:"label"`
}

// Stat is one breakdown row.
type Stat struct {
	Summary
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
}

// AccountRef is one account filter option.
type AccountRef struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
}

// Filters lists selectable request-list filter values.
type Filters struct {
	Accounts []AccountRef `json:"accounts"`
	Models   []string     `json:"models"`
}

// View is the admin API payload.
type View struct {
	Range         string  `json:"range"`
	From          int64   `json:"from"`
	To            int64   `json:"to"`
	Summary       Summary `json:"summary"`
	Series        []Point `json:"series"`
	ByModel       []Stat  `json:"byModel"`
	ByAccount     []Stat  `json:"byAccount"`
	ByEffort      []Stat  `json:"byEffort"`
	ByKey         []Stat  `json:"byKey"`
	Filters       Filters `json:"filters"`
	Requests      []Entry `json:"requests"`
	RequestsTotal int     `json:"requestsTotal"`
	Limit         int     `json:"limit"`
	Offset        int     `json:"offset"`
}

// Query builds the admin view. Summary, series, and breakdowns come from the
// hour/day aggregates and are unaffected by the request-list filters.
func (j *Journal) Query(q Query) View {
	view := View{Range: q.Range, Series: []Point{}, ByModel: []Stat{}, ByAccount: []Stat{}, ByEffort: []Stat{}, ByKey: []Stat{}, Requests: []Entry{}, Filters: Filters{Accounts: []AccountRef{}, Models: []string{}}}
	if j == nil {
		return view
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	var from time.Time
	var keys []string
	var buckets map[string]*Bucket
	var parseLayout string
	switch q.Range {
	case "7d", "30d", "all":
		days := map[string]int{"7d": 7, "30d": 30, "all": dayRetention}[q.Range]
		from = midnight.AddDate(0, 0, -(days - 1))
		for d := from; !d.After(midnight); d = d.AddDate(0, 0, 1) {
			keys = append(keys, d.Format(dayLayout))
		}
		buckets, parseLayout = j.days, dayLayout
	default:
		view.Range = "today"
		from = midnight
		for h := midnight; !h.After(now); h = h.Add(time.Hour) {
			key := h.Format(hourLayout)
			// Repeated local hours share a persisted bucket. Count it once.
			if len(keys) == 0 || keys[len(keys)-1] != key {
				keys = append(keys, key)
			}
		}
		buckets, parseLayout = j.hours, hourLayout
	}
	view.From, view.To = from.UnixMilli(), now.UnixMilli()
	var total Counter
	byModel, byAccount, byEffort := map[string]*Counter{}, map[string]*Counter{}, map[string]*Counter{}
	byKey := map[string]*Counter{}
	for _, key := range keys {
		point := Point{Label: key}
		if at, err := time.ParseInLocation(parseLayout, key, now.Location()); err == nil {
			point.At = at.UnixMilli()
			if parseLayout == hourLayout {
				point.Label = at.Format("15:00")
			} else {
				point.Label = at.Format("01-02")
			}
		}
		if bucket := buckets[key]; bucket != nil {
			point.Counter = bucket.Counter
			total.merge(bucket.Counter)
			mergeInto(byModel, bucket.ByModel)
			mergeInto(byAccount, bucket.ByAccount)
			mergeInto(byEffort, bucket.ByEffort)
			mergeInto(byKey, bucket.ByKey)
		}
		view.Series = append(view.Series, point)
	}
	view.Summary = summarize(total)
	view.ByModel = stats(byModel, nil)
	view.ByAccount = stats(byAccount, j.labels)
	view.ByEffort = stats(byEffort, nil)
	view.ByKey = stats(byKey, j.keyLabels)

	seenAccounts, seenModels := map[string]bool{}, map[string]bool{}
	var matched []Entry
	for i := len(j.entries) - 1; i >= 0; i-- {
		e := j.entries[i]
		if e.At < view.From {
			continue
		}
		if e.AccountID != "" && !seenAccounts[e.AccountID] {
			seenAccounts[e.AccountID] = true
			view.Filters.Accounts = append(view.Filters.Accounts, AccountRef{ID: e.AccountID, Label: j.labels[e.AccountID]})
		}
		if e.Model != "" && !seenModels[e.Model] {
			seenModels[e.Model] = true
			view.Filters.Models = append(view.Filters.Models, e.Model)
		}
		if (q.Account != "" && e.AccountID != q.Account) || (q.Model != "" && e.Model != q.Model) ||
			(q.Status == "ok" && !e.OK()) || (q.Status == "failed" && e.OK()) {
			continue
		}
		matched = append(matched, e)
	}
	sort.Strings(view.Filters.Models)
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := max(q.Offset, 0)
	view.Limit, view.Offset, view.RequestsTotal = limit, offset, len(matched)
	if offset < len(matched) {
		view.Requests = append(view.Requests, matched[offset:min(offset+limit, len(matched))]...)
	}
	return view
}

func mergeInto(dst map[string]*Counter, src map[string]*Counter) {
	for key, c := range src {
		target := dst[key]
		if target == nil {
			target = &Counter{}
			dst[key] = target
		}
		target.merge(*c)
	}
}

func stats(m map[string]*Counter, labels map[string]string) []Stat {
	out := make([]Stat, 0, len(m))
	for key, c := range m {
		out = append(out, Stat{Summary: summarize(*c), Key: key, Label: labels[key]})
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Requests != out[b].Requests {
			return out[a].Requests > out[b].Requests
		}
		return out[a].Key < out[b].Key
	})
	return out
}
