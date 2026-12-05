package usage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFlushRetriesAfterDirectoryFailure(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "blocked")
	path := filepath.Join(parent, "usage.json")
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	j.Record(Entry{Status: "ok", InputTokens: 12})
	if err := j.Flush(); err == nil {
		t.Fatal("expected a directory failure")
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := j.Flush(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if got := reopened.TodaySummary(); got.Requests != 1 || got.InputTokens != 12 {
		t.Fatalf("usage was not persisted on retry: %+v", got)
	}
}

func TestOpeningLegacyJournalDropsOnlyOldFirstTokenTimings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	const legacy = `{"version":1,"entries":[{"status":"ok","firstTokenMs":3}],"days":{"2030-05-02":{"requests":1,"inputTokens":12,"firstTokenMs":3,"firstTokenCount":1,"byModel":{"test":{"requests":1,"firstTokenMs":3,"firstTokenCount":1}}}},"hours":{"2030-05-02T12":{"requests":1,"inputTokens":12,"firstTokenMs":3,"firstTokenCount":1}}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	j.now = func() time.Time { return time.Date(2030, 5, 2, 12, 30, 0, 0, time.Local) }
	if got := j.TodaySummary(); got.Requests != 1 || got.InputTokens != 12 || got.AvgFirstTokenMs != nil {
		t.Fatalf("legacy request totals or timing are wrong: %+v", got)
	}
	if j.entries[0].FirstTokenMs != nil || j.Query(Query{Range: "7d"}).ByModel[0].AvgFirstTokenMs != nil {
		t.Fatal("legacy timings leaked into current metrics")
	}
	j.Record(Entry{Status: "ok", FirstTokenMs: new(int64(0))})
	got := j.Query(Query{Range: "today"}).Summary
	if got.Requests != 2 || got.FirstTokenCount != 1 || got.AvgFirstTokenMs == nil || *got.AvgFirstTokenMs != 0 {
		t.Fatalf("0 ms streamed text timing should be counted: %+v", got)
	}
}
