package atomicwrite

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWriteCreatesOverwritesAndRemovesTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Write(path, []byte(`{"one":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte(`{"two":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"two":2}` {
		t.Fatalf("unexpected contents %q", got)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file remained: %v", err)
	}
}

func TestWriteMissingDirectoryFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "state.json")
	if err := Write(path, []byte("x"), 0o600); err == nil {
		t.Fatal("expected missing-directory error")
	}
}

func TestConcurrentWritesLeaveOneCompleteValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	values := [][]byte{[]byte("first"), []byte("second"), []byte("third"), []byte("fourth")}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := Write(path, values[i%len(values)], 0o600); err != nil {
				t.Errorf("write failed: %v", err)
			}
		}(i)
	}
	wg.Wait()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		if bytes.Equal(got, value) {
			return
		}
	}
	t.Fatalf("final file is not one complete written value: %q", got)
}
