// Package atomicwrite writes files atomically and durably using an exclusive
// temporary sibling file, fsync, and a durable replacement operation.
package atomicwrite

import (
	"os"
	"path/filepath"
	"sync"
)

// syncFile is indirected so tests can prove that data is durable before replacement.
var syncFile = func(f *os.File) error { return f.Sync() }

// writeMu serializes same-process replacement of the same target. Temporary
// names are still unique, but Windows can transiently reject simultaneous
// MoveFileExW replacements over one existing target.
var writeMu sync.Mutex

// Write writes data to path atomically. The temporary file is fsynced before
// it replaces path, so a crash leaves either the old complete file or the new
// complete file. The target directory must already exist.
func Write(path string, data []byte, perm os.FileMode) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if path == "" {
		return os.ErrInvalid
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	for len(data) > 0 {
		n, err := tmp.Write(data)
		if err != nil {
			_ = tmp.Close()
			cleanup()
			return err
		}
		data = data[n:]
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := syncFile(tmp); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := replaceFile(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
