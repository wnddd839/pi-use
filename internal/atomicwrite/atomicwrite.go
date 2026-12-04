// Package atomicwrite writes files atomically and durably using a temporary
// sibling file, fsync, and rename.
package atomicwrite

import (
	"os"
	"sync"
)

// syncFile is indirected so tests can prove that data is durable before rename.
var syncFile = func(f *os.File) error { return f.Sync() }

// writeMu serializes same-process writes because every target uses one fixed
// sibling temporary name. Pool state writes are rare and correctness matters
// more than parallel throughput.
var writeMu sync.Mutex

// Write writes data to path atomically. The temporary file is fsynced before
// it is renamed over path, so a crash leaves either the old complete file or
// the new complete file. The target directory must already exist.
func Write(path string, data []byte, perm os.FileMode) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if path == "" {
		return os.ErrInvalid
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.Remove(tmp) }

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := syncFile(f); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
