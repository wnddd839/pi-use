//go:build unix

package atomicwrite

import (
	"os"
	"path/filepath"
)

// replaceFile uses rename(2), then fsyncs the parent directory so the dirent
// update itself is durable after a crash.
func replaceFile(tmpPath, targetPath string) error {
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(targetPath))
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
