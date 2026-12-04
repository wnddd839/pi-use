//go:build windows

package atomicwrite

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	moveFileReplaceExisting = 0x1
	moveFileWriteThrough    = 0x8
)

var moveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// replaceFile uses MoveFileExW with WRITE_THROUGH so the directory metadata
// for the replacement is durable before the call returns.
func replaceFile(tmpPath, targetPath string) error {
	tmpAbs, err := filepath.Abs(tmpPath)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	tmpPtr, err := syscall.UTF16PtrFromString(tmpAbs)
	if err != nil {
		return err
	}
	targetPtr, err := syscall.UTF16PtrFromString(targetAbs)
	if err != nil {
		return err
	}
	r1, _, callErr := moveFileExW.Call(
		uintptr(unsafe.Pointer(tmpPtr)),
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(moveFileReplaceExisting|moveFileWriteThrough),
	)
	if r1 == 0 {
		if callErr != syscall.Errno(0) {
			return callErr
		}
		return syscall.EINVAL
	}
	return nil
}
