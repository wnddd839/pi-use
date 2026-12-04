//go:build windows

package pool

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	lockFileExclusiveLock   = 0x2
	lockFileFailImmediately = 0x1
)

var (
	kernel32     = syscall.NewLazyDLL("kernel32.dll")
	lockFileEx   = kernel32.NewProc("LockFileEx")
	unlockFileEx = kernel32.NewProc("UnlockFileEx")
)

type stateFileLock struct {
	file *os.File
}

func acquireStateFileLock(path string) (*stateFileLock, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	var overlapped syscall.Overlapped
	r1, _, callErr := lockFileEx.Call(
		uintptr(syscall.Handle(file.Fd())),
		uintptr(lockFileExclusiveLock|lockFileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	if r1 == 0 {
		_ = file.Close()
		if callErr == syscall.Errno(0) {
			callErr = syscall.EINVAL
		}
		return nil, fmt.Errorf("pool: state file is already owned by another process: %w", callErr)
	}
	return &stateFileLock{file: file}, nil
}

func (l *stateFileLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	var overlapped syscall.Overlapped
	r1, _, unlockErr := unlockFileEx.Call(
		uintptr(syscall.Handle(l.file.Fd())),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	closeErr := l.file.Close()
	l.file = nil
	if r1 == 0 && unlockErr != syscall.Errno(0) {
		return unlockErr
	}
	return closeErr
}
