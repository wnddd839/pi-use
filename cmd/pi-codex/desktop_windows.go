//go:build windows

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

func launchedByDoubleClick() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetConsoleProcessList")
	var processes [2]uint32
	ret, _, _ := proc.Call(uintptr(len(processes)), uintptr(unsafe.Pointer(&processes[0])))
	return ret == 1
}

func openAdminBrowser(listenAddr string) {
	if value := strings.ToLower(os.Getenv("PI_CODEX_NO_BROWSER")); value == "true" || value == "1" {
		return
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		host = "127.0.0.1"
	}
	url := fmt.Sprintf("http://%s:%s/admin/", host, port)
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
