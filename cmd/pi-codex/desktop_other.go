//go:build !windows

package main

func launchedByDoubleClick() bool { return false }
func openAdminBrowser(string)     {}
