//go:build windows

package fwddaemon

import "fmt"

// RunServer is unsupported on Windows.
func RunServer(socketPath string) error {
	return fmt.Errorf("kubefwd daemon is not supported on Windows")
}
