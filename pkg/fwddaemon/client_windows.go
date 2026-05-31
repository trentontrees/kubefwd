//go:build windows

package fwddaemon

import (
	"fmt"
	"net"

	"github.com/txn2/txeh"
)

// Start is unsupported on Windows.
func Start(socketPath string) error {
	return fmt.Errorf("kubefwd --use-daemon is not supported on Windows")
}

// Stop is a no-op on Windows.
func Stop() {}

// Active always returns false on Windows.
func Active() bool {
	return false
}

// AddAlias always fails on Windows.
func AddAlias(_ net.IP) error {
	return fmt.Errorf("kubefwd daemon mode is not supported on Windows")
}

// RemoveAlias always fails on Windows.
func RemoveAlias(_ net.IP) error {
	return fmt.Errorf("kubefwd daemon mode is not supported on Windows")
}

// HostsSaver returns an error on Windows.
func HostsSaver(_ *txeh.Hosts) error {
	return fmt.Errorf("kubefwd daemon mode is not supported on Windows")
}

// AddRdr always fails on Windows.
func AddRdr(_ net.IP, _ int, _ net.IP, _ int) error {
	return fmt.Errorf("kubefwd daemon mode is not supported on Windows")
}

// RemoveRdr always fails on Windows.
func RemoveRdr(_ net.IP, _ int, _ net.IP, _ int) error {
	return fmt.Errorf("kubefwd daemon mode is not supported on Windows")
}
