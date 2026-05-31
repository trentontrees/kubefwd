//go:build windows

package fwdnet

// NewDaemonInterfaceManager is unused on Windows (--use-daemon is unsupported); returns the default implementation.
func NewDaemonInterfaceManager() InterfaceManager {
	return &defaultInterfaceManager{}
}
