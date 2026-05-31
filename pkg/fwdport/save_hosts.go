package fwdport

import "github.com/txn2/txeh"

// hostsSaver, when set (e.g. by fwddaemon client mode), persists hosts via the daemon instead of writing /etc/hosts directly.
var hostsSaver func(*txeh.Hosts) error

// SetHostsSaver registers an alternate persistence path for hosts file writes (daemon mode).
// Pass nil to restore default behavior (direct txeh Save).
func SetHostsSaver(fn func(*txeh.Hosts) error) {
	hostsSaver = fn
}

// SaveHosts persists hosts using the optional saver, or txeh's Save when none is set.
func SaveHosts(h *txeh.Hosts) error {
	if hostsSaver != nil {
		return hostsSaver(h)
	}
	return h.Save()
}
