//go:build !windows

package fwddaemon

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

const maxHostsFileBytes = 1024 * 1024

// validateHostsFileContent rejects edits that add non-loopback addresses or obviously hostile lines.
func validateHostsFileContent(data []byte) error {
	if len(data) > maxHostsFileBytes {
		return fmt.Errorf("hosts file too large (%d bytes, max %d)", len(data), maxHostsFileBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("hosts file is not valid UTF-8")
	}

	lines := bytes.Split(data, []byte("\n"))
	for num, line := range lines {
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) < 2 {
			continue
		}
		addr := fields[0]
		if i := strings.IndexByte(addr, '%'); i >= 0 {
			addr = addr[:i]
		}
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if !isAllowedHostsIP(ip) {
			return fmt.Errorf("line %d: non-loopback IP %q is not allowed via kubefwd daemon", num+1, fields[0])
		}
		for _, hostname := range fields[1:] {
			for _, r := range hostname {
				if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
					continue
				}
				return fmt.Errorf("line %d: invalid hostname %q", num+1, hostname)
			}
		}
	}
	return nil
}

// isAllowedHostsIP permits loopback (kubefwd's actual use) plus standard
// non-routable addresses that ship in default OS hosts files (broadcast,
// unspecified, link-local, multicast). These cannot be used to redirect
// traffic to an attacker-controlled host, so allowing them lets the daemon
// round-trip pre-existing entries like `255.255.255.255 broadcasthost` and
// `fe80::1%lo0 localhost` untouched.
func isAllowedHostsIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// IPv4 limited broadcast (255.255.255.255).
	if v4 := ip.To4(); v4 != nil && v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255 {
		return true
	}
	return false
}
