//go:build !windows

package fwddaemon

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/txn2/txeh"
)

var (
	sessionMu sync.Mutex
	session   *streamSession
)

type streamSession struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	mu   sync.Mutex
}

// Start dials the daemon and keeps a session open for connection-scoped alias cleanup.
func Start(socketPath string) error {
	sessionMu.Lock()
	defer sessionMu.Unlock()

	if session != nil {
		return fmt.Errorf("fwddaemon session already active")
	}

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return fmt.Errorf("dial kubefwd daemon at %s: %w", socketPath, err)
	}

	s := &streamSession{
		conn: conn,
		r:    bufio.NewReader(conn),
		w:    bufio.NewWriter(conn),
	}
	if _, err := s.roundTrip(&Request{Action: "PING", Version: ProtocolVersion}); err != nil {
		_ = conn.Close()
		return fmt.Errorf("daemon handshake: %w", err)
	}
	session = s
	return nil
}

// Stop closes the session (best-effort daemon-side cleanup of remaining aliases for this connection).
func Stop() {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if session != nil {
		_ = session.conn.Close()
		session = nil
	}
}

// Active reports whether a daemon session is open.
func Active() bool {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	return session != nil
}

func (s *streamSession) roundTrip(req *Request) (*Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := s.w.Write(payload); err != nil {
		return nil, err
	}
	if err := s.w.WriteByte('\n'); err != nil {
		return nil, err
	}
	if err := s.w.Flush(); err != nil {
		return nil, err
	}

	line, err := s.r.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("daemon response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return &resp, fmt.Errorf("%s", resp.Error)
		}
		return &resp, fmt.Errorf("daemon error")
	}
	return &resp, nil
}

// AddAlias requests the daemon add a loopback alias.
func AddAlias(ip net.IP) error {
	sessionMu.Lock()
	s := session
	sessionMu.Unlock()
	if s == nil {
		return fmt.Errorf("fwddaemon: no active session")
	}
	_, err := s.roundTrip(&Request{Action: "ADD_ALIAS", IP: ip.String(), Version: ProtocolVersion})
	return err
}

// RemoveAlias requests the daemon remove a loopback alias.
func RemoveAlias(ip net.IP) error {
	sessionMu.Lock()
	s := session
	sessionMu.Unlock()
	if s == nil {
		return fmt.Errorf("fwddaemon: no active session")
	}
	_, err := s.roundTrip(&Request{Action: "REMOVE_ALIAS", IP: ip.String(), Version: ProtocolVersion})
	return err
}

// AddRdr requests the daemon install a pf rdr redirect (darwin only).
func AddRdr(fromIP net.IP, fromPort int, toIP net.IP, toPort int) error {
	sessionMu.Lock()
	s := session
	sessionMu.Unlock()
	if s == nil {
		return fmt.Errorf("fwddaemon: no active session")
	}
	_, err := s.roundTrip(&Request{
		Action:   "ADD_RDR",
		Version:  ProtocolVersion,
		Proto:    "tcp",
		FromIP:   fromIP.String(),
		FromPort: fromPort,
		ToIP:     toIP.String(),
		ToPort:   toPort,
	})
	return err
}

// RemoveRdr asks the daemon to drop a previously-installed pf rdr redirect.
func RemoveRdr(fromIP net.IP, fromPort int, toIP net.IP, toPort int) error {
	sessionMu.Lock()
	s := session
	sessionMu.Unlock()
	if s == nil {
		return fmt.Errorf("fwddaemon: no active session")
	}
	_, err := s.roundTrip(&Request{
		Action:   "REMOVE_RDR",
		Version:  ProtocolVersion,
		Proto:    "tcp",
		FromIP:   fromIP.String(),
		FromPort: fromPort,
		ToIP:     toIP.String(),
		ToPort:   toPort,
	})
	return err
}

// HostsSaver returns a saver suitable for fwdport.SetHostsSaver when using the daemon.
func HostsSaver(h *txeh.Hosts) error {
	sessionMu.Lock()
	s := session
	sessionMu.Unlock()
	if s == nil {
		return fmt.Errorf("fwddaemon: no active session")
	}

	target := h.WriteFilePath
	if target == "" {
		target = h.ReadFilePath
	}
	if target == "" {
		return fmt.Errorf("fwddaemon: hosts file path is empty")
	}
	if !filepath.IsAbs(target) {
		return fmt.Errorf("fwddaemon: hosts path must be absolute (got %s)", target)
	}

	tmp, err := os.CreateTemp("", "kubefwd-hosts-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	old := h.WriteFilePath
	h.WriteFilePath = tmpPath
	err = h.Save()
	h.WriteFilePath = old
	if err != nil {
		return err
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return err
	}

	b64 := base64.StdEncoding.EncodeToString(data)
	_, err = s.roundTrip(&Request{
		Action:             "HOSTS_SAVE",
		HostsPath:          target,
		HostsContentBase64: b64,
		Version:            ProtocolVersion,
	})
	return err
}
