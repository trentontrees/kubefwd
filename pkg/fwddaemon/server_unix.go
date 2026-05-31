//go:build !windows

package fwddaemon

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	log "github.com/sirupsen/logrus"
	"github.com/txn2/kubefwd/pkg/fwdprivnet"
)

// RunServer listens on socketPath and handles privileged operations until SIGINT (caller should trap signals).
func RunServer(socketPath string) error {
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale socket: %w", err)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	defer func() { _ = ln.Close() }()

	if err := os.Chmod(socketPath, 0o660); err != nil {
		log.Warnf("could not chmod socket (you may need matching owner/group): %v", err)
	}

	// When started via sudo, hand ownership of the socket to the invoking user
	// so the unprivileged client can connect without further setup. Without
	// this, the socket inherits root's primary group and 0660 effectively
	// locks out the real user on macOS (root:daemon vs user:staff).
	if uid, gid, ok := sudoCallerIDs(); ok {
		if err := os.Chown(socketPath, uid, gid); err != nil {
			log.Warnf("could not chown socket to invoking user %d:%d: %v (client may get 'permission denied')", uid, gid, err)
		} else {
			log.Infof("socket owned by uid=%d gid=%d (sudo caller)", uid, gid)
		}
	} else {
		log.Warn("SUDO_UID/SUDO_GID not set; socket remains root-owned. If the client gets 'permission denied', re-run via sudo or chown the socket manually.")
	}

	log.Infof("kubefwd privileged daemon listening on %s", socketPath)

	if runtime.GOOS == "darwin" {
		if err := fwdprivnet.EnablePfctl(); err != nil {
			log.Warnf("pfctl init failed (low-port redirect disabled): %v", err)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Infof("kubefwd daemon shutting down")
		_ = fwdprivnet.DisablePfctl()
		_ = ln.Close()
		os.Exit(0)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		go handleConn(conn)
	}
}

func handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	var pending []string             // IPs to remove on disconnect
	var pendingRules []fwdprivnet.Rule // rdr rules to remove on disconnect

	defer func() {
		for _, s := range pending {
			ip := net.ParseIP(s)
			if ip == nil {
				continue
			}
			if err := fwdprivnet.RemoveLoopbackAlias(ip); err != nil {
				log.Debugf("session cleanup remove alias %s: %v", s, err)
			}
		}
		for _, r := range pendingRules {
			if err := fwdprivnet.RemoveRdr(r); err != nil {
				log.Debugf("session cleanup remove rdr: %v", err)
			}
		}
	}()

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			writeResp(w, Response{OK: false, Error: "invalid JSON request"})
			_ = w.Flush()
			continue
		}

		resp := dispatch(&req, &pending, &pendingRules)
		writeResp(w, resp)
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func dispatch(req *Request, pending *[]string, pendingRules *[]fwdprivnet.Rule) Response {
	if req.Version != 0 && req.Version != ProtocolVersion {
		return Response{OK: false, Error: fmt.Sprintf("unsupported protocol version %d (want %d)", req.Version, ProtocolVersion)}
	}

	switch req.Action {
	case "PING":
		return Response{OK: true}

	case "ADD_ALIAS":
		ip := net.ParseIP(req.IP)
		if ip == nil || !ip.IsLoopback() {
			return Response{OK: false, Error: "invalid or non-loopback IP for ADD_ALIAS"}
		}
		if err := fwdprivnet.AddLoopbackAlias(ip); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		*pending = append(*pending, ip.String())
		return Response{OK: true}

	case "REMOVE_ALIAS":
		ip := net.ParseIP(req.IP)
		if ip == nil || !ip.IsLoopback() {
			return Response{OK: false, Error: "invalid or non-loopback IP for REMOVE_ALIAS"}
		}
		if err := fwdprivnet.RemoveLoopbackAlias(ip); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		*pending = filterOut(*pending, ip.String())
		return Response{OK: true}

	case "ADD_RDR":
		r, err := buildRule(req)
		if err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		if err := fwdprivnet.AddRdr(r); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		*pendingRules = append(*pendingRules, r)
		return Response{OK: true}

	case "REMOVE_RDR":
		r, err := buildRule(req)
		if err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		if err := fwdprivnet.RemoveRdr(r); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		*pendingRules = filterRule(*pendingRules, r)
		return Response{OK: true}

	case "HOSTS_SAVE":
		if req.HostsPath == "" || req.HostsContentBase64 == "" {
			return Response{OK: false, Error: "hostsPath and hostsContentBase64 are required"}
		}
		if !filepath.IsAbs(req.HostsPath) {
			return Response{OK: false, Error: "hostsPath must be absolute"}
		}
		data, err := base64.StdEncoding.DecodeString(req.HostsContentBase64)
		if err != nil {
			return Response{OK: false, Error: "invalid base64 content"}
		}
		if err := validateHostsFileContent(data); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		if err := atomicWriteFile(req.HostsPath, data); err != nil {
			return Response{OK: false, Error: err.Error()}
		}
		return Response{OK: true}

	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}
	}
}

func buildRule(req *Request) (fwdprivnet.Rule, error) {
	proto := req.Proto
	if proto == "" {
		proto = "tcp"
	}
	fromIP := net.ParseIP(req.FromIP)
	toIP := net.ParseIP(req.ToIP)
	if fromIP == nil || toIP == nil {
		return fwdprivnet.Rule{}, fmt.Errorf("invalid FromIP/ToIP")
	}
	return fwdprivnet.Rule{
		Proto:    proto,
		FromIP:   fromIP,
		FromPort: req.FromPort,
		ToIP:     toIP,
		ToPort:   req.ToPort,
	}, nil
}

func filterRule(list []fwdprivnet.Rule, r fwdprivnet.Rule) []fwdprivnet.Rule {
	out := list[:0]
	for _, x := range list {
		if !(x.Proto == r.Proto && x.FromIP.Equal(r.FromIP) && x.FromPort == r.FromPort &&
			x.ToIP.Equal(r.ToIP) && x.ToPort == r.ToPort) {
			out = append(out, x)
		}
	}
	return out
}

func filterOut(list []string, v string) []string {
	out := list[:0]
	for _, s := range list {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

func writeResp(w *bufio.Writer, resp Response) {
	b, err := json.Marshal(resp)
	if err != nil {
		b = []byte(`{"ok":false,"error":"marshal failed"}`)
	}
	_, _ = w.Write(b)
	_, _ = w.Write([]byte{'\n'})
}

// sudoCallerIDs returns the uid/gid of the user who invoked sudo, if any.
func sudoCallerIDs() (int, int, bool) {
	uidStr := os.Getenv("SUDO_UID")
	gidStr := os.Getenv("SUDO_GID")
	if uidStr == "" || gidStr == "" {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(uidStr)
	if err != nil {
		return 0, 0, false
	}
	gid, err := strconv.Atoi(gidStr)
	if err != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

func atomicWriteFile(path string, data []byte) error {
	// Preserve the destination's mode/ownership so /etc/hosts stays world-readable
	// (default 0644 root:wheel). os.CreateTemp defaults to 0600, and after rename
	// that mode would leak onto /etc/hosts and lock out unprivileged readers.
	mode := os.FileMode(0o644)
	var uid, gid int = -1, -1
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid = int(sys.Uid)
			gid = int(sys.Gid)
		}
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kubefwd-hosts-*")
	if err != nil {
		return fmt.Errorf("temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod hosts temp file: %w", err)
	}
	if uid >= 0 && gid >= 0 {
		if err := os.Chown(tmpPath, uid, gid); err != nil {
			log.Warnf("could not chown hosts temp file to %d:%d: %v", uid, gid, err)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename hosts file: %w", err)
	}
	return nil
}
