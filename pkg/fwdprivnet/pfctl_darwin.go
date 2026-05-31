//go:build darwin

package fwdprivnet

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

const (
	AnchorName     = "kubefwd"
	mainConfPath   = "/tmp/kubefwd-pf-main.conf"
	anchorConfPath = "/var/run/kubefwd-anchor.conf"
)

// Rule is a single pf rdr redirect installed in the kubefwd anchor.
type Rule struct {
	Proto    string
	FromIP   net.IP
	FromPort int
	ToIP     net.IP
	ToPort   int
}

func (r Rule) key() string {
	return fmt.Sprintf("%s|%s|%d|%s|%d", r.Proto, r.FromIP, r.FromPort, r.ToIP, r.ToPort)
}

func (r Rule) line() string {
	return fmt.Sprintf("rdr pass on lo0 inet proto %s from any to %s port %d -> %s port %d",
		r.Proto, r.FromIP.String(), r.FromPort, r.ToIP.String(), r.ToPort)
}

var (
	pfMu        sync.Mutex
	pfEnabled   bool
	pfToken     string
	activeRules = map[string]Rule{}
)

// EnablePfctl loads a tiny main pf ruleset that references the kubefwd anchor,
// flushes any leaked rules from a prior crashed daemon, and captures the pf
// enable reference token so DisablePfctl can release it cleanly.
func EnablePfctl() error {
	pfMu.Lock()
	defer pfMu.Unlock()
	if pfEnabled {
		return nil
	}

	mainConf := fmt.Sprintf("rdr-anchor \"%s\"\nanchor \"%s\"\nload anchor \"%s\" from \"%s\"\n",
		AnchorName, AnchorName, AnchorName, anchorConfPath)
	if err := os.WriteFile(mainConfPath, []byte(mainConf), 0o644); err != nil {
		return fmt.Errorf("write pf main conf: %w", err)
	}
	if err := os.WriteFile(anchorConfPath, []byte{}, 0o644); err != nil {
		return fmt.Errorf("write pf anchor conf: %w", err)
	}

	_ = exec.Command("pfctl", "-a", AnchorName, "-F", "all").Run()

	cmd := exec.Command("pfctl", "-E", "-f", mainConfPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pfctl -E -f: %w (%s)", err, stderr.String())
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Token") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				pfToken = strings.TrimSpace(parts[1])
			}
		}
	}
	pfEnabled = true
	log.Infof("pfctl anchor %q ready for low-port redirects (token=%s)", AnchorName, pfToken)
	return nil
}

// DisablePfctl flushes the kubefwd anchor and releases the pf enable reference.
func DisablePfctl() error {
	pfMu.Lock()
	defer pfMu.Unlock()
	if !pfEnabled {
		return nil
	}
	if err := exec.Command("pfctl", "-a", AnchorName, "-F", "all").Run(); err != nil {
		log.Warnf("pfctl flush anchor failed: %v", err)
	}
	if pfToken != "" {
		if err := exec.Command("pfctl", "-X", pfToken).Run(); err != nil {
			log.Warnf("pfctl -X %s failed: %v", pfToken, err)
		}
	}
	_ = os.Remove(anchorConfPath)
	_ = os.Remove(mainConfPath)
	activeRules = map[string]Rule{}
	pfEnabled = false
	pfToken = ""
	return nil
}

// AddRdr inserts a rule (deduped on 5-tuple) and reloads the anchor.
func AddRdr(r Rule) error {
	if err := validateRule(r); err != nil {
		return err
	}
	pfMu.Lock()
	defer pfMu.Unlock()
	if _, exists := activeRules[r.key()]; exists {
		return nil
	}
	activeRules[r.key()] = r
	if err := reloadAnchorLocked(); err != nil {
		delete(activeRules, r.key())
		return err
	}
	return nil
}

// RemoveRdr drops a rule (no-op if absent) and reloads the anchor.
func RemoveRdr(r Rule) error {
	pfMu.Lock()
	defer pfMu.Unlock()
	if _, exists := activeRules[r.key()]; !exists {
		return nil
	}
	delete(activeRules, r.key())
	return reloadAnchorLocked()
}

func reloadAnchorLocked() error {
	var buf bytes.Buffer
	for _, r := range activeRules {
		buf.WriteString(r.line())
		buf.WriteByte('\n')
	}
	cmd := exec.Command("pfctl", "-a", AnchorName, "-f", "-")
	cmd.Stdin = &buf
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pfctl reload anchor: %w (%s)", err, stderr.String())
	}
	return nil
}

func validateRule(r Rule) error {
	if r.Proto != "tcp" {
		return fmt.Errorf("proto must be tcp (got %q)", r.Proto)
	}
	if r.FromIP == nil || !r.FromIP.IsLoopback() {
		return fmt.Errorf("FromIP must be loopback")
	}
	if r.ToIP == nil || !r.ToIP.IsLoopback() {
		return fmt.Errorf("ToIP must be loopback")
	}
	if r.FromPort < 1 || r.FromPort > 65535 {
		return fmt.Errorf("invalid FromPort %d", r.FromPort)
	}
	if r.ToPort < 1 || r.ToPort > 65535 {
		return fmt.Errorf("invalid ToPort %d", r.ToPort)
	}
	return nil
}
