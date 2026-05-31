package fwdprivnet

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"

	log "github.com/sirupsen/logrus"
)

// AddLoopbackAlias adds an IP alias to the loopback interface (privileged).
func AddLoopbackAlias(ip net.IP) error {
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("ifconfig", "lo0", "alias", ip.String(), "up")
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ifconfig failed: %w (%s)", err, string(output))
		}
	case "linux":
		cmd := exec.Command("ip", "addr", "add", ip.String()+"/32", "dev", "lo")
		if output, err := cmd.CombinedOutput(); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 2 {
				return nil
			}
			return fmt.Errorf("ip addr add failed: %w (%s)", err, string(output))
		}
	case "windows":
		cmd := exec.Command("netsh", "interface", "ip", "add", "address", "Loopback Pseudo-Interface 1", ip.String(), "255.255.255.255")
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("netsh failed: %w (%s)", err, string(output))
		}
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}

	log.Debugf("Added loopback alias: %s", ip.String())
	return nil
}

// RemoveLoopbackAlias removes an IP alias from the loopback interface (privileged).
func RemoveLoopbackAlias(ip net.IP) error {
	if ip == nil {
		return nil
	}

	switch runtime.GOOS {
	case "darwin":
		cmd := exec.Command("ifconfig", "lo0", "-alias", ip.String())
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ifconfig -alias failed: %w (%s)", err, string(output))
		}
	case "linux":
		cmd := exec.Command("ip", "addr", "del", ip.String()+"/32", "dev", "lo")
		if output, err := cmd.CombinedOutput(); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 2 {
				return nil
			}
			return fmt.Errorf("ip addr del failed: %w (%s)", err, string(output))
		}
	case "windows":
		cmd := exec.Command("netsh", "interface", "ip", "delete", "address", "Loopback Pseudo-Interface 1", ip.String())
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("netsh delete failed: %w (%s)", err, string(output))
		}
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}

	log.Debugf("Removed loopback alias: %s", ip.String())
	return nil
}
