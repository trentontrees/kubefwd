//go:build !darwin

package fwdprivnet

import (
	"fmt"
	"net"
)

const AnchorName = "kubefwd"

// Rule is the cross-platform shape; only darwin has a real implementation.
type Rule struct {
	Proto    string
	FromIP   net.IP
	FromPort int
	ToIP     net.IP
	ToPort   int
}

func EnablePfctl() error  { return nil }
func DisablePfctl() error { return nil }

func AddRdr(_ Rule) error {
	return fmt.Errorf("pfctl not supported on this platform")
}

func RemoveRdr(_ Rule) error {
	return fmt.Errorf("pfctl not supported on this platform")
}
