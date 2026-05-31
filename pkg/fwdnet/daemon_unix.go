//go:build !windows

package fwdnet

import (
	"errors"
	"fmt"
	"net"

	log "github.com/sirupsen/logrus"
	"github.com/txn2/kubefwd/pkg/fwddaemon"
	"github.com/txn2/kubefwd/pkg/fwdip"
)

// daemonInterfaceManager uses a root kubefwd daemon for loopback alias operations (see --use-daemon).
type daemonInterfaceManager struct{}

// NewDaemonInterfaceManager returns an InterfaceManager that performs alias add/remove via fwddaemon.
func NewDaemonInterfaceManager() InterfaceManager {
	return &daemonInterfaceManager{}
}

// ReadyInterface implements InterfaceManager.
func (d *daemonInterfaceManager) ReadyInterface(opts fwdip.ForwardIPOpts) (net.IP, error) {
	ip, err := fwdip.GetIP(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate IP: %w", err)
	}

	// lo means we are probably on linux and not mac
	_, err = net.InterfaceByName("lo")
	if err == nil {
		conn, err := net.Dial("tcp", ip.String()+":"+opts.Port)
		if err != nil {
			return ip, nil
		}
		_ = conn.Close()

		return ip, errors.New("ip and port are in use")
	}

	networkInterface, err := net.InterfaceByName("lo0")
	if err != nil {
		return net.IP{}, err
	}

	addrs, err := networkInterface.Addrs()
	if err != nil {
		return net.IP{}, err
	}

	for _, addr := range addrs {
		if addr.String() == ip.String()+"/8" {
			conn, err := net.Dial("tcp", ip.String()+":"+opts.Port)
			if err != nil {
				return ip, nil
			}
			_ = conn.Close()
		}
	}

	if err := fwddaemon.AddAlias(ip); err != nil {
		return nil, fmt.Errorf("cannot add loopback alias via daemon for %s: %w", ip.String(), err)
	}

	conn, err := net.Dial("tcp", ip.String()+":"+opts.Port)
	if err != nil {
		return ip, nil
	}
	_ = conn.Close()

	return net.IP{}, errors.New("unable to find an available IP/Port")
}

// RemoveInterfaceAlias implements InterfaceManager.
func (d *daemonInterfaceManager) RemoveInterfaceAlias(ip net.IP) {
	if err := fwddaemon.RemoveAlias(ip); err != nil {
		log.Debugf("Note: could not remove interface alias %s: %v", ip.String(), err)
	}
}
