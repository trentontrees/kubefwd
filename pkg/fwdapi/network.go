package fwdapi

import (
	"fmt"
	"net"

	log "github.com/sirupsen/logrus"
	"github.com/txn2/kubefwd/pkg/fwdport"
	"github.com/txn2/kubefwd/pkg/fwdprivnet"
	"github.com/txn2/txeh"
)

// SetupAPINetwork configures the loopback IP alias and hosts entry for the API
func SetupAPINetwork(hostFile *fwdport.HostFileWithLock) error {
	apiIP := net.ParseIP(APIIP)
	if apiIP == nil {
		return fmt.Errorf("invalid API IP: %s", APIIP)
	}

	// Add IP alias to loopback interface
	if err := fwdprivnet.AddLoopbackAlias(apiIP); err != nil {
		return fmt.Errorf("failed to add API IP alias: %w", err)
	}

	// Add hosts entry for kubefwd.internal
	if hostFile != nil {
		hostFile.Lock()
		hostFile.Hosts.AddHost(APIIP, Hostname)
		if err := fwdport.SaveHosts(hostFile.Hosts); err != nil {
			hostFile.Unlock()
			return fmt.Errorf("failed to add hosts entry: %w", err)
		}
		hostFile.Unlock()
		log.Debugf("Added hosts entry: %s -> %s", Hostname, APIIP)
	}

	return nil
}

// CleanupAPINetwork removes the API network configuration
func CleanupAPINetwork(hostFile *txeh.Hosts) error {
	// Remove hosts entry
	if hostFile != nil {
		hostFile.RemoveHost(Hostname)
		if err := fwdport.SaveHosts(hostFile); err != nil {
			log.Warnf("Failed to remove hosts entry: %v", err)
		}
	}

	// Remove IP alias from loopback interface
	if err := fwdprivnet.RemoveLoopbackAlias(net.ParseIP(APIIP)); err != nil {
		log.Warnf("Failed to remove API IP alias: %v", err)
	}

	return nil
}
