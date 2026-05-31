//go:build !windows

package fwddaemon

import "testing"

func TestValidateHostsFileContent_LoopbackOK(t *testing.T) {
	data := []byte("127.0.0.1 localhost\n127.1.1.1 mysvc.default.svc.cluster.minikube\n")
	if err := validateHostsFileContent(data); err != nil {
		t.Fatal(err)
	}
}

func TestValidateHostsFileContent_RejectsNonLoopback(t *testing.T) {
	data := []byte("8.8.8.8 evil\n")
	if err := validateHostsFileContent(data); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateHostsFileContent_AllowsDefaultMacOSEntries(t *testing.T) {
	data := []byte(`##
# Host Database
##
127.0.0.1	localhost
255.255.255.255	broadcasthost
::1             localhost
fe80::1%lo0	localhost
`)
	if err := validateHostsFileContent(data); err != nil {
		t.Fatal(err)
	}
}

func TestValidateHostsFileContent_AllowsMulticastAndUnspecified(t *testing.T) {
	data := []byte("0.0.0.0 nowhere\n224.0.0.1 multicast\nff02::1 ipv6mcast\n")
	if err := validateHostsFileContent(data); err != nil {
		t.Fatal(err)
	}
}
