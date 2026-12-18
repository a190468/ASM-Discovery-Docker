package proto

import "testing"

func TestIsVirtualInterface(t *testing.T) {
	for name, want := range map[string]bool{
		"docker0": true, "docker_gwbridge": true, "br-3f2a9c1d7e10": true, "veth1a2b3c4": true,
		"virbr0": true, "cni0": true, "cni-podman0": true, "podman0": true, "flannel.1": true,
		"cali12345": true, "vxlan.calico": true, "kube-bridge": true, "lxdbr0": true,
		"eth0": false, "ens33": false, "enp0s3": false, "wlan0": false, "br0": false, "br-lan": false,
		"br-3f2a9c1d7e1": false, "eth0.20": false, "bond0": false,
	} {
		if got := IsVirtualInterface(name); got != want {
			t.Errorf("IsVirtualInterface(%q) = %v, quero %v", name, got, want)
		}
	}
}
