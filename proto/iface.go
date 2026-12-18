package proto

import "strings"

// virtualPrefixes são prefixos de nome de interfaces criadas por motores de
// container e virtualização no próprio host do agente (pontes, pares veth,
// overlays). Elas não são a LAN do cliente: o que aparece nelas são o próprio
// host e containers, como 172.17.0.1 (docker0) e 172.18.0.2 (o asm-server
// numa rede do compose).
var virtualPrefixes = []string{
	"docker",  // docker0 e docker_gwbridge
	"veth",    // pares de containers
	"virbr",   // libvirt
	"cni",     // CNI (Kubernetes, cni-podman0)
	"podman",  // podman 4+
	"flannel", // Kubernetes
	"cali",    // Calico
	"vxlan",   // overlays
	"weave",   // Weave Net
	"kube-",   // kube-bridge, kube-ipvs0
	"lxcbr",   // LXC
	"lxdbr",   // LXD
}

// IsVirtualInterface diz se a interface é de container ou virtualização local,
// e por isso fica fora da descoberta. As pontes que o Docker cria para redes
// do compose se chamam "br-" seguido de 12 dígitos hexadecimais; "br0" e
// outras pontes criadas pelo administrador (que costumam ligar a placa da LAN)
// continuam valendo.
func IsVirtualInterface(name string) bool {
	if rest, ok := strings.CutPrefix(name, "br-"); ok && len(rest) == 12 && isHex(rest) {
		return true
	}
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
