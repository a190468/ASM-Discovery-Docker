package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Tempos da pergunta ao gateway em LocalNetworks.
const (
	gatewayWait   = 300 * time.Millisecond
	gatewayPasses = 3
)

// LocalNetworks reconhece as redes em que o host está sem varrer nenhuma: lê
// as interfaces e a rota padrão e pergunta o MAC só do gateway, como o próprio
// sistema faz para navegar. A chave é a mesma que a varredura gera.
//
// A resposta de agora vale mais que a tabela ARP do kernel, que pode ainda
// guardar o gateway da rede anterior no mesmo IP.
func LocalNetworks(ctx context.Context, n Net) ([]proto.LocalNetwork, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listar interfaces: %w", err)
	}
	routes, err := n.DefaultRoutes()
	if err != nil {
		return nil, fmt.Errorf("rotas: %w", err)
	}
	out := []proto.LocalNetwork{}
	for _, ifc := range ifaces {
		if proto.IsVirtualInterface(ifc.Name) {
			continue
		}
		ln := proto.LocalNetwork{Interface: ifc.Name, VLANID: ifc.VLAN, Subnet: ifc.Prefix.String()}
		for _, r := range sortedRoutes(routes) {
			if r.Device == ifc.Name && ifc.Prefix.Contains(r.Gateway) {
				ln.GatewayIP = r.Gateway.String()
				ln.GatewayMAC = gatewayMAC(ctx, n, ifc, r.Gateway)
				break
			}
		}
		ln.Key = proto.NetworkKey(ln.GatewayMAC, ln.Subnet)
		out = append(out, ln)
	}
	return out, ctx.Err()
}

func gatewayMAC(ctx context.Context, n Net, ifc Iface, gw netip.Addr) string {
	find := func(list []ARPEntry) string {
		for _, e := range list {
			if e.IP == gw && e.Device == ifc.Name && !IsMulticastMAC(e.MAC) {
				return FormatMAC(e.MAC)
			}
		}
		return ""
	}
	for range gatewayPasses {
		replies, err := n.ARPSweep(ctx, ifc, []netip.Addr{gw}, time.Millisecond, gatewayWait)
		if mac := find(replies); mac != "" {
			return mac
		}
		if err != nil {
			break
		}
	}
	table, err := n.ARPTable()
	if err != nil {
		return ""
	}
	return find(table)
}
