package discovery

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Reconhecer a rede só pergunta pelo gateway: nenhum outro aparelho recebe
// pacote antes da autorização. A chave é a mesma que a varredura gera.
func TestLocalNetworksAsksOnlyTheGateway(t *testing.T) {
	f := newFakeNet(t)
	nets, err := LocalNetworks(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.swept {
		if !slices.Equal(s, []netip.Addr{ip("192.168.1.1")}) && !slices.Equal(s, []netip.Addr{ip("10.20.0.1")}) {
			t.Fatalf("ARP para %v", s)
		}
	}
	if len(f.sent) != 0 || len(f.direct) != 0 {
		t.Fatal("mandou UDP antes da autorização")
	}
	if len(nets) != 2 || nets[0].Interface != "eth0" || nets[0].GatewayIP != "192.168.1.1" || nets[0].GatewayMAC == "" ||
		nets[0].Key != nets[0].GatewayMAC {
		t.Fatalf("redes = %+v", nets)
	}
	// Gateway que não responde nem está na tabela: vale a sub-rede.
	if nets[1].GatewayMAC != "" || nets[1].Key != "subnet:10.20.0.0/24" {
		t.Fatalf("sem MAC = %+v", nets[1])
	}
	res, err := New(Options{Net: f, Timing: Timing{ARPPasses: 1, MaxScan: DefaultTiming.MaxScan}}).Scan(context.Background(), "s", []string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if k := proto.NetworkKey(res.Scopes[0].GatewayMAC, res.Scopes[0].Subnet); k != nets[0].Key {
		t.Fatalf("varredura gera %q, reconhecimento %q", k, nets[0].Key)
	}
	// Sem CAP_NET_RAW, usa a tabela do kernel.
	f.arpErr = errors.New("negado")
	if nets, err = LocalNetworks(context.Background(), f); err != nil || nets[0].Key != "f0:9f:c2:11:22:33" {
		t.Fatalf("tabela do kernel: %+v (%v)", nets, err)
	}
}
