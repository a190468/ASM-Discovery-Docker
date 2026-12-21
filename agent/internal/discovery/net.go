package discovery

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Iface é um endereço IPv4 de uma interface do host (física ou VLAN 802.1Q).
type Iface struct {
	Name   string
	Index  int
	MAC    net.HardwareAddr
	Addr   netip.Addr
	Prefix netip.Prefix // já mascarado
	// VLAN: ID 802.1Q se a interface for uma VLAN do host; 0 = não é ou desconhecido.
	VLAN int
}

// Datagram é um envio UDP.
type Datagram struct {
	Dst     netip.AddrPort
	Payload []byte
}

// Packet é uma resposta UDP recebida.
type Packet struct {
	Src     netip.Addr
	Payload []byte
	// At é quando a resposta chegou (zero se a implementação não mede).
	At time.Time
}

// Exchange descreve uma troca UDP: o que enviar, o espaço entre envios e quanto
// esperar respostas depois do último envio.
type Exchange struct {
	Out  []Datagram
	Gap  time.Duration
	Wait time.Duration
	// TTL multicast. 0 = padrão do kernel (1).
	TTL int
	// OnSent, se não for nil, é chamada depois de cada envio com o índice em Out
	// e a hora do envio (para medir o tempo de resposta).
	OnSent func(i int, at time.Time)
	// OnSendError, se não for nil, é chamada quando um envio falha (o log da
	// sessão conta esses erros de socket).
	OnSendError func(i int, err error)
}

// Net isola o acesso à rede e ao kernel, para que o Collector seja testado com
// pcaps e fixtures, sem LAN real. A implementação real (Linux) está em
// net_linux.go e só precisa de CAP_NET_RAW.
type Net interface {
	Interfaces() ([]Iface, error)
	ARPTable() ([]ARPEntry, error)
	DefaultRoutes() ([]Route, error)
	// ARPSweep envia um ARP request para cada alvo, com interval entre eles, e
	// devolve os remetentes de pacotes ARP vistos até wait após o último envio.
	ARPSweep(ctx context.Context, ifc Iface, targets []netip.Addr, interval, wait time.Duration) ([]ARPEntry, error)
	// UDPExchange envia por ifc (multicast sai por ela) a partir de uma porta
	// efêmera e devolve as respostas recebidas nessa porta.
	UDPExchange(ctx context.Context, ifc Iface, ex Exchange) ([]Packet, error)
}
