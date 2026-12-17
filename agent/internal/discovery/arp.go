package discovery

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Pacote ARP para Ethernet/IPv4 (RFC 826), sem o cabeçalho Ethernet: o socket
// AF_PACKET/SOCK_DGRAM monta o cabeçalho a partir do sockaddr_ll.

const (
	arpLen       = 28
	arpOpRequest = 1
	arpOpReply   = 2
	etherTypeARP = 0x0806
	etherTypeIP4 = 0x0800
)

type arpPacket struct {
	Op        uint16
	SenderMAC net.HardwareAddr
	SenderIP  netip.Addr
	TargetMAC net.HardwareAddr
	TargetIP  netip.Addr
}

func marshalARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP netip.Addr) []byte {
	b := make([]byte, arpLen)
	binary.BigEndian.PutUint16(b[0:], 1) // hardware: Ethernet
	binary.BigEndian.PutUint16(b[2:], etherTypeIP4)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:], arpOpRequest)
	copy(b[8:14], srcMAC)
	s, d := srcIP.As4(), dstIP.As4()
	copy(b[14:18], s[:])
	// alvo: MAC zerado
	copy(b[24:28], d[:])
	return b
}

var errNotARP = errors.New("não é ARP Ethernet/IPv4")

func parseARP(b []byte) (arpPacket, error) {
	if len(b) < arpLen || binary.BigEndian.Uint16(b[0:]) != 1 ||
		binary.BigEndian.Uint16(b[2:]) != etherTypeIP4 || b[4] != 6 || b[5] != 4 {
		return arpPacket{}, errNotARP
	}
	return arpPacket{
		Op:        binary.BigEndian.Uint16(b[6:]),
		SenderMAC: net.HardwareAddr(append([]byte(nil), b[8:14]...)),
		SenderIP:  netip.AddrFrom4([4]byte(b[14:18])),
		TargetMAC: net.HardwareAddr(append([]byte(nil), b[18:24]...)),
		TargetIP:  netip.AddrFrom4([4]byte(b[24:28])),
	}, nil
}

// ARPEntry é uma linha completa da tabela ARP do kernel.
type ARPEntry struct {
	IP     netip.Addr
	MAC    net.HardwareAddr
	Device string
}

// parseProcNetARP lê /proc/net/arp. Só entram entradas completas (flag ATF_COM)
// com MAC válido; entradas "incomplete" (flags 0x0) são descartadas.
func parseProcNetARP(r io.Reader) ([]ARPEntry, error) {
	sc := bufio.NewScanner(r)
	var out []ARPEntry
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is4() {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil || len(mac) != 6 || isZero(mac) {
			continue
		}
		out = append(out, ARPEntry{IP: ip, MAC: mac, Device: f[5]})
	}
	return out, sc.Err()
}

// Route é uma rota padrão IPv4 de /proc/net/route.
type Route struct {
	Device  string
	Gateway netip.Addr
	Metric  int
}

// parseProcNetRoute devolve as rotas padrão (destino 0.0.0.0/0) com gateway.
// Os endereços em /proc/net/route estão em hex na ordem do host (little-endian
// nas arquiteturas suportadas: amd64 e arm64).
func parseProcNetRoute(r io.Reader) ([]Route, error) {
	sc := bufio.NewScanner(r)
	var out []Route
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		flags, err3 := strconv.ParseUint(f[3], 16, 32)
		mask, err4 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		const rtfUp, rtfGateway = 0x1, 0x2
		if dst != 0 || mask != 0 || gw == 0 || flags&rtfUp == 0 || flags&rtfGateway == 0 {
			continue
		}
		var a [4]byte
		binary.LittleEndian.PutUint32(a[:], uint32(gw))
		metric, _ := strconv.Atoi(f[6])
		out = append(out, Route{Device: f[0], Gateway: netip.AddrFrom4(a), Metric: metric})
	}
	return out, sc.Err()
}
