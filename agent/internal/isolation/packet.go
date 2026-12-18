package isolation

import (
	"encoding/binary"
	"net/netip"
)

// Pacotes do teste montados à mão: eco ICMP e SYN TCP com origem no IP da
// interface de visitantes. Saem por AF_PACKET (SOCK_DGRAM, o kernel põe o
// cabeçalho Ethernet a partir do MAC do próximo salto), sem depender da tabela
// de rotas do host, que normalmente manda a rede principal pela outra
// interface. O SYN-ACK que voltar não tem socket: o kernel responde RST, o que
// encerra a conexão sem mandar dado nenhum.

const (
	ipHeaderLen  = 20
	tcpHeaderLen = 20
	icmpLen      = 8
	protoICMP    = 1
	protoTCP     = 6
	ttl          = 64
)

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func ipHeader(b []byte, src, dst netip.Addr, proto byte, total, id int) {
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(total)) //nolint:gosec // pacotes pequenos
	binary.BigEndian.PutUint16(b[4:], uint16(id))    //nolint:gosec // só os 16 bits baixos
	b[6] = 0x40                                      // não fragmentar
	b[8] = ttl
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:], checksum(b[:ipHeaderLen]))
}

// echoRequest monta um eco ICMP (IPv4 inteiro).
func echoRequest(src, dst netip.Addr, ident, seq uint16) []byte {
	b := make([]byte, ipHeaderLen+icmpLen)
	ipHeader(b, src, dst, protoICMP, len(b), int(seq))
	ic := b[ipHeaderLen:]
	ic[0] = 8 // echo request
	binary.BigEndian.PutUint16(ic[4:], ident)
	binary.BigEndian.PutUint16(ic[6:], seq)
	binary.BigEndian.PutUint16(ic[2:], checksum(ic))
	return b
}

// synPacket monta um SYN TCP (IPv4 inteiro), com MSS 1460 como um connect comum.
func synPacket(src, dst netip.Addr, sport, dport uint16, seq uint32) []byte {
	const opts = 4
	b := make([]byte, ipHeaderLen+tcpHeaderLen+opts)
	ipHeader(b, src, dst, protoTCP, len(b), int(sport))
	t := b[ipHeaderLen:]
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	binary.BigEndian.PutUint32(t[4:], seq)
	t[12] = byte((tcpHeaderLen + opts) / 4 << 4)
	t[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(t[14:], 64240)
	t[20], t[21] = 2, 4 // MSS
	binary.BigEndian.PutUint16(t[22:], 1460)
	// Pseudo-cabeçalho para o checksum.
	ps := make([]byte, 12+len(t))
	s, d := src.As4(), dst.As4()
	copy(ps[0:4], s[:])
	copy(ps[4:8], d[:])
	ps[9] = protoTCP
	binary.BigEndian.PutUint16(ps[10:], uint16(len(t))) //nolint:gosec // pacote pequeno
	copy(ps[12:], t)
	binary.BigEndian.PutUint16(t[16:], checksum(ps))
	return b
}

// reply é o que interessa de um pacote recebido.
type reply struct {
	src netip.Addr
	// echo: resposta de eco com o ident do teste.
	echo bool
	// synAck: SYN-ACK de src:port para a porta de origem dport.
	synAck bool
	port   uint16
	dport  uint16
}

// parseReply lê um pacote IPv4 (sem Ethernet) endereçado a dst.
func parseReply(b []byte, dst netip.Addr, ident uint16) (reply, bool) {
	if len(b) < ipHeaderLen || b[0]>>4 != 4 {
		return reply{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < ipHeaderLen || len(b) < ihl {
		return reply{}, false
	}
	if netip.AddrFrom4([4]byte(b[16:20])) != dst {
		return reply{}, false
	}
	r := reply{src: netip.AddrFrom4([4]byte(b[12:16]))}
	p := b[ihl:]
	switch b[9] {
	case protoICMP:
		if len(p) >= icmpLen && p[0] == 0 && binary.BigEndian.Uint16(p[4:]) == ident {
			r.echo = true
			return r, true
		}
	case protoTCP:
		if len(p) >= tcpHeaderLen && p[13]&0x12 == 0x12 {
			r.synAck = true
			r.port = binary.BigEndian.Uint16(p[0:])
			r.dport = binary.BigEndian.Uint16(p[2:])
			return r, true
		}
	}
	return reply{}, false
}
