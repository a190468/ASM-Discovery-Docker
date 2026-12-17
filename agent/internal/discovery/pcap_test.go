package discovery

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Leitor mínimo de pcap (formato clássico, Ethernet), só para os testes.

type pcapPkt struct {
	EtherType uint16
	ARP       []byte // payload ARP (EtherType 0x0806)
	SrcIP     netip.Addr
	SrcPort   uint16
	DstPort   uint16
	UDP       []byte // payload UDP
}

func readPcap(t *testing.T, name string) []pcapPkt {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 24 {
		t.Fatalf("%s: pcap curto", name)
	}
	var bo binary.ByteOrder
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4:
		bo = binary.LittleEndian
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	default:
		t.Fatalf("%s: magic pcap desconhecido", name)
	}
	if lt := bo.Uint32(b[20:]); lt != 1 {
		t.Fatalf("%s: linktype %d, quer Ethernet", name, lt)
	}
	var out []pcapPkt
	for off := 24; off+16 <= len(b); {
		incl := int(bo.Uint32(b[off+8:]))
		off += 16
		if off+incl > len(b) {
			t.Fatalf("%s: registro truncado", name)
		}
		frame := b[off : off+incl]
		off += incl
		if len(frame) < 14 {
			continue
		}
		p := pcapPkt{EtherType: binary.BigEndian.Uint16(frame[12:])}
		l3 := frame[14:]
		switch p.EtherType {
		case etherTypeARP:
			p.ARP = l3
		case etherTypeIP4:
			ihl := int(l3[0]&0x0f) * 4
			if l3[9] != 17 || len(l3) < ihl+8 {
				continue
			}
			p.SrcIP = netip.AddrFrom4([4]byte(l3[12:16]))
			u := l3[ihl:]
			p.SrcPort = binary.BigEndian.Uint16(u[0:])
			p.DstPort = binary.BigEndian.Uint16(u[2:])
			ulen := int(binary.BigEndian.Uint16(u[4:]))
			if ulen < 8 || ulen > len(u) {
				t.Fatalf("%s: UDP com tamanho inválido", name)
			}
			p.UDP = u[8:ulen]
		}
		out = append(out, p)
	}
	return out
}

// udpFrom devolve os payloads UDP de um pcap como Packets recebidos.
func udpFrom(t *testing.T, name string) []Packet {
	var out []Packet
	for _, p := range readPcap(t, name) {
		if p.UDP != nil {
			out = append(out, Packet{Src: p.SrcIP, Payload: p.UDP})
		}
	}
	return out
}
