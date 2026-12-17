package discovery

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// NetBIOS Name Service (RFC 1002 §4.2.17): NBSTAT ("node status") em unicast
// para 137/udp de cada IP vivo, saindo de porta efêmera. É o mesmo que
// "nbtstat -A" e não exige escutar a porta 137 (privilegiada).

const (
	nbPort       = 137
	nbTypeNBSTAT = 0x21
)

func netbiosQuery(id uint16) []byte {
	b := make([]byte, 12, 50)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], 1) // QDCOUNT
	b = append(b, 0x20)
	b = append(b, encodeNetBIOSName("*", 0)...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, nbTypeNBSTAT)
	return binary.BigEndian.AppendUint16(b, dnsClassIN)
}

// encodeNetBIOSName aplica a "first-level encoding": 16 bytes (nome com padding
// + sufixo), cada nibble somado a 'A'. "*" é preenchido com zeros, não espaços.
func encodeNetBIOSName(name string, suffix byte) []byte {
	raw := make([]byte, 16)
	pad := byte(' ')
	if name == "*" {
		pad = 0
	}
	for i := range 15 {
		raw[i] = pad
	}
	copy(raw, strings.ToUpper(name))
	raw[15] = suffix
	out := make([]byte, 0, 32)
	for _, c := range raw {
		out = append(out, 'A'+c>>4, 'A'+c&0x0F)
	}
	return out
}

// parseNetBIOSStatus lê a resposta NBSTAT: nome do computador (sufixo 0x00 único),
// grupo de trabalho (sufixo 0x00 de grupo) e o MAC informado pelo aparelho.
func parseNetBIOSStatus(b []byte) (*proto.NetBIOSInfo, bool) {
	if len(b) < 12 || b[2]&0x80 == 0 || binary.BigEndian.Uint16(b[6:]) == 0 {
		return nil, false
	}
	_, off, err := readDNSName(b, 12)
	if err != nil || off+10 > len(b) {
		return nil, false
	}
	if binary.BigEndian.Uint16(b[off:]) != nbTypeNBSTAT {
		return nil, false
	}
	rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
	off += 10
	if off+rdlen > len(b) || rdlen < 1 {
		return nil, false
	}
	rd := b[off : off+rdlen]
	n := int(rd[0])
	if 1+n*18 > len(rd) {
		return nil, false
	}
	info := &proto.NetBIOSInfo{}
	for i := range n {
		e := rd[1+i*18 : 1+(i+1)*18]
		name := strings.TrimRight(string(e[:15]), " \x00")
		suffix := e[15]
		group := binary.BigEndian.Uint16(e[16:])&0x8000 != 0
		if suffix != 0x00 || name == "" || !printable(name) {
			continue
		}
		if group {
			if info.Workgroup == "" {
				info.Workgroup = name
			}
		} else if info.Name == "" {
			info.Name = name
		}
	}
	if stats := rd[1+n*18:]; len(stats) >= 6 {
		info.MAC = FormatMAC(net.HardwareAddr(stats[:6]))
	}
	if info.Name == "" && info.Workgroup == "" {
		return nil, false
	}
	return info, true
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

type netbiosCollector struct {
	m map[netip.Addr]*proto.NetBIOSInfo
}

func newNetBIOSCollector() *netbiosCollector {
	return &netbiosCollector{m: map[netip.Addr]*proto.NetBIOSInfo{}}
}

func (c *netbiosCollector) Add(src netip.Addr, payload []byte) {
	if info, ok := parseNetBIOSStatus(payload); ok {
		c.m[src] = info
	}
}

func (c *netbiosCollector) Result() map[netip.Addr]*proto.NetBIOSInfo { return c.m }
