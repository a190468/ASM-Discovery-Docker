package discovery

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Codificação e leitura mínimas de mensagens DNS (RFC 1035), suficientes para
// mDNS/DNS-SD. Sem dependência externa: o agente só precisa de PTR, SRV, TXT e A.

const (
	dnsTypeA    = 1
	dnsTypePTR  = 12
	dnsTypeTXT  = 16
	dnsTypeSRV  = 33
	dnsClassIN  = 1
	dnsUnicastQ = 0x8000 // bit QU (RFC 6762 §5.4)

	maxDNSPointers = 32
)

var errDNSShort = errors.New("mensagem DNS truncada")

type dnsQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

type dnsRR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	// Campos decodificados conforme o tipo.
	A      [4]byte  // A
	Target string   // PTR, SRV
	Port   uint16   // SRV
	TXT    []string // TXT
}

type dnsMsg struct {
	ID        uint16
	Response  bool
	Questions []dnsQuestion
	Records   []dnsRR // answer + authority + additional
}

// buildDNSQuery monta uma consulta com várias perguntas.
func buildDNSQuery(id uint16, qs []dnsQuestion) []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(qs))) //nolint:gosec // poucas perguntas
	for _, q := range qs {
		b = appendDNSName(b, q.Name)
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, q.Class)
	}
	return b
}

func appendDNSName(b []byte, name string) []byte {
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		b = append(b, byte(len(label))) //nolint:gosec // len(label) ≤ 63
		b = append(b, label...)
	}
	return append(b, 0)
}

func parseDNS(b []byte) (*dnsMsg, error) {
	if len(b) < 12 {
		return nil, errDNSShort
	}
	m := &dnsMsg{
		ID:       binary.BigEndian.Uint16(b[0:]),
		Response: b[2]&0x80 != 0,
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	rr := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	off := 12
	for range qd {
		name, n, err := readDNSName(b, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+4 > len(b) {
			return nil, errDNSShort
		}
		m.Questions = append(m.Questions, dnsQuestion{Name: name,
			Type: binary.BigEndian.Uint16(b[off:]), Class: binary.BigEndian.Uint16(b[off+2:])})
		off += 4
	}
	for range rr {
		name, n, err := readDNSName(b, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+10 > len(b) {
			return nil, errDNSShort
		}
		r := dnsRR{Name: name,
			Type:  binary.BigEndian.Uint16(b[off:]),
			Class: binary.BigEndian.Uint16(b[off+2:]) &^ 0x8000, // bit cache-flush
			TTL:   binary.BigEndian.Uint32(b[off+4:]),
		}
		rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
		off += 10
		if off+rdlen > len(b) {
			return nil, errDNSShort
		}
		rd := b[off : off+rdlen]
		switch r.Type {
		case dnsTypeA:
			if rdlen == 4 {
				copy(r.A[:], rd)
			}
		case dnsTypePTR:
			if r.Target, _, err = readDNSName(b, off); err != nil {
				return nil, err
			}
		case dnsTypeSRV:
			if rdlen < 7 {
				return nil, errDNSShort
			}
			r.Port = binary.BigEndian.Uint16(rd[4:])
			if r.Target, _, err = readDNSName(b, off+6); err != nil {
				return nil, err
			}
		case dnsTypeTXT:
			for i := 0; i < len(rd); {
				l := int(rd[i])
				if i+1+l > len(rd) {
					break
				}
				r.TXT = append(r.TXT, string(rd[i+1:i+1+l]))
				i += 1 + l
			}
		}
		off += rdlen
		m.Records = append(m.Records, r)
	}
	return m, nil
}

// readDNSName lê um nome com compressão e devolve o offset após o nome no fluxo
// original. Limita saltos para não entrar em laço com ponteiros maliciosos.
func readDNSName(b []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, errDNSShort
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(b) {
				return "", 0, errDNSShort
			}
			if jumps++; jumps > maxDNSPointers {
				return "", 0, errors.New("ponteiros DNS demais")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3FFF)
		case l&0xC0 != 0:
			return "", 0, errors.New("rótulo DNS inválido")
		default:
			if off+1+l > len(b) {
				return "", 0, errDNSShort
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}
