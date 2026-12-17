package prober

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Payloads UDP montados na hora, como no original (PortProber.UDPPayloads):
// IDs e timestamps sorteados a cada sondagem e o IP do aparelho e o IP/porta
// locais dentro do pedido (SSDP, SIP).
//
// Marcadores aceitos:
//
//	payload_hex   {rand:N}       N bytes aleatórios (1 a 64)
//	payload_text  {target_ip}    IP do aparelho sondado
//	              {local_ip}     IP local do agente na rota até o aparelho
//	              {local_port}   porta UDP efêmera de onde sai o pedido
//	              {uuid}         UUID aleatório (versão 4)
//	              {tag}          12 dígitos hex aleatórios, iguais em todo o pedido
//
// Qualquer outro marcador é erro ao ler o catálogo.

// PayloadVars são os valores de uma sondagem.
type PayloadVars struct {
	Target netip.Addr
	// Local é o IP e a porta de onde sai o pedido. Inválido = 0.0.0.0:0, como o
	// original quando não sabe o IP local.
	Local netip.AddrPort
	// Rand é a fonte dos valores aleatórios. nil = crypto/rand.
	Rand io.Reader
}

// PayloadSpec é um payload do catálogo: hex ou texto, com marcadores.
type PayloadSpec struct {
	Hex  string `yaml:"hex" json:"hex,omitempty"`
	Text string `yaml:"text" json:"text,omitempty"`
}

type segKind int

const (
	segLit segKind = iota
	segRand
	segTarget
	segLocalIP
	segLocalPort
	segUUID
	segTag
)

type segment struct {
	kind segKind
	lit  []byte
	n    int // segRand
}

// payloadTmpl é um payload já validado, pronto para montar.
type payloadTmpl []segment

func parsePayload(s PayloadSpec) (payloadTmpl, error) {
	switch {
	case s.Hex != "" && s.Text != "":
		return nil, errors.New("use hex ou text, não os dois")
	case s.Hex != "":
		return parseHexTmpl(s.Hex)
	case s.Text != "":
		return parseTextTmpl(s.Text)
	}
	return nil, errors.New("payload vazio")
}

func parseHexTmpl(src string) (payloadTmpl, error) {
	var out payloadTmpl
	var lit strings.Builder
	flush := func() error {
		if lit.Len() == 0 {
			return nil
		}
		b, err := hex.DecodeString(lit.String())
		if err != nil {
			return fmt.Errorf("hex inválido: %w", err)
		}
		out = append(out, segment{kind: segLit, lit: b})
		lit.Reset()
		return nil
	}
	rest := strings.Join(strings.Fields(src), "")
	for rest != "" {
		before, after, found := strings.Cut(rest, "{")
		lit.WriteString(before)
		if !found {
			break
		}
		name, tail, ok := strings.Cut(after, "}")
		if !ok {
			return nil, errors.New("marcador sem }")
		}
		n, isRand := strings.CutPrefix(name, "rand:")
		size, err := strconv.Atoi(n)
		if !isRand || err != nil || size < 1 || size > 64 {
			return nil, fmt.Errorf("marcador {%s} inválido em hex (use {rand:N}, N de 1 a 64)", name)
		}
		if err := flush(); err != nil {
			return nil, err
		}
		out = append(out, segment{kind: segRand, n: size})
		rest = tail
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

var textMarkers = map[string]segKind{
	"target_ip": segTarget, "local_ip": segLocalIP, "local_port": segLocalPort, "uuid": segUUID, "tag": segTag,
}

func parseTextTmpl(src string) (payloadTmpl, error) {
	var out payloadTmpl
	rest := src
	for rest != "" {
		before, after, found := strings.Cut(rest, "{")
		if before != "" {
			out = append(out, segment{kind: segLit, lit: []byte(before)})
		}
		if !found {
			break
		}
		name, tail, ok := strings.Cut(after, "}")
		k, known := textMarkers[name]
		if !ok || !known {
			return nil, fmt.Errorf("marcador {%s} desconhecido em text", name)
		}
		out = append(out, segment{kind: k})
		rest = tail
	}
	return out, nil
}

// render monta um payload. tag é compartilhado entre os payloads do serviço.
func (t payloadTmpl) render(v PayloadVars, rnd io.Reader, tag string) ([]byte, error) {
	var b []byte
	for _, s := range t {
		switch s.kind {
		case segLit:
			b = append(b, s.lit...)
		case segRand:
			r := make([]byte, s.n)
			if _, err := io.ReadFull(rnd, r); err != nil {
				return nil, err
			}
			b = append(b, r...)
		case segTarget:
			b = append(b, v.Target.String()...)
		case segLocalIP:
			b = append(b, localIP(v)...)
		case segLocalPort:
			b = strconv.AppendUint(b, uint64(v.Local.Port()), 10)
		case segUUID:
			u, err := newUUID(rnd)
			if err != nil {
				return nil, err
			}
			b = append(b, u...)
		case segTag:
			b = append(b, tag...)
		}
	}
	return b, nil
}

func localIP(v PayloadVars) string {
	if !v.Local.IsValid() || !v.Local.Addr().IsValid() || v.Local.Addr().IsUnspecified() {
		return "0.0.0.0"
	}
	return v.Local.Addr().Unmap().String()
}

func newUUID(rnd io.Reader) (string, error) {
	var u [16]byte
	if _, err := io.ReadFull(rnd, u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Render monta os datagramas do serviço para uma sondagem. O original manda
// todos os payloads do serviço a cada envio (o SNMP tem dois).
func (u *UDPService) Render(v PayloadVars) ([][]byte, error) {
	rnd := v.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	var tb [6]byte
	if _, err := io.ReadFull(rnd, tb[:]); err != nil {
		return nil, err
	}
	tag := hex.EncodeToString(tb[:])
	out := make([][]byte, 0, len(u.tmpls))
	for _, t := range u.tmpls {
		b, err := t.render(v, rnd, tag)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
