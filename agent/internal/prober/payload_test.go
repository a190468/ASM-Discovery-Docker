package prober

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestPayloadMarkers(t *testing.T) {
	c, err := ParseCatalog([]byte(`version: x
udp:
  - port: 9
    service: a
    payloads:
      - hex: "aa {rand:2} bb"
      - text: "{target_ip}|{local_ip}|{local_port}|{tag}|{tag}|{uuid}"
`))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := c.udp(9)
	out, err := u.Render(PayloadVars{Target: netip.MustParseAddr("10.1.2.3"), Local: netip.MustParseAddrPort("10.1.2.9:4000"),
		Rand: bytes.NewReader(bytes.Repeat([]byte{0xab}, 64))})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out[0], []byte{0xaa, 0xab, 0xab, 0xbb}) {
		t.Errorf("hex: % x", out[0])
	}
	p := strings.Split(string(out[1]), "|")
	if p[0] != "10.1.2.3" || p[1] != "10.1.2.9" || p[2] != "4000" || p[3] != "abababababab" || p[3] != p[4] {
		t.Errorf("texto: %q", out[1])
	}
	if p[5] != "abababab-abab-4bab-abab-abababababab" {
		t.Errorf("uuid: %q", p[5])
	}

	// Sem IP local conhecido: 0.0.0.0, como o original.
	out, _ = u.Render(PayloadVars{Target: netip.MustParseAddr("10.1.2.3")})
	if !strings.HasPrefix(string(out[1]), "10.1.2.3|0.0.0.0|0|") {
		t.Errorf("sem local: %q", out[1])
	}
	// Sorteado de verdade: dois pedidos seguidos diferem.
	a, _ := u.Render(PayloadVars{})
	b, _ := u.Render(PayloadVars{})
	if bytes.Equal(a[0], b[0]) && bytes.Equal(a[1], b[1]) {
		t.Error("dois pedidos iguais: valores não foram sorteados")
	}
}

func TestPayloadRejects(t *testing.T) {
	for name, y := range map[string]string{
		"marcador hex desconhecido":  "payload_hex: '00 {target_ip}'",
		"rand grande":                "payload_hex: '{rand:65}'",
		"rand zero":                  "payload_hex: '{rand:0}'",
		"marcador texto":             "payload_text: 'a {senha} b'",
		"sem fechar":                 "payload_text: 'a {tag'",
		"payload e payloads":         "payload_hex: '00'\n    payloads: [{hex: '00'}]",
		"payloads vazio":             "payloads: [{}]",
		"hex e text no mesmo pedido": "payloads: [{hex: '00', text: a}]",
	} {
		y := "version: x\nudp:\n  - port: 9\n    service: a\n    " + y + "\n"
		if _, err := ParseCatalog([]byte(y)); err == nil {
			t.Errorf("%s: deveria ser recusado", name)
		}
	}
}
