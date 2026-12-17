package classify

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		typ  string
		conf int
	}{
		{"sem evidência", Input{}, TypeUnknown, 0},
		{"host do agente", Input{IsSelf: true, IsGateway: true}, TypeAgentHost, 0},
		{"gateway", Input{IsGateway: true, Vendor: "Sagemcom Broadband SAS"}, TypeRouter, 13},
		{"chromecast", Input{Services: []string{"googlecast"}, Vendor: "Google, Inc."}, "TV / streaming", 6},
		{"impressora", Input{Services: []string{"ipp", "printer"}, Vendor: "Seiko Epson Corporation"}, "Impressora", 21},
		{"iphone por nome", Input{Hostname: "iPhone-de-Ana.local", PrivateMAC: true}, "Celular", 6},
		{"MAC privado sem mais nada", Input{PrivateMAC: true}, TypePrivate, 2},
		{"NetBIOS", Input{NetBIOS: "DESKTOP-ABC"}, "Computador", 5},
		{"UPnP IGD", Input{Services: []string{"upnp:InternetGatewayDevice"}}, TypeRouter, 6},
	}
	for _, c := range cases {
		r := Classify(c.in)
		if r.Type != c.typ || r.Confidence != c.conf {
			t.Errorf("%s: %q/%d (%s), esperava %q/%d", c.name, r.Type, r.Confidence, r.Evidence, c.typ, c.conf)
		}
	}
}

// Empate: vence o primeiro tipo pontuado (decisão nova; no original era indefinido).
func TestTieGoesToFirstScored(t *testing.T) {
	// serviço "smb" (Computador ou NAS +3) vem antes de fabricante "canon" (Impressora +3).
	r := Classify(Input{Services: []string{"smb"}, Vendor: "Canon Inc."})
	if r.Type != TypeNAS {
		t.Fatalf("empate: %q", r.Type)
	}
}
