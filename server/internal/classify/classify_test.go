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

// O tipo genérico da Apple cede para o tipo que o modelo prova, mesmo quando os
// serviços Apple somam mais pontos (companion-link + rdlink + fabricante = 9).
func TestAppleModelBeatsGenericApple(t *testing.T) {
	for model, want := range map[string]string{"Mac16,10": TypeMac, "iPhone14,2": "Celular", "iPad13,18": "Tablet", "": TypeApple} {
		r := Classify(Input{Services: []string{"companion-link", "rdlink"}, Vendor: "Apple, Inc.", Model: model})
		if r.Type != want {
			t.Errorf("modelo %q: %q, esperava %q", model, r.Type, want)
		}
	}
}

// Portas do receptor AirPlay com NetBIOS: só um Mac responde às três.
func TestMacPortsRefineGenericTypes(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want string
	}{
		{"Apple genérico", Input{Vendor: "Apple, Inc.", MacPorts: true}, TypeMac},
		{"MAC privado", Input{PrivateMAC: true, MacPorts: true}, TypeMac},
		{"tipo específico não muda", Input{Hostname: "iPad-da-Ana.local", PrivateMAC: true, MacPorts: true}, "Tablet"},
		{"sem as portas", Input{PrivateMAC: true}, TypePrivate},
	}
	for _, c := range cases {
		if r := Classify(c.in); r.Type != c.want {
			t.Errorf("%s: %q, esperava %q", c.name, r.Type, c.want)
		}
	}
}

func TestStableKeepsEquivalentOrMoreSpecificType(t *testing.T) {
	cases := []struct{ old, new, want string }{
		{TypeComputer, TypeNAS, TypeComputer},
		{TypeNAS, TypeComputer, TypeNAS},
		{TypeMac, TypeApple, TypeMac},
		{TypeMac, TypePrivate, TypeMac},
		{TypeApple, TypeMac, TypeMac},
		{TypeComputer, "Impressora", "Impressora"},
		{"", TypeNAS, TypeNAS},
	}
	for _, c := range cases {
		if got := Stable(c.old, c.new); got != c.want {
			t.Errorf("Stable(%q, %q) = %q, esperava %q", c.old, c.new, got, c.want)
		}
	}
}
