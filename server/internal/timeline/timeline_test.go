package timeline

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func texts(ls []Line) []string {
	var out []string
	for _, l := range ls {
		s := l.Text
		if l.Yellow {
			s = "🟡 " + s
		}
		out = append(out, s)
	}
	return out
}

func eq(t *testing.T, got []Line, want ...string) {
	t.Helper()
	g := texts(got)
	if len(g) != len(want) {
		t.Fatalf("\n got: %q\nwant: %q", g, want)
	}
	for i := range g {
		if g[i] != want[i] {
			t.Fatalf("\n got: %q\nwant: %q", g, want)
		}
	}
}

func TestIPAlternating(t *testing.T) {
	// Duas trocas voltando ao primeiro IP: 2 trocas, 2 IPs distintos → amarelo.
	eq(t, Build([]Event{
		{At: at(0), Kind: "changed", Field: "ip", Old: "10.0.0.5", New: "10.0.0.9"},
		{At: at(10), Kind: "changed", Field: "ip", Old: "10.0.0.9", New: "10.0.0.5"},
	}), "🟡 IP alternando (2 trocas): 10.0.0.5, 10.0.0.9")
	// Duas trocas para IPs sempre novos: linhas normais.
	eq(t, Build([]Event{
		{At: at(0), Kind: "changed", Field: "ip", Old: "10.0.0.5", New: "10.0.0.6"},
		{At: at(10), Kind: "changed", Field: "ip", Old: "10.0.0.6", New: "10.0.0.7"},
	}), "IP mudou: 10.0.0.5 → 10.0.0.6", "IP mudou: 10.0.0.6 → 10.0.0.7")
}

func TestPortFlapping(t *testing.T) {
	eq(t, Build([]Event{
		{At: at(0), Kind: "port_opened", Field: "tcp/80"},
		{At: at(5), Kind: "port_closed", Field: "tcp/80"},
		{At: at(9), Kind: "port_opened", Field: "tcp/80"},
		{At: at(9), Kind: "port_opened", Field: "tcp/22"},
		{At: at(9), Kind: "port_opened", Field: "udp/53"},
	}), "🟡 Porta(s) abrindo e fechando (3×): 80", "Porta(s) aberta(s): 22, 53/udp")
	eq(t, Build([]Event{
		{At: at(0), Kind: "port_opened", Field: "tcp/80"},
		{At: at(5), Kind: "port_closed", Field: "tcp/80"},
	}), "Porta abriu e fechou: 80")
	eq(t, Build([]Event{
		{At: at(0), Kind: "port_opened", Field: "tcp/80"},
		{At: at(1), Kind: "port_opened", Field: "tcp/443"},
		{At: at(5), Kind: "port_closed", Field: "tcp/80"},
		{At: at(6), Kind: "port_closed", Field: "tcp/443"},
	}), "Portas abriram e fecharam: 80, 443")
}

func TestPresenceFlapping(t *testing.T) {
	var evs []Event
	for i := range 4 {
		k := "absent"
		if i%2 == 1 {
			k = "returned"
		}
		evs = append(evs, Event{At: at(i * 10), Kind: k})
	}
	l := Build(evs)
	eq(t, l, "🟡 Saiu e voltou à rede 2 vezes")
	if l[0].Hint == "" {
		t.Fatal("sem dica")
	}
	eq(t, Build(evs[:3]), "Saiu da rede", "Voltou à rede", "Saiu da rede")
}

func TestOtherLines(t *testing.T) {
	eq(t, Build([]Event{
		{At: at(2), Kind: "mac_changed", Field: "mac", Old: "aa", New: "bb"},
		{At: at(0), Kind: "new", New: "10.0.0.5 aa"},
		{At: at(1), Kind: "changed", Field: "type", Old: "", New: "Impressora"},
	}), "Apareceu na rede pela primeira vez", "Tipo detectado mudou: (vazio) → Impressora", "MAC mudou: aa → bb")
}

// Trocas de IP na mesma varredura são vários IPs respondendo com o mesmo MAC
// (gravadas por versões antigas), não um IP que alterna.
func TestIPChangesInSameScanAreNotAlternating(t *testing.T) {
	var evs []Event
	for m := 0; m < 30; m += 10 {
		evs = append(evs,
			Event{At: at(m), Kind: "changed", Field: "ip", Old: "10.0.0.9", New: "10.0.0.5"},
			Event{At: at(m), Kind: "changed", Field: "ip", Old: "10.0.0.5", New: "10.0.0.9"})
	}
	eq(t, Build(evs))
	// Sobra só a mudança líquida da varredura.
	eq(t, Build([]Event{
		{At: at(0), Kind: "changed", Field: "ip", Old: "10.0.0.5", New: "10.0.0.6"},
		{At: at(0), Kind: "changed", Field: "ip", Old: "10.0.0.6", New: "10.0.0.7"},
	}), "IP mudou: 10.0.0.5 → 10.0.0.7")
}
