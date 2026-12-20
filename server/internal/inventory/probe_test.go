package inventory

import (
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) probe(tcp, udp []int, targets ...proto.ProbeTarget) {
	te.t.Helper()
	te.now = te.now.Add(time.Minute)
	te.seq++
	te.ingest(proto.KindProbe, "res_probe_"+time.Duration(te.seq).String(), te.now, proto.ProbeResult{
		ProbeID: "prb", Catalog: "v0.8.5-apendice-a.2", TCPPorts: tcp, UDPPorts: udp, Targets: targets})
}

func (te *tenv) portState(id, proto string, port int) string {
	te.t.Helper()
	var st string
	_ = te.db.QueryRowContext(ctx, `SELECT state FROM port_states WHERE device_id = ? AND proto = ? AND port = ?`, id, proto, port).Scan(&st)
	return st
}

func portEvents(h []string) []string {
	var out []string
	for _, l := range h {
		if len(l) > 5 && l[:5] == "port_" {
			out = append(out, l)
		}
	}
	return out
}

func TestProbeTCPOpenClose(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	id := te.deviceByMAC("aa:aa:aa:aa:aa:01")
	tcp := []int{22, 80, 443}

	te.probe(tcp, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{22, 80}})
	te.probe(tcp, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{22, 80}}) // sem mudança
	// Aparelho que não respondeu a nada: nada muda.
	te.probe(tcp, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: false})
	te.probe(tcp, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{22}, TCPClosed: 2})
	eq(t, portEvents(te.history(id)), []string{
		"port_opened tcp/22 →open",
		"port_opened tcp/80 →open",
		"port_closed tcp/80 open→closed",
	})
	if st := te.portState(id, "tcp", 443); st != "" {
		t.Fatalf("porta nunca aberta ganhou registro: %q", st)
	}
	if st := te.portState(id, "tcp", 80); st != PortClosed {
		t.Fatalf("tcp/80 = %q", st)
	}
	if n := te.count(`SELECT COUNT(*) FROM probe_runs`); n != 4 {
		t.Fatalf("probe_runs = %d", n)
	}
	var ip string
	_ = te.db.QueryRowContext(ctx, `SELECT ports_checked_ip FROM devices WHERE id = ?`, id).Scan(&ip)
	if ip != "192.168.0.10" {
		t.Fatalf("ports_checked_ip = %q", ip)
	}
}

// UDP: 2 falhas seguidas para fechar. O agente manda o estado; se ele não
// mandar nada de um serviço que o servidor tinha aberto, vale a regra do servidor.
func TestProbeUDPTwoMissRule(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	id := te.deviceByMAC("aa:aa:aa:aa:aa:01")
	udp := []int{53, 1900}
	tgt := func(u ...proto.ProbeUDP) proto.ProbeTarget {
		return proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, UDP: u}
	}
	te.probe(nil, udp, tgt(proto.ProbeUDP{Port: 1900, State: proto.UDPOpen}, proto.ProbeUDP{Port: 53, State: proto.UDPOpen}))
	te.probe(nil, udp, tgt(proto.ProbeUDP{Port: 1900, State: proto.UDPOpen, Misses: 1}, proto.ProbeUDP{Port: 53, State: proto.UDPOpen}))
	if st := te.portState(id, "udp", 1900); st != PortMiss1 {
		t.Fatalf("udp/1900 após 1 falha = %q", st)
	}
	te.probe(nil, udp, tgt(proto.ProbeUDP{Port: 1900, State: proto.UDPStoppedResponding, Misses: 2}, proto.ProbeUDP{Port: 53, State: proto.UDPOpen}))
	// Agente perdeu o estado de 53: servidor aplica aberta → miss1 → fechada.
	te.probe(nil, udp, tgt())
	if st := te.portState(id, "udp", 53); st != PortMiss1 {
		t.Fatalf("udp/53 = %q", st)
	}
	te.probe(nil, udp, tgt())
	eq(t, portEvents(te.history(id)), []string{
		"port_opened udp/53 →open",
		"port_opened udp/1900 →open",
		"port_closed udp/1900 miss1→closed",
		"port_closed udp/53 miss1→closed",
	})
}

// Porta que entrou agora na lista testada e aparece aberta num aparelho sem
// registro é gravada sem evento (baseline de lista nova).
func TestProbeNewListBaselineIsSilent(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	id := te.deviceByMAC("aa:aa:aa:aa:aa:01")
	te.probe([]int{80}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80}})
	te.probe([]int{80, 8080}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80, 8080}})
	if h := portEvents(te.history(id)); !slices.Equal(h, []string{"port_opened tcp/80 →open"}) {
		t.Fatalf("eventos = %q", h)
	}
	if st := te.portState(id, "tcp", 8080); st != PortOpen {
		t.Fatalf("tcp/8080 = %q", st)
	}
	if n := te.count(`SELECT silent_baseline FROM probe_runs ORDER BY id DESC LIMIT 1`); n != 1 {
		t.Fatalf("silent_baseline = %d", n)
	}
	// Depois do baseline, fechar gera evento normalmente.
	te.probe([]int{80, 8080}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80}})
	if h := portEvents(te.history(id)); !slices.Contains(h, "port_closed tcp/8080 open→closed") {
		t.Fatalf("eventos = %q", h)
	}
}

// Rápido depois de Profundo: as portas extras não são tocadas nem voltam a ser
// "novas"; a próxima Profunda avisa quando uma delas abre.
func TestProbeQuickAfterDeepKeepsExtras(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	id := te.deviceByMAC("aa:aa:aa:aa:aa:01")
	te.probe([]int{80}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80}})
	te.probe([]int{80, 502, 4370}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80, 502}})
	te.probe([]int{80}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80}})
	if st := te.portState(id, "tcp", 502); st != PortOpen {
		t.Fatalf("tcp/502 depois do Rápido = %q", st)
	}
	te.probe([]int{80, 502, 4370}, nil, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{80, 502, 4370}})
	if h := portEvents(te.history(id)); !slices.Contains(h, "port_opened tcp/4370 →open") || slices.Contains(h, "port_opened tcp/502 →open") {
		t.Fatalf("eventos = %q", h)
	}
}

func TestProbeUnknownIPIsIgnored(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	te.probe([]int{80}, nil, proto.ProbeTarget{IP: "192.168.0.99", Responsive: true, TCPOpen: []int{80}})
	if n := te.count(`SELECT COUNT(*) FROM port_states`); n != 0 {
		t.Fatalf("port_states = %d", n)
	}
}
