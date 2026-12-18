package inventory

import (
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Uma rodada que cobre dois roteadores vira um ponto só nos cartões, com os
// contadores somados e o RTT médio ponderado.
func TestSummaryAggregatesScopesOfOneRound(t *testing.T) {
	te := newTest(t)
	te.now = te.now.Add(time.Minute)
	a := dev("192.168.0.10", "aa:00:00:00:00:01")
	a.RTTMs = 10
	b := dev("10.0.0.10", "aa:00:00:00:00:02")
	b.RTTMs = 40
	c := dev("10.0.0.11", "aa:00:00:00:00:03")
	c.RTTMs = 40
	sr := proto.ScanResult{ScanID: "s", Scopes: []proto.ScanScope{
		{Interface: "eth0", Subnet: "192.168.0.0/24", GatewayMAC: gwMAC, Swept: true, Devices: []proto.ScanDevice{a}},
		{Interface: "eth1", Subnet: "10.0.0.0/24", GatewayMAC: "00:11:22:33:44:99", Swept: true, Devices: []proto.ScanDevice{b, c}},
	}}
	te.ingest(proto.KindScan, "res_multi", te.now, sr)

	sum, err := te.e.Summary(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Scans) != 1 {
		t.Fatalf("pontos = %d, quer 1 (uma rodada)", len(sum.Scans))
	}
	p := sum.Scans[0]
	if p.Online != 3 || p.Total != 3 || p.RTTCount != 3 || p.AvgRTTms == nil || *p.AvgRTTms != 30 {
		t.Fatalf("ponto = %+v (rtt %v)", p, p.AvgRTTms)
	}
	devs, err := te.e.Devices(ctx, DefaultNetwork)
	if err != nil || len(devs) != 3 || devs[0].IP != "10.0.0.10" {
		t.Fatalf("aparelhos = %+v, %v (ordem por IP numérico)", devs, err)
	}
}

// Log da sessão: números da última rodada (fontes, banco, pacotes) e da
// sondagem que veio depois dela.
func TestSessionLog(t *testing.T) {
	te := newTest(t)
	empty, err := te.e.SessionLog(ctx, DefaultNetwork)
	if err != nil || empty.Scan != nil || empty.Probe != nil {
		t.Fatalf("sem rodada: %+v, %v", empty, err)
	}
	gw := dev("192.168.0.1", gwMAC)
	a := dev("192.168.0.10", "aa:00:00:00:00:01")
	b := dev("192.168.0.11", "aa:00:00:00:00:02")
	te.scan(gw, a, b)
	te.scan(gw, a)
	// 3ª rodada: b fica ausente (2ª falta), c é novo com MAC privado e mDNS.
	te.now = te.now.Add(10 * time.Minute)
	c := proto.ScanDevice{IP: "192.168.0.20", MAC: "da:00:00:00:00:03", PrivateMAC: true,
		Sources: []string{proto.SourceARPSweep, proto.SourceMDNS}, MDNS: &proto.MDNSInfo{Hostname: "iphone.local"}}
	sr := proto.ScanResult{ScanID: "s3", SessionSeq: 3, StartedAt: te.now.UnixMilli() - 14500, FinishedAt: te.now.UnixMilli(),
		Warnings: []string{"eth0: SSDP: timeout"},
		Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.0.0/24", AgentIP: "192.168.0.2",
			GatewayIP: "192.168.0.1", GatewayMAC: gwMAC, Swept: true, Devices: []proto.ScanDevice{gw, a, c},
			Stats: &proto.ScanStats{PacketsMDNS: 38, PacketsSSDP: 94, PacketsNetBIOS: 8, SocketErrors: 2,
				LastSocketError: "no route to host", ARPTable: 5, ARPSweep: 3}}}}
	te.ingest(proto.KindScan, "res_s3", te.now, sr)

	l, err := te.e.SessionLog(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	s := l.Scan
	if s == nil || s.SessionSeq != 3 || s.DurationMS != 14500 || s.Responded != 3 || s.Total != 4 {
		t.Fatalf("rodada: %+v", s)
	}
	if s.SourceARP != 3 || s.SourceMDNS != 1 || s.Named != 1 || s.PrivateMAC != 1 || s.WithVendor != 0 {
		t.Fatalf("fontes/sinais: %+v", s.ScanLog)
	}
	if s.New != 1 || s.Absent != 1 || s.Returned != 0 {
		t.Fatalf("banco: %+v", s.ScanLog)
	}
	if s.Stats == nil || s.Stats.PacketsSSDP != 94 || s.Stats.SocketErrors != 2 || len(s.Warnings) != 1 {
		t.Fatalf("stats: %+v %v", s.Stats, s.Warnings)
	}
	if l.Probe != nil {
		t.Fatal("sondagem sem ter havido")
	}

	// b volta: "voltaram 1".
	te.scan(gw, a, b, c)
	l, _ = te.e.SessionLog(ctx, DefaultNetwork)
	if l.Scan.Returned != 1 || l.Scan.Stats != nil {
		t.Fatalf("voltou: %+v", l.Scan.ScanLog)
	}

	te.probe([]int{22, 80}, []int{53}, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{22},
		UDP: []proto.ProbeUDP{{Port: 53, Service: "dns", State: proto.UDPOpen}}},
		proto.ProbeTarget{IP: "192.168.0.11", Responsive: false})
	l, _ = te.e.SessionLog(ctx, DefaultNetwork)
	p := l.Probe
	if p == nil || p.Kind != "new" || p.Checked != 2 || p.Open != 2 || p.UDPOpen != 1 || p.Opened != 2 || p.Skipped != 1 {
		t.Fatalf("sondagem: %+v", p)
	}
	te.probe([]int{22, 80}, []int{53}, proto.ProbeTarget{IP: "192.168.0.10", Responsive: true},
		proto.ProbeTarget{IP: "192.168.0.11", Responsive: true}, proto.ProbeTarget{IP: "192.168.0.1", Responsive: true},
		proto.ProbeTarget{IP: "192.168.0.20", Responsive: true})
	l, _ = te.e.SessionLog(ctx, DefaultNetwork)
	if p := l.Probe; p.Kind != "daily" || p.Closed != 1 || p.Open != 0 {
		t.Fatalf("diária: %+v", p)
	}
	// Rodada nova esconde a sondagem anterior.
	te.scan(gw, a, b, c)
	l, _ = te.e.SessionLog(ctx, DefaultNetwork)
	if l.Probe != nil {
		t.Fatalf("sondagem de antes da rodada: %+v", l.Probe)
	}
}
