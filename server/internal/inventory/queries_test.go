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
