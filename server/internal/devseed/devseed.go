// Package devseed grava uma rede de demonstração no banco, pelo mesmo caminho
// da ingestão real (inventory.Engine.Ingest): 3 rodadas de varredura e uma
// sondagem de portas. Serve aos testes da API e ao teste E2E (Playwright), e
// para ver a interface sem uma LAN de verdade. Não entra na imagem Docker.
package devseed

import (
	"context"
	"encoding/json"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// AgentID é o agente de demonstração.
const AgentID = "agt_000000000000000000000de0"

// Aparelhos da rede de demonstração (192.168.50.0/24).
const (
	GatewayIP = "192.168.50.1"
	AgentIP   = "192.168.50.2"
	AbsentIP  = "192.168.50.40" // some nas 2 últimas rodadas: fica ausente
)

func devices(withAbsent bool) []proto.ScanDevice {
	src := []string{proto.SourceARPSweep}
	out := []proto.ScanDevice{
		{IP: GatewayIP, MAC: "f0:9f:c2:11:22:33", Vendor: "Ubiquiti Inc", IsGateway: true, Sources: append(src, proto.SourceSSDP), RTTMs: 0.8,
			SSDP: &proto.SSDPInfo{UUID: "3c7e2f10-1dd2-11b2-a5c4-f09fc2112233", FriendlyName: "Roteador Sala",
				Types: []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1"}, DeviceType: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}},
		{IP: AgentIP, MAC: "dc:a6:32:01:02:03", Vendor: "Raspberry Pi Trading Ltd", Sources: []string{proto.SourceSelf}},
		{IP: "192.168.50.10", MAC: "3a:1f:9e:44:55:66", PrivateMAC: true, Sources: append(src, proto.SourceMDNS), RTTMs: 12.4,
			MDNS: &proto.MDNSInfo{Hostname: "iPhone-de-Ana.local", Services: []string{"_companion-link._tcp"}}},
		{IP: "192.168.50.12", MAC: "a4:83:e7:10:20:30", Vendor: "Apple, Inc.", Sources: append(src, proto.SourceMDNS), RTTMs: 3.1,
			MDNS: &proto.MDNSInfo{Hostname: "MacBook-Pro.local", Services: []string{"_smb._tcp", "_ssh._tcp"}, TXT: map[string]string{"model": "MacBookPro18,1"}}},
		{IP: "192.168.50.20", MAC: "54:60:09:aa:bb:cc", Vendor: "Google, Inc.", Sources: append(src, proto.SourceMDNS), RTTMs: 45.0,
			MDNS: &proto.MDNSInfo{Hostname: "Chromecast-Sala.local", Instances: []string{"TV da Sala"}, Services: []string{"_googlecast._tcp"}}},
		{IP: "192.168.50.30", MAC: "00:1b:a9:de:ad:01", Vendor: "Brother Industries, Ltd.", Sources: append(src, proto.SourceMDNS), RTTMs: 95.0,
			MDNS: &proto.MDNSInfo{Hostname: "BRW001BA9DEAD01.local", Services: []string{"_ipp._tcp", "_printer._tcp"}}},
		{IP: "192.168.50.77", MAC: "b8:27:eb:00:00:77", Sources: src},
	}
	if withAbsent {
		out = append(out, proto.ScanDevice{IP: AbsentIP, MAC: "6c:56:97:40:40:40", Vendor: "Amazon Technologies Inc.", Sources: src})
	}
	return out
}

func scope(withAbsent bool) proto.ScanScope {
	return proto.ScanScope{Interface: "eth0", Subnet: "192.168.50.0/24", AgentIP: AgentIP, AgentMAC: "dc:a6:32:01:02:03",
		GatewayIP: GatewayIP, GatewayMAC: "f0:9f:c2:11:22:33", Swept: true, Devices: devices(withAbsent)}
}

// Seed registra o agente de demonstração e ingere as rodadas, terminando em
// end. Idempotente: os result_id são fixos.
func Seed(ctx context.Context, e *inventory.Engine, end time.Time) error {
	if err := e.AgentEnrolled(ctx, AgentID, "demo-pi", "demo", "127.0.0.1"); err != nil {
		return err
	}
	if err := e.AgentConnected(ctx, AgentID, "demo", proto.VersionMax); err != nil {
		return err
	}
	// Indicadores: três visitas anteriores (uma semana entre elas), com os
	// pontos caindo; a de 14 dias atrás foi a primeira com a versão atual.
	// Antes das rodadas, para a foto de hoje já comparar com a de 7 dias atrás.
	for _, v := range []inventory.KPIVisit{
		{At: store.FormatTime(end.AddDate(0, 0, -21)), Version: "0.0.9", Points: 15, High: 3, Services: 4, Resolved: -1, New: -1, CovNum: 5, CovDen: 7},
		{At: store.FormatTime(end.AddDate(0, 0, -14)), Points: 13, High: 2, Services: 4, Resolved: 3, New: 2, NewCheck: 1, CovNum: 6, CovDen: 7},
		{At: store.FormatTime(end.AddDate(0, 0, -7)), Points: 11, High: 2, Services: 3, Resolved: 2, New: 1, CovNum: 6, CovDen: 6},
	} {
		at, _ := store.ParseTime(v.At)
		v.Day = e.KPIDay(at)
		if err := e.PutKPISnapshot(ctx, inventory.DefaultNetwork, v); err != nil {
			return err
		}
	}
	rounds := []struct {
		id         string
		at         time.Time
		withAbsent bool
	}{
		{"res_demo_scan_1", end.Add(-30 * time.Minute), true},
		{"res_demo_scan_2", end.Add(-20 * time.Minute), false},
		{"res_demo_scan_3", end.Add(-10 * time.Minute), false},
	}
	for _, r := range rounds {
		sr := proto.ScanResult{ScanID: r.id, StartedAt: r.at.UnixMilli(), FinishedAt: r.at.Add(8 * time.Second).UnixMilli(),
			CIDRs: []string{"192.168.50.0/24"}, Scopes: []proto.ScanScope{scope(r.withAbsent)}}
		if err := ingest(ctx, e, r.id, proto.KindScan, r.at, sr); err != nil {
			return err
		}
	}
	pr := proto.ProbeResult{ProbeID: "probe_demo", StartedAt: end.Add(-9 * time.Minute).UnixMilli(), FinishedAt: end.Add(-8 * time.Minute).UnixMilli(),
		Catalog: "v0.8.5-apendice-a.2", TCPPorts: []int{22, 23, 53, 80, 443, 445, 631, 8008, 8009, 9100}, UDPPorts: []int{53, 161, 1900, 5353},
		Targets: []proto.ProbeTarget{
			{IP: GatewayIP, Responsive: true, TCPOpen: []int{53, 80, 443}, UDP: []proto.ProbeUDP{
				{Port: 53, Service: "dns", State: proto.UDPOpen}, {Port: 1900, Service: "ssdp", State: proto.UDPOpen}}},
			{IP: "192.168.50.12", Responsive: true, TCPOpen: []int{22, 445}, UDP: []proto.ProbeUDP{{Port: 5353, Service: "mdns", State: proto.UDPOpen}}},
			{IP: "192.168.50.20", Responsive: true, TCPOpen: []int{8008, 8009}},
			{IP: "192.168.50.30", Responsive: true, TCPOpen: []int{80, 631, 9100}, UDP: []proto.ProbeUDP{{Port: 161, Service: "snmp", State: proto.UDPOpen}}},
			{IP: "192.168.50.10", Responsive: false},
		}}
	if err := ingest(ctx, e, "res_demo_probe_1", proto.KindProbe, end.Add(-8*time.Minute), pr); err != nil {
		return err
	}
	// Centro de Riscos: impressora com SNMP "public" e painel em HTTP, UPnP IGD no roteador.
	rr := proto.RiskResult{CheckID: "risk_demo", StartedAt: end.Add(-7 * time.Minute).UnixMilli(), FinishedAt: end.Add(-7 * time.Minute).UnixMilli(),
		Tasks: []proto.RiskTaskResult{
			{IP: "192.168.50.30", Check: proto.RiskCheckSNMPPublic, Port: 161, Reached: true, SNMPReply: true, SNMPDescr: "Brother NC-8300w"},
			{IP: "192.168.50.30", Check: proto.RiskCheckHTTPAdmin, Port: 80, Reached: true, Connected: true,
				HTTP: &proto.RiskHTTP{StatusLine: "HTTP/1.1 200 OK", Status: 200, Title: "Brother Login", PasswordField: true}},
			{IP: GatewayIP, Check: proto.RiskCheckUPnPIGD, Port: 1900, Reached: true,
				UPnP: &proto.RiskUPnP{Reply: true, IGD: true, Server: "Linux UPnP/1.0 MiniUPnPd/2.1"}},
		}}
	if err := ingest(ctx, e, "res_demo_risk_1", proto.KindRisk, end.Add(-7*time.Minute), rr); err != nil {
		return err
	}
	// Roteador: UPnP ligado com uma regra para o DVR, DNS do próprio roteador e do Google.
	rt := proto.RouterResult{CheckID: "router_demo", StartedAt: end.Add(-6 * time.Minute).UnixMilli(), FinishedAt: end.Add(-6 * time.Minute).UnixMilli(),
		GatewayIP: GatewayIP, GatewayIsDefault: true, UPnP: proto.UPnPYes, Server: "Linux UPnP/1.0 MiniUPnPd/2.1",
		Manufacturer: "Ubiquiti", ModelName: "UniFi Dream Router", ModelNumber: "UDR", WANIP: "100.72.10.5", MapsDone: true,
		Maps: []proto.UPnPMapping{{ExternalPort: 37777, Protocol: "TCP", InternalPort: 37777, InternalClient: "192.168.50.77",
			Enabled: true, Description: "DVR"}},
		DNS: &proto.RouterDNS{Source: proto.DNSSourceResolvConf, File: "/etc/resolv.conf",
			Servers: []proto.DNSServer{{IP: GatewayIP}, {IP: "8.8.8.8", PTR: "dns.google"}}}}
	if err := ingest(ctx, e, "res_demo_router_1", proto.KindRouter, end.Add(-6*time.Minute), rt); err != nil {
		return err
	}
	// Rede de visitantes: a 2ª interface do agente (wlan1) no Wi-Fi de
	// visitantes, e um teste que não alcançou nada (isolada).
	targets, err := e.PrepareIsolation(ctx, inventory.DefaultNetwork, AgentID, "iso_demo", "Casa_Visitas")
	if err != nil {
		return err
	}
	iso := proto.IsolationResult{TestID: "iso_demo", StartedAt: end.Add(-5 * time.Minute).UnixMilli(), FinishedAt: end.Add(-5 * time.Minute).UnixMilli(),
		Interface: "wlan1", GuestIP: "192.168.60.23", GuestSubnet: "192.168.60.0/24", GuestGatewayIP: "192.168.60.1",
		GuestGatewayMAC: "7a:83:c2:10:0e:01"}
	for _, t := range targets {
		iso.Targets = append(iso.Targets, proto.IsolationTargetResult{IP: t.IP})
	}
	return ingest(ctx, e, "res_demo_isolation_1", proto.KindIsolation, end.Add(-5*time.Minute), iso)
}

func ingest(ctx context.Context, e *inventory.Engine, id, kind string, at time.Time, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = e.Ingest(ctx, AgentID, &proto.Result{ResultID: id, Kind: kind, ObservedAt: at.UnixMilli(), Data: data})
	return err
}
