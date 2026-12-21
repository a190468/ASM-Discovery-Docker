package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Testes de contrato do protocolo v1 (Definition of Done, item "protocolo WSS").
// Eles fixam o formato do fio: se algum falhar, o PR mudou o contrato e precisa
// de nova versão do protocolo ou de revisão explícita.

var update = flag.Bool("update", false, "regrava os arquivos golden em testdata/")

// Chave determinística, só para os vetores de teste.
var testSeed = bytes.Repeat([]byte{0x42}, ed25519.SeedSize)

func testKey() (ed25519.PrivateKey, map[string]ed25519.PublicKey) {
	priv := ed25519.NewKeyFromSeed(testSeed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, map[string]ed25519.PublicKey{KeyID(pub): pub}
}

func vectorCommand() *Envelope {
	return &Envelope{
		Type:    TypeRunScan,
		Proto:   1,
		ID:      "cmd_000000000000000000000001",
		TS:      1797508800000, // 2026-12-17T12:00:00Z
		Exp:     1797508860000,
		Nonce:   "n_000000000000000000000001",
		To:      "agt_0123456789abcdef",
		Payload: json.RawMessage(`{"scan_id":"scan_1","cidrs":["192.168.0.0/24"]}`),
	}
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, e *Envelope) {
	t.Helper()
	if err := Sign(priv, e); err != nil {
		t.Fatal(err)
	}
}

// Payload montado à mão (com espaços e "<") sobrevive à ida pelo fio.
func TestContractSignNormalizesPayload(t *testing.T) {
	priv, trusted := testKey()
	e := vectorCommand()
	e.Payload = json.RawMessage("{ \"scan_id\" : \"<x>\",\n \"cidrs\": [] }")
	mustSign(t, priv, e)
	wire, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back Envelope
	if err := json.Unmarshal(wire, &back); err != nil {
		t.Fatal(err)
	}
	if err := Verify(trusted, &back); err != nil {
		t.Fatalf("assinatura não sobreviveu à serialização: %v", err)
	}
	if err := Sign(priv, &Envelope{Payload: json.RawMessage("{quebrado")}); err == nil {
		t.Fatal("payload inválido deveria falhar")
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "v1", name)
	if *update {
		if err := os.WriteFile(path, append(bytes.TrimSpace(got), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // caminho fixo do teste
	if err != nil {
		t.Fatalf("golden %s ausente (rode go test -run %s -update): %v", path, t.Name(), err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		t.Errorf("%s mudou.\n got: %s\nwant: %s", name, got, want)
	}
}

// O vetor fixa SigningInput + Ed25519: servidor e agente de versões diferentes
// precisam produzir e aceitar exatamente a mesma assinatura.
func TestContractSignatureVector(t *testing.T) {
	priv, trusted := testKey()
	e := vectorCommand()
	mustSign(t, priv, e)

	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "signed_run_scan.json", out)

	// O envelope gravado continua válido depois de ir e voltar pelo JSON.
	var back Envelope
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if err := Verify(trusted, &back); err != nil {
		t.Fatalf("vetor gravado não verifica: %v", err)
	}
}

func TestContractVerifyRejects(t *testing.T) {
	priv, trusted := testKey()
	otherPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x07}, ed25519.SeedSize))

	signed := func(mut func(*Envelope)) *Envelope {
		e := vectorCommand()
		mustSign(t, priv, e)
		mut(e)
		return e
	}

	tests := []struct {
		name string
		env  *Envelope
		want error
	}{
		{"sem assinatura", func() *Envelope { e := vectorCommand(); return e }(), ErrUnsigned},
		{"assinatura removida", signed(func(e *Envelope) { e.Sig = "" }), ErrUnsigned},
		{"chave desconhecida", func() *Envelope { e := vectorCommand(); mustSign(t, otherPriv, e); return e }(), ErrUnknownKey},
		{"kid trocado para a chave confiável", func() *Envelope {
			e := vectorCommand()
			mustSign(t, otherPriv, e)
			e.KID = KeyID(priv.Public().(ed25519.PublicKey))
			return e
		}(), ErrBadSignature},
		{"assinatura não-base64", signed(func(e *Envelope) { e.Sig = "%%%" }), ErrBadSignature},
		{"assinatura truncada", signed(func(e *Envelope) { e.Sig = e.Sig[:20] }), ErrBadSignature},
		{"tipo alterado", signed(func(e *Envelope) { e.Type = TypeExecActiveCheck }), ErrBadSignature},
		{"proto alterado", signed(func(e *Envelope) { e.Proto = 2 }), ErrBadSignature},
		{"id alterado", signed(func(e *Envelope) { e.ID = "cmd_x" }), ErrBadSignature},
		{"ts alterado", signed(func(e *Envelope) { e.TS++ }), ErrBadSignature},
		{"exp estendido", signed(func(e *Envelope) { e.Exp += 3600_000 }), ErrBadSignature},
		{"nonce trocado", signed(func(e *Envelope) { e.Nonce = "n_outro" }), ErrBadSignature},
		{"destinatário trocado", signed(func(e *Envelope) { e.To = "agt_outro" }), ErrBadSignature},
		{"payload alterado", signed(func(e *Envelope) {
			e.Payload = json.RawMessage(`{"scan_id":"scan_1","cidrs":["0.0.0.0/0"]}`)
		}), ErrBadSignature},
		{"payload reformatado", signed(func(e *Envelope) {
			e.Payload = json.RawMessage(`{"cidrs":["192.168.0.0/24"],"scan_id":"scan_1"}`)
		}), ErrBadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := Verify(trusted, tc.env); !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, quer %v", err, tc.want)
			}
		})
	}
}

// Campos de tamanho variável são prefixados: mover bytes de um campo para o
// vizinho não pode gerar a mesma entrada assinada.
func TestContractSigningInputUnambiguous(t *testing.T) {
	a := vectorCommand()
	b := vectorCommand()
	a.Nonce, a.To = "ab", "c"
	b.Nonce, b.To = "a", "bc"
	if bytes.Equal(SigningInput(a), SigningInput(b)) {
		t.Fatal("SigningInput ambíguo entre campos vizinhos")
	}
}

// Exemplos de cada mensagem do v1. Servem de documentação e travam os nomes dos
// campos JSON.
func TestContractMessageExamples(t *testing.T) {
	now := time.UnixMilli(1797508800000)
	examples := map[string]any{
		TypeHello:           Hello{AgentVersion: "0.1.0", ProtoMin: 1, ProtoMax: 1, ActiveScanEnabled: false, Buffered: 3},
		TypeHelloAck:        HelloAck{Proto: 1, AgentID: "agt_0123456789abcdef", HeartbeatSeconds: 30},
		TypeUpgradeRequired: UpgradeRequired{ServerProtoMin: 2, ServerProtoMax: 3},
		TypeHeartbeat:       Heartbeat{UptimeSeconds: 3600, Buffered: 0, Dropped: 0},
		TypeResult: Result{ResultID: "res_1", CmdID: "cmd_1", Kind: KindScan, ObservedAt: now.UnixMilli(),
			Data: json.RawMessage(`{"stub":true,"devices":[]}`)},
		TypeAck:    Ack{ResultIDs: []string{"res_1", "res_2"}},
		TypeCmdAck: CmdAck{CmdID: "cmd_1", Status: CmdRejected, Code: RejectUnsigned, Reason: "comando sem assinatura"},
		TypePolicy: Policy{ScanIntervalSeconds: 600, AllowedCIDRs: []string{"192.168.0.0/24"}, MaxTargetsPerCmd: 256,
			MaxConcurrentConns: 6, AllowedPorts: []int{22, 80, 443}, ActiveScanEnabled: false},
		TypePing:            Ping{},
		TypeRunScan:         RunScan{ScanID: "scan_1", CIDRs: []string{"192.168.0.0/24"}},
		TypeExecActiveCheck: ActiveCheck{Check: CheckBannerGrab, Target: "192.168.0.10", Port: 22, TimeoutMS: 3000},
		TypeProbePorts:      ProbePorts{ProbeID: "probe_1", Targets: []string{"192.168.0.10", "192.168.0.20"}, TCPPorts: []int{22, 23}, UDPPorts: []int{161}},
		TypeProbeProgress:   ProbeProgress{ProbeID: "probe_1", CmdID: "cmd_1", Done: 120, Total: 208, Open: 3},
		TypeRouterCheck:     RouterCheck{CheckID: "rtr_1", GatewayIP: "192.168.1.1", PublicIP: true},
		TypeRiskCheck: RiskCheck{CheckID: "risk_1", PublicIP: true, Tasks: []RiskTask{
			{IP: "192.168.1.30", Check: RiskCheckTelnet, Port: 23}, {IP: "192.168.1.1", Check: RiskCheckUPnPIGD, Port: 1900}}},
		TypeIsolationTest: IsolationTest{TestID: "iso_1", Targets: []IsolationTarget{
			{IP: "192.168.1.1", Ports: []int{80, 443}}, {IP: "192.168.1.30", Ports: []int{9100}}}},
	}
	var buf bytes.Buffer
	for _, typ := range []string{TypeHello, TypeHelloAck, TypeUpgradeRequired, TypeHeartbeat, TypeResult, TypeAck,
		TypeCmdAck, TypePolicy, TypePing, TypeRunScan, TypeExecActiveCheck, TypeProbePorts, TypeProbeProgress, TypeRouterCheck, TypeRiskCheck, TypeIsolationTest} {
		raw, err := json.Marshal(examples[typ])
		if err != nil {
			t.Fatal(err)
		}
		e := Envelope{Type: typ, Proto: 1, ID: "msg_1", TS: now.UnixMilli(), Payload: raw}
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	golden(t, "messages.jsonl", buf.Bytes())
}

// Receptores ignoram campos desconhecidos (campos novos são opcionais, §6.5).
func TestContractForwardCompatibleFields(t *testing.T) {
	raw := []byte(`{"type":"HELLO","proto":1,"id":"msg_1","ts":1,"campo_futuro":{"x":1},
		"payload":{"agent_version":"9.9.9","proto_min":1,"proto_max":3,"active_scan_enabled":true,"buffered":0,"extra":true}}`)
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("envelope com campo novo rejeitado: %v", err)
	}
	var h Hello
	if err := e.DecodePayload(&h); err != nil {
		t.Fatalf("payload com campo novo rejeitado: %v", err)
	}
	if h.ProtoMax != 3 || !h.ActiveScanEnabled {
		t.Fatalf("payload mal lido: %+v", h)
	}
}

func TestContractNegotiate(t *testing.T) {
	tests := []struct {
		aMin, aMax, sMin, sMax, want int
		ok                           bool
	}{
		{1, 1, 1, 1, 1, true},
		{1, 3, 1, 2, 2, true}, // agente mais novo
		{1, 1, 1, 2, 1, true}, // servidor mais novo (N-1)
		{2, 3, 1, 1, 0, false},
		{1, 1, 2, 3, 0, false},
		{0, 0, 1, 1, 0, false},
	}
	for _, tc := range tests {
		got, ok := Negotiate(tc.aMin, tc.aMax, tc.sMin, tc.sMax)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Negotiate(%d,%d,%d,%d) = %d,%v; quer %d,%v", tc.aMin, tc.aMax, tc.sMin, tc.sMax, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNewCommand(t *testing.T) {
	now := time.Now()
	if _, err := NewCommand(TypeHello, 1, "agt_1", now, time.Minute, nil); err == nil {
		t.Error("HELLO não é comando")
	}
	if _, err := NewCommand(TypePing, 1, "", now, time.Minute, Ping{}); err == nil {
		t.Error("comando sem destinatário deveria falhar")
	}
	if _, err := NewCommand(TypePing, 1, "agt_1", now, MaxCommandTTL+time.Second, Ping{}); err == nil {
		t.Error("ttl acima do máximo deveria falhar")
	}
	e, err := NewCommand(TypePing, 1, "agt_1", now, time.Minute, Ping{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Nonce == "" || e.Exp != now.Add(time.Minute).UnixMilli() || e.To != "agt_1" {
		t.Fatalf("comando mal formado: %+v", e)
	}
}

func TestParsePublicKeysPEM(t *testing.T) {
	priv, trusted := testKey()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x07}, ed25519.SeedSize))
	p1, _ := MarshalPublicKeyPEM(priv.Public().(ed25519.PublicKey))
	p2, _ := MarshalPublicKeyPEM(other.Public().(ed25519.PublicKey))
	keys, err := ParsePublicKeysPEM(append(p1, p2...))
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys=%d err=%v", len(keys), err)
	}
	for kid := range trusted {
		if _, ok := keys[kid]; !ok {
			t.Fatal("kid da chave de teste ausente")
		}
	}
	if _, err := ParsePublicKeysPEM([]byte("lixo")); err == nil {
		t.Fatal("PEM vazio deveria falhar")
	}
}

// Exemplo de SCAN_RESULT (Result.Data de kind=scan). Trava os nomes dos campos
// que o servidor vai ingerir.
func TestContractScanResultExample(t *testing.T) {
	ex := ScanResult{
		ScanID: "scan_1", StartedAt: 1797508800000, FinishedAt: 1797508808000, CIDRs: []string{"192.168.1.0/24"},
		Scopes: []ScanScope{{
			Interface: "eth0", Subnet: "192.168.1.0/24", AgentIP: "192.168.1.10", AgentMAC: "dc:a6:32:01:02:03",
			GatewayIP: "192.168.1.1", GatewayMAC: "f0:9f:c2:11:22:33", Swept: true,
			Devices: []ScanDevice{
				{IP: "192.168.1.1", MAC: "f0:9f:c2:11:22:33", Vendor: "Ubiquiti Inc", IsGateway: true,
					Sources: []string{SourceARPSweep, SourceARPTable, SourceSSDP},
					SSDP: &SSDPInfo{UUID: "3c7e2f10-1dd2-11b2-a5c4-f09fc2112233", Server: "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1",
						Location: "http://192.168.1.1:5000/rootDesc.xml", Types: []string{"upnp:rootdevice"},
						FriendlyName: "UniFi Dream Machine", Manufacturer: "Ubiquiti Networks", ModelName: "UDM", ModelNumber: "UDM",
						DeviceType: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}, RTTMs: 0.8},
				{IP: "192.168.1.20", MAC: "3a:1f:9e:44:55:66", PrivateMAC: true, Sources: []string{SourceARPSweep, SourceMDNS},
					MDNS: &MDNSInfo{Hostname: "macbook-ana.local", Instances: []string{"MacBook da Ana"},
						Services: []string{"_companion-link._tcp"}, TXT: map[string]string{"model": "MacBookPro18,1"}}},
				{IP: "192.168.1.40", MAC: "b8:27:eb:12:34:56", Vendor: "Raspberry Pi Foundation",
					Sources: []string{SourceARPSweep, SourceNetBIOS, SourceWSD},
					NetBIOS: &NetBIOSInfo{Name: "RPI-ESCRITORIO", Workgroup: "WORKGROUP", MAC: "b8:27:eb:12:34:56"},
					WSD: &WSDInfo{UUID: "b5c6d7e8-1234-5678-9abc-b827eb123456", Types: []string{"wsdp:Device", "pub:Computer"},
						XAddrs: []string{"http://192.168.1.40:5357/b5c6d7e8"}}},
			},
		}, {
			// VLAN 802.1Q do host (Marco 2, PR 4): vlan_id é opcional e aditivo no v1.
			Interface: "eth0.20", VLANID: 20, Subnet: "192.168.20.0/24", AgentIP: "192.168.20.10", AgentMAC: "dc:a6:32:01:02:03",
			GatewayIP: "192.168.20.1", GatewayMAC: "f0:9f:c2:11:22:34", Swept: true, Devices: []ScanDevice{},
		}},
		Warnings: []string{"eth0: WS-Discovery: exemplo de aviso"},
	}
	raw, err := json.MarshalIndent(ex, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "scan_result.json", raw)
}

// Exemplo de PROBE_RESULT (Result.Data de kind=probe).
func TestContractProbeResultExample(t *testing.T) {
	ex := ProbeResult{
		ProbeID: "probe_1", StartedAt: 1797508800000, FinishedAt: 1797508842000, Catalog: "v0.8.5-apendice-a",
		TCPPorts: []int{22, 23, 80, 443}, UDPPorts: []int{161, 1900},
		Targets: []ProbeTarget{
			{IP: "192.168.1.1", Responsive: true, TCPOpen: []int{80, 443}, TCPClosed: 2, UDP: []ProbeUDP{
				{Port: 1900, Service: "ssdp", State: UDPOpen, LastResponseAt: 1797508841000},
				{Port: 161, Service: "snmp", State: UDPOpen, Misses: 1, LastResponseAt: 1797422400000},
			}},
			{IP: "192.168.1.30", Responsive: true, TCPOpen: []int{23}, TCPClosed: 3, UDP: []ProbeUDP{
				{Port: 1900, Service: "ssdp", State: UDPStoppedResponding, Misses: 2, LastResponseAt: 1797336000000},
			}},
			{IP: "192.168.1.31", TCPOpen: []int{}, TCPFiltered: 4},
		},
		Skipped: []string{"tcp/3389: fora de allowed_ports"},
	}
	raw, err := json.MarshalIndent(ex, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "probe_result.json", raw)
}

func TestProbePortsIsCommand(t *testing.T) {
	if !IsCommand(TypeProbePorts) || IsCommand(TypeProbeProgress) {
		t.Fatal("PROBE_PORTS é comando assinado; PROBE_PROGRESS não")
	}
}

// Exemplo de ROUTER_RESULT (Result.Data de kind=router).
func TestContractRouterResultExample(t *testing.T) {
	ex := RouterResult{
		CheckID: "rtr_1", StartedAt: 1797508800000, FinishedAt: 1797508806000, GatewayIP: "192.168.1.1", GatewayIsDefault: true,
		UPnP: UPnPYes, Server: "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1", Location: "http://192.168.1.1:5000/rootDesc.xml",
		FriendlyName: "Roteador Wi-Fi", Manufacturer: "TP-Link", ModelName: "Archer C6", ModelNumber: "2.0",
		ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:1", WANIP: "100.64.12.7", MapsDone: true,
		Maps: []UPnPMapping{
			{ExternalPort: 37777, Protocol: "TCP", InternalPort: 37777, InternalClient: "192.168.1.50", Enabled: true, Description: "DVR"},
			{ExternalPort: 3074, Protocol: "UDP", InternalPort: 3074, InternalClient: "192.168.1.60", Enabled: true,
				Description: "Xbox", LeaseSeconds: 3600},
		},
		DNS: &RouterDNS{Source: DNSSourceResolvConf, File: "/etc/resolv.conf", Servers: []DNSServer{
			{IP: "192.168.1.1"}, {IP: "200.204.0.10", PTR: "dns1.telesp.net.br"},
		}},
		PublicIP: &PublicIPInfo{Status: PublicIPOK, IP: "189.45.120.12"},
		Notes:    []string{"exemplo de nota"},
	}
	raw, err := json.MarshalIndent(ex, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "router_result.json", raw)
}

func TestRouterCheckIsCommand(t *testing.T) {
	if !IsCommand(TypeRouterCheck) {
		t.Fatal("ROUTER_CHECK é comando assinado")
	}
}

// Exemplo de RISK_RESULT (Result.Data de kind=risk).
func TestContractRiskResultExample(t *testing.T) {
	ex := RiskResult{
		CheckID: "risk_1", StartedAt: 1797508800000, FinishedAt: 1797508830000,
		Tasks: []RiskTaskResult{
			{IP: "192.168.1.30", Check: RiskCheckTelnet, Port: 23, Reached: true, Connected: true, Banner: "BusyBox v1.19 login:"},
			{IP: "192.168.1.40", Check: RiskCheckSMB1, Port: 445, Reached: true, Connected: true, SMB1: true},
			{IP: "192.168.1.1", Check: RiskCheckHTTPAdmin, Port: 80, Reached: true, Connected: true,
				HTTP: &RiskHTTP{StatusLine: "HTTP/1.1 200 OK", Status: 200, Title: "Router Login", PasswordField: true}},
			{IP: "192.168.1.40", Check: RiskCheckTLS, Port: 5001, Reached: true, Connected: true,
				TLS: &RiskTLS{NotAfter: 1767225600000, Issuer: "CN=Synology Inc. CA", Version: "TLS 1.2", TLS10Tested: true}},
			{IP: "192.168.1.50", Check: RiskCheckSNMPPublic, Port: 161, Reached: true, SNMPReply: true, SNMPDescr: "HP ETHERNET MULTI-ENVIRONMENT"},
			{IP: "192.168.1.1", Check: RiskCheckUPnPIGD, Port: 1900, Reached: true,
				UPnP: &RiskUPnP{Reply: true, IGD: true, OK200: true, Server: "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1"}},
			{IP: "192.168.1.31", Check: RiskCheckFTP, Port: 21},
		},
		PublicIP: &PublicIPInfo{Status: PublicIPOK, IP: "189.45.120.12"},
		Skipped:  []string{"192.168.1.60 adb/5555: fora de allowed_ports"},
	}
	raw, err := json.MarshalIndent(ex, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "risk_result.json", raw)
}

func TestRiskCheckIsCommand(t *testing.T) {
	if !IsCommand(TypeRiskCheck) {
		t.Fatal("RISK_CHECK é comando assinado")
	}
	if !IsCommand(TypeIsolationTest) {
		t.Fatal("ISOLATION_TEST é comando assinado")
	}
}
