package inventory

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

const (
	agentID = "agt_0123456789abcdef01234567"
	gwMAC   = "00:11:22:33:44:55"
)

var ctx = context.Background()

type tenv struct {
	t   *testing.T
	e   *Engine
	db  *store.DB
	now time.Time
	seq int
}

func newTest(t *testing.T) *tenv {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	te := &tenv{t: t, db: db, now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	te.e = New(db, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return te.now }})
	if err := te.e.AgentConnected(ctx, agentID, "test", 1); err != nil {
		t.Fatal(err)
	}
	return te
}

func dev(ip, mac string) proto.ScanDevice {
	return proto.ScanDevice{IP: ip, MAC: mac, Sources: []string{proto.SourceARPSweep}}
}

// scan ingere uma rodada com varredura ativa, 10 min depois da anterior.
func (te *tenv) scan(devs ...proto.ScanDevice) string {
	te.t.Helper()
	return te.scanOpt(true, 10*time.Minute, devs...)
}

func (te *tenv) scanOpt(swept bool, advance time.Duration, devs ...proto.ScanDevice) string {
	te.t.Helper()
	te.now = te.now.Add(advance)
	te.seq++
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		CIDRs: []string{"192.168.0.0/24"},
		Scopes: []proto.ScanScope{{Interface: "eth0", Subnet: "192.168.0.0/24", AgentIP: "192.168.0.2",
			GatewayIP: "192.168.0.1", GatewayMAC: gwMAC, Swept: swept, Devices: devs}}}
	id := "res_scan_" + time.Duration(te.seq).String()
	te.ingest(proto.KindScan, id, te.now, sr)
	return id
}

func (te *tenv) ingest(kind, id string, at time.Time, data any) bool {
	te.t.Helper()
	raw, _ := json.Marshal(data)
	dup, err := te.e.Ingest(ctx, agentID, &proto.Result{ResultID: id, Kind: kind, ObservedAt: at.UnixMilli(), Data: raw})
	if err != nil {
		te.t.Fatal(err)
	}
	return dup
}

func (te *tenv) deviceByMAC(mac string) string {
	te.t.Helper()
	var id string
	if err := te.db.QueryRowContext(ctx, `SELECT device_id FROM device_macs WHERE mac = ?`, mac).Scan(&id); err != nil {
		te.t.Fatalf("MAC %s sem aparelho: %v", mac, err)
	}
	return id
}

func (te *tenv) state(id string) (string, int) {
	te.t.Helper()
	var st string
	var missed int
	if err := te.db.QueryRowContext(ctx, `SELECT presence_state, missed_scans FROM devices WHERE id = ?`, id).Scan(&st, &missed); err != nil {
		te.t.Fatal(err)
	}
	return st, missed
}

// history devolve "kind field old→new" do aparelho, em ordem.
func (te *tenv) history(id string) []string {
	te.t.Helper()
	rows, err := te.db.QueryContext(ctx, `SELECT kind, COALESCE(field,''), COALESCE(old_value,''), COALESCE(new_value,'')
		FROM device_history WHERE device_id = ? ORDER BY id`, id)
	if err != nil {
		te.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k, f, o, n string
		_ = rows.Scan(&k, &f, &o, &n)
		out = append(out, strings.Join(strings.Fields(k+" "+f), " ")+" "+o+"→"+n)
	}
	return out
}

func (te *tenv) count(q string, args ...any) int {
	te.t.Helper()
	var n int
	if err := te.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		te.t.Fatal(err)
	}
	return n
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("\n got: %q\nwant: %q", got, want)
	}
}

func TestNewDeviceAndRouterAutoCreated(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	id := te.deviceByMAC("aa:aa:aa:aa:aa:01")
	eq(t, te.history(id), []string{"new →192.168.0.10 aa:aa:aa:aa:aa:01"})
	if st, _ := te.state(id); st != StateNew {
		t.Fatalf("estado = %s", st)
	}
	if n := te.count(`SELECT COUNT(*) FROM routers WHERE gateway_mac = ? AND network_id = 'net_default'`, gwMAC); n != 1 {
		t.Fatalf("roteador não criado")
	}
	if n := te.count(`SELECT COUNT(*) FROM network_events WHERE kind = 'router_new'`); n != 1 {
		t.Fatalf("router_new = %d", n)
	}
	if n := te.count(`SELECT COUNT(*) FROM audit_log WHERE action = 'router.auto_created'`); n != 1 {
		t.Fatalf("auditoria do roteador = %d", n)
	}
	// "novo" dura até a próxima rodada em que aparece.
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	if st, _ := te.state(id); st != StateOnline {
		t.Fatalf("estado = %s", st)
	}
}

// Ausente na 2ª rodada executada seguida sem resposta; "voltou" ao responder.
func TestAbsentAfterTwoSweptScansAndReturn(t *testing.T) {
	te := newTest(t)
	a := dev("192.168.0.10", "aa:aa:aa:aa:aa:01")
	b := dev("192.168.0.11", "aa:aa:aa:aa:aa:02")
	te.scan(a, b)
	idB := te.deviceByMAC(b.MAC)

	te.scan(a)
	if st, m := te.state(idB); st != StateNew || m != 1 {
		t.Fatalf("após 1 rodada: %s/%d", st, m)
	}
	// Rodada só passiva não conta.
	te.scanOpt(false, 10*time.Minute, a)
	if _, m := te.state(idB); m != 1 {
		t.Fatalf("rodada passiva contou: %d", m)
	}
	te.scan(a)
	if st, m := te.state(idB); st != StateAbsent || m != 2 {
		t.Fatalf("após 2 rodadas: %s/%d", st, m)
	}
	te.scan(a) // 3ª: continua ausente, sem novo evento
	te.scan(a, b)
	eq(t, te.history(idB), []string{
		"new →192.168.0.11 aa:aa:aa:aa:aa:02",
		"absent state new→absent",
		"returned state absent→online",
	})
}

// Agente offline: aparelhos ficam "unknown", um único agent_offline, nenhuma
// ausência. Rodadas do buffer, quando chegam, contam normalmente.
func TestAgentOfflineMarksUnknownWithoutAbsence(t *testing.T) {
	te := newTest(t)
	a := dev("192.168.0.10", "aa:aa:aa:aa:aa:01")
	b := dev("192.168.0.11", "aa:aa:aa:aa:aa:02")
	te.scan(a, b)
	te.scan(a, b)
	idA, idB := te.deviceByMAC(a.MAC), te.deviceByMAC(b.MAC)

	te.now = te.now.Add(5 * time.Minute)
	for range 2 { // idempotente
		if err := te.e.AgentOffline(ctx, agentID, te.now.Add(-90*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{idA, idB} {
		if st, _ := te.state(id); st != StateUnknown {
			t.Fatalf("estado com agente offline = %s", st)
		}
	}
	if n := te.count(`SELECT COUNT(*) FROM network_events WHERE kind = 'agent_offline'`); n != 1 {
		t.Fatalf("agent_offline = %d", n)
	}
	if n := te.count(`SELECT COUNT(*) FROM device_history WHERE kind = 'absent'`); n != 0 {
		t.Fatalf("ausência marcada com agente offline")
	}

	// Reconecta: continua unknown até a próxima rodada; agent_online gravado.
	te.now = te.now.Add(time.Hour)
	if err := te.e.AgentConnected(ctx, agentID, "test", 1); err != nil {
		t.Fatal(err)
	}
	if st, _ := te.state(idA); st != StateUnknown {
		t.Fatalf("estado após reconectar = %s", st)
	}
	if n := te.count(`SELECT COUNT(*) FROM network_events WHERE kind = 'agent_online'`); n != 1 {
		t.Fatalf("agent_online = %d", n)
	}
	// Buffer: A respondeu nas duas rodadas, B em nenhuma.
	te.scan(a)
	if st, _ := te.state(idA); st != StateOnline {
		t.Fatalf("A = %s", st)
	}
	if st, _ := te.state(idB); st != StateUnknown {
		t.Fatalf("B após 1 rodada = %s", st)
	}
	te.scan(a)
	if st, _ := te.state(idB); st != StateAbsent {
		t.Fatalf("B após 2 rodadas = %s", st)
	}
	eq(t, te.history(idA), []string{"new →192.168.0.10 aa:aa:aa:aa:aa:01"}) // sem "voltou"
	eq(t, te.history(idB), []string{"new →192.168.0.11 aa:aa:aa:aa:aa:02", "absent state unknown→absent"})
}

func TestDedupeByResultIDIsPersisted(t *testing.T) {
	te := newTest(t)
	id := te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	sr := proto.ScanResult{Scopes: []proto.ScanScope{{Subnet: "192.168.0.0/24", GatewayMAC: gwMAC, Swept: true}}}
	if dup := te.ingest(proto.KindScan, id, te.now, sr); !dup {
		t.Fatal("reenvio não detectado como duplicado")
	}
	// O duplicado (com payload vazio) não contou rodada perdida.
	if _, m := te.state(te.deviceByMAC("aa:aa:aa:aa:aa:01")); m != 0 {
		t.Fatalf("duplicado aplicado: missed = %d", m)
	}
	// Persistido: um Engine novo sobre o mesmo banco também reconhece.
	e2 := New(te.db, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	dup, err := e2.Ingest(ctx, agentID, &proto.Result{ResultID: id, Kind: proto.KindScan, ObservedAt: te.now.UnixMilli()})
	if err != nil || !dup {
		t.Fatalf("dedupe não persistido: dup=%v err=%v", dup, err)
	}
}

// Falha no meio da rodada: nada da rodada fica gravado, nem o result_id (o
// agente reenvia e o resultado é aplicado inteiro).
func TestIngestIsAtomic(t *testing.T) {
	te := newTest(t)
	if _, err := te.db.ExecContext(ctx, `DROP TABLE scans`); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(proto.ScanResult{Scopes: []proto.ScanScope{{Subnet: "192.168.0.0/24", GatewayMAC: gwMAC, Swept: true,
		Devices: []proto.ScanDevice{dev("192.168.0.10", "aa:aa:aa:aa:aa:01")}}}})
	_, err := te.e.Ingest(ctx, agentID, &proto.Result{ResultID: "res_x", Kind: proto.KindScan, ObservedAt: te.now.UnixMilli(), Data: raw})
	if err == nil {
		t.Fatal("esperava erro")
	}
	for _, q := range []string{`SELECT COUNT(*) FROM results`, `SELECT COUNT(*) FROM devices`, `SELECT COUNT(*) FROM routers`, `SELECT COUNT(*) FROM device_history`} {
		if n := te.count(q); n != 0 {
			t.Fatalf("%s = %d após rollback", q, n)
		}
	}
}

func TestMalformedPayloadIsRecordedNotApplied(t *testing.T) {
	te := newTest(t)
	dup, err := te.e.Ingest(ctx, agentID, &proto.Result{ResultID: "res_bad", Kind: proto.KindScan, ObservedAt: te.now.UnixMilli(),
		Data: json.RawMessage(`{"scopes": "não é lista"}`)})
	if err != nil || dup {
		t.Fatalf("dup=%v err=%v", dup, err)
	}
	if n := te.count(`SELECT COUNT(*) FROM results WHERE result_id = 'res_bad'`); n != 1 {
		t.Fatal("resultado ilegível não registrado")
	}
}

// Rodada mais antiga que a última aplicada (buffer fora de ordem) fica
// registrada, mas não mexe em presença.
func TestLateScanIsNotApplied(t *testing.T) {
	te := newTest(t)
	a := dev("192.168.0.10", "aa:aa:aa:aa:aa:01")
	te.scan(a)
	te.scan(a)
	te.scanOpt(true, -30*time.Minute) // anterior às duas, sem ninguém
	te.now = te.now.Add(30 * time.Minute)
	if _, m := te.state(te.deviceByMAC(a.MAC)); m != 0 {
		t.Fatalf("rodada atrasada contou: missed = %d", m)
	}
	if n := te.count(`SELECT COUNT(*) FROM scans WHERE applied = 0`); n != 1 {
		t.Fatalf("scans não aplicados = %d", n)
	}
}

func TestIPTypeAndMACChanges(t *testing.T) {
	te := newTest(t)
	d := dev("192.168.0.10", "aa:aa:aa:aa:aa:01")
	te.scan(d)
	id := te.deviceByMAC(d.MAC)

	d.IP = "192.168.0.20"
	d.MDNS = &proto.MDNSInfo{Hostname: "iphone-ana.local"}
	te.scan(d)
	eq(t, te.history(id)[1:], []string{
		"changed type Desconhecido→Celular",
		"changed ip 192.168.0.10→192.168.0.20",
	})

	// Órfão sem MAC no mesmo IP ganha o MAC; depois troca de MAC gera mac_changed.
	orphan := proto.ScanDevice{IP: "192.168.0.30", Sources: []string{proto.SourceMDNS}}
	te.scan(d, orphan)
	var orphanID string
	if err := te.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE current_ip = '192.168.0.30'`).Scan(&orphanID); err != nil {
		t.Fatal(err)
	}
	te.scan(d, dev("192.168.0.30", "aa:aa:aa:aa:aa:30"))
	if got := te.deviceByMAC("aa:aa:aa:aa:aa:30"); got != orphanID {
		t.Fatalf("órfão não recebeu o MAC: %s ≠ %s", got, orphanID)
	}
	te.scan(d, proto.ScanDevice{IP: "192.168.0.30", MAC: "aa:aa:aa:aa:aa:30", Sources: []string{"arp_sweep"}})
	if n := te.count(`SELECT COUNT(*) FROM devices`); n != 2 {
		t.Fatalf("aparelhos = %d", n)
	}
}

// MAC privado novo com mesmo hostname de um único aparelho com MAC privado
// que não respondeu nesta rodada: mesmo aparelho, com mac_changed.
func TestPrivateMACLinkedByHostname(t *testing.T) {
	te := newTest(t)
	old := proto.ScanDevice{IP: "192.168.0.40", MAC: "0a:00:00:00:00:01", PrivateMAC: true, Sources: []string{"arp_sweep"},
		MDNS: &proto.MDNSInfo{Hostname: "pixel-joao.local"}}
	te.scan(old)
	id := te.deviceByMAC(old.MAC)

	rotated := old
	rotated.MAC = "0a:00:00:00:00:02"
	rotated.IP = "192.168.0.41"
	te.scan(rotated)
	if got := te.deviceByMAC(rotated.MAC); got != id {
		t.Fatal("MAC privado novo virou aparelho novo")
	}
	var reason string
	_ = te.db.QueryRowContext(ctx, `SELECT link_reason FROM device_macs WHERE mac = ?`, rotated.MAC).Scan(&reason)
	if reason != "hostname" {
		t.Fatalf("link_reason = %q", reason)
	}
	h := te.history(id)
	if !slices.Contains(h, "mac_changed mac 0a:00:00:00:00:01→0a:00:00:00:00:02") || !slices.Contains(h, "changed ip 192.168.0.40→192.168.0.41") {
		t.Fatalf("histórico = %q", h)
	}

	// MAC global nunca é ligado por nome: aparelho novo.
	global := old
	global.MAC = "bb:00:00:00:00:03"
	global.PrivateMAC = false
	global.IP = "192.168.0.42"
	te.scan(rotated, global)
	if te.deviceByMAC(global.MAC) == id {
		t.Fatal("MAC global ligado por hostname")
	}
}

func TestClassificationAndNameFromSignals(t *testing.T) {
	te := newTest(t)
	d := dev("192.168.0.50", "aa:aa:aa:aa:aa:50")
	d.Vendor = "Seiko Epson Corporation"
	d.MDNS = &proto.MDNSInfo{Hostname: "epson123.local", Instances: []string{"EPSON ET-2850"}, Services: []string{"_ipp._tcp", "_printer._tcp"}}
	te.scan(d)
	var name, typ, services string
	_ = te.db.QueryRowContext(ctx, `SELECT detected_name, detected_type, detected_services FROM devices`).Scan(&name, &typ, &services)
	if name != "EPSON ET-2850" || typ != "Impressora" || services != "ipp printer" {
		t.Fatalf("nome=%q tipo=%q serviços=%q", name, typ, services)
	}
	// A lista (e o Exportar CSV) recebe fontes e serviços já separados.
	list, err := te.e.Devices(ctx, DefaultNetwork)
	if err != nil || len(list) != 1 || strings.Join(list[0].Services, ",") != "ipp,printer" || len(list[0].Sources) == 0 {
		t.Fatalf("lista: %+v %v", list, err)
	}
	// Serviço que some numa rodada não muda o tipo (serviços acumulam).
	d.MDNS = nil
	te.scan(d)
	_ = te.db.QueryRowContext(ctx, `SELECT detected_name, detected_type FROM devices`).Scan(&name, &typ)
	if typ != "Impressora" || name != "EPSON ET-2850" {
		t.Fatalf("tipo oscilou: %q / %q", typ, name)
	}
}

func TestPurgeRaw(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	te.now = te.now.Add(91 * 24 * time.Hour)
	te.scan(dev("192.168.0.10", "aa:aa:aa:aa:aa:01"))
	n, err := te.e.PurgeRaw(ctx)
	if err != nil || n != 1 {
		t.Fatalf("purga: n=%d err=%v", n, err)
	}
	if c := te.count(`SELECT COUNT(*) FROM device_history`); c == 0 {
		t.Fatal("purga apagou histórico")
	}
}

func TestKnownAgentsAndEnroll(t *testing.T) {
	te := newTest(t)
	if err := te.e.AgentEnrolled(ctx, "agt_ffffffffffffffffffffffff", "pi", "1.0", "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	ks, err := te.e.KnownAgents(ctx)
	if err != nil || len(ks) != 2 {
		t.Fatalf("KnownAgents = %+v, %v", ks, err)
	}
	if n := te.count(`SELECT COUNT(*) FROM audit_log WHERE action = 'agent.enrolled' AND source_ip = '10.0.0.5'`); n != 1 {
		t.Fatal("auditoria do pareamento ausente")
	}
}

// Ponta a ponta: aparelho que sai e volta 2 vezes vira uma linha amarela.
func TestTimelineFromHistory(t *testing.T) {
	te := newTest(t)
	a := dev("192.168.0.10", "aa:aa:aa:aa:aa:01")
	b := dev("192.168.0.11", "aa:aa:aa:aa:aa:02")
	start := te.now
	te.scan(a, b)
	for range 2 {
		te.scan(a)
		te.scan(a)
		te.scan(a, b)
	}
	lines, err := te.e.Timeline(ctx, te.deviceByMAC(b.MAC), start)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0].Text != "Apareceu na rede pela primeira vez" || !lines[1].Yellow ||
		lines[1].Text != "Saiu e voltou à rede 2 vezes" {
		t.Fatalf("linhas = %+v", lines)
	}
}

// Agente antigo que manda o escopo da ponte do Docker: o servidor ignora, e o
// "Varrer agora" não pede essa sub-rede de volta.
func TestContainerBridgeScopeIsIgnored(t *testing.T) {
	te := newTest(t)
	te.now = te.now.Add(time.Minute)
	sr := proto.ScanResult{ScanID: "scn", StartedAt: te.now.UnixMilli(), FinishedAt: te.now.UnixMilli(),
		Scopes: []proto.ScanScope{
			{Interface: "eth0", Subnet: "192.168.0.0/24", AgentIP: "192.168.0.2", GatewayIP: "192.168.0.1", GatewayMAC: gwMAC,
				Swept: true, Devices: []proto.ScanDevice{dev("192.168.0.1", gwMAC)}},
			{Interface: "docker0", Subnet: "172.17.0.0/24", AgentIP: "172.17.0.1", Swept: true,
				Devices: []proto.ScanDevice{{IP: "172.17.0.1", MAC: "02:42:11:22:33:44", Sources: []string{proto.SourceSelf}}}},
			{Interface: "br-3f2a9c1d7e10", Subnet: "172.18.0.0/24", AgentIP: "172.18.0.1", Swept: true,
				Devices: []proto.ScanDevice{dev("172.18.0.2", "02:42:ac:12:00:02")}},
		}}
	te.ingest(proto.KindScan, "res_docker", te.now, sr)
	if n := te.count(`SELECT COUNT(*) FROM devices WHERE current_ip LIKE '172.%'`); n != 0 {
		t.Fatalf("aparelhos de container = %d", n)
	}
	if n := te.count(`SELECT COUNT(*) FROM routers`); n != 1 {
		t.Fatalf("roteadores = %d, quero 1", n)
	}
	cidrs, err := te.e.AgentScanCIDRs(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, cidrs, []string{"192.168.0.0/24"})
}
