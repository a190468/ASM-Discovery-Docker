package inventory

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func homeNet() proto.LocalNetwork {
	return proto.LocalNetwork{Key: gwMAC, Interface: "eth0", Subnet: "192.168.0.0/24", GatewayIP: "192.168.0.1", GatewayMAC: gwMAC}
}

func (te *tenv) auth(key string) ScanAuthorization {
	te.t.Helper()
	list, err := te.e.ScanAuthorizations(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(s ScanAuthorization) bool { return s.Key == key })
	if i < 0 {
		te.t.Fatalf("%s não está em %+v", key, list)
	}
	return list[i]
}

func (te *tenv) allowed() []string {
	te.t.Helper()
	keys, err := te.e.AllowedScanKeys(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	return keys
}

// A rede nova fica pendente; a resposta vira a autorização e uma linha na
// auditoria; retirar fecha de novo e mantém o registro anterior.
func TestScanAuthDecision(t *testing.T) {
	te := newTest(t)
	te.e.requireScanAuth = true
	for i, want := range []bool{true, false} {
		created, err := te.e.NetworksSeen(ctx, agentID, []proto.LocalNetwork{homeNet(), {Key: "x", Interface: "docker0"}})
		if err != nil || created != want {
			t.Fatalf("vez %d: criada = %v (%v)", i+1, created, err)
		}
	}
	if s := te.auth(gwMAC); s.Status != AuthPending || s.Subnet != "192.168.0.0/24" || s.GatewayIP != "192.168.0.1" || s.AgentID != agentID || s.AIAllowed != nil {
		t.Fatalf("pendente = %+v", s)
	}
	eq(t, te.allowed(), []string{})

	d := ScanDecision{Keys: []string{gwMAC}, Allow: true, Basis: BasisWritten, AuthorizedBy: "Maria, diretora", Reference: "contrato 12", Username: "andre"}
	bad := d
	bad.Keys = []string{gwMAC, "nao-existe"}
	if _, err := te.e.DecideScan(ctx, DefaultNetwork, bad); !errors.Is(err, ErrNotFound) {
		t.Fatalf("chave desconhecida: %v", err)
	}
	eq(t, te.allowed(), []string{}) // nada pela metade
	if _, err := te.e.DecideScan(ctx, DefaultNetwork, d); err != nil {
		t.Fatal(err)
	}
	eq(t, te.allowed(), []string{gwMAC})
	if s := te.auth(gwMAC); s.AuthorizedBy != "Maria, diretora" || s.Reference != "contrato 12" || s.DecidedBy != "andre" || s.AIAllowed == nil || *s.AIAllowed {
		t.Fatalf("autorizada = %+v", s)
	}
	if _, err := te.e.DecideScan(ctx, DefaultNetwork, ScanDecision{Keys: []string{gwMAC}, Username: "andre"}); err != nil {
		t.Fatal(err)
	}
	eq(t, te.allowed(), []string{})
	if s := te.auth(gwMAC); s.Status != AuthDenied || s.AuthorizedBy != "" {
		t.Fatalf("retirada = %+v", s)
	}
	if n := te.count(`SELECT COUNT(*) FROM audit_log WHERE network_id = ? AND (action = 'scan.authorized' AND detail_json LIKE '%Maria%contrato 12%' OR action = 'scan.denied')`, DefaultNetwork); n != 2 {
		t.Fatalf("auditoria = %d linhas", n)
	}
}

// Agente antigo varre sem perguntar: o servidor não guarda nada da rede sem
// autorização, nem a evidência bruta.
func TestOldAgentScanWithoutAuthIsDropped(t *testing.T) {
	te := newTest(t)
	te.e.requireScanAuth = true
	id := te.scan(dev("192.168.0.10", "aa:00:00:00:00:01"))
	if n := te.count(`SELECT COUNT(*) FROM devices`) + te.count(`SELECT COUNT(*) FROM routers`); n != 0 {
		t.Fatalf("gravou %d registros de rede sem autorização", n)
	}
	var raw string
	if err := te.db.QueryRowContext(ctx, `SELECT data FROM results WHERE result_id = ?`, id).Scan(&raw); err != nil || strings.Contains(raw, "aa:00:00:00:00:01") {
		t.Fatalf("evidência bruta = %s (%v)", raw, err)
	}
	if te.auth(gwMAC).Status != AuthPending {
		t.Fatal("deveria ficar pendente")
	}
	if _, err := te.e.DecideScan(ctx, DefaultNetwork, ScanDecision{Keys: []string{gwMAC}, Allow: true, Basis: BasisOwn, AuthorizedBy: "André", AIAllowed: true}); err != nil {
		t.Fatal(err)
	}
	te.scan(dev("192.168.0.10", "aa:00:00:00:00:01"))
	te.deviceByMAC("aa:00:00:00:00:01")

	// Retirada: o que foi visto antes ainda chega do buffer; o de depois, não.
	te.now = te.now.Add(time.Hour)
	if _, err := te.e.DecideScan(ctx, DefaultNetwork, ScanDecision{Keys: []string{gwMAC}}); err != nil {
		t.Fatal(err)
	}
	te.scanOpt(true, -time.Minute, dev("192.168.0.11", "aa:00:00:00:00:02"))
	te.deviceByMAC("aa:00:00:00:00:02")
	te.scanOpt(true, 10*time.Minute, dev("192.168.0.12", "aa:00:00:00:00:03"))
	if te.count(`SELECT COUNT(*) FROM device_macs WHERE mac = 'aa:00:00:00:00:03'`) != 0 {
		t.Fatal("gravou varredura feita depois de retirar a autorização")
	}
}

func TestAIAllowedFollowsAuthorization(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "aa:00:00:00:00:01"))
	id := te.deviceByMAC("aa:00:00:00:00:01")
	check := func(when string, want bool) {
		t.Helper()
		if ok, err := te.e.AIAllowed(ctx, id); err != nil || ok != want {
			t.Fatalf("%s: %v (%v)", when, ok, err)
		}
	}
	decide := func(allow, ai bool) {
		t.Helper()
		if _, err := te.e.DecideScan(ctx, DefaultNetwork, ScanDecision{Keys: []string{gwMAC}, Allow: allow, Basis: BasisOwn, AuthorizedBy: "x", AIAllowed: ai}); err != nil {
			t.Fatal(err)
		}
	}
	check("sem registro", true)
	if _, err := te.e.NetworksSeen(ctx, agentID, []proto.LocalNetwork{homeNet()}); err != nil {
		t.Fatal(err)
	}
	decide(true, false)
	check("sem envio à IA", false)
	decide(true, true)
	check("com envio à IA", true)
	// O roteador movido para outro local leva a restrição do local do agente.
	decide(true, false)
	other, err := te.e.CreateSite(ctx, "Filial")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.MoveRouter(ctx, DefaultNetwork, te.routers(DefaultNetwork)[0].ID, other); err != nil {
		t.Fatal(err)
	}
	check("roteador movido", false)
	decide(false, false)
	check("varredura negada", false)
}
