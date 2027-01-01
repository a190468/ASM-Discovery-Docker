package inventory

import (
	"errors"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const awayMAC = "66:77:88:99:aa:bb"

func awayNet() proto.LocalNetwork {
	return proto.LocalNetwork{Key: awayMAC, Interface: "eth0", Subnet: "192.168.50.0/24", GatewayIP: "192.168.50.1", GatewayMAC: awayMAC}
}

// away aplica uma varredura feita na rede awayNet.
func (te *tenv) away(mac string) {
	te.t.Helper()
	te.now = te.now.Add(10 * time.Minute)
	te.seq++
	te.ingest(proto.KindScan, "res_away_"+time.Duration(te.seq).String(), te.now, proto.ScanResult{Scopes: []proto.ScanScope{{Interface: "eth0",
		Subnet: "192.168.50.0/24", GatewayIP: "192.168.50.1", GatewayMAC: awayMAC, Swept: true, Devices: []proto.ScanDevice{dev("192.168.50.10", mac)}}}})
}

func (te *tenv) see(n proto.LocalNetwork) {
	te.t.Helper()
	if _, err := te.e.NetworksSeen(ctx, agentID, []proto.LocalNetwork{n}); err != nil {
		te.t.Fatal(err)
	}
}

func (te *tenv) owner() {
	te.t.Helper()
	for _, q := range []string{
		`INSERT INTO users (id, username, password_hash, is_owner, created_at) VALUES ('usr_dono', 'dono', 'x', 1, '2027-01-01')`,
		`INSERT INTO role_bindings (user_id, network_id, role, granted_at) VALUES ('usr_dono', 'net_default', 'admin', '2027-01-01')`,
	} {
		if _, err := te.db.ExecContext(ctx, q); err != nil {
			te.t.Fatal(err)
		}
	}
}

func (te *tenv) decidePlace(key string, p *ScanPlace) (string, error) {
	return te.e.DecideScan(ctx, DefaultNetwork, ScanDecision{Keys: []string{key}, Allow: true, Basis: BasisOwn, AuthorizedBy: "x", AIAllowed: true, Place: p})
}

// home: o agente já varre a rede de casa, com um aparelho.
func homeScanned(t *testing.T) *tenv {
	t.Helper()
	te := newTest(t)
	te.e.requireScanAuth = true
	te.see(homeNet())
	if te.auth(gwMAC).AskPlace {
		t.Fatal("a primeira rede do local não tem o que perguntar")
	}
	if placed, err := te.decidePlace(gwMAC, nil); err != nil || placed != DefaultNetwork {
		t.Fatalf("primeira rede em %q (%v)", placed, err)
	}
	te.scan(dev("192.168.0.10", "aa:00:00:00:00:01"))
	if n := len(te.routers(DefaultNetwork)); n != 1 {
		t.Fatalf("roteadores = %d", n)
	}
	te.see(awayNet())
	if !te.auth(awayMAC).AskPlace {
		t.Fatal("deveria perguntar que rede é")
	}
	return te
}

func TestUnknownRouterGoesToSeparateNetwork(t *testing.T) {
	te := homeScanned(t)
	if _, err := te.decidePlace(awayMAC, nil); !errors.Is(err, ErrPlaceRequired) {
		t.Fatalf("sem dizer que rede é: %v", err)
	}
	if te.auth(awayMAC).Status != AuthPending {
		t.Fatal("nada pode ser gravado pela metade")
	}
	tata, err := te.decidePlace(awayMAC, &ScanPlace{NewName: "Rede Tata"})
	if err != nil {
		t.Fatal(err)
	}
	// O agente já atende a rede nova antes da primeira varredura.
	if l, err := te.e.ServingAgents(ctx, tata); err != nil || len(l) != 1 {
		t.Fatalf("agentes = %v (%v)", l, err)
	}
	te.away("aa:00:00:00:00:02")
	for net, want := range map[string]int{DefaultNetwork: 1, tata: 1} {
		rs := te.routers(net)
		if len(rs) != 1 || rs[0].Devices != want || rs[0].Pending {
			t.Fatalf("%s = %+v", net, rs)
		}
	}
	// A autorização aparece também na rede nova; a de casa, não.
	if l, err := te.e.ShownScanAuthorizations(ctx, "", tata); err != nil || len(l) != 1 || l[0].Key != awayMAC || l[0].AskPlace || l[0].NetworkID != DefaultNetwork {
		t.Fatalf("registros = %+v (%v)", l, err)
	}
}

func TestSwappedRouterKeepsHistory(t *testing.T) {
	te := homeScanned(t)
	old := te.routers(DefaultNetwork)[0].ID
	placed, err := te.decidePlace(awayMAC, &ScanPlace{NetworkID: DefaultNetwork, ReplacesID: old})
	if err != nil || placed != DefaultNetwork {
		t.Fatalf("em %q: %v", placed, err)
	}
	te.away("aa:00:00:00:00:01") // o mesmo aparelho, atrás do roteador novo
	rs := te.routers(DefaultNetwork)
	if len(rs) != 1 || rs[0].ID != old || rs[0].Devices != 1 || rs[0].GatewayMAC != awayMAC {
		t.Fatalf("roteadores = %+v", rs)
	}
	eq(t, te.allowed(), []string{awayMAC}) // o antigo, se voltar, é perguntado de novo
}

func TestExtraRouterStaysInNetwork(t *testing.T) {
	te := homeScanned(t)
	if _, err := te.decidePlace(awayMAC, &ScanPlace{NetworkID: "net_nao_existe"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destino inexistente: %v", err)
	}
	if _, err := te.decidePlace(awayMAC, &ScanPlace{NetworkID: DefaultNetwork}); err != nil {
		t.Fatal(err)
	}
	te.away("aa:00:00:00:00:02")
	if rs := te.routers(DefaultNetwork); len(rs) != 2 || rs[0].Pending || rs[1].Pending {
		t.Fatalf("roteadores = %+v", rs)
	}
}

// Rede importada com o mesmo roteador: é sugerida a quem a administra, e a
// varredura continua o histórico dela, sem criar outra faixa.
func TestKnownNetworkIsSuggestedAndContinued(t *testing.T) {
	te := homeScanned(t)
	te.owner()
	tata, err := te.e.CreateSite(ctx, "Rede Tata")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.db.ExecContext(ctx, `INSERT INTO routers (id, network_id, router_key, gateway_mac, subnet_cidr, created_at, confirmed_at)
		VALUES ('rtr_imp', ?, ?, ?, '192.168.50.0/24', '2026-12-25', '2026-12-25')`, tata, awayMAC, awayMAC); err != nil {
		t.Fatal(err)
	}
	if l, err := te.e.KnownNetworks(ctx, "usr_dono", DefaultNetwork, awayMAC); err != nil || len(l) != 1 || l[0].Name != "Rede Tata" {
		t.Fatalf("sugestão = %+v (%v)", l, err)
	}
	if l, err := te.e.KnownNetworks(ctx, "usr_outro", DefaultNetwork, awayMAC); err != nil || len(l) != 0 {
		t.Fatalf("sem papel na rede não pode saber dela: %+v (%v)", l, err)
	}
	if _, err := te.decidePlace(awayMAC, &ScanPlace{NetworkID: tata}); err != nil {
		t.Fatal(err)
	}
	te.away("aa:00:00:00:00:02")
	if rs := te.routers(tata); len(rs) != 1 || rs[0].ID != "rtr_imp" || rs[0].Devices != 1 {
		t.Fatalf("rede importada = %+v", rs)
	}
	if rs := te.routers(DefaultNetwork); len(rs) != 1 {
		t.Fatalf("casa = %+v", rs)
	}
}

// A faixa excluída de uma rede ainda autorizada reaparece como rede separada,
// nunca dentro da rede do agente.
func TestAuthorizedRouterWithoutRecordIsSeparated(t *testing.T) {
	te := homeScanned(t)
	te.owner()
	tata, err := te.decidePlace(awayMAC, &ScanPlace{NewName: "Rede Tata"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.DeleteSite(ctx, "usr_dono", tata, "Rede Tata"); err != nil {
		t.Fatal(err)
	}
	te.away("aa:00:00:00:00:02")
	if rs := te.routers(DefaultNetwork); len(rs) != 1 || rs[0].Devices != 1 {
		t.Fatalf("casa = %+v", rs)
	}
	if n := te.count(`SELECT COUNT(*) FROM routers r JOIN networks n ON n.id = r.network_id WHERE n.name = 'Rede nova 192.168.50.0/24'`); n != 1 {
		t.Fatalf("rede separada = %d", n)
	}
}
