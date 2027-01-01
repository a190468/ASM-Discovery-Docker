package inventory_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// install é uma instalação do servidor com o próprio banco.
func install(t *testing.T) (*inventory.Engine, *store.DB) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return inventory.New(db, inventory.Options{}), db
}

func must(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func count(t *testing.T, db *store.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// source: uma instalação com a rede de demonstração, a ficha, um aparelho
// editado, um juntado a outro, uma recusa de junção e uma análise.
func source(t *testing.T) (*inventory.Engine, *store.DB, time.Time) {
	t.Helper()
	ctx := t.Context()
	e, db := install(t)
	end := time.Now().UTC().Add(-time.Hour)
	if err := devseed.Seed(ctx, e, end); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpdateSite(ctx, inventory.DefaultNetwork, inventory.SiteDetails{Name: "Rede padrão", Contact: "Ana", Address: "Rua XV", Notes: "só de manhã"}); err != nil {
		t.Fatal(err)
	}
	dev := func(ip string) string {
		var id string
		if err := db.QueryRowContext(ctx, `SELECT id FROM devices WHERE current_ip = ?`, ip).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := store.FormatTime(end)
	printer, tv, phone, unnamed := dev("192.168.50.30"), dev("192.168.50.20"), dev("192.168.50.10"), dev("192.168.50.77")
	must(t, db, `UPDATE devices SET custom_name = 'Impressora do caixa', notes = 'toner <b>', room = 'Caixa', criticality = 'high', impact = 'o caixa', leak = 'medium', leak_data = 'notas fiscais' WHERE id = ?`, printer)
	if err := e.MergeDevices(ctx, inventory.DefaultNetwork, inventory.MergeInput{From: unnamed, To: tv}); err != nil {
		t.Fatal(err)
	}
	must(t, db, `INSERT INTO merge_rejects (device_a, device_b, decided_at) VALUES (?, ?, ?)`, min(printer, phone), max(printer, phone), now)
	must(t, db, `INSERT INTO vuln_analyses (id, network_id, device_id, analyzed_at, user_id, level, model, status, sent_hash, sent_bytes)
		VALUES (41, 'net_default', ?, ?, 'usr_x', 'padrao', 'm', 'ok', 'h', 1)`, printer, now)
	must(t, db, `INSERT INTO device_history (device_id, created_at, observed_at, origin, kind, new_value, ref) VALUES (?, ?, ?, 'analysis', 'analyzed', '1 2 3', '41')`,
		printer, now, now)
	must(t, db, `INSERT INTO baselines (network_id, approved_at, approved_by, device_count, actor_user_id) VALUES ('net_default', ?, 'Ana', 8, 'usr_x')`, now)
	must(t, db, `INSERT INTO device_approvals (device_id, network_id, status, decided_at) VALUES (?, 'net_default', 'authorized', ?)`, printer, now)
	must(t, db, `INSERT INTO settings (key, value) VALUES ('ai.key', 'SEGREDO-CIFRADO'), ('guide_client.net_default', 'Cliente Ana'),
		('inet_consent.net_default', '1'), ('router_wps.' || (SELECT id FROM routers), ?)`, now)
	return e, db, end
}

func export(t *testing.T, e *inventory.Engine, id string) []byte {
	t.Helper()
	_, data, err := e.ExportNetwork(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func plain(t *testing.T, data []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func pack(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(s))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// normalize tira o que muda de propósito: ids e presença.
func normalize(ds []inventory.Device) []inventory.Device {
	out := slices.Clone(ds)
	for i := range out {
		out[i].ID, out[i].RouterID, out[i].SameMAC, out[i].RTTms = "", "", nil, nil
		if out[i].State != inventory.StateAbsent {
			out[i].State = inventory.StateUnknown
		}
	}
	slices.SortFunc(out, func(a, b inventory.Device) int { return strings.Compare(a.IP, b.IP) })
	return out
}

func TestTransferRoundTrip(t *testing.T) {
	ctx := t.Context()
	src, srcDB, end := source(t)
	file := export(t, src, inventory.DefaultNetwork)
	if txt := plain(t, file); strings.Contains(txt, "SEGREDO") || strings.Contains(txt, "inet_consent") || strings.Contains(txt, "usr_x") {
		t.Fatal("o arquivo leva segredo, consentimento ou usuário da origem")
	}

	// O destino também tem uma net_default chamada "Rede padrão", com o mesmo
	// agente e os mesmos aparelhos: nada pode se misturar.
	dst, dstDB := install(t)
	if err := devseed.Seed(ctx, dst, end); err != nil {
		t.Fatal(err)
	}
	must(t, dstDB, `INSERT INTO users (id, username, password_hash, is_owner, created_at) VALUES ('usr_dono', 'dono', 'x', 1, 'agora')`)
	before, err := dst.Devices(ctx, inventory.DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	res, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Name != "Rede padrão (importada)" || res.Routers != 1 {
		t.Fatalf("resultado = %+v", res)
	}
	if role, _ := dst.SiteRole(ctx, "usr_dono", res.ID); role != "admin" {
		t.Fatalf("papel do dono = %q", role)
	}
	after, _ := dst.Devices(ctx, inventory.DefaultNetwork)
	if len(after) != len(before) {
		t.Fatalf("a rede que já existia mudou: %d → %d", len(before), len(after))
	}

	want, _ := src.Devices(ctx, inventory.DefaultNetwork)
	got, err := dst.Devices(ctx, res.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Devices != len(want) || len(got) != len(want) {
		t.Fatalf("aparelhos: %d no resultado, %d na lista, quer %d", res.Devices, len(got), len(want))
	}
	w, g := normalize(want), normalize(got)
	for i := range w {
		a, b := w[i], g[i]
		if a.IP != b.IP || a.MAC != b.MAC || a.Name != b.Name || a.Type != b.Type || a.Room != b.Room || a.Notes != b.Notes ||
			a.Criticality != b.Criticality || a.Impact != b.Impact || a.Leak != b.Leak || a.LeakData != b.LeakData || a.State != b.State ||
			a.IsAgent != b.IsAgent || a.FirstSeenAt != b.FirstSeenAt || a.LastSeenAt != b.LastSeenAt || !slices.Equal(a.Ports, b.Ports) {
			t.Fatalf("aparelho diferente:\n quer %+v\n tem  %+v", a, b)
		}
	}

	// Linhas do tempo iguais, inclusive a do registro juntado.
	for _, d := range want {
		i := slices.IndexFunc(got, func(x inventory.Device) bool { return x.IP == d.IP })
		a, _ := src.Timeline(ctx, d.ID, end.Add(-24*time.Hour))
		b, err := dst.Timeline(ctx, got[i].ID, end.Add(-24*time.Hour))
		if err != nil || !slices.Equal(a, b) {
			t.Fatalf("%s: linha do tempo diferente (%v):\n%+v\n%+v", d.IP, err, a, b)
		}
	}

	// Mesma quantidade de registros em cada tabela por rede.
	for _, q := range []string{
		`SELECT COUNT(*) FROM findings WHERE network_id = ?`,
		`SELECT COUNT(*) FROM kpi_snapshots WHERE network_id = ?`,
		`SELECT COUNT(*) FROM isolation_tests WHERE network_id = ?`,
		`SELECT COUNT(*) FROM network_events WHERE network_id = ?`,
		`SELECT COUNT(*) FROM router_checks WHERE network_id = ?`,
		`SELECT COUNT(*) FROM baselines WHERE network_id = ?`,
		`SELECT COUNT(*) FROM device_approvals WHERE network_id = ?`,
		`SELECT COUNT(*) FROM scans s JOIN routers r ON r.id = s.router_id WHERE r.network_id = ?`,
		`SELECT COUNT(*) FROM probe_runs p JOIN agents a ON a.id = p.agent_id WHERE a.network_id = ?`,
		`SELECT COUNT(*) FROM device_macs m JOIN devices d ON d.id = m.device_id JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?`,
		`SELECT COUNT(*) FROM merge_rejects m JOIN devices d ON d.id = m.device_a JOIN routers r ON r.id = d.router_id WHERE m.device_a < m.device_b AND r.network_id = ?`,
	} {
		a, b := count(t, srcDB, q, inventory.DefaultNetwork), count(t, dstDB, q, res.ID)
		if a == 0 || a != b {
			t.Fatalf("%s: origem %d, destino %d", q, a, b)
		}
	}

	// Referências trocadas: junção, análise, ajustes por rede e por roteador.
	if n := count(t, dstDB, `SELECT COUNT(*) FROM device_history h JOIN devices a ON a.id = h.new_value AND a.merged_into = h.device_id
		JOIN routers r ON r.id = a.router_id WHERE h.field = 'merged_from' AND r.network_id = ?`, res.ID); n != 1 {
		t.Fatalf("histórico da junção não aponta para o registro novo: %d", n)
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM device_history h JOIN vuln_analyses v ON CAST(v.id AS TEXT) = h.ref AND v.device_id = h.device_id
		WHERE h.kind = 'analyzed' AND v.network_id = ? AND v.user_id IS NULL`, res.ID); n != 1 {
		t.Fatalf("histórico da análise não aponta para a análise nova: %d", n)
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM settings WHERE key = 'guide_client.' || ? AND value = 'Cliente Ana'
		OR key = 'router_wps.' || (SELECT id FROM routers WHERE network_id = ?)`, res.ID, res.ID); n != 2 {
		t.Fatalf("ajustes importados: %d, quer 2", n)
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM settings WHERE key LIKE 'inet_consent.%' OR key = 'ai.key'`); n != 0 {
		t.Fatal("entrou consentimento ou chave da origem")
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("%d chaves estrangeiras quebradas", n)
	}

	// As telas abrem.
	if v, err := dst.Findings(ctx, res.ID); err != nil || len(v) == 0 {
		t.Fatalf("riscos: %d (%v)", len(v), err)
	}
	if l, err := dst.SessionLog(ctx, res.ID); err != nil || l.Scan == nil || l.Probe == nil {
		t.Fatalf("log da sessão: %+v (%v)", l, err)
	}
	if a, err := dst.NetworkAgents(ctx, res.ID); err != nil || len(a) != 0 {
		t.Fatalf("agente da origem não pode aparecer como ativo: %+v (%v)", a, err)
	}
}

// Um agente pareado depois no local importado continua o histórico: o roteador
// é reconhecido e os aparelhos não duplicam.
func TestTransferAgentContinuesHistory(t *testing.T) {
	ctx := t.Context()
	src, srcDB, _ := source(t)
	file := export(t, src, inventory.DefaultNetwork)
	dst, dstDB := install(t)
	res, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "Loja", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.AgentEnrolled(ctx, devseed.AgentID, "pi", "x", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	must(t, dstDB, `UPDATE agents SET network_id = ? WHERE id = ?`, res.ID, devseed.AgentID)
	var data string
	if err := srcDB.QueryRowContext(ctx, `SELECT data FROM results WHERE result_id = 'res_demo_scan_3'`).Scan(&data); err != nil {
		t.Fatal(err)
	}
	total := count(t, dstDB, `SELECT COUNT(*) FROM devices`)
	if _, err := dst.Ingest(ctx, devseed.AgentID, &proto.Result{ResultID: "res_novo", Kind: proto.KindScan,
		ObservedAt: time.Now().UnixMilli(), Data: []byte(data)}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM routers`); n != 1 {
		t.Fatalf("%d roteadores, quer 1", n)
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM devices WHERE merged_into IS NULL AND presence_state = 'online'`); n == 0 {
		t.Fatal("nenhum aparelho voltou a online")
	}
	if n := count(t, dstDB, `SELECT COUNT(*) FROM devices`); n != total {
		t.Fatalf("aparelhos duplicados: %d → %d", total, n)
	}
}

func TestTransferDuplicate(t *testing.T) {
	ctx := t.Context()
	src, _, _ := source(t)
	file := export(t, src, inventory.DefaultNetwork)
	var already *inventory.AlreadyImportedError
	// Na própria instalação de origem.
	if _, err := src.ImportNetwork(ctx, bytes.NewReader(file), "", false); !errors.As(err, &already) || already.ID != inventory.DefaultNetwork {
		t.Fatalf("na origem: %v", err)
	}
	dst, db := install(t)
	first, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "Loja", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "Loja 2", false); !errors.As(err, &already) || already.ID != first.ID || already.Name != "Loja" {
		t.Fatalf("segunda vez: %v", err)
	}
	second, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "", true)
	if err != nil || second.ID == first.ID || second.Devices != first.Devices {
		t.Fatalf("forçada: %+v (%v)", second, err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("%d chaves estrangeiras quebradas", n)
	}
}

// Arquivo ruim é recusado inteiro e o banco continua funcionando.
func TestTransferRejectsBadFiles(t *testing.T) {
	ctx := t.Context()
	src, _, _ := source(t)
	file := export(t, src, inventory.DefaultNetwork)
	txt := plain(t, file)
	lines := strings.SplitAfter(txt, "\n")
	device := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, `["dev_`) })
	replace := func(old, repl string) []byte {
		if !strings.Contains(txt, old) {
			t.Fatalf("o arquivo não tem %q", old)
		}
		return pack(t, strings.Replace(txt, old, repl, 1))
	}
	cases := map[string]struct {
		data []byte
		want error
	}{
		"não é gzip":              {[]byte("Estado;Nome"), inventory.ErrBadExport},
		"vazio":                   {nil, inventory.ErrBadExport},
		"outro JSON":              {pack(t, "{\"a\":1}\n"), inventory.ErrBadExport},
		"gzip cortado":            {file[:len(file)/2], inventory.ErrBadExport},
		"sem a linha final":       {pack(t, strings.Join(lines[:len(lines)-2], "")), inventory.ErrBadExport},
		"aparelho apagado":        {pack(t, strings.Join(slices.Delete(slices.Clone(lines), device, device+1), "")), inventory.ErrBadExport},
		"aparelho repetido":       {pack(t, strings.Join(slices.Insert(slices.Clone(lines), device, lines[device]), "")), inventory.ErrBadExport},
		"tabela proibida":         {replace(`{"table":"agents"`, `{"table":"users"`), inventory.ErrBadExport},
		"coluna proibida":         {replace(`"nickname"`, `"network_id"`), inventory.ErrBadExport},
		"injeção na coluna":       {replace(`"nickname"`, `"id) SELECT 1--"`), inventory.ErrBadExport},
		"ajuste do servidor":      {replace(`"guide_client.net_default"`, `"ai.key"`), inventory.ErrBadExport},
		"id estranho":             {replace(lines[device][2:30], "dev_1"), inventory.ErrBadExport},
		"formato mais novo":       {replace(`"version":1`, `"version":2`), inventory.ErrNewerExport},
		"schema mais novo":        {replace(`"schema":`, `"schema":9`), inventory.ErrNewerExport},
		"severidade desconhecida": {replace(`"medium"`, `"altissima"`), inventory.ErrBadExport},
	}
	dst, db := install(t)
	for name, c := range cases {
		if _, err := dst.ImportNetwork(ctx, bytes.NewReader(c.data), "", false); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, quer %v", name, err, c.want)
		}
	}
	n := count(t, db, `SELECT COUNT(*) FROM networks`) + count(t, db, `SELECT COUNT(*) FROM devices`) + count(t, db, `SELECT COUNT(*) FROM settings`)
	if n != 1 {
		t.Fatalf("sobrou algo das importações recusadas: %d", n)
	}
	if _, err := dst.ImportNetwork(ctx, bytes.NewReader(file), "", false); err != nil {
		t.Fatalf("arquivo bom depois dos ruins: %v", err)
	}
}
