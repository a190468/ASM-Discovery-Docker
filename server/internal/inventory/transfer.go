package inventory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Exportar e importar rede (ARCHITECTURE.md §3.3): leva um local inteiro de uma
// instalação para outra num arquivo, sem conexão entre elas. É uma foto: o
// arquivo não atualiza sozinho.
//
// O arquivo é gzip de JSON, uma linha por registro: o cabeçalho
// (ExportHeader), depois, para cada tabela, {"table","cols"} e uma lista por
// linha, e no fim {"end":true,"rows":N}, que acusa arquivo cortado. Na
// importação todos os ids são trocados por ids novos: instalações diferentes
// têm a mesma "net_default", e o mesmo arquivo pode entrar duas vezes.
//
// Não vão no arquivo: usuários e papéis, chaves e senhas do servidor, convites
// e certificados de agente, auditoria, Consumo da API, a evidência bruta das
// varreduras (results) e a autorização de consulta à internet, que o admin dá
// de novo aqui.

// ExportFormat identifica o arquivo; ExportVersion é a versão do formato.
const (
	ExportFormat  = "asm-discovery-network"
	ExportVersion = 1
)

// Limites da importação.
const (
	maxImportPlain = 1 << 30  // arquivo descompactado
	maxImportLine  = 16 << 20 // um registro
)

// Erros da importação.
var (
	// ErrBadExport: não é um arquivo de rede, está cortado ou foi alterado.
	ErrBadExport = errors.New("arquivo de rede inválido")
	// ErrNoRouters: nenhum dos roteadores escolhidos está no arquivo.
	ErrNoRouters = errors.New("nenhum roteador do arquivo foi escolhido")
	// ErrNewerExport: o arquivo veio de uma versão mais nova do servidor.
	ErrNewerExport = errors.New("arquivo de rede de uma versão mais nova")
)

// AlreadyImportedError: esta rede já está neste servidor.
type AlreadyImportedError struct{ ID, Name string }

func (e *AlreadyImportedError) Error() string { return "rede já importada em " + e.ID }

// ExportHeader é a primeira linha do arquivo.
type ExportHeader struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Schema     int    `json:"schema"`
	AppVersion string `json:"app_version"`
	ExportedAt string `json:"exported_at"`
	// Origin reconhece a mesma rede numa segunda importação.
	Origin  string      `json:"origin"`
	Network SiteDetails `json:"network"`
}

type exportTable struct {
	Table string   `json:"table"`
	Cols  []string `json:"cols"`
}

type exportEnd struct {
	End  bool `json:"end"`
	Rows int  `json:"rows"`
}

// ImportResult resume o que entrou.
type ImportResult struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ExportedAt string `json:"exported_at"`
	Routers    int    `json:"routers"`
	Devices    int    `json:"devices"` // sem os registros juntados em outro
	Events     int    `json:"events"`  // linhas do histórico dos aparelhos
}

// importOrigin fica em settings (import_origin.<rede>).
type importOrigin struct {
	Origin     string `json:"origin"`
	ExportedAt string `json:"exported_at"`
	ImportedAt string `json:"imported_at"`
}

const importOriginPrefix = "import_origin."

// xferTable descreve uma tabela do arquivo. A ordem importa: quem define um id
// vem antes de quem o cita dentro de um texto.
type xferTable struct {
	name  string
	cols  []string
	where string // ?1 = rede
	order string
	// ids: colunas com um id nosso (rede, roteador, aparelho ou agente).
	ids []string
	// text: colunas de texto ou JSON que podem citar ids no meio.
	text []string
	// omit: colunas que ficam de fora de propósito (conferido em teste, para
	// uma migration nova não ser esquecida aqui).
	omit []string
}

const (
	xferRouters = `(SELECT id FROM routers WHERE network_id = ?1)`
	// Registro juntado num aparelho de um roteador que foi movido para outro
	// local não aparece aqui, então não vai.
	xferDevices = `(SELECT d.id FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?1 AND (d.merged_into IS NULL
		OR d.merged_into IN (SELECT d2.id FROM devices d2 JOIN routers r2 ON r2.id = d2.router_id WHERE r2.network_id = ?1)))`
)

var xferTables = []xferTable{
	{name: "agents", cols: []string{"id", "name", "hostname", "version", "proto_version", "enrolled_at", "last_seen_at"},
		where: `network_id = ?1 OR id IN (SELECT agent_id FROM agent_scopes WHERE router_id IN ` + xferRouters + `)
			OR id IN (SELECT agent_id FROM scans WHERE router_id IN ` + xferRouters + `)`, order: "id", ids: []string{"id"},
		omit: []string{"network_id", "status", "offline_since", "revoked_at"}},
	{name: "routers", cols: []string{"id", "router_key", "gateway_mac", "gateway_ip", "subnet_cidr", "nickname", "expected_dns",
		"auto_scan_enabled", "scan_interval_sec", "created_at", "last_scan_at", "confirmed_at"},
		where: `network_id = ?1`, order: "created_at, id", ids: []string{"id"}, omit: []string{"network_id"}},
	{name: "agent_scopes", cols: []string{"agent_id", "router_id", "interface", "subnet_cidr", "vlan_id", "agent_ip", "agent_mac", "last_scan_at"},
		where: `router_id IN ` + xferRouters, order: "agent_id, router_id, interface", ids: []string{"agent_id", "router_id"}},
	{name: "devices", cols: []string{"id", "router_id", "current_ip", "current_mac", "detected_name", "detected_hostname", "detected_netbios",
		"detected_type", "detected_model", "detected_services", "detected_sources", "vendor", "custom_name", "custom_type", "room", "owner",
		"purchase_ym", "notes", "criticality", "impact", "leak", "leak_data", "is_favorite", "is_gateway", "presence_state", "missed_scans", "seen_count", "last_latency_ms", "auth_status",
		"first_seen_at", "last_seen_at", "ports_checked_at", "ports_checked_ip", "merged_into"},
		where: `id IN ` + xferDevices, order: "first_seen_at, id", ids: []string{"id", "router_id", "merged_into"}},
	{name: "device_macs", cols: []string{"mac", "device_id", "is_private_mac", "link_reason", "first_seen_at", "last_seen_at"},
		where: `device_id IN ` + xferDevices, order: "device_id, mac", ids: []string{"device_id"}},
	{name: "device_cards", cols: []string{"device_id", "mac", "ip", "present", "missed_scans", "last_seen_at", "ports_checked_ip"},
		where: `device_id IN ` + xferDevices, order: "device_id, mac", ids: []string{"device_id"}},
	{name: "mac_overlaps", cols: []string{"router_id", "owner_mac", "other_mac", "owner_ip", "seen_count", "first_seen_at", "last_seen_at"},
		where: `router_id IN ` + xferRouters, order: "router_id, owner_mac, other_mac", ids: []string{"router_id"}},
	{name: "port_states", cols: []string{"device_id", "proto", "port", "state", "consecutive_misses", "banner", "first_open_at",
		"last_open_at", "last_checked_at"},
		where: `device_id IN ` + xferDevices, order: "device_id, proto, port", ids: []string{"device_id"}},
	// Antes do histórico: a linha "Análise" do histórico cita o id da análise.
	{name: "vuln_analyses", cols: []string{"id", "device_id", "analyzed_at", "level", "model", "served_model", "status", "error",
		"candidates_json", "result_json", "summary", "applies_yes", "applies_likely", "cves_sent", "sent_text", "sent_hash", "sent_bytes",
		"private_warning", "cost_usd", "text_purged_at"},
		where: `network_id = ?1 AND device_id IN ` + xferDevices, order: "id", ids: []string{"device_id"},
		omit: []string{"network_id", "user_id"}},
	{name: "device_history", cols: []string{"device_id", "created_at", "observed_at", "origin", "kind", "field", "old_value", "new_value", "ref"},
		where: `device_id IN ` + xferDevices, order: "id", ids: []string{"device_id"},
		text: []string{"old_value", "new_value", "ref"}, omit: []string{"id"}},
	{name: "network_events", cols: []string{"agent_id", "router_id", "created_at", "observed_at", "kind", "detail"},
		where: `network_id = ?1`, order: "id", ids: []string{"agent_id", "router_id"}, text: []string{"detail"},
		omit: []string{"id", "network_id"}},
	{name: "scans", cols: []string{"router_id", "agent_id", "result_id", "scan_id", "interface", "started_at", "finished_at", "observed_at",
		"swept", "applied", "device_count", "new_count", "online_count", "total_count", "avg_rtt_ms", "rtt_count", "type_count", "open_ports",
		"log_json"},
		where: `router_id IN ` + xferRouters, order: "id", ids: []string{"router_id", "agent_id"}, omit: []string{"id"}},
	{name: "probe_runs", cols: []string{"agent_id", "result_id", "probe_id", "catalog", "started_at", "finished_at", "observed_at", "targets",
		"responsive", "open_count", "silent_baseline", "log_json"},
		where: `agent_id IN (SELECT id FROM agents WHERE network_id = ?1)`, order: "id", ids: []string{"agent_id"}, omit: []string{"id"}},
	{name: "baselines", cols: []string{"approved_at", "approved_by", "technician", "note", "device_count"},
		where: `network_id = ?1`, order: "network_id", omit: []string{"network_id", "actor_user_id"}},
	{name: "device_approvals", cols: []string{"device_id", "status", "decided_at", "decided_by", "note", "flagged_at"},
		where: `network_id = ?1 AND device_id IN ` + xferDevices, order: "device_id", ids: []string{"device_id"},
		omit: []string{"network_id", "actor_user_id"}},
	{name: "merge_rejects", cols: []string{"device_a", "device_b", "decided_at"},
		where: `device_a IN ` + xferDevices + ` AND device_b IN ` + xferDevices, order: "device_a, device_b",
		ids: []string{"device_a", "device_b"}, omit: []string{"actor_user_id"}},
	{name: "findings", cols: []string{"device_id", "rule_key", "target", "severity", "confidence", "source", "status", "detail_json",
		"first_seen_at", "last_seen_at", "resolved_at"},
		where: `network_id = ?1 AND (device_id IS NULL OR device_id IN ` + xferDevices + `)`, order: "id", ids: []string{"device_id"},
		text: []string{"target", "detail_json"}, omit: []string{"id", "network_id"}},
	{name: "router_checks", cols: []string{"router_id", "agent_id", "result_id", "checked_at", "data_json"},
		where: `router_id IN ` + xferRouters, order: "router_id", ids: []string{"router_id", "agent_id"}, text: []string{"data_json"},
		omit: []string{"network_id"}},
	{name: "kpi_snapshots", cols: []string{"day", "at", "app_version", "points", "high", "services", "resolved", "new_count", "new_check",
		"cov_num", "cov_den"},
		where: `network_id = ?1`, order: "day", omit: []string{"network_id"}},
	{name: "isolation_tests", cols: []string{"agent_id", "test_id", "guest_name", "interface", "guest_subnet", "guest_gateway_mac", "started_at",
		"finished_at", "result", "tested", "reachable", "same_subnet", "details_json"},
		where: `network_id = ?1`, order: "id", ids: []string{"agent_id"}, text: []string{"details_json"}, omit: []string{"id", "network_id"}},
	{name: "guide_runs", cols: []string{"done_at", "username", "technician", "client", "ok_count", "total", "exceptions", "reason", "snapshot_json"},
		where: `network_id = ?1`, order: "id", text: []string{"snapshot_json"}, omit: []string{"id", "network_id", "user_id"}},
	{name: "settings", cols: []string{"key", "value"}, order: "key",
		where: `substr(key, 1, instr(key, '.')) IN (` + quoted(xferNetSettings) + `) AND substr(key, instr(key, '.') + 1) = ?1
			OR substr(key, 1, instr(key, '.')) IN (` + quoted(xferRouterSettings) + `) AND substr(key, instr(key, '.') + 1) IN ` + xferRouters,
		text: []string{"value"}},
}

// xferSkipped: tabelas que não vão no arquivo, e por quê.
var xferSkipped = map[string]string{ //nolint:gosec // G101: nomes de tabela, não senhas
	"networks":         "a ficha vai no cabeçalho",
	"results":          "evidência bruta, guardada por 90 dias só na origem",
	"audit_log":        "a auditoria é de cada instalação",
	"api_usage":        "o gasto é da conta de cada instalação",
	"nvd_cache":        "cache",
	"cve_facts":        "dado público das CVEs; a instalação de destino consulta de novo",
	"users":            "contas são de cada instalação",
	"role_bindings":    "contas são de cada instalação",
	"sessions":         "contas são de cada instalação",
	"user_prefs":       "contas são de cada instalação",
	"pairing_tokens":   "segredo de pareamento",
	"router_sources":   "aponta para outros locais da origem",
	"deleted_networks": "redes excluídas de cada instalação",
	"revoked_agents":   "certificados de cada instalação",
	// Quem autorizou uma instalação não autorizou a outra.
	"scan_authorizations": "a autorização da varredura é pedida de novo",
}

// Ajustes por rede e por roteador guardados em settings. Ficam de fora a
// autorização de consulta à internet (inet_consent), a repetição da varredura
// e o teste de visitantes em andamento.
var (
	xferNetSettings = []string{"risk_run.", "inet_last.", "dhcp_last.", "guide_skip.", "guide_mark_senhas.", "guide_client.",
		"guide_visit_na."}
	xferRouterSettings = []string{"router_fw.", "router_vulns.", "router_" + RouterManualWPS + ".", "router_" + RouterManualWPA + "."}
)

func quoted(ss []string) string { return "'" + strings.Join(ss, "','") + "'" }

// networkOrigin identifica a rede entre instalações: toda instalação tem a sua
// net_default, mas criada em outro instante.
func networkOrigin(id, createdAt string) string {
	h := sha256.Sum256([]byte(id + "|" + createdAt))
	return hex.EncodeToString(h[:])
}

// ExportNetwork monta o arquivo do local em memória, numa única transação: o
// banco tem uma conexão só, e escrever direto para o navegador a prenderia
// pelo tempo do download.
func (e *Engine) ExportNetwork(ctx context.Context, networkID string) (ExportHeader, []byte, error) {
	h := ExportHeader{Format: ExportFormat, Version: ExportVersion, Schema: store.Latest(), AppVersion: buildinfo.Version, ExportedAt: e.nowStr()}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		var created string
		err := tx.QueryRowContext(ctx, `SELECT name, COALESCE(contact,''), COALESCE(address,''), COALESCE(notes,''), created_at
			FROM networks WHERE id = ?`, networkID).Scan(&h.Network.Name, &h.Network.Contact, &h.Network.Address, &h.Network.Notes, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		h.Origin = networkOrigin(networkID, created)
		if err := enc.Encode(h); err != nil {
			return err
		}
		rows := 0
		for i := range xferTables {
			n, err := exportRows(ctx, tx, enc, &xferTables[i], networkID)
			if err != nil {
				return fmt.Errorf("exportar %s: %w", xferTables[i].name, err)
			}
			rows += n
		}
		return enc.Encode(exportEnd{End: true, Rows: rows})
	})
	if err != nil {
		return h, nil, err
	}
	if err := zw.Close(); err != nil {
		return h, nil, err
	}
	return h, buf.Bytes(), nil
}

func exportRows(ctx context.Context, tx *sql.Tx, enc *json.Encoder, t *xferTable, networkID string) (int, error) {
	if err := enc.Encode(exportTable{Table: t.name, Cols: t.cols}); err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(t.cols, ", ")+` FROM `+t.name+` WHERE `+t.where+` ORDER BY `+t.order, networkID) //nolint:gosec // G202: nomes fixos de xferTables
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	vals := make([]any, len(t.cols))
	ptrs := make([]any, len(t.cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return n, err
		}
		for i, v := range vals {
			if b, ok := v.([]byte); ok {
				vals[i] = string(b)
			}
		}
		if err := enc.Encode(vals); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

// xferID: os ids do arquivo. Toda instalação tem a mesma net_default; os
// demais vêm de proto.NewID.
var (
	xferID     = regexp.MustCompile(`^(?:net_default|(?:net|rtr|dev|agt)_[0-9a-f]{24})$`)
	xferIDText = regexp.MustCompile(`\b(?:net_default|(?:net|rtr|dev|agt)_[0-9a-f]{24})\b`)
)

// importer guarda o estado de uma importação.
type importer struct {
	netID string
	now   string
	// ids: id do arquivo → id novo. Um id citado e nunca definido (roteador que
	// já não existe na origem) também ganha um id novo.
	ids map[string]string
	// defined e needed conferem as chaves estrangeiras antes do commit.
	defined, needed map[string]bool
	analyses        map[int64]int64
	// only: ids (do arquivo) dos roteadores escolhidos; nil = todos.
	only map[string]bool
	res  ImportResult
}

func (im *importer) id(old string) string {
	if n, ok := im.ids[old]; ok {
		return n
	}
	prefix, _, _ := strings.Cut(old, "_")
	n := proto.NewID(prefix)
	im.ids[old] = n
	return n
}

func badExport(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadExport, fmt.Sprintf(format, a...))
}

// openExport lê e confere o cabeçalho; lines segue na primeira tabela.
func openExport(r io.Reader) (ExportHeader, *lineReader, error) {
	var h ExportHeader
	zr, err := gzip.NewReader(r)
	if err != nil {
		return h, nil, badExport("não é gzip")
	}
	lines := &lineReader{r: bufio.NewReaderSize(io.LimitReader(zr, maxImportPlain), 64<<10)}
	raw, err := lines.next()
	if err != nil {
		return h, nil, err
	}
	if json.Unmarshal(raw, &h) != nil || h.Format != ExportFormat || h.Version < 1 {
		return h, nil, badExport("cabeçalho")
	}
	if h.Version > ExportVersion || h.Schema > store.Latest() {
		return h, nil, ErrNewerExport
	}
	if _, err := time.Parse(time.RFC3339, h.ExportedAt); err != nil || h.Origin == "" || strings.TrimSpace(h.Network.Name) == "" {
		return h, nil, badExport("cabeçalho")
	}
	return h, lines, nil
}

// ExportPreview é o que Importar rede mostra antes de gravar.
type ExportPreview struct {
	Name       string          `json:"name"`
	ExportedAt string          `json:"exported_at"`
	Routers    []PreviewRouter `json:"routers"`
}

// PreviewRouter é uma faixa do arquivo. ID é o do arquivo, para escolher o que entra.
type PreviewRouter struct {
	ID         string `json:"id"`
	Nickname   string `json:"nickname,omitempty"`
	Subnet     string `json:"subnet,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	LastScanAt string `json:"last_scan_at,omitempty"`
	Devices    int    `json:"devices"`
}

// PreviewImport lista as faixas do arquivo, com quantos aparelhos cada uma tem.
// Não grava nada; a conferência completa do arquivo é a de ImportNetwork.
func PreviewImport(r io.Reader) (ExportPreview, error) {
	h, lines, err := openExport(r)
	if err != nil {
		return ExportPreview{}, err
	}
	out := ExportPreview{Name: h.Network.Name, ExportedAt: h.ExportedAt, Routers: []PreviewRouter{}}
	var cur exportTable
	for {
		raw, err := lines.next()
		if err != nil {
			return out, err
		}
		if raw[0] != '[' {
			var line struct {
				exportTable
				exportEnd
			}
			if json.Unmarshal(raw, &line) != nil {
				return out, badExport("linha ilegível")
			}
			if line.End {
				return out, nil
			}
			cur = line.exportTable
			continue
		}
		if cur.Table != "routers" && cur.Table != "devices" {
			continue
		}
		var vals []any
		if json.Unmarshal(raw, &vals) != nil || len(vals) != len(cur.Cols) {
			return out, badExport("registro de %s", cur.Table)
		}
		col := func(name string) string {
			i := slices.Index(cur.Cols, name)
			if i < 0 {
				return ""
			}
			s, _ := vals[i].(string)
			return s
		}
		if cur.Table == "routers" {
			out.Routers = append(out.Routers, PreviewRouter{ID: col("id"), Nickname: col("nickname"), Subnet: col("subnet_cidr"),
				GatewayMAC: col("gateway_mac"), GatewayIP: col("gateway_ip"), LastScanAt: col("last_scan_at")})
			continue
		}
		if col("merged_into") == "" {
			if i := slices.IndexFunc(out.Routers, func(x PreviewRouter) bool { return x.ID == col("router_id") }); i >= 0 {
				out.Routers[i].Devices++
			}
		}
	}
}

// ImportNetwork cria um local novo com o conteúdo do arquivo. Nada é misturado
// a um local que já existe. name vazio usa o nome da origem. Com duplicate
// falso, a rede que já está aqui devolve AlreadyImportedError. Os aparelhos que
// estavam online entram como "unknown": ninguém os vê a partir daqui.
//
// only escolhe as faixas que entram, pelos ids de PreviewImport; vazio = todas.
//
// Os agentes entram como removidos, só para o histórico dizer quem viu o quê.
// Um agente pareado depois neste local reconhece o roteador pela mesma chave e
// continua o histórico importado (ensureRouter).
func (e *Engine) ImportNetwork(ctx context.Context, r io.Reader, name string, duplicate bool, only ...string) (ImportResult, error) {
	h, lines, err := openExport(r)
	if err != nil {
		return ImportResult{}, err
	}
	im := &importer{netID: proto.NewID("net"), now: e.nowStr(), ids: map[string]string{}, defined: map[string]bool{},
		needed: map[string]bool{}, analyses: map[int64]int64{}}
	im.res = ImportResult{ID: im.netID, ExportedAt: h.ExportedAt}
	if len(only) > 0 {
		im.only = map[string]bool{}
		for _, id := range only {
			im.only[id] = true
		}
	}
	err = e.db.Tx(ctx, func(tx *sql.Tx) error {
		if !duplicate {
			if err := findImported(ctx, tx, h.Origin); err != nil {
				return err
			}
		}
		// devices.merged_into pode apontar para uma linha que ainda não entrou.
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys = ON`); err != nil {
			return err
		}
		if im.res.Name, err = freeName(ctx, tx, name, h.Network.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO networks (id, name, contact, address, notes, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			im.netID, im.res.Name, nullStr(h.Network.Contact), nullStr(h.Network.Address), nullStr(h.Network.Notes), im.now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_bindings (user_id, network_id, role, granted_at)
			SELECT id, ?, 'admin', ? FROM users WHERE is_owner = 1`, im.netID, im.now); err != nil {
			return err
		}
		if err := im.rows(ctx, tx, lines); err != nil {
			return err
		}
		for id := range im.needed {
			if !im.defined[id] {
				return badExport("%s citado e ausente", id)
			}
		}
		if err := im.dropRouters(ctx, tx); err != nil {
			return err
		}
		origin, err := json.Marshal(importOrigin{Origin: h.Origin, ExportedAt: h.ExportedAt, ImportedAt: im.now})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)`, importOriginPrefix+im.netID, string(origin))
		return err
	})
	return im.res, err
}

// dropRouters tira as faixas que não foram escolhidas. Elas entram e saem na
// mesma transação: assim as referências do arquivo são conferidas inteiras, e a
// faixa sai pelo mesmo caminho de "Remover esta faixa".
func (im *importer) dropRouters(ctx context.Context, tx *sql.Tx) error {
	if im.only == nil {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM routers WHERE network_id = ?`, im.netID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	keep := map[string]bool{}
	for id := range im.only {
		if n, ok := im.ids[id]; ok {
			keep[n] = true
		}
	}
	var drop []string
	kept := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if keep[id] {
			kept++
		} else {
			drop = append(drop, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = rows.Close()
	if kept == 0 {
		return ErrNoRouters
	}
	for _, id := range drop {
		devices, events, err := deleteRouterTx(ctx, tx, im.netID, id, im.now)
		if err != nil {
			return err
		}
		im.res.Routers--
		im.res.Devices -= devices
		im.res.Events -= int(events)
	}
	// Quem escolheu as faixas já respondeu o aviso "Roteador novo" da origem.
	_, err = tx.ExecContext(ctx, `UPDATE routers SET confirmed_at = ? WHERE network_id = ? AND confirmed_at IS NULL`, im.now, im.netID)
	return err
}

// findImported procura a rede entre os locais ativos: importada antes, ou a
// própria, exportada deste servidor.
func findImported(ctx context.Context, tx *sql.Tx, origin string) error {
	rows, err := tx.QueryContext(ctx, `SELECT n.id, n.name, n.created_at, COALESCE(s.value, '') FROM networks n
		LEFT JOIN settings s ON s.key = ? || n.id WHERE n.archived = 0 ORDER BY n.created_at DESC`, importOriginPrefix)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, name, created, raw string
		if err := rows.Scan(&id, &name, &created, &raw); err != nil {
			return err
		}
		var o importOrigin
		_ = json.Unmarshal([]byte(raw), &o) // sem origem: não foi importada
		if o.Origin == origin || networkOrigin(id, created) == origin {
			return &AlreadyImportedError{ID: id, Name: name}
		}
	}
	return rows.Err()
}

// siteNameLimit é o tamanho máximo do nome de um local (o mesmo da API).
const siteNameLimit = 64

// freeName escolhe o nome do local. O nome digitado vale como está; o da
// origem ganha "(importada)" se já existe um local com ele (toda instalação
// começa com "Rede padrão").
func freeName(ctx context.Context, tx *sql.Tx, typed, source string) (string, error) {
	if typed = strings.TrimSpace(typed); typed != "" {
		return typed, nil
	}
	cut := func(s string, n int) string {
		if utf8.RuneCountInString(s) > n {
			s = string([]rune(s)[:n])
		}
		return strings.TrimSpace(s)
	}
	base := cut(source, siteNameLimit)
	for i, name := 1, base; ; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM networks WHERE name = ? COLLATE NOCASE`, name).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return name, nil
		}
		suffix := " (importada)"
		if i > 1 {
			suffix = fmt.Sprintf(" (importada %d)", i)
		}
		name = cut(base, siteNameLimit-len(suffix)) + suffix
	}
}

// rows lê as tabelas até a linha final.
func (im *importer) rows(ctx context.Context, tx *sql.Tx, lines *lineReader) error {
	var cur *tableInsert
	defer func() { cur.close() }()
	total, next := 0, 0
	for {
		raw, err := lines.next()
		if err != nil {
			return err
		}
		if raw[0] == '[' {
			if cur == nil {
				return badExport("linha fora de tabela")
			}
			if err := cur.insert(ctx, im, raw); err != nil {
				return err
			}
			total++
			continue
		}
		var line struct {
			exportTable
			exportEnd
		}
		if err := json.Unmarshal(raw, &line); err != nil {
			return badExport("linha ilegível")
		}
		if line.End {
			if line.Rows != total {
				return badExport("esperava %d registros, tem %d", line.Rows, total)
			}
			return nil
		}
		// As tabelas vêm na ordem de xferTables; a que uma versão antiga não
		// tinha pode faltar.
		i := slices.IndexFunc(xferTables, func(t xferTable) bool { return t.name == line.Table })
		if i < next {
			return badExport("tabela %q", line.Table)
		}
		next = i + 1
		cur.close()
		if cur, err = newTableInsert(ctx, tx, &xferTables[i], line.Cols); err != nil {
			return err
		}
	}
}

// tableInsert grava as linhas de uma tabela do arquivo.
type tableInsert struct {
	t     *xferTable
	cols  []string
	types []string // INTEGER, REAL ou TEXT, do schema
	stmt  *sql.Stmt
}

func (ti *tableInsert) close() {
	if ti != nil {
		_ = ti.stmt.Close()
	}
}

// xferExtra são as colunas preenchidas aqui, e não pelo arquivo.
func xferExtra(t *xferTable) []string {
	out := []string{}
	if slices.Contains(t.omit, "network_id") {
		out = append(out, "network_id")
	}
	if t.name == "agents" {
		out = append(out, "status", "revoked_at")
	}
	return out
}

func newTableInsert(ctx context.Context, tx *sql.Tx, t *xferTable, cols []string) (*tableInsert, error) {
	schema := map[string]string{}
	rows, err := tx.QueryContext(ctx, `SELECT name, type FROM pragma_table_info(?)`, t.name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			return nil, err
		}
		schema[name] = typ
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	ti := &tableInsert{t: t, cols: cols}
	seen := map[string]bool{}
	insert := []string{}
	for _, c := range cols {
		if seen[c] || !slices.Contains(t.cols, c) {
			return nil, badExport("coluna %s.%q", t.name, c)
		}
		seen[c] = true
		ti.types = append(ti.types, schema[c])
		if t.name != "vuln_analyses" || c != "id" {
			insert = append(insert, c)
		}
	}
	insert = append(insert, xferExtra(t)...)
	if len(insert) == 0 {
		return nil, badExport("tabela %s sem colunas", t.name)
	}
	ti.stmt, err = tx.PrepareContext(ctx, `INSERT INTO `+t.name+` (`+strings.Join(insert, ", ")+`) VALUES (`+placeholders(len(insert))+`)`) //nolint:gosec // G202: nomes conferidos com xferTables
	return ti, err
}

func (ti *tableInsert) insert(ctx context.Context, im *importer, raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var vals []any
	if err := dec.Decode(&vals); err != nil || len(vals) != len(ti.cols) {
		return badExport("registro de %s", ti.t.name)
	}
	if ti.t.name == "network_events" && im.only != nil {
		// Evento de uma faixa que não vai ficar. Não dá para apagar depois:
		// network_events é só de acréscimo.
		if i := slices.Index(ti.cols, "router_id"); i >= 0 {
			if id, _ := vals[i].(string); id != "" && !im.only[id] {
				return nil
			}
		}
	}
	args := make([]any, 0, len(vals)+3)
	var analysis int64
	row := map[string]any{}
	for i, c := range ti.cols {
		v, err := ti.value(im, c, ti.types[i], vals[i])
		if err != nil {
			return err
		}
		if ti.t.name == "vuln_analyses" && c == "id" {
			analysis, _ = v.(int64)
			continue
		}
		row[c] = v
		args = append(args, v)
	}
	if ti.t.name == "device_history" {
		im.historyRef(ti.cols, args, row)
	}
	if ti.t.name == "merge_rejects" {
		// O par é gravado em ordem (RejectMerge), e os ids novos podem invertê-la.
		a, b := slices.Index(ti.cols, "device_a"), slices.Index(ti.cols, "device_b")
		if a >= 0 && b >= 0 {
			if x, y := fmt.Sprint(args[a]), fmt.Sprint(args[b]); x > y {
				args[a], args[b] = args[b], args[a]
			}
		}
	}
	for _, c := range xferExtra(ti.t) {
		switch c {
		case "network_id":
			args = append(args, im.netID)
		case "status":
			args = append(args, "offline")
		case "revoked_at":
			args = append(args, im.now)
		}
	}
	res, err := ti.stmt.ExecContext(ctx, args...)
	if err != nil {
		if ctx.Err() == nil && strings.Contains(err.Error(), "constraint") {
			return badExport("registro de %s: %v", ti.t.name, err)
		}
		return err
	}
	switch ti.t.name {
	case "vuln_analyses":
		if im.analyses[analysis], err = res.LastInsertId(); err != nil {
			return err
		}
	case "routers":
		im.res.Routers++
	case "devices":
		if row["merged_into"] == nil {
			im.res.Devices++
		}
	case "device_history":
		im.res.Events++
	}
	return nil
}

// historyRef: nas linhas de análise e de Scan ativo, ref é o id da análise.
func (im *importer) historyRef(cols []string, args []any, row map[string]any) {
	i := slices.Index(cols, "ref")
	if i < 0 || (row["kind"] != "analyzed" && row["kind"] != "active_scan") {
		return
	}
	s, _ := row["ref"].(string)
	n, _ := strconv.ParseInt(s, 10, 64)
	args[i] = nil
	if id, ok := im.analyses[n]; ok {
		args[i] = strconv.FormatInt(id, 10)
	}
}

// value confere o tipo de um valor do arquivo e troca os ids.
func (ti *tableInsert) value(im *importer, col, typ string, v any) (any, error) {
	bad := func() (any, error) { return nil, badExport("valor de %s.%s", ti.t.name, col) }
	if v == nil {
		return nil, nil
	}
	if typ != "TEXT" {
		n, ok := v.(json.Number)
		if !ok {
			return bad()
		}
		if typ == "REAL" {
			f, err := n.Float64()
			if err != nil {
				return bad()
			}
			return f, nil
		}
		i, err := n.Int64()
		if err != nil {
			return bad()
		}
		return i, nil
	}
	s, ok := v.(string)
	if !ok {
		return bad()
	}
	switch {
	case slices.Contains(ti.t.ids, col):
		if !xferID.MatchString(s) {
			return bad()
		}
		id := im.id(s)
		if col == "id" {
			im.defined[id] = true
		} else if xferForeign(ti.t.name, col) {
			im.needed[id] = true
		}
		return id, nil
	case ti.t.name == "settings" && col == "key":
		prefix, id, _ := strings.Cut(s, ".")
		prefix += "."
		switch {
		case !xferID.MatchString(id):
			return bad()
		case slices.Contains(xferNetSettings, prefix):
			return prefix + im.netID, nil
		case slices.Contains(xferRouterSettings, prefix):
			return prefix + im.id(id), nil
		}
		return bad()
	case col == "at" || strings.HasSuffix(col, "_at"):
		// As telas leem estas datas com store.ParseTime e falham inteiras se uma
		// estiver fora do formato.
		at, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return bad()
		}
		return store.FormatTime(at), nil
	case col == "day":
		if _, err := time.Parse(time.DateOnly, s); err != nil {
			return bad()
		}
	case col == "presence_state":
		switch s {
		case StateNew, StateOnline, StateUnknown:
			return StateUnknown, nil
		case StateAbsent:
			return s, nil
		}
		return bad()
	}
	if strings.HasSuffix(col, "_json") && s != "" && !json.Valid([]byte(s)) {
		return bad()
	}
	if slices.Contains(ti.t.text, col) {
		s = xferIDText.ReplaceAllStringFunc(s, im.id)
	}
	return s, nil
}

// xferForeign diz se a coluna tem chave estrangeira no banco. Nas outras, o id
// citado pode não existir mais na origem.
func xferForeign(table, col string) bool {
	switch table {
	case "network_events", "scans", "probe_runs", "isolation_tests", "merge_rejects", "vuln_analyses":
		return table == "scans" && col == "router_id"
	case "router_checks":
		return col == "router_id"
	}
	return true
}

// lineReader lê o arquivo linha a linha, com limite por linha. O fim antes da
// linha final é arquivo cortado.
type lineReader struct{ r *bufio.Reader }

func (l *lineReader) next() ([]byte, error) {
	var out []byte
	for {
		part, err := l.r.ReadSlice('\n')
		out = append(out, part...)
		if len(out) > maxImportLine {
			return nil, badExport("registro grande demais")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, badExport("arquivo cortado ou corrompido")
		}
		if out = bytes.TrimSpace(out); len(out) == 0 {
			return nil, badExport("linha vazia")
		}
		return out, nil
	}
}
