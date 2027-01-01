package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Aparelhos autorizados (Marco 3), como no ASM v0.8.5 (Inventory.xojo_code:
// ApproveAll, SetApproval, SyncApproval, ApprovalCounts, MergeSuggestions,
// MergeAssets, RejectMerge). Regras em /mnt/project-files/xojo-v085/autorizados.md.
//
//   - Sem aprovação gravada (baselines), nada vira "fora da lista".
//   - "Aprovar todos os atuais" autoriza todo aparelho não mesclado da rede,
//     menos os não reconhecidos e o próprio agente (o "Este Mac" do original).
//   - Depois de cada varredura, aparelho presente sem situação na lista vira
//     pending, ganha um evento no histórico e um achado médio.
//   - "Não reconheço" abre um achado alto; autorizar ou retirar resolve.
//   - Mesclar só junta registros que nunca estiveram online ao mesmo tempo ou
//     placas da mesma máquina (cards.go); o
//     registro antigo fica com nome, responsável, aprovação e histórico.

// Situações em device_approvals.status.
const (
	ApprovalAuthorized   = "authorized"
	ApprovalPending      = "pending"
	ApprovalUnrecognized = "unrecognized"
	ApprovalRemoved      = "removed"
)

// Eventos de usuário e de sistema no histórico (além dos da varredura).
const (
	OriginUser   = "user"
	OriginSystem = "system"

	EventApproval = "approval" // field approval: old → status; ref = quem decidiu
	EventMerged   = "merged"   // field merged_from (no que fica) ou merged_into (no que sai); ref = motivos
	EventEdited   = "edited"   // field = campo do usuário
)

// RuleNotApproved é o achado de aparelho fora da lista ou não reconhecido
// (check_id nao_autorizado do original).
const RuleNotApproved = "not_approved"

// ApprovalAbsentAfter: autorizado ausente há mais que isso conta como
// "ausente há 7 dias ou mais".
const ApprovalAbsentAfter = 7 * 24 * time.Hour

// ErrConflict indica uma operação que não se aplica ao estado atual (ex.:
// mesclar um aparelho com ele mesmo ou com outro de outra rede).
var ErrConflict = errors.New("operação não se aplica")

// notAgent exclui o aparelho que é o próprio agente (no original, "Este Mac").
const notAgent = `NOT EXISTS (SELECT 1 FROM agent_scopes s WHERE s.router_id = d.router_id AND (s.agent_ip = d.current_ip
	OR s.agent_ip IN (SELECT c.ip FROM device_cards c WHERE c.device_id = d.id)))`

// Baseline é a aprovação da lista com o cliente.
type Baseline struct {
	ApprovedAt  string `json:"approved_at"`
	ApprovedBy  string `json:"approved_by"`
	Technician  string `json:"technician"`
	Note        string `json:"note"`
	DeviceCount int    `json:"device_count"`
}

// DeviceApproval é a situação de um aparelho na lista.
type DeviceApproval struct {
	DeviceID  string `json:"device_id"`
	Status    string `json:"status"`
	DecidedAt string `json:"decided_at"`
	DecidedBy string `json:"decided_by"`
	Note      string `json:"note"`
	FlaggedAt string `json:"flagged_at,omitempty"`
}

// ApprovalCounts são os números do topo da tela e do selo da barra lateral.
type ApprovalCounts struct {
	Authorized   int `json:"authorized"`
	Pending      int `json:"pending"`      // pending que não está ausente
	Unrecognized int `json:"unrecognized"` //
	Absent       int `json:"absent"`       // autorizados ausentes há 7+ dias
}

// MergeSuggestion é um par "provavelmente o mesmo aparelho" (MAC privado que trocou).
type MergeSuggestion struct {
	OldID      string   `json:"old_id"` // fica
	NewID      string   `json:"new_id"` // é juntado no antigo
	Score      int      `json:"score"`
	Why        []string `json:"why"`        // mdns | hostname | name | vendor | model | type | ports | ip
	Confidence string   `json:"confidence"` // high | medium | low
}

// Approvals é o que a tela Aparelhos autorizados mostra.
type Approvals struct {
	Baseline *Baseline         `json:"baseline"`
	Counts   ApprovalCounts    `json:"counts"`
	Devices  []DeviceApproval  `json:"devices"`
	Merges   []MergeSuggestion `json:"merges"`
}

// Approvals devolve a aprovação da rede, a situação de cada aparelho e as
// sugestões de mesclagem.
func (e *Engine) Approvals(ctx context.Context, networkID string) (*Approvals, error) {
	out := &Approvals{Devices: []DeviceApproval{}, Merges: []MergeSuggestion{}}
	b, err := e.baseline(ctx, e.db, networkID)
	if err != nil {
		return nil, err
	}
	out.Baseline = b
	if out.Counts, err = e.ApprovalCounts(ctx, networkID); err != nil {
		return nil, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT p.device_id, p.status, p.decided_at, COALESCE(p.decided_by,''), COALESCE(p.note,''),
		COALESCE(p.flagged_at,'') FROM device_approvals p JOIN devices d ON d.id = p.device_id
		WHERE p.network_id = ? AND d.merged_into IS NULL ORDER BY p.device_id`, networkID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a DeviceApproval
		if err := rows.Scan(&a.DeviceID, &a.Status, &a.DecidedAt, &a.DecidedBy, &a.Note, &a.FlaggedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out.Devices = append(out.Devices, a)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out.Merges, err = e.MergeSuggestions(ctx, networkID); err != nil {
		return nil, err
	}
	return out, nil
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (e *Engine) baseline(ctx context.Context, q querier, networkID string) (*Baseline, error) {
	var b Baseline
	err := q.QueryRowContext(ctx, `SELECT approved_at, COALESCE(approved_by,''), COALESCE(technician,''), COALESCE(note,''), device_count
		FROM baselines WHERE network_id = ?`, networkID).Scan(&b.ApprovedAt, &b.ApprovedBy, &b.Technician, &b.Note, &b.DeviceCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// ApprovalCounts conta autorizados, pendentes (presentes), não reconhecidos e
// autorizados ausentes há 7 dias ou mais (ApprovalCounts do original).
func (e *Engine) ApprovalCounts(ctx context.Context, networkID string) (ApprovalCounts, error) {
	var c ApprovalCounts
	week := store.FormatTime(e.now().Add(-ApprovalAbsentAfter))
	err := e.db.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE p.status = 'authorized'),
		COUNT(*) FILTER (WHERE p.status = 'pending' AND d.presence_state <> 'absent'),
		COUNT(*) FILTER (WHERE p.status = 'unrecognized'),
		COUNT(*) FILTER (WHERE p.status = 'authorized' AND d.presence_state = 'absent' AND d.last_seen_at < ?)
		FROM device_approvals p JOIN devices d ON d.id = p.device_id
		WHERE p.network_id = ? AND d.merged_into IS NULL`, week, networkID).
		Scan(&c.Authorized, &c.Pending, &c.Unrecognized, &c.Absent)
	return c, err
}

// ApproveInput são os campos do "Aprovar os aparelhos atuais?".
type ApproveInput struct {
	ApprovedBy, Technician, Note string
	ActorUserID                  string
}

// ApproveAll grava a fotografia da rede e autoriza todo aparelho não mesclado
// dela, menos os não reconhecidos e o agente. Sem evento por aparelho, para
// não encher o histórico: a aprovação fica em baselines. Devolve quantos
// aparelhos entraram na lista.
func (e *Engine) ApproveAll(ctx context.Context, networkID string, in ApproveInput) (int, error) {
	now := e.nowStr()
	n := 0
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT d.id FROM devices d JOIN routers r ON r.id = d.router_id
			LEFT JOIN device_approvals p ON p.device_id = d.id
			WHERE r.network_id = ? AND d.merged_into IS NULL AND `+notAgent+` AND COALESCE(p.status,'') <> 'unrecognized'
			ORDER BY d.id`, networkID)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_approvals (device_id, network_id, status, decided_at, decided_by, note, actor_user_id)
				VALUES (?, ?, 'authorized', ?, ?, 'aprovação geral', ?)
				ON CONFLICT(device_id) DO UPDATE SET status = 'authorized', decided_at = excluded.decided_at,
					decided_by = excluded.decided_by, note = excluded.note, actor_user_id = excluded.actor_user_id`,
				id, networkID, now, nullStr(in.ApprovedBy), nullStr(in.ActorUserID)); err != nil {
				return err
			}
			if err := setFinding(ctx, tx, networkID, id, RuleNotApproved, nil, false, now); err != nil {
				return err
			}
		}
		n = len(ids)
		_, err = tx.ExecContext(ctx, `INSERT INTO baselines (network_id, approved_at, approved_by, technician, note, device_count, actor_user_id)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id) DO UPDATE SET approved_at = excluded.approved_at, approved_by = excluded.approved_by,
				technician = excluded.technician, note = excluded.note, device_count = excluded.device_count,
				actor_user_id = excluded.actor_user_id`,
			networkID, now, nullStr(in.ApprovedBy), nullStr(in.Technician), nullStr(in.Note), n, nullStr(in.ActorUserID))
		return err
	})
	return n, err
}

// SetApprovalInput é uma decisão sobre um aparelho.
type SetApprovalInput struct {
	Status      string // authorized | unrecognized | removed
	DecidedBy   string // authorized: o responsável (como no original); unrecognized: quem conferiu
	Note        string
	ActorUserID string
	// Só para authorized: nome e responsável que o cliente reconhece. nil = não muda.
	Name, Owner *string
}

// SetApproval grava a decisão, o evento no histórico e abre ou resolve o achado.
// Devolve a situação anterior ("" se não havia).
func (e *Engine) SetApproval(ctx context.Context, deviceID string, in SetApprovalInput) (old string, err error) {
	switch in.Status {
	case ApprovalAuthorized, ApprovalUnrecognized, ApprovalRemoved:
	default:
		return "", ErrConflict
	}
	now := e.nowStr()
	err = e.db.Tx(ctx, func(tx *sql.Tx) error {
		var netID, ip, mac, custName, owner string
		err := tx.QueryRowContext(ctx, `SELECT r.network_id, COALESCE(d.current_ip,''), COALESCE(d.current_mac,''),
			COALESCE(d.custom_name,''), COALESCE(d.owner,''), COALESCE(p.status,'')
			FROM devices d JOIN routers r ON r.id = d.router_id LEFT JOIN device_approvals p ON p.device_id = d.id
			WHERE d.id = ? AND d.merged_into IS NULL`, deviceID).Scan(&netID, &ip, &mac, &custName, &owner, &old)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if in.Status == ApprovalAuthorized {
			if err := setUserField(ctx, tx, deviceID, "custom_name", custName, in.Name, now); err != nil {
				return err
			}
			if err := setUserField(ctx, tx, deviceID, "owner", owner, in.Owner, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_approvals (device_id, network_id, status, decided_at, decided_by, note, actor_user_id)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id) DO UPDATE SET status = excluded.status, decided_at = excluded.decided_at,
				decided_by = excluded.decided_by, note = excluded.note, actor_user_id = excluded.actor_user_id`,
			deviceID, netID, in.Status, now, nullStr(in.DecidedBy), nullStr(in.Note), nullStr(in.ActorUserID)); err != nil {
			return err
		}
		if in.Status == ApprovalUnrecognized {
			detail := map[string]any{"status": ApprovalUnrecognized, "ip": ip, "mac": mac, "by": in.DecidedBy, "note": in.Note}
			if err := setFinding(ctx, tx, netID, deviceID, RuleNotApproved, &findingSpec{
				Severity: "high", Confidence: "certain", Source: "devices", Detail: detail}, true, now); err != nil {
				return err
			}
		} else if err := setFinding(ctx, tx, netID, deviceID, RuleNotApproved, nil, false, now); err != nil {
			return err
		}
		return insertHistory(ctx, tx, deviceID, now, now, OriginUser, EventApproval, "approval", old, in.Status, in.DecidedBy)
	})
	return old, err
}

// setUserField muda um campo do usuário e grava "edited" no histórico, como o
// SetUserField do original. A linha do tempo não mostra edições.
func setUserField(ctx context.Context, tx *sql.Tx, deviceID, col, old string, v *string, now string) error {
	if v == nil || strings.TrimSpace(*v) == old {
		return nil
	}
	nv := strings.TrimSpace(*v)
	var q string
	switch col { // só colunas fixas deste pacote
	case "custom_name":
		q = `UPDATE devices SET custom_name = ? WHERE id = ?`
	case "owner":
		q = `UPDATE devices SET owner = ? WHERE id = ?`
	case "custom_type":
		q = `UPDATE devices SET custom_type = ? WHERE id = ?`
	case "room":
		q = `UPDATE devices SET room = ? WHERE id = ?`
	case "purchase_ym":
		q = `UPDATE devices SET purchase_ym = ? WHERE id = ?`
	case "notes":
		q = `UPDATE devices SET notes = ? WHERE id = ?`
	case "criticality":
		q = `UPDATE devices SET criticality = ? WHERE id = ?`
	case "impact":
		q = `UPDATE devices SET impact = ? WHERE id = ?`
	case "leak":
		q = `UPDATE devices SET leak = ? WHERE id = ?`
	case "leak_data":
		q = `UPDATE devices SET leak_data = ? WHERE id = ?`
	default:
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, q, nullStr(nv), deviceID); err != nil {
		return err
	}
	return insertHistory(ctx, tx, deviceID, now, now, OriginUser, EventEdited, col, old, nv, "")
}

// syncApproval roda depois de cada varredura aplicada (SyncApproval do
// original): com a rede aprovada, todo aparelho presente sem situação na lista
// vira pending, com evento e achado médio. Devolve os aparelhos marcados agora.
func (e *Engine) syncApproval(ctx context.Context, tx *sql.Tx, networkID, observed string) ([]string, error) {
	b, err := e.baseline(ctx, tx, networkID)
	if err != nil || b == nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT d.id, COALESCE(d.current_ip,''), COALESCE(d.current_mac,''),
		COALESCE((SELECT m.is_private_mac FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac), 0)
		FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND d.presence_state <> 'absent' AND `+notAgent+`
		  AND NOT EXISTS (SELECT 1 FROM device_approvals p WHERE p.device_id = d.id)
		ORDER BY d.first_seen_at, d.id`, networkID)
	if err != nil {
		return nil, err
	}
	type dev struct {
		id, ip, mac string
		private     bool
	}
	var list []dev
	for rows.Next() {
		var d dev
		if err := rows.Scan(&d.id, &d.ip, &d.mac, &d.private); err != nil {
			_ = rows.Close()
			return nil, err
		}
		list = append(list, d)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := e.nowStr()
	var flagged []string
	for _, d := range list {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_approvals (device_id, network_id, status, decided_at, flagged_at)
			VALUES (?, ?, 'pending', ?, ?) ON CONFLICT(device_id) DO NOTHING`, d.id, networkID, now, observed); err != nil {
			return nil, err
		}
		if err := insertHistory(ctx, tx, d.id, now, observed, OriginSystem, EventApproval, "approval", "", ApprovalPending, b.ApprovedAt); err != nil {
			return nil, err
		}
		detail := map[string]any{"status": ApprovalPending, "ip": d.ip, "mac": d.mac, "private_mac": d.private, "baseline_at": b.ApprovedAt}
		if err := setFinding(ctx, tx, networkID, d.id, RuleNotApproved, &findingSpec{
			Severity: "medium", Confidence: "certain", Source: "devices", Detail: detail}, true, now); err != nil {
			return nil, err
		}
		flagged = append(flagged, d.id)
	}
	if len(flagged) > 0 {
		e.log.Info("autorizados: aparelho(s) fora da lista aprovada", "network", networkID, "count", len(flagged))
	}
	return flagged, nil
}

// findingSpec são os dados de um achado aberto.
type findingSpec struct {
	Severity, Confidence, Source string
	Detail                       map[string]any
}

// setFinding abre (ou atualiza e reabre) um achado, ou resolve o que estava
// aberto (SetFindingOpen do original).
func setFinding(ctx context.Context, tx *sql.Tx, networkID, deviceID, rule string, spec *findingSpec, open bool, now string) error {
	var id int64
	var status string
	err := tx.QueryRowContext(ctx, `SELECT id, status FROM findings
		WHERE network_id = ? AND COALESCE(device_id,'') = ? AND rule_key = ? AND target = ''`, networkID, deviceID, rule).Scan(&id, &status)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !open {
		if exists && status == "open" {
			_, err = tx.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?`, now, id)
			return err
		}
		return nil
	}
	detail, err := json.Marshal(spec.Detail)
	if err != nil {
		return err
	}
	if !exists {
		_, err = tx.ExecContext(ctx, `INSERT INTO findings (network_id, device_id, rule_key, severity, confidence, source, status,
			detail_json, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)`,
			networkID, nullStr(deviceID), rule, spec.Severity, spec.Confidence, spec.Source, string(detail), now, now)
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE findings SET severity = ?, confidence = ?, source = ?, detail_json = ?, status = 'open',
		last_seen_at = ?, resolved_at = NULL WHERE id = ?`, spec.Severity, spec.Confidence, spec.Source, string(detail), now, id)
	return err
}

// Finding é um achado (para testes e, depois, a Central de riscos).
type Finding struct {
	ID         int64          `json:"id"`
	DeviceID   string         `json:"device_id,omitempty"`
	RuleKey    string         `json:"rule_key"`
	Target     string         `json:"target,omitempty"`
	Severity   string         `json:"severity"`
	Confidence string         `json:"confidence"`
	Source     string         `json:"source"`
	Status     string         `json:"status"`
	Detail     map[string]any `json:"detail"`
	FirstSeen  string         `json:"first_seen_at"`
	ResolvedAt string         `json:"resolved_at,omitempty"`
}

// Findings lista os achados da rede, abertos primeiro.
func (e *Engine) Findings(ctx context.Context, networkID string) ([]Finding, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, COALESCE(device_id,''), rule_key, target, severity, confidence, source, status,
		COALESCE(detail_json,''), first_seen_at, COALESCE(resolved_at,'')
		FROM findings WHERE network_id = ? ORDER BY status = 'resolved', id`, networkID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Finding{}
	for rows.Next() {
		var f Finding
		var detail string
		if err := rows.Scan(&f.ID, &f.DeviceID, &f.RuleKey, &f.Target, &f.Severity, &f.Confidence, &f.Source, &f.Status, &detail,
			&f.FirstSeen, &f.ResolvedAt); err != nil {
			return nil, err
		}
		if detail != "" {
			_ = json.Unmarshal([]byte(detail), &f.Detail)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// mergeCand é um aparelho candidato a mesclagem.
type mergeCand struct {
	id, first, last, mac                string
	name, vendor, model, typ, ports, ip string
	private, hadPrivate                 bool
	names                               []string // "mdns|x" e "host|x", inclusive dos já juntados nele
}

// MergeSuggestions devolve, para cada registro com MAC privado, o melhor
// registro antigo que provavelmente é o mesmo aparelho. Só sugere: quem
// decide é o técnico. Regras do original: o antigo também tem (ou teve) MAC
// privado; o antigo sumiu antes de o novo aparecer; algo além do MAC bate.
// Pontos: nome mDNS 4, hostname/NetBIOS 4, nome detectado 2 (só sem nome
// igual), fabricante 1, modelo 1, tipo 1, portas 1, IP 1. Confiança alta com
// ≥ 5 e nome, média com ≥ 3, baixa abaixo disso.
func (e *Engine) MergeSuggestions(ctx context.Context, networkID string) ([]MergeSuggestion, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, d.first_seen_at, d.last_seen_at, COALESCE(d.current_mac,''),
		LOWER(COALESCE(d.detected_name,'')), LOWER(COALESCE(d.vendor,'')), LOWER(COALESCE(d.detected_model,'')),
		COALESCE(d.detected_type,''), COALESCE(d.current_ip,''),
		COALESCE((SELECT m.is_private_mac FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac), 0),
		EXISTS (SELECT 1 FROM device_macs m JOIN devices x ON x.id = m.device_id
			WHERE (x.id = d.id OR x.merged_into = d.id) AND m.is_private_mac = 1),
		COALESCE((SELECT GROUP_CONCAT(pp, ' ') FROM (SELECT p.proto || '/' || p.port AS pp FROM port_states p
			WHERE p.device_id = d.id AND p.state IN ('open','miss1') ORDER BY p.proto, p.port)), '')
		FROM devices d JOIN routers r ON r.id = d.router_id
		WHERE r.network_id = ? AND d.merged_into IS NULL AND `+notAgent+` ORDER BY d.first_seen_at, d.id`, networkID)
	if err != nil {
		return nil, err
	}
	var cands []*mergeCand
	byID := map[string]*mergeCand{}
	for rows.Next() {
		c := &mergeCand{}
		if err := rows.Scan(&c.id, &c.first, &c.last, &c.mac, &c.name, &c.vendor, &c.model, &c.typ, &c.ip,
			&c.private, &c.hadPrivate, &c.ports); err != nil {
			_ = rows.Close()
			return nil, err
		}
		cands = append(cands, c)
		byID[c.id] = c
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Nomes (hostname mDNS e NetBIOS) de cada registro e dos já juntados nele.
	nrows, err := e.db.QueryContext(ctx, `SELECT COALESCE(d.merged_into, d.id), LOWER(COALESCE(d.detected_hostname,'')), LOWER(COALESCE(d.detected_netbios,''))
		FROM devices d JOIN routers r ON r.id = d.router_id WHERE r.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var owner, host, nb string
		if err := nrows.Scan(&owner, &host, &nb); err != nil {
			_ = nrows.Close()
			return nil, err
		}
		if c := byID[owner]; c != nil {
			if host != "" && !slices.Contains(c.names, "mdns|"+host) {
				c.names = append(c.names, "mdns|"+host)
			}
			if nb != "" && !slices.Contains(c.names, "host|"+nb) {
				c.names = append(c.names, "host|"+nb)
			}
		}
	}
	_ = nrows.Close()
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	rejects := map[[2]string]bool{}
	rrows, err := e.db.QueryContext(ctx, `SELECT device_a, device_b FROM merge_rejects`)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var a, b string
		if err := rrows.Scan(&a, &b); err != nil {
			_ = rrows.Close()
			return nil, err
		}
		rejects[[2]string{a, b}] = true
	}
	_ = rrows.Close()
	if err := rrows.Err(); err != nil {
		return nil, err
	}

	// Placas da mesma máquina primeiro: é o sinal mais forte.
	out, err := e.cardSuggestions(ctx, networkID, rejects)
	if err != nil {
		return nil, err
	}
	for _, b := range cands {
		if !b.private {
			continue
		}
		var best *mergeCand
		bestScore := 0
		var bestWhy []string
		bestName := false
		for _, a := range cands {
			if a == b || (!a.private && !a.hadPrivate) || a.last >= b.first {
				continue
			}
			if rejects[[2]string{a.id, b.id}] || rejects[[2]string{b.id, a.id}] {
				continue
			}
			score, why, nameHit := mergeScore(a, b)
			if score < 2 || (score < 4 && !nameHit && a.ip != b.ip) {
				continue
			}
			if score > bestScore {
				best, bestScore, bestWhy, bestName = a, score, why, nameHit
			}
		}
		if best == nil {
			continue
		}
		conf := "low"
		switch {
		case bestScore >= 5 && bestName:
			conf = "high"
		case bestScore >= 3:
			conf = "medium"
		}
		out = append(out, MergeSuggestion{OldID: best.id, NewID: b.id, Score: bestScore, Why: bestWhy, Confidence: conf})
	}
	return out, nil
}

func mergeScore(a, b *mergeCand) (score int, why []string, nameHit bool) {
	for _, x := range b.names {
		if !slices.Contains(a.names, x) {
			continue
		}
		key := "hostname"
		if strings.HasPrefix(x, "mdns|") {
			key = "mdns"
		}
		if !slices.Contains(why, key) {
			score += 4
			why = append(why, key)
		}
		nameHit = true
	}
	if !nameHit && a.name != "" && a.name == b.name {
		score += 2
		why = append(why, "name")
		nameHit = true
	}
	if a.vendor != "" && a.vendor == b.vendor {
		score++
		why = append(why, "vendor")
	}
	if a.model != "" && a.model == b.model {
		score++
		why = append(why, "model")
	}
	if a.typ != "" && a.typ != "Desconhecido" && a.typ == b.typ {
		score++
		why = append(why, "type")
	}
	if a.ports != "" && a.ports == b.ports {
		score++
		why = append(why, "ports")
	}
	if a.ip != "" && a.ip == b.ip {
		score++
		why = append(why, "ip")
	}
	return score, why, nameHit
}

// MergeInput é um pedido de mesclagem: from (registro novo) é juntado em to
// (registro antigo, que fica).
type MergeInput struct {
	From, To    string
	Why         []string // motivos da sugestão (vão para o histórico)
	ActorUserID string
}

var mergeWhyKeys = []string{"mdns", "hostname", "name", "vendor", "model", "type", "ports", "ip", WhyCards}

// MergeDevices junta from em to (MergeAssets do original). to fica com nome,
// responsável, aprovação e histórico, e passa a ter o IP, o MAC, as portas e a
// presença atuais de from. from não é apagado: fica com merged_into, e o
// histórico dele aparece junto no de to. Os dois têm de ser da mesma rede.
func (e *Engine) MergeDevices(ctx context.Context, networkID string, in MergeInput) error {
	if in.From == "" || in.To == "" || in.From == in.To {
		return ErrConflict
	}
	var why []string
	for _, w := range in.Why {
		if slices.Contains(mergeWhyKeys, w) && !slices.Contains(why, w) {
			why = append(why, w)
		}
	}
	now := e.nowStr()
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{in.From, in.To} {
			var net string
			err := tx.QueryRowContext(ctx, `SELECT r.network_id FROM devices d JOIN routers r ON r.id = d.router_id
				WHERE d.id = ? AND d.merged_into IS NULL`, id).Scan(&net)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && net != networkID) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		same, err := overlapping(ctx, tx, in.From, in.To)
		if err != nil {
			return err
		}
		if !same {
			why = slices.DeleteFunc(why, func(w string) bool { return w == WhyCards })
		}
		return mergeDevicesTx(ctx, tx, in.From, in.To, why, now)
	})
}

// mergeDevicesTx junta from em to dentro de tx (corpo de MergeDevices, também
// usado por RouterReplace). Não confere a rede: quem chama já conferiu.
func mergeDevicesTx(ctx context.Context, tx *sql.Tx, from, to string, why []string, now string) error {
	fromMain, err := loadMain(ctx, tx, from)
	if err != nil {
		return err
	}
	toMain, err := loadMain(ctx, tx, to)
	if err != nil {
		return err
	}
	// Placas da mesma máquina: as portas de uma não fecham as da outra.
	sameHost := slices.Contains(why, WhyCards)
	if !sameHost {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_cards WHERE device_id IN (?, ?)`, from, to).Scan(&n); err != nil {
			return err
		}
		sameHost = n > 0
	}
	if sameHost {
		if _, err := tx.ExecContext(ctx, `DELETE FROM port_states WHERE device_id = ? AND state NOT IN ('open','miss1')
			AND (proto || '/' || port) IN (SELECT proto || '/' || port FROM port_states WHERE device_id = ?)`, from, to); err != nil {
			return err
		}
	}
	// Dados do usuário: os do antigo mandam; o que faltar vem do novo.
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET
		custom_name = COALESCE(NULLIF(custom_name,''), (SELECT custom_name FROM devices WHERE id = ?)),
		custom_type = COALESCE(NULLIF(custom_type,''), (SELECT custom_type FROM devices WHERE id = ?)),
		room = COALESCE(NULLIF(room,''), (SELECT room FROM devices WHERE id = ?)),
		owner = COALESCE(NULLIF(owner,''), (SELECT owner FROM devices WHERE id = ?)),
		purchase_ym = COALESCE(NULLIF(purchase_ym,''), (SELECT purchase_ym FROM devices WHERE id = ?)),
		notes = COALESCE(NULLIF(notes,''), (SELECT notes FROM devices WHERE id = ?)),
		-- O texto acompanha o nível: os dois vêm do mesmo registro.
		impact = CASE WHEN criticality IS NULL THEN (SELECT impact FROM devices WHERE id = ?) ELSE impact END,
		criticality = COALESCE(criticality, (SELECT criticality FROM devices WHERE id = ?)),
		leak_data = CASE WHEN leak IS NULL THEN (SELECT leak_data FROM devices WHERE id = ?) ELSE leak_data END,
		leak = COALESCE(leak, (SELECT leak FROM devices WHERE id = ?)),
		is_favorite = MAX(is_favorite, (SELECT is_favorite FROM devices WHERE id = ?))
		WHERE id = ?`, from, from, from, from, from, from, from, from, from, from, from, to); err != nil {
		return err
	}
	// Situação atual: vem do registro visto por último (o novo). Campos
	// detectados vazios no antigo são preenchidos pelo novo.
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET
		router_id = (SELECT router_id FROM devices WHERE id = ?),
		current_ip = COALESCE(NULLIF((SELECT current_ip FROM devices WHERE id = ?),''), current_ip),
		current_mac = COALESCE(NULLIF((SELECT current_mac FROM devices WHERE id = ?),''), current_mac),
		presence_state = (SELECT presence_state FROM devices WHERE id = ?),
		missed_scans = (SELECT missed_scans FROM devices WHERE id = ?),
		last_latency_ms = (SELECT last_latency_ms FROM devices WHERE id = ?),
		ports_checked_at = COALESCE((SELECT ports_checked_at FROM devices WHERE id = ?), ports_checked_at),
		ports_checked_ip = COALESCE((SELECT ports_checked_ip FROM devices WHERE id = ?), ports_checked_ip),
		detected_name = COALESCE(NULLIF(detected_name,''), (SELECT detected_name FROM devices WHERE id = ?)),
		detected_hostname = COALESCE(NULLIF(detected_hostname,''), (SELECT detected_hostname FROM devices WHERE id = ?)),
		detected_netbios = COALESCE(NULLIF(detected_netbios,''), (SELECT detected_netbios FROM devices WHERE id = ?)),
		detected_model = COALESCE(NULLIF(detected_model,''), (SELECT detected_model FROM devices WHERE id = ?)),
		vendor = COALESCE(NULLIF(vendor,''), (SELECT vendor FROM devices WHERE id = ?)),
		is_gateway = MAX(is_gateway, (SELECT is_gateway FROM devices WHERE id = ?)),
		first_seen_at = MIN(first_seen_at, (SELECT first_seen_at FROM devices WHERE id = ?)),
		last_seen_at = MAX(last_seen_at, (SELECT last_seen_at FROM devices WHERE id = ?)),
		seen_count = seen_count + (SELECT seen_count FROM devices WHERE id = ?)
		WHERE id = ?`,
		from, from, from, from, from, from, from, from, from, from, from, from, from, from, from, from, from, to); err != nil {
		return err
	}
	// MACs do novo passam a identificar o antigo (a próxima varredura acha o antigo).
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_macs (mac, device_id, is_private_mac, link_reason, first_seen_at, last_seen_at)
		SELECT mac, ?, is_private_mac, 'manual_merge', first_seen_at, last_seen_at FROM device_macs WHERE device_id = ?
		ON CONFLICT(mac, device_id) DO UPDATE SET last_seen_at = MAX(device_macs.last_seen_at, excluded.last_seen_at)`, to, from); err != nil {
		return err
	}
	// Portas: as do novo substituem as do antigo.
	if _, err := tx.ExecContext(ctx, `DELETE FROM port_states WHERE device_id = ?
		AND (proto || '/' || port) IN (SELECT proto || '/' || port FROM port_states WHERE device_id = ?)`, to, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE port_states SET device_id = ? WHERE device_id = ?`, to, from); err != nil {
		return err
	}
	// Achados: "fora da lista" do novo é resolvido; os demais passam para o
	// antigo quando ele ainda não tem o mesmo.
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = ?
		WHERE device_id = ? AND rule_key = ? AND status = 'open'`, now, from, RuleNotApproved); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE findings SET device_id = ? WHERE device_id = ? AND rule_key <> ?`,
		to, from, RuleNotApproved); err != nil {
		return err
	}
	// O que sobrou no novo é repetido: aberto em um, fica aberto uma vez só.
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = 'open', resolved_at = NULL WHERE device_id = ? AND status = 'resolved'
		AND EXISTS (SELECT 1 FROM findings f WHERE f.device_id = ? AND f.status = 'open' AND f.network_id = findings.network_id
			AND f.rule_key = findings.rule_key AND f.target = findings.target)`, to, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE device_id = ? AND rule_key <> ?`, from, RuleNotApproved); err != nil {
		return err
	}
	// Aprovação: a do antigo vale; se ele não tinha, herda a do novo.
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO device_approvals (device_id, network_id, status, decided_at, decided_by, note, flagged_at, actor_user_id)
		SELECT ?, network_id, status, decided_at, decided_by, note, flagged_at, actor_user_id FROM device_approvals WHERE device_id = ?`, to, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_approvals WHERE device_id = ?`, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET merged_into = ? WHERE id = ?`, to, from); err != nil {
		return err
	}
	if sameHost {
		if err := joinCards(ctx, tx, from, to, fromMain, toMain); err != nil {
			return err
		}
	}
	// Quem já tinha sido juntado no novo passa a apontar para o antigo.
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET merged_into = ? WHERE merged_into = ?`, to, from); err != nil {
		return err
	}
	ref := strings.Join(why, ",")
	if err := insertHistory(ctx, tx, to, now, now, OriginUser, EventMerged, "merged_from", "", from, ref); err != nil {
		return err
	}
	return insertHistory(ctx, tx, from, now, now, OriginUser, EventMerged, "merged_into", "", to, ref)
}

// RejectMerge grava "São diferentes": a sugestão deste par não volta.
func (e *Engine) RejectMerge(ctx context.Context, networkID, a, b, actorUserID string) error {
	if a == "" || b == "" || a == b {
		return ErrConflict
	}
	pair := []string{a, b}
	sort.Strings(pair)
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range pair {
			var net string
			err := tx.QueryRowContext(ctx, `SELECT r.network_id FROM devices d JOIN routers r ON r.id = d.router_id WHERE d.id = ?`, id).Scan(&net)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && net != networkID) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO merge_rejects (device_a, device_b, decided_at, actor_user_id) VALUES (?, ?, ?, ?)`,
			pair[0], pair[1], e.nowStr(), nullStr(actorUserID))
		return err
	})
}
