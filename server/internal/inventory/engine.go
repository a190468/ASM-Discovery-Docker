// Package inventory é a ingestão de resultados dos agentes e o motor de eventos
// do asm-server (ARCHITECTURE.md §3.1 Event & Alert Engine).
//
// Cada RESULT vira uma transação: o result_id entra na tabela results (dedupe
// persistido) junto com tudo o que o resultado muda (inventário, histórico,
// estados de porta). O hub só manda ACK ao agente depois do commit; se algo
// falha, nada da rodada fica gravado e o agente reenvia do buffer.
//
// As regras seguem o ASM v0.8.5 (Inventory.xojo_code), descritas em
// /mnt/project-files/xojo-v085/eventos-e-persistencia.md:
//   - presença conta rodadas executadas, não tempo: ausente na 2ª rodada seguida
//     sem resposta; "voltou" quando um ausente responde;
//   - identidade por MAC, depois órfão sem MAC no mesmo IP, depois MAC privado
//     com mesmo nome mDNS ou hostname (candidato único); duplicar é melhor que
//     fundir aparelhos diferentes;
//   - flapping não é gravado: o histórico guarda todos os eventos e o vaivém é
//     agrupado na exibição (pacote timeline).
//
// Diferença deliberada do original: com o agente offline os aparelhos do escopo
// ficam em "unknown" e nenhuma ausência é marcada até chegarem rodadas de fato
// executadas (inclusive as do buffer do agente). Um único evento agent_offline
// substitui a enxurrada de "Saiu da rede" (ARCHITECTURE.md §4.2).
package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/buildinfo"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// DefaultNetwork é a rede do modo standalone, criada pela migration 0001.
const DefaultNetwork = "net_default"

// AbsentAfter é o número de rodadas executadas seguidas sem resposta para um
// aparelho ser marcado ausente (paridade v0.8.5).
const AbsentAfter = 2

// RawRetention é por quanto tempo a evidência bruta (results.data) é guardada
// (ARCHITECTURE.md §6.6; 90 dias por paridade com a v0.8.5).
const RawRetention = 90 * 24 * time.Hour

// Estados de presença (devices.presence_state).
const (
	StateNew     = "new"
	StateOnline  = "online"
	StateAbsent  = "absent"
	StateUnknown = "unknown"
)

// Origens e tipos de evento do histórico (device_history).
const (
	OriginScan  = "scan"
	OriginProbe = "probe"

	EventNew        = "new"
	EventReturned   = "returned"
	EventAbsent     = "absent"
	EventChanged    = "changed"     // field ip ou type
	EventMACChanged = "mac_changed" // field mac
	EventPortOpened = "port_opened" // field tcp/N ou udp/N
	EventPortClosed = "port_closed"
)

// Tipos de network_events.
const (
	NetEventAgentOffline = "agent_offline"
	NetEventAgentOnline  = "agent_online"
	NetEventRouterNew    = "router_new"
	// Marco 2, PR 3: roteador que substituiu outro e roteador movido de local.
	NetEventRouterReplaced = "router_replaced"
	NetEventRouterMovedIn  = "router_moved_in"
	NetEventRouterMovedOut = "router_moved_out"
)

// Engine aplica resultados ao banco.
type Engine struct {
	db      *store.DB
	log     *slog.Logger
	now     func() time.Time
	loc     *time.Location
	version string
	vendors VendorLookup
	// requireScanAuth: ver Options.RequireScanAuth.
	requireScanAuth bool
	// kev devolve a data de entrada da CVE no catálogo KEV guardado (vazio =
	// não está ou catálogo ainda não baixado). nil = sem catálogo.
	kev atomic.Pointer[func(string) string]
}

// SetKEV liga a consulta ao catálogo KEV guardado no servidor (marca as CVEs
// do Shodan que atacantes já usam).
func (e *Engine) SetKEV(f func(cveID string) string) { e.kev.Store(&f) }

func (e *Engine) kevAdded(id string) string {
	if f := e.kev.Load(); f != nil && *f != nil {
		return (*f)(id)
	}
	return ""
}

// VendorLookup resolve o fabricante pelo MAC com a base do servidor
// (vendors.Store). "" = não sabe; aí vale o que o agente mandou.
type VendorLookup interface {
	Lookup(mac string) string
}

// Options configura o Engine.
type Options struct {
	Logger *slog.Logger
	Now    func() time.Time
	// Location é o fuso que define o "dia" dos indicadores (padrão time.Local,
	// que vem da variável TZ).
	Location *time.Location
	// Version vai na foto dos indicadores (padrão buildinfo.Version).
	Version string
	// Vendors é a base de fabricantes do servidor. nil = só a do agente.
	Vendors VendorLookup
	// RequireScanAuth liga a autorização da varredura: nenhuma rede nova entra
	// no inventário sem alguém autorizar. O asm-server sempre liga; desligado
	// só no gerador da rede de demonstração e em testes da ingestão.
	RequireScanAuth bool
}

// RequireScanAuth diz se a autorização da varredura está ligada.
func (e *Engine) RequireScanAuth() bool { return e.requireScanAuth }

// New cria o Engine sobre um banco já migrado.
func New(db *store.DB, o Options) *Engine {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	if o.Version == "" {
		o.Version = buildinfo.Version
	}
	return &Engine{db: db, log: o.Logger, now: o.Now, loc: o.Location, version: o.Version, vendors: o.Vendors,
		requireScanAuth: o.RequireScanAuth}
}

func (e *Engine) nowStr() string { return store.FormatTime(e.now()) }

// Ingest grava um resultado e aplica seus efeitos numa transação. dup indica
// que o result_id já tinha sido processado (reenvio do buffer): nada muda e o
// hub deve só reenviar o ACK. Erro = nada foi gravado; o hub não manda ACK.
//
// Payload ilegível não é erro: o resultado fica registrado (para o ACK não
// prender o buffer do agente para sempre) e o problema vai para o log.
func (e *Engine) Ingest(ctx context.Context, agentID string, r *proto.Result) (dup bool, err error) {
	observed := time.UnixMilli(r.ObservedAt).UTC()
	err = e.db.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO results
			(result_id, agent_id, kind, cmd_id, observed_at, received_at, data) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			r.ResultID, agentID, r.Kind, nullStr(r.CmdID), store.FormatTime(observed), e.nowStr(), nullStr(string(r.Data)))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			dup = true
			return nil
		}
		if err := e.ensureAgent(ctx, tx, agentID); err != nil {
			return err
		}
		switch r.Kind {
		case proto.KindScan:
			var sr proto.ScanResult
			if err := json.Unmarshal(r.Data, &sr); err != nil {
				e.log.Warn("SCAN_RESULT ilegível; registrado sem aplicar", "result_id", r.ResultID, "err", err)
				return nil
			}
			if err := e.dropUnauthorized(ctx, tx, agentID, r.ResultID, observed, &sr); err != nil {
				return err
			}
			return e.applyScan(ctx, tx, agentID, r.ResultID, observed, &sr)
		case proto.KindProbe:
			var pr proto.ProbeResult
			if err := json.Unmarshal(r.Data, &pr); err != nil {
				e.log.Warn("PROBE_RESULT ilegível; registrado sem aplicar", "result_id", r.ResultID, "err", err)
				return nil
			}
			if err := e.applyProbe(ctx, tx, agentID, r.ResultID, observed, &pr); err != nil {
				return err
			}
			// Foto do dia para os indicadores (SaveKpiSnapshot do original).
			return e.saveKPIForAgent(ctx, tx, agentID)
		case proto.KindRouter:
			var rr proto.RouterResult
			if err := json.Unmarshal(r.Data, &rr); err != nil {
				e.log.Warn("ROUTER_RESULT ilegível; registrado sem aplicar", "result_id", r.ResultID, "err", err)
				return nil
			}
			if err := e.applyRouter(ctx, tx, agentID, r.ResultID, observed, &rr); err != nil {
				return err
			}
			// Foto do dia para os indicadores (SaveKpiSnapshot do original).
			return e.saveKPIForAgent(ctx, tx, agentID)
		case proto.KindIsolation:
			var ir proto.IsolationResult
			if err := json.Unmarshal(r.Data, &ir); err != nil {
				e.log.Warn("ISOLATION_RESULT ilegível; registrado sem aplicar", "result_id", r.ResultID, "err", err)
				return nil
			}
			if err := e.applyIsolation(ctx, tx, agentID, observed, &ir); err != nil {
				return err
			}
			return e.saveKPIForAgent(ctx, tx, agentID)
		case proto.KindRisk:
			var rr proto.RiskResult
			if err := json.Unmarshal(r.Data, &rr); err != nil {
				e.log.Warn("RISK_RESULT ilegível; registrado sem aplicar", "result_id", r.ResultID, "err", err)
				return nil
			}
			if err := e.applyRisk(ctx, tx, agentID, observed, &rr); err != nil {
				return err
			}
			// Foto do dia para os indicadores (SaveKpiSnapshot do original).
			return e.saveKPIForAgent(ctx, tx, agentID)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("ingerir %s %s: %w", r.Kind, r.ResultID, err)
	}
	return dup, nil
}

// ensureAgent cria a linha do agente se ele ainda não existe no banco (ex.:
// pareado antes desta versão) e atualiza last_seen_at.
func (e *Engine) ensureAgent(ctx context.Context, tx *sql.Tx, id string) error {
	now := e.nowStr()
	_, err := tx.ExecContext(ctx, `INSERT INTO agents (id, network_id, status, last_seen_at) VALUES (?, ?, 'online', ?)
		ON CONFLICT(id) DO UPDATE SET last_seen_at = excluded.last_seen_at`, id, DefaultNetwork, now)
	return err
}

// AgentEnrolled registra um agente recém-pareado na rede padrão (bootstrap
// standalone) e a entrada de auditoria.
func (e *Engine) AgentEnrolled(ctx context.Context, id, hostname, version, sourceIP string) error {
	return e.AgentEnrolledIn(ctx, id, "", hostname, version, sourceIP)
}

// AgentEnrolledIn registra um agente recém-pareado na rede networkID (a do
// token de pareamento; vazio = rede padrão) e a entrada de auditoria.
func (e *Engine) AgentEnrolledIn(ctx context.Context, id, networkID, hostname, version, sourceIP string) error {
	if networkID == "" {
		networkID = DefaultNetwork
	}
	now := e.nowStr()
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, network_id, hostname, version, status, enrolled_at)
			VALUES (?, ?, ?, ?, 'offline', ?)
			ON CONFLICT(id) DO UPDATE SET hostname = excluded.hostname, version = excluded.version, enrolled_at = excluded.enrolled_at`,
			id, networkID, nullStr(hostname), nullStr(version), now); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]string{"hostname": hostname, "agent_version": version})
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (created_at, actor_agent_id, network_id, action, target_type, target_id, source_ip, detail_json)
			VALUES (?, ?, ?, 'agent.enrolled', 'agent', ?, ?, ?)`, now, id, networkID, id, nullStr(sourceIP), string(detail))
		return err
	})
}

// AgentConnected marca o agente online. Se ele estava offline, grava
// agent_online. Os aparelhos continuam "unknown" até a próxima rodada aplicada.
func (e *Engine) AgentConnected(ctx context.Context, id, version string, protoVersion int) error {
	now := e.nowStr()
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		var netID string
		var offlineSince sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT network_id, offline_since FROM agents WHERE id = ?`, id).Scan(&netID, &offlineSince)
		if errors.Is(err, sql.ErrNoRows) {
			netID = DefaultNetwork
		} else if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, network_id, status, version, proto_version, last_seen_at)
			VALUES (?, ?, 'online', ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET status = 'online', version = excluded.version, proto_version = excluded.proto_version,
				last_seen_at = excluded.last_seen_at, offline_since = NULL`,
			id, netID, nullStr(version), protoVersion, now); err != nil {
			return err
		}
		if offlineSince.Valid {
			return insertNetEvent(ctx, tx, netID, id, "", now, now, NetEventAgentOnline, "offline desde "+offlineSince.String)
		}
		return nil
	})
}

// AgentOffline marca o agente offline (sem mensagens além do limite, ARCHITECTURE.md
// §4.2), grava um único agent_offline e põe em "unknown" os aparelhos dos
// roteadores que ele cobre. Aparelhos já ausentes continuam ausentes. Idempotente.
func (e *Engine) AgentOffline(ctx context.Context, id string, lastSeen time.Time) error {
	now := e.nowStr()
	since := store.FormatTime(lastSeen)
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		var netID, status string
		err := tx.QueryRowContext(ctx, `SELECT network_id, status FROM agents WHERE id = ?`, id).Scan(&netID, &status)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && status == "offline") {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE agents SET status = 'offline', offline_since = ? WHERE id = ?`, since, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE devices SET presence_state = 'unknown'
			WHERE presence_state IN ('new', 'online') AND merged_into IS NULL
			  AND router_id IN (SELECT router_id FROM agent_scopes WHERE agent_id = ?)`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		return insertNetEvent(ctx, tx, netID, id, "", now, since, NetEventAgentOffline,
			fmt.Sprintf("%d aparelho(s) em estado desconhecido", n))
	})
}

// KnownAgent é um agente gravado no banco.
type KnownAgent struct {
	ID       string
	Online   bool
	LastSeen time.Time
}

// KnownAgents lista os agentes do banco (para o hub vigiar quem não reconecta
// depois de um reinício do servidor).
func (e *Engine) KnownAgents(ctx context.Context) ([]KnownAgent, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT id, status, COALESCE(last_seen_at, '') FROM agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []KnownAgent
	for rows.Next() {
		var k KnownAgent
		var status, seen string
		if err := rows.Scan(&k.ID, &status, &seen); err != nil {
			return nil, err
		}
		k.Online = status == "online"
		k.LastSeen, _ = store.ParseTime(seen)
		out = append(out, k)
	}
	return out, rows.Err()
}

// PurgeRaw apaga resultados brutos mais antigos que RawRetention. Os estados
// derivados (inventário, histórico, portas) ficam.
func (e *Engine) PurgeRaw(ctx context.Context) (int64, error) {
	cut := store.FormatTime(e.now().Add(-RawRetention))
	res, err := e.db.ExecContext(ctx, `DELETE FROM results WHERE received_at < ?`, cut)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func insertNetEvent(ctx context.Context, tx *sql.Tx, netID, agentID, routerID, created, observed, kind, detail string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO network_events (network_id, agent_id, router_id, created_at, observed_at, kind, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, netID, nullStr(agentID), nullStr(routerID), created, observed, kind, nullStr(detail))
	return err
}

func insertHistory(ctx context.Context, tx *sql.Tx, deviceID, created, observed, origin, kind, field, oldV, newV, ref string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO device_history (device_id, created_at, observed_at, origin, kind, field, old_value, new_value, ref)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, deviceID, created, observed, origin, kind, nullStr(field), nullStr(oldV), nullStr(newV), nullStr(ref))
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
