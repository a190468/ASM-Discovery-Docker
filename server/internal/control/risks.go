package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// InternetDBURL é o Shodan InternetDB, gratuito e sem chave (o mesmo da
// v0.8.5). Só recebe o IP público da rede, e só com o consentimento dela.
const InternetDBURL = "https://internetdb.shodan.io/"

const internetDBTimeout = 20 * time.Second

// ErrNoRiskTasks indica que nenhum agente conectado tem o que verificar e a
// internet não foi pedida (sem portas abertas conhecidas: sondar portas antes).
var ErrNoRiskTasks = errors.New("nada a verificar: sonde as portas antes")

// RiskRequest é uma verificação de riscos enviada a um agente.
type RiskRequest struct {
	AgentID  string `json:"agent_id"`
	CheckID  string `json:"check_id"`
	Tasks    int    `json:"tasks"`
	Devices  int    `json:"devices"`
	PublicIP bool   `json:"public_ip"`
}

// RunRisks manda RISK_CHECK aos agentes conectados da rede com as checagens
// das portas abertas conhecidas. O IP público (para o InternetDB) só é pedido
// com o consentimento da rede, e só a um agente.
func (c *Control) RunRisks(ctx context.Context, networkID string) ([]RiskRequest, error) {
	h := c.sender()
	if h == nil {
		return nil, ErrNoAgent
	}
	connected := map[string]bool{}
	for _, a := range h.List() {
		if a.Connected {
			connected[a.ID] = true
		}
	}
	list, err := c.engine.NetworkAgents(ctx, networkID)
	if err != nil {
		return nil, err
	}
	consent, err := c.engine.InternetConsent(ctx, networkID)
	if err != nil {
		return nil, err
	}
	wantIP := consent == "1"
	var out []RiskRequest
	anyAgent := false
	for _, a := range list {
		if !connected[a.ID] {
			continue
		}
		anyAgent = true
		tasks, devices, err := c.engine.RiskTasks(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		if len(tasks) == 0 && !wantIP {
			continue
		}
		req := RiskRequest{AgentID: a.ID, CheckID: proto.NewID("risk"), Tasks: len(tasks), Devices: devices, PublicIP: wantIP}
		if tasks == nil {
			tasks = []proto.RiskTask{}
		}
		if _, err := h.Send(ctx, a.ID, proto.TypeRiskCheck, proto.RiskCheck{CheckID: req.CheckID, Tasks: tasks, PublicIP: wantIP}); err != nil {
			c.log.Warn("RISK_CHECK não enviado", "agent_id", a.ID, "err", err)
			continue
		}
		out = append(out, req)
		c.broker.Publish(Event{Type: EventRiskStarted, NetworkID: networkID, AgentID: a.ID, CheckID: req.CheckID})
		wantIP = false // um IP público por rede basta
	}
	if len(out) == 0 {
		if anyAgent {
			return nil, ErrNoRiskTasks
		}
		return nil, ErrNoAgent
	}
	return out, nil
}

// afterRisk avisa a UI e, se o agente trouxe o IP público e a rede consentiu,
// consulta o InternetDB (fora da leitura do WebSocket do agente).
func (c *Control) afterRisk(ctx context.Context, netID, agentID string, r *proto.Result) {
	var rr proto.RiskResult
	_ = json.Unmarshal(r.Data, &rr)
	c.broker.Publish(Event{Type: EventRiskFinished, NetworkID: netID, AgentID: agentID, CheckID: rr.CheckID})
	if rr.PublicIP == nil || rr.PublicIP.Status != proto.PublicIPOK {
		return
	}
	ip := rr.PublicIP.IP
	if a, err := netip.ParseAddr(ip); err != nil || !a.IsGlobalUnicast() || a.IsPrivate() {
		c.log.Warn("IP público inválido; InternetDB não consultado", "ip", ip)
		return
	}
	if consent, err := c.engine.InternetConsent(ctx, netID); err != nil || consent != "1" {
		return
	}
	go func() {
		ctx := context.WithoutCancel(ctx)
		status, db, ferr := c.queryInternetDB(ctx, ip)
		msg := ""
		if ferr != nil {
			msg = ferr.Error()
		}
		if err := c.engine.ApplyInternet(ctx, netID, ip, status, db, msg); err != nil {
			c.log.Warn("InternetDB não gravado", "err", err)
			return
		}
		c.broker.Publish(Event{Type: EventInternetFinished, NetworkID: netID, CheckID: rr.CheckID})
	}()
}

// SetInternetDB troca o endereço e o cliente HTTP do InternetDB (testes).
func (c *Control) SetInternetDB(baseURL string, client *http.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inetURL, c.inetClient = baseURL, client
}

func (c *Control) queryInternetDB(ctx context.Context, ip string) (int, *inventory.InternetDB, error) {
	c.mu.Lock()
	base, client := c.inetURL, c.inetClient
	c.mu.Unlock()
	if base == "" {
		base = InternetDBURL
	}
	if client == nil {
		client = &http.Client{Timeout: internetDBTimeout}
	}
	ctx, cancel := context.WithTimeout(ctx, internetDBTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+ip, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "asm-server")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("InternetDB: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("InternetDB: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	var db inventory.InternetDB
	if err := json.Unmarshal(body, &db); err != nil {
		return 0, nil, fmt.Errorf("InternetDB: resposta ilegível: %w", err)
	}
	return resp.StatusCode, &db, nil
}
