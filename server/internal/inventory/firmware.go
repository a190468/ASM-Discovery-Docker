package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// Firmware do roteador × falhas conhecidas (CVE no NVD, KEV da CISA). O
// cruzamento em si fica em fwvuln; aqui ficam o que o técnico digitou
// (modelo e versão), o último resultado e os achados router_kev e router_cve
// no aparelho do gateway.

// Regras de achado do firmware.
const (
	RuleRouterKEV = "router_kev"
	RuleRouterCVE = "router_cve"
)

// RouterFirmware é o que o técnico digitou: a versão do firmware (do painel
// ou da etiqueta) e, se o roteador não anuncia, o fabricante e o modelo.
type RouterFirmware struct {
	Vendor  string `json:"vendor,omitempty"`
	Model   string `json:"model,omitempty"`
	Version string `json:"version,omitempty"`
	At      string `json:"at,omitempty"`
	By      string `json:"by,omitempty"`
}

// ErrBadFirmware: texto grande demais ou com caracteres de controle.
var ErrBadFirmware = errors.New("campo inválido")

func firmwareKey(routerID string) string { return "router_fw." + routerID }
func vulnsKey(routerID string) string    { return "router_vulns." + routerID }

func cleanField(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return s, true
}

// SetRouterFirmware grava o que o técnico digitou. Tudo vazio apaga.
func (e *Engine) SetRouterFirmware(ctx context.Context, networkID, routerID, userID string, f RouterFirmware) (RouterFirmware, error) {
	var ok1, ok2, ok3 bool
	f.Vendor, ok1 = cleanField(f.Vendor, 60)
	f.Model, ok2 = cleanField(f.Model, 60)
	f.Version, ok3 = cleanField(f.Version, 80)
	if !ok1 || !ok2 || !ok3 {
		return RouterFirmware{}, ErrBadFirmware
	}
	if err := e.routerOf(ctx, networkID, routerID); err != nil {
		return RouterFirmware{}, err
	}
	f.At, f.By = e.nowStr(), userID
	if f.Vendor == "" && f.Model == "" && f.Version == "" {
		_, err := e.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, firmwareKey(routerID))
		return RouterFirmware{}, err
	}
	err := e.db.Tx(ctx, func(tx *sql.Tx) error { return setJSON(ctx, tx, firmwareKey(routerID), f) })
	return f, err
}

// RouterFirmwareOf lê o que o técnico digitou (nil = nada).
func (e *Engine) RouterFirmwareOf(ctx context.Context, routerID string) (*RouterFirmware, error) {
	var f RouterFirmware
	ok, err := e.getJSON(ctx, firmwareKey(routerID), &f)
	if err != nil || !ok {
		return nil, err
	}
	return &f, nil
}

// FirmwareTarget é o que dá para procurar de um roteador: fabricante e
// modelos (o digitado vale mais que o anunciado pelo UPnP) e a versão.
type FirmwareTarget struct {
	RouterID        string
	GatewayDeviceID string
	Vendor          string
	Models          []string
	Version         string
	// Source: "manual" (digitado) ou "upnp".
	Source string
}

// genericWords: palavras que o UPnP usa sem dizer o modelo ("Wireless
// Router", "Linux IGD"). Nome feito só delas não serve para procurar.
var genericWords = map[string]bool{"router": true, "gateway": true, "igd": true, "upnp": true, "internet": true, "wireless": true,
	"wifi": true, "wi": true, "fi": true, "linux": true, "miniupnpd": true, "modem": true, "residential": true, "home": true,
	"broadband": true, "access": true, "point": true, "ap": true, "device": true, "network": true, "wlan": true, "dsl": true,
	"adsl": true, "vdsl": true, "gpon": true, "ont": true, "onu": true, "cpe": true, "dual": true, "band": true, "the": true}

func isGenericModel(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return true
	}
	// "1.0", "V2": número de revisão, não modelo.
	if strings.Trim(strings.TrimLeft(l, "v"), "0123456789.") == "" {
		return true
	}
	for _, w := range strings.FieldsFunc(l, func(r rune) bool { return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) }) {
		if !genericWords[w] {
			return false
		}
	}
	return true
}

// RouterFirmwareTarget monta o que procurar para o roteador.
func (e *Engine) RouterFirmwareTarget(ctx context.Context, networkID, routerID string) (*FirmwareTarget, error) {
	infos, err := e.RouterInfos(ctx, networkID)
	if err != nil {
		return nil, err
	}
	for _, ri := range infos {
		if ri.RouterID != routerID {
			continue
		}
		t := &FirmwareTarget{RouterID: routerID, GatewayDeviceID: ri.GatewayDeviceID}
		if ri.Firmware != nil {
			t.Version = ri.Firmware.Version
		}
		if ri.Firmware != nil && ri.Firmware.Model != "" {
			t.Vendor, t.Models, t.Source = ri.Firmware.Vendor, []string{ri.Firmware.Model}, "manual"
			if t.Vendor == "" && ri.Result != nil {
				t.Vendor = ri.Result.Manufacturer
			}
			return t, nil
		}
		if ri.Result != nil {
			t.Vendor, t.Source = ri.Result.Manufacturer, "upnp"
			for _, m := range []string{ri.Result.ModelName, ri.Result.ModelNumber} {
				m = strings.TrimSpace(m)
				if isGenericModel(m) {
					continue
				}
				dup := false
				for _, x := range t.Models {
					if strings.EqualFold(x, m) {
						dup = true
					}
				}
				if !dup {
					t.Models = append(t.Models, m)
				}
			}
		}
		if ri.Firmware != nil && ri.Firmware.Vendor != "" {
			t.Vendor = ri.Firmware.Vendor
		}
		return t, nil
	}
	return nil, ErrRouterNotFound
}

// FirmwareFindings resume o cruzamento para os achados.
type FirmwareFindings struct {
	// KEVAffected: CVEs do KEV em que a versão cai (achado alto, confiança certa).
	KEVAffected []string
	// KEVModel: CVEs do KEV do modelo sem como confirmar a versão (alto, provável).
	KEVModel []string
	// CVEAffected: outras CVEs em que a versão cai (médio).
	CVEAffected []string
	MaxCVSS     float64
	Version     string
	Product     string
	// Keep: a busca falhou; guarda o resultado sem mexer nos achados.
	Keep bool
}

// SaveRouterVulns guarda o resultado (JSON pronto para a tela) e abre ou
// resolve os achados router_kev e router_cve no gateway.
func (e *Engine) SaveRouterVulns(ctx context.Context, networkID, routerID, gatewayDeviceID string, result any, f FirmwareFindings) error {
	now := e.nowStr()
	return e.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := setJSON(ctx, tx, vulnsKey(routerID), result); err != nil {
			return err
		}
		if f.Keep {
			return nil
		}
		kev := map[string]*findingSpec{}
		if ids := append(append([]string{}, f.KEVAffected...), f.KEVModel...); len(ids) > 0 {
			confidence := "medium"
			if len(f.KEVAffected) > 0 {
				confidence = "certain"
			}
			kev[""] = &findingSpec{Severity: "high", Confidence: confidence, Source: "router",
				Detail: map[string]any{"cves": ids[:min(8, len(ids))], "count": len(ids), "confirmed": len(f.KEVAffected),
					"version": f.Version, "product": f.Product}}
		}
		if err := syncTargets(ctx, tx, networkID, gatewayDeviceID, RuleRouterKEV, kev, true, now); err != nil {
			return err
		}
		cve := map[string]*findingSpec{}
		if n := len(f.CVEAffected); n > 0 {
			cve[""] = &findingSpec{Severity: "medium", Confidence: "high", Source: "router",
				Detail: map[string]any{"cves": f.CVEAffected[:min(8, n)], "count": n, "max_cvss": f.MaxCVSS,
					"version": f.Version, "product": f.Product}}
		}
		if err := syncTargets(ctx, tx, networkID, gatewayDeviceID, RuleRouterCVE, cve, true, now); err != nil {
			return err
		}
		return e.saveKPISnapshot(ctx, tx, networkID)
	})
}

func (e *Engine) routerVulns(ctx context.Context, routerID string) (json.RawMessage, error) {
	var raw string
	err := e.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, vulnsKey(routerID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || raw == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}
