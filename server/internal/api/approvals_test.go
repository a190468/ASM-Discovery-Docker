package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func TestApprovalsFlow(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	ctx := context.Background()

	got := decode[inventory.Approvals](t, env.do(http.MethodGet, "/api/networks/net_default/approvals", "", withCookie(c)))
	if got.Baseline != nil || len(got.Devices) != 0 {
		t.Fatalf("antes da aprovação: %+v", got)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/approvals/baseline", `{"approved_by":"Cliente","technician":"Téc","note":""}`, withCookie(c))
	if rec.Code != http.StatusOK || decode[map[string]int](t, rec)["device_count"] == 0 {
		t.Fatalf("aprovar todos: %d %s", rec.Code, rec.Body.String())
	}
	got = decode[inventory.Approvals](t, env.do(http.MethodGet, "/api/networks/net_default/approvals", "", withCookie(c)))
	if got.Baseline == nil || got.Baseline.ApprovedBy != "Cliente" || got.Counts.Authorized != got.Baseline.DeviceCount {
		t.Fatalf("depois da aprovação: %+v", got)
	}
	dev := got.Devices[0].DeviceID

	// Autorizar exige nome e responsável.
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"authorized"}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("autorizar sem nome: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"pending"}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("status inválido: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"unrecognized","decided_by":"Ana\nX"}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("campo com quebra de linha: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"unrecognized","decided_by":"Ana"}`, withCookie(c)); rec.Code != http.StatusNoContent {
		t.Fatalf("não reconheço: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/devices/dev_nada/approval", `{"status":"removed"}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("aparelho inexistente: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"removed"}`, withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/merges", `{"from":"`+dev+`","to":"`+dev+`"}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("mesclar consigo: %d", rec.Code)
	}

	var actions []string
	rows, err := env.db.QueryContext(ctx, `SELECT action FROM audit_log WHERE action LIKE 'approval.%' OR action LIKE 'device.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	if len(actions) != 2 || actions[0] != "approval.baseline" || actions[1] != "device.approval" {
		t.Fatalf("auditoria = %v", actions)
	}
}

// Só o admin da rede aprova; technician e viewer veem a lista.
func TestApprovalsRBAC(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	now := store.FormatTime(time.Now())
	if _, err := env.auth.CreateAdmin(ctx, "tec", "senha-do-tecnico-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician', granted_at = ?
		WHERE user_id = (SELECT id FROM users WHERE username = 'tec')`, now); err != nil {
		t.Fatal(err)
	}
	c := env.login("tec", "senha-do-tecnico-1")
	me := decode[MeResponse](t, env.do(http.MethodGet, "/api/me", "", withCookie(c)))
	for _, a := range me.Networks[0].Can {
		if a == "devices.approve" {
			t.Fatal("technician não deveria poder aprovar")
		}
	}
	if rec := env.do(http.MethodGet, "/api/networks/net_default/approvals", "", withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("technician vendo a lista: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/approvals/baseline", `{}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("technician aprovando: %d", rec.Code)
	}
	var dev string
	_ = env.db.QueryRowContext(ctx, `SELECT id FROM devices LIMIT 1`).Scan(&dev)
	if rec := env.do(http.MethodPost, "/api/devices/"+dev+"/approval", `{"status":"removed"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("technician retirando: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/merge-rejects", `{"a":"x","b":"y"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("technician recusando mesclagem: %d", rec.Code)
	}
}
