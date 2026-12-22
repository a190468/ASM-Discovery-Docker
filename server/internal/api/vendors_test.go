package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
	"github.com/a190468/asm-discovery-docker/server/internal/vendors"
)

func TestVendorsAPI(t *testing.T) {
	vs, err := vendors.Open(vendors.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	env := newAPI(t, true, func(o *Options) { o.Vendors = vs })
	ctx := t.Context()
	c := env.login("admin", adminPass)

	got := decode[map[string]any](t, env.do(http.MethodGet, "/api/vendors", "", withCookie(c)))
	info, _ := got["info"].(map[string]any)
	if got["can_update"] != true || info["origin"] != "embedded" || len(got["sources"].([]any)) != 4 {
		t.Fatalf("info: %+v", got)
	}

	// O roteador da demonstração (f0:9f:c2) com fabricante velho; o arquivo
	// parcial (só MA-L, 1 linha) é somado à base e recalcula na hora.
	if _, err := env.db.ExecContext(ctx, `UPDATE devices SET vendor = 'Velho' WHERE current_mac = 'f0:9f:c2:11:22:33'`); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"files": []map[string]string{{"name": "oui.csv",
		"text": "Registry,Assignment,Organization Name,Organization Address\r\nMA-L,F09FC2,Fabricante Novo,Rua\r\n"}}})
	rec := env.do(http.MethodPost, "/api/vendors/import", string(body), withCookie(c))
	res := decode[vendors.Result](t, rec)
	if rec.Code != http.StatusOK || !res.Merged || res.Changed < 1 || res.Info.Origin != "file" {
		t.Fatalf("importar: %d %+v", rec.Code, res)
	}
	var v string
	_ = env.db.QueryRowContext(ctx, `SELECT vendor FROM devices WHERE current_mac = 'f0:9f:c2:11:22:33'`).Scan(&v)
	if v != "Fabricante Novo" {
		t.Fatalf("fabricante: %q", v)
	}
	var n int
	_ = env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'oui.update'`).Scan(&n)
	if n != 1 {
		t.Fatalf("auditoria: %d", n)
	}
	auto, _ := got["auto"].(map[string]any)
	if auto["enabled"] != true || got["auto_days"] != float64(15) {
		t.Fatalf("auto padrão: %+v", got)
	}
	rec = env.do(http.MethodPut, "/api/vendors/auto", `{"enabled":false}`, withCookie(c))
	if st := decode[vendors.AutoState](t, rec); rec.Code != http.StatusOK || st.Enabled || st.ChangedBy != "admin" || st.NextAt != "" {
		t.Fatalf("desligar: %d %+v", rec.Code, st)
	}
	if rec := env.do(http.MethodPut, "/api/vendors/auto", `{}`, withCookie(c)); rec.Code != http.StatusBadRequest {
		t.Fatalf("sem enabled: %d", rec.Code)
	}
	_ = env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'oui.auto'`).Scan(&n)
	if n != 1 {
		t.Fatalf("auditoria auto: %d", n)
	}
	if rec := env.do(http.MethodPost, "/api/vendors/import", `{"files":[{"name":"x.jpg","text":"nada"}]}`, withCookie(c)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("lixo: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/vendors/download", `{}`, withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}

	// Só o dono atualiza: a base vale para todos os locais. O admin de um local vê.
	if _, err := env.auth.CreateAdmin(ctx, "adm2", "senha-do-usuario-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0 WHERE username = 'adm2'`); err != nil {
		t.Fatal(err)
	}
	adm := env.login("adm2", "senha-do-usuario-1")
	if v := decode[map[string]any](t, env.do(http.MethodGet, "/api/vendors", "", withCookie(adm))); v["can_update"] != false {
		t.Fatalf("admin de local: can_update = %v", v["can_update"])
	}
	for path, method := range map[string]string{"/api/vendors/auto": http.MethodPut, "/api/vendors/download": http.MethodPost, "/api/vendors/import": http.MethodPost} {
		if rec := env.do(method, path, `{}`, withCookie(adm)); rec.Code != http.StatusForbidden {
			t.Fatalf("admin de local em %s: %d", path, rec.Code)
		}
	}
	// Técnico também só vê.
	if _, err := env.auth.CreateAdmin(ctx, "tec", "senha-do-tecnico-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'technician', granted_at = ?
		WHERE user_id = (SELECT id FROM users WHERE username = 'tec')`, store.FormatTime(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE users SET is_owner = 0 WHERE username = 'tec'`); err != nil {
		t.Fatal(err)
	}
	ct := env.login("tec", "senha-do-tecnico-1")
	got = decode[map[string]any](t, env.do(http.MethodGet, "/api/vendors", "", withCookie(ct)))
	if got["can_update"] != false {
		t.Fatalf("técnico: %+v", got)
	}
	if rec := env.do(http.MethodPut, "/api/vendors/auto", `{"enabled":true}`, withCookie(ct)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico ligando: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/vendors/download", `{}`, withCookie(ct)); rec.Code != http.StatusForbidden {
		t.Fatalf("técnico baixando: %d", rec.Code)
	}
}
