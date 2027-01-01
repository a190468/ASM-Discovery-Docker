package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func deviceByID(t *testing.T, env *apiEnv, c *http.Cookie, id string) inventory.Device {
	t.Helper()
	got := decode[struct {
		Devices []inventory.Device `json:"devices"`
	}](t, env.do(http.MethodGet, "/api/networks/net_default/devices", "", withCookie(c)))
	for _, d := range got.Devices {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("aparelho %s não está na lista", id)
	return inventory.Device{}
}

func TestEditDevice(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	ctx := context.Background()
	var dev string
	if err := env.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE merged_into IS NULL LIMIT 1`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	url := "/api/devices/" + dev

	rec := env.do(http.MethodPut, url, `{"name":" Celular da Nina ","type":"Celular","room":"Quarto","owner":"Nina","purchase":"5/2024","notes":"linha 1\r\nlinha 2"}`, withCookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("editar: %d %s", rec.Code, rec.Body)
	}
	d := deviceByID(t, env, c, dev)
	if d.Name != "Celular da Nina" || d.CustomName != "Celular da Nina" || d.Type != "Celular" || d.Room != "Quarto" ||
		d.Owner != "Nina" || d.Purchase != "2024-05" || d.Notes != "linha 1\nlinha 2" {
		t.Fatalf("depois de editar: %+v", d)
	}

	// Campo vazio volta ao que a varredura detectou; campo ausente não muda.
	if rec := env.do(http.MethodPut, url, `{"name":"","type":""}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("limpar: %d", rec.Code)
	}
	d = deviceByID(t, env, c, dev)
	if d.CustomName != "" || d.Name != d.DetectedName || d.Type != d.DetectedType || d.Owner != "Nina" {
		t.Fatalf("depois de limpar: %+v", d)
	}

	for _, body := range []string{`{"purchase":"2024-13"}`, `{"purchase":"maio"}`, `{"name":"a\nb"}`, `{"notes":"x\u0000"}`} {
		if rec := env.do(http.MethodPut, url, body, withCookie(c)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	if rec := env.do(http.MethodPut, "/api/devices/dev_nada", `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("inexistente: %d", rec.Code)
	}
	if rec := env.do(http.MethodPut, url, `{"name":"x"}`, withCookie(c), withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	// Nada mudou: não grava auditoria.
	if rec := env.do(http.MethodPut, url, `{"owner":"Nina"}`, withCookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("sem mudança: %d", rec.Code)
	}
	var n int
	_ = env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'device.edit' AND target_id = ?`, dev).Scan(&n)
	if n != 2 {
		t.Fatalf("auditoria device.edit = %d, quer 2", n)
	}
	_ = env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_history WHERE device_id = ? AND kind = 'edited'`, dev).Scan(&n)
	if n != 8 {
		t.Fatalf("histórico edited = %d, quer 8", n)
	}
}

// Criticidade: só os três níveis ou vazio, e o texto some junto com o nível. As
// duas perguntas são independentes.
func TestEditDeviceCriticality(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	var dev string
	if err := env.db.QueryRowContext(context.Background(), `SELECT id FROM devices WHERE merged_into IS NULL LIMIT 1`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		body                       string
		code                       int
		crit, impact, leak, leaked string
	}{
		{`{"impact":"sozinho"}`, http.StatusOK, "", "", "", ""},
		{`{"leak_data":"sozinho"}`, http.StatusOK, "", "", "", ""},
		{`{"criticality":"high","impact":" o caixa da loja "}`, http.StatusOK, "high", "o caixa da loja", "", ""},
		{`{"room":"Sala"}`, http.StatusOK, "high", "o caixa da loja", "", ""},
		{`{"criticality":"alta"}`, http.StatusBadRequest, "high", "o caixa da loja", "", ""},
		{`{"criticality":"low","impact":"a\nb"}`, http.StatusBadRequest, "high", "o caixa da loja", "", ""},
		{`{"criticality":"low"}`, http.StatusOK, "low", "o caixa da loja", "", ""},
		{`{"leak":"high","leak_data":" CPF de clientes "}`, http.StatusOK, "low", "o caixa da loja", "high", "CPF de clientes"},
		{`{"leak":"grave"}`, http.StatusBadRequest, "low", "o caixa da loja", "high", "CPF de clientes"},
		{`{"criticality":""}`, http.StatusOK, "", "", "high", "CPF de clientes"},
		{`{"leak":""}`, http.StatusOK, "", "", "", ""},
	} {
		if rec := env.do(http.MethodPut, "/api/devices/"+dev, s.body, withCookie(c)); rec.Code != s.code {
			t.Fatalf("%s: %d %s", s.body, rec.Code, rec.Body)
		}
		if d := deviceByID(t, env, c, dev); d.Criticality != s.crit || d.Impact != s.impact || d.Leak != s.leak || d.LeakData != s.leaked {
			t.Fatalf("%s: criticidade %q %q, vazamento %q %q", s.body, d.Criticality, d.Impact, d.Leak, d.LeakData)
		}
	}
}

// Quem só vê a rede (viewer) não edita.
func TestEditDeviceViewer(t *testing.T) {
	env := newAPI(t, true)
	ctx := context.Background()
	now := store.FormatTime(time.Now())
	if _, err := env.auth.CreateAdmin(ctx, "ver", "senha-do-viewer-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.ExecContext(ctx, `UPDATE role_bindings SET role = 'viewer', granted_at = ?
		WHERE user_id = (SELECT id FROM users WHERE username = 'ver')`, now); err != nil {
		t.Fatal(err)
	}
	c := env.login("ver", "senha-do-viewer-1")
	var dev string
	_ = env.db.QueryRowContext(ctx, `SELECT id FROM devices LIMIT 1`).Scan(&dev)
	if rec := env.do(http.MethodPut, "/api/devices/"+dev, `{"name":"x"}`, withCookie(c)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer editando: %d", rec.Code)
	}
}

// A estrela da lista: liga e desliga sem mexer nos outros campos, e só audita
// quando muda.
func TestEditDeviceFavorite(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	ctx := context.Background()
	var dev string
	if err := env.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE merged_into IS NULL LIMIT 1`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		body string
		code int
		fav  bool
		room string
	}{
		{`{"room":"Sala"}`, http.StatusOK, false, "Sala"},
		{`{"favorite":true}`, http.StatusOK, true, "Sala"},
		{`{"favorite":true}`, http.StatusOK, true, "Sala"},
		{`{"room":"Quarto"}`, http.StatusOK, true, "Quarto"},
		{`{"favorite":"sim"}`, http.StatusBadRequest, true, "Quarto"},
		{`{"favorite":false}`, http.StatusOK, false, "Quarto"},
	} {
		if rec := env.do(http.MethodPut, "/api/devices/"+dev, s.body, withCookie(c)); rec.Code != s.code {
			t.Fatalf("%s: %d %s", s.body, rec.Code, rec.Body)
		}
		if d := deviceByID(t, env, c, dev); d.Favorite != s.fav || d.Room != s.room {
			t.Fatalf("%s: favorito %v, cômodo %q", s.body, d.Favorite, d.Room)
		}
	}
	var n int
	_ = env.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'device.edit' AND target_id = ?
		AND detail_json LIKE '%"favorite"%'`, dev).Scan(&n)
	if n != 2 {
		t.Fatalf("auditoria do favorito = %d, quer 2", n)
	}
}
