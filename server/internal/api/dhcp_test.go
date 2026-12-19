package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

func TestDHCPAPI(t *testing.T) {
	env := newAPI(t, true)
	c := env.login("admin", adminPass)
	got := decode[map[string]any](t, env.do(http.MethodGet, "/api/networks/net_default/dhcp", "", withCookie(c)))
	if got["last"] != nil || got["goal"] != float64(95) {
		t.Fatalf("antes: %+v", got)
	}
	body := func(text string) string {
		b, _ := json.Marshal(map[string]string{"file_name": "roteador.txt", "text": text})
		return string(b)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/dhcp/compare", body("nada aqui\n"), withCookie(c)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("sem aparelhos: %d", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/networks/net_default/dhcp/compare", body("192.168.0.1"), withCookie(c),
		withHeader("Origin", "https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("de outro site: %d", rec.Code)
	}
	big := body(strings.Repeat("192.168.0.10 aa:bb:cc:dd:ee:ff\n", 20000))
	if rec := env.do(http.MethodPost, "/api/networks/net_default/dhcp/compare", big, withCookie(c)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("arquivo grande: %d", rec.Code)
	}
	rec := env.do(http.MethodPost, "/api/networks/net_default/dhcp/compare", body("192.168.0.250 02:00:00:00:00:fa\n"), withCookie(c))
	res := decode[inventory.DHCPCompare](t, rec)
	if rec.Code != http.StatusOK || res.Total != 1 || res.Never != 1 || res.By != "admin" {
		t.Fatalf("comparar: %d %+v", rec.Code, res)
	}
	got = decode[map[string]any](t, env.do(http.MethodGet, "/api/networks/net_default/dhcp", "", withCookie(c)))
	if last, ok := got["last"].(map[string]any); !ok || last["total"] != float64(1) {
		t.Fatalf("depois: %+v", got)
	}
}
