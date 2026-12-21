package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/webtls"
)

func TestHealthURL(t *testing.T) {
	tests := map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/healthz",
		"[::]:8080":      "http://127.0.0.1:8080/healthz",
		"127.0.0.1:8081": "http://127.0.0.1:8081/healthz",
		"[::1]:8080":     "http://[::1]:8080/healthz",
	}
	for addr, want := range tests {
		got, err := healthURL("http", addr)
		if err != nil {
			t.Fatalf("healthURL(%q) erro: %v", addr, err)
		}
		if got != want {
			t.Errorf("healthURL(%q) = %q, quer %q", addr, got, want)
		}
	}
	if got, _ := healthURL("https", ":9443"); got != "https://127.0.0.1:9443/healthz" {
		t.Errorf("https: %q", got)
	}
	if _, err := healthURL("http", "sem-porta"); err == nil {
		t.Error("healthURL deveria falhar sem porta")
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.WriteHeader(status)
	})
	plain := httptest.NewServer(h)
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(h)
	defer tlsSrv.Close()
	plainAddr := plain.Listener.Addr().(*net.TCPAddr).String()
	tlsAddr := tlsSrv.Listener.Addr().(*net.TCPAddr).String()

	if err := healthcheck(plainAddr, "off"); err != nil {
		t.Fatalf("healthcheck HTTP saudável falhou: %v", err)
	}
	// Com HTTPS ligado, consulta o HTTPS e aceita o certificado autoassinado.
	if err := healthcheck("127.0.0.1:1", tlsAddr); err != nil {
		t.Fatalf("healthcheck HTTPS saudável falhou: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := healthcheck(plainAddr, "off"); err == nil {
		t.Fatal("healthcheck deveria falhar com 503")
	}
	if err := healthcheck("127.0.0.1:1", tlsAddr); err == nil {
		t.Fatal("healthcheck HTTPS deveria falhar com 503")
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	tests := []struct {
		port, host, uri, want string
	}{
		{"443", "192.168.68.10", "/login?x=1", "https://192.168.68.10/login?x=1"},
		{"443", "192.168.68.10:80", "/", "https://192.168.68.10/"},
		{"8443", "asm.local:8080", "/api/x", "https://asm.local:8443/api/x"},
		{"443", "[fe80::1]:80", "/", "https://[fe80::1]/"},
		{"9443", "[fe80::1]", "/", "https://[fe80::1]:9443/"},
	}
	for _, tc := range tests {
		r := httptest.NewRequest(http.MethodGet, tc.uri, nil)
		r.Host = tc.host
		w := httptest.NewRecorder()
		redirectToHTTPS(tc.port).ServeHTTP(w, r)
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != tc.want {
			t.Errorf("%s%s (porta %s): %d %q, quer %q", tc.host, tc.uri, tc.port, w.Code, w.Header().Get("Location"), tc.want)
		}
	}
	for _, host := range []string{"", "evil.com/x", "a@b", "x y"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		redirectToHTTPS("443").ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("Host %q: %d, quer 400", host, w.Code)
		}
	}
}

func TestAgentConfigHTTPSDefaults(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	c := agentConfigFromEnv(getenv)
	if c.HTTPSAddr != ":9443" || c.HTTPSPublicPort != "9443" || c.WebTLSDir != "/etc/asm-server/tls" {
		t.Fatalf("padrões: %+v", c)
	}
	env["ASM_HTTPS_PUBLIC_PORT"] = "443"
	if c := agentConfigFromEnv(getenv); c.HTTPSPublicPort != "443" {
		t.Fatalf("porta pública: %q", c.HTTPSPublicPort)
	}
}

func TestRunTLSInfo(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		switch k {
		case "ASM_DATA_DIR":
			return dir
		case "ASM_WEB_TLS_DIR":
			return filepath.Join(dir, "nao-existe")
		}
		return ""
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"tls-info"}, getenv, &out, &errOut); code != 1 {
		t.Fatalf("sem certificado: código %d", code)
	}
	if _, err := webtls.New(webTLSOptions(agentConfigFromEnv(getenv), nil)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"tls-info"}, getenv, &out, &errOut); code != 0 || !strings.Contains(out.String(), "autoassinado") {
		t.Fatalf("tls-info: %d %q %q", code, out.String(), errOut.String())
	}
}

func TestRunVersionAndUnknown(t *testing.T) {
	var out, errOut bytes.Buffer
	getenv := func(string) string { return "" }

	if code := run([]string{"version"}, getenv, &out, &errOut); code != 0 {
		t.Fatalf("version: código %d", code)
	}
	if !strings.HasPrefix(out.String(), "asm-server ") {
		t.Fatalf("version: saída %q", out.String())
	}
	if code := run([]string{"xyz"}, getenv, &out, &errOut); code != 2 {
		t.Fatalf("comando desconhecido: código %d, quer 2", code)
	}
}

// DoD de persistência pelo binário: migrate up, down (com .bak) e up de novo.
func TestRunMigrateUpDown(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "ASM_DATA_DIR" {
			return dir
		}
		return ""
	}
	step := func(want string, args ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(append([]string{"migrate"}, args...), getenv, &out, &errOut); code != 0 {
			t.Fatalf("migrate %v: código %d: %s", args, code, errOut.String())
		}
		if !strings.Contains(out.String(), want) {
			t.Fatalf("migrate %v: saída %q, esperava %q", args, out.String(), want)
		}
	}
	step("schema v0", "status")
	step("schema v0 → v17", "up")
	step("schema v17 → v16", "down")
	if _, err := os.Stat(filepath.Join(dir, "asm.db.v0017.bak")); err != nil {
		t.Fatalf("backup .bak não gerado: %v", err)
	}
	step("schema v16 → v0", "down", "0")
	step("schema v0 → v17", "up")
	var out, errOut bytes.Buffer
	if code := run([]string{"migrate", "lateral"}, getenv, &out, &errOut); code != 2 {
		t.Fatalf("subcomando inválido: código %d", code)
	}
}

func TestRunAdminCreate(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "ASM_DATA_DIR" {
			return dir
		}
		return ""
	}
	admin := func(stdin string, args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := runAdmin(args, agentConfigFromEnv(getenv), strings.NewReader(stdin), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, _ := admin("", "nada"); code != 2 {
		t.Fatalf("subcomando inválido: %d", code)
	}
	if code, msg := admin("curta\n", "create", "--username", "andre", "--password-stdin"); code != 2 {
		t.Fatalf("senha curta: %d %s", code, msg)
	}
	if code, msg := admin("senha-bem-longa\n", "create", "--username", "andre", "--password-stdin"); code != 0 || !strings.Contains(msg, "criado") {
		t.Fatalf("create: %d %s", code, msg)
	}
	if code, msg := admin("senha-bem-longa\n", "create", "--username", "andre", "--password-stdin"); code != 1 || !strings.Contains(msg, "já existe") {
		t.Fatalf("create repetido: %d %s", code, msg)
	}
	if code, msg := admin("outra-senha-longa\n", "reset-password", "--username", "andre", "--password-stdin"); code != 0 {
		t.Fatalf("reset-password: %d %s", code, msg)
	}
}

func TestAgentPublicURL(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{}, ""},
		{map[string]string{"ASM_TLS_SANS": " 192.168.0.10 ,asm.local"}, "wss://192.168.0.10:8443"},
		{map[string]string{"ASM_TLS_SANS": "asm.local", "ASM_AGENT_PUBLIC_PORT": "18443"}, "wss://asm.local:18443"},
		{map[string]string{"ASM_TLS_SANS": "fd00::1"}, "wss://[fd00::1]:8443"},
		{map[string]string{"ASM_TLS_SANS": "x", "ASM_AGENT_PUBLIC_URL": "asm.exemplo.com:443/"}, "wss://asm.exemplo.com:443"},
		{map[string]string{"ASM_AGENT_PUBLIC_URL": "wss://a.b:8443/ws/agent"}, "wss://a.b:8443/ws/agent"},
	}
	for _, tc := range cases {
		if got := agentPublicURL(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("%v: %q, quer %q", tc.env, got, tc.want)
		}
	}
}
