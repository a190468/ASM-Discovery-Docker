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
		got, err := healthURL(addr)
		if err != nil {
			t.Fatalf("healthURL(%q) erro: %v", addr, err)
		}
		if got != want {
			t.Errorf("healthURL(%q) = %q, quer %q", addr, got, want)
		}
	}
	if _, err := healthURL("sem-porta"); err == nil {
		t.Error("healthURL deveria falhar sem porta")
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().(*net.TCPAddr).String()

	if err := healthcheck(addr); err != nil {
		t.Fatalf("healthcheck saudável falhou: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := healthcheck(addr); err == nil {
		t.Fatal("healthcheck deveria falhar com 503")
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
	step("schema v0 → v4", "up")
	step("schema v4 → v3", "down")
	if _, err := os.Stat(filepath.Join(dir, "asm.db.v0004.bak")); err != nil {
		t.Fatalf("backup .bak não gerado: %v", err)
	}
	step("schema v3 → v0", "down", "0")
	step("schema v0 → v4", "up")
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
