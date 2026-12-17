package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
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
