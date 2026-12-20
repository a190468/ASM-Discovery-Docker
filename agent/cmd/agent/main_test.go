package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Com servidor inacessível, o agente fica tentando parear e encerra limpo no
// SIGTERM (contexto cancelado).
func TestRunStopsOnContextCancel(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "command.pub")
	ca := filepath.Join(dir, "ca.crt")
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pubPEM, _ := proto.MarshalPublicKeyPEM(key.Public().(ed25519.PublicKey))
	if err := os.WriteFile(pub, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, testCAPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"ASM_SERVER_URL":          "wss://127.0.0.1:1/ws/agent",
		"ASM_DATA_DIR":            filepath.Join(dir, "data"),
		"ASM_SERVER_CA_FILE":      ca,
		"ASM_COMMAND_PUBKEY_FILE": pub,
		"ASM_PAIRING_TOKEN":       "token-de-teste",
		"ASM_POLICY_FILE":         filepath.Join(dir, "sem-politica.yaml"),
	}

	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, func(k string) string { return env[k] }, &out, &errOut) }()

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(errOut.String(), "pareamento falhou") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("código %d, quer 0; stderr: %s", code, errOut.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agente não encerrou após cancelar o contexto")
	}
	for _, want := range []string{"asm-agent iniciado", "política local carregada", "pareamento falhou"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("log sem %q: %s", want, errOut.String())
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	var out, errOut bytes.Buffer
	getenv := func(k string) string {
		if k == "ASM_SERVER_URL" {
			return "ws://10.0.0.1/ws/agent"
		}
		return ""
	}
	if code := run(context.Background(), nil, getenv, &out, &errOut); code != 2 {
		t.Fatalf("código %d, quer 2", code)
	}
}

func TestRunVersionAndUnknown(t *testing.T) {
	var out, errOut bytes.Buffer
	getenv := func(string) string { return "" }
	if code := run(context.Background(), []string{"version"}, getenv, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "asm-agent ") {
		t.Fatalf("version: código %d saída %q", code, out.String())
	}
	if code := run(context.Background(), []string{"xyz"}, getenv, &out, &errOut); code != 2 {
		t.Fatalf("desconhecido: código %d", code)
	}
}

// "asm-agent scan" passa os alvos pela política local antes de tocar a rede.
func TestScanOnceRespeitaPoliticaLocal(t *testing.T) {
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pol, []byte("allowed_cidrs: [192.168.50.0/24]\ndenied_cidrs: [192.168.50.0/28]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "ASM_POLICY_FILE" {
			return pol
		}
		return ""
	}
	for _, cidr := range []string{"10.0.0.0/8", "192.168.50.0/24"} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), []string{"scan", cidr}, getenv, &out, &errb); code != 2 ||
			!strings.Contains(errb.String(), "política local") || out.Len() != 0 {
			t.Fatalf("%s: code=%d stderr=%q", cidr, code, errb.String())
		}
	}
}

// "asm-agent probe" também passa os alvos pela política local antes de tocar a rede.
func TestProbeOnceRespeitaPoliticaLocal(t *testing.T) {
	pol := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pol, []byte("allowed_cidrs: [192.168.50.0/24]\ndenied_cidrs: [192.168.50.0/28]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "ASM_POLICY_FILE" {
			return pol
		}
		return ""
	}
	for _, target := range []string{"10.0.0.1", "192.168.50.3", "192.168.50.0/24"} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), []string{"probe", target}, getenv, &out, &errb); code != 2 ||
			!strings.Contains(errb.String(), "política local") || out.Len() != 0 {
			t.Fatalf("%s: code=%d stderr=%q", target, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"probe", "-tcp", "abc", "192.168.50.20"}, getenv, &out, &errb); code != 2 {
		t.Fatalf("porta inválida: code=%d", code)
	}
}

// Sondagem de verdade em 127.0.0.1, com subconjunto de portas e estado em arquivo.
func TestProbeOnceLoopback(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte("allowed_cidrs: [127.0.0.0/8]\nallowed_ports: [22, 80, 161]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		switch k {
		case "ASM_POLICY_FILE":
			return pol
		case "ASM_DATA_DIR":
			return dir
		}
		return ""
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"probe", "-tcp", "22,23,80", "-udp", "161", "127.0.0.1"}, getenv, &out, &errb); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	var res proto.ProbeResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("saída não é PROBE_RESULT: %v\n%s", err, out.String())
	}
	if len(res.Targets) != 1 || res.Targets[0].IP != "127.0.0.1" || len(res.TCPPorts) != 2 || len(res.UDPPorts) != 1 ||
		len(res.Skipped) != 1 || !strings.HasPrefix(res.Skipped[0], "tcp/23") {
		t.Fatalf("resultado inesperado: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dir, "probe_state.db")); err != nil {
		t.Fatalf("estado UDP não foi gravado em ASM_DATA_DIR: %v", err)
	}
}

func TestProbeList(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"probe", "-list"}, func(string) string { return "" }, &out, &errb); code != 0 {
		t.Fatalf("code=%d", code)
	}
	var c struct {
		TCP []any `json:"tcp"`
		UDP []any `json:"udp"`
	}
	if err := json.Unmarshal(out.Bytes(), &c); err != nil || len(c.TCP) != 94+153 || len(c.UDP) != 10+4 {
		t.Fatalf("catálogo: %d TCP, %d UDP, err=%v", len(c.TCP), len(c.UDP), err)
	}
}

func TestExpandTargets(t *testing.T) {
	got, err := expandTargets([]string{"192.168.1.0/30", "10.0.0.7", "10.0.0.8/31"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.1.1", "192.168.1.2", "10.0.0.7", "10.0.0.8", "10.0.0.9"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"10.0.0.0/8", "fe80::/64", "x"} {
		if _, err := expandTargets([]string{bad}); err == nil {
			t.Errorf("%s deveria falhar", bad)
		}
	}
}
