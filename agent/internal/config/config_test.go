package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func base(extra map[string]string) map[string]string {
	m := map[string]string{
		"ASM_SERVER_CA_FILE":      "/run/asm-bootstrap/ca.crt",
		"ASM_COMMAND_PUBKEY_FILE": "/run/asm-bootstrap/command.pub",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestFromEnvDefaults(t *testing.T) {
	c, err := FromEnv(env(base(nil)))
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if c.ServerURL.String() != DefaultServerURL {
		t.Errorf("ServerURL = %q", c.ServerURL)
	}
	if c.DataDir != DefaultDataDir || c.PolicyFile != DefaultPolicyFile || c.LogLevel != "info" {
		t.Errorf("padrões: %+v", c)
	}
	if got := c.EnrollURL(); got != "https://127.0.0.1:8443/v1/enroll" {
		t.Errorf("EnrollURL = %q", got)
	}
	if got := c.RenewURL(); got != "https://127.0.0.1:8443/v1/renew" {
		t.Errorf("RenewURL = %q", got)
	}
}

func TestServerURL(t *testing.T) {
	tests := []struct {
		url    string
		wantOK bool
	}{
		{"wss://asm.exemplo.com.br/ws/agent", true},
		{"wss://asm.exemplo.com.br", true}, // caminho padrão
		{"wss://127.0.0.1:8443/ws/agent", true},
		{"ws://127.0.0.1:8080/ws/agent", false}, // sem TLS, nem em loopback
		{"https://asm.exemplo.com.br", false},
		{"wss://", false},
		{"::nao-e-url", false},
	}
	for _, tc := range tests {
		_, err := FromEnv(env(base(map[string]string{"ASM_SERVER_URL": tc.url})))
		if (err == nil) != tc.wantOK {
			t.Errorf("ASM_SERVER_URL=%q: err = %v, quer ok=%v", tc.url, err, tc.wantOK)
		}
	}
}

func TestTrustIsRequired(t *testing.T) {
	_, err := FromEnv(env(map[string]string{"ASM_COMMAND_PUBKEY_FILE": "/x"}))
	if err == nil || !strings.Contains(err.Error(), "ASM_SERVER_CA_FILE") {
		t.Errorf("sem CA nem pin deveria falhar: %v", err)
	}
	if _, err := FromEnv(env(map[string]string{"ASM_COMMAND_PUBKEY_FILE": "/x", "ASM_SERVER_PIN": "sha256/abc="})); err != nil {
		t.Errorf("só pin deveria bastar: %v", err)
	}
	if _, err := FromEnv(env(map[string]string{"ASM_COMMAND_PUBKEY_FILE": "/x", "ASM_SERVER_PIN": "abc"})); err == nil {
		t.Error("pin sem prefixo sha256/ deveria falhar")
	}
	// Sem ASM_COMMAND_PUBKEY_FILE o agente usa a chave entregue no pareamento.
	if c, err := FromEnv(env(map[string]string{"ASM_SERVER_CA_FILE": "/x"})); err != nil || c.CommandPubKeyFile != "" {
		t.Errorf("sem chave de comando deveria aceitar (chave vem do pareamento): %+v %v", c, err)
	}
}

func TestLogLevel(t *testing.T) {
	if _, err := FromEnv(env(base(map[string]string{"ASM_LOG_LEVEL": "trace"}))); err == nil {
		t.Error("nível inválido deveria falhar")
	}
	c, err := FromEnv(env(base(map[string]string{"ASM_LOG_LEVEL": "debug"})))
	if err != nil || c.LogLevel != "debug" {
		t.Errorf("debug: c=%+v err=%v", c, err)
	}
}

func TestReadPairingToken(t *testing.T) {
	c, _ := FromEnv(env(base(nil)))
	if _, err := c.ReadPairingToken(); err == nil {
		t.Error("sem token deveria falhar")
	}
	c.PairingToken = "abc"
	if tok, _ := c.ReadPairingToken(); tok != "abc" {
		t.Errorf("token = %q", tok)
	}
	p := filepath.Join(t.TempDir(), "pairing.token")
	if err := os.WriteFile(p, []byte("do-arquivo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.PairingTokenFile = p
	if tok, _ := c.ReadPairingToken(); tok != "do-arquivo" {
		t.Errorf("arquivo tem precedência e é aparado: %q", tok)
	}
}

func TestAgentScopes(t *testing.T) {
	c, err := FromEnv(env(base(map[string]string{"ASM_AGENT_SCOPES": "eth0.10,eth0.20=10.0.20.0/23"})))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Scopes) != 2 || c.Scopes[1].String() != "eth0.20=10.0.20.0/23" {
		t.Fatalf("Scopes = %+v", c.Scopes)
	}
	if _, err := FromEnv(env(base(map[string]string{"ASM_AGENT_SCOPES": "eth0=xyz"}))); err == nil {
		t.Fatal("ASM_AGENT_SCOPES inválido deveria falhar na partida")
	}
}
