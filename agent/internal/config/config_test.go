package config

import "testing"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestFromEnvDefaults(t *testing.T) {
	c, err := FromEnv(env(nil))
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if c.ServerURL.String() != DefaultServerURL {
		t.Errorf("ServerURL = %q", c.ServerURL)
	}
	if c.DataDir != DefaultDataDir {
		t.Errorf("DataDir = %q", c.DataDir)
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel = %q", c.LogLevel)
	}
}

func TestServerURL(t *testing.T) {
	tests := []struct {
		url    string
		wantOK bool
	}{
		{"wss://asm.exemplo.com.br/ws/agent", true},
		{"ws://127.0.0.1:8080/ws/agent", true},
		{"ws://localhost:8080/ws/agent", true},
		{"ws://[::1]:8080/ws/agent", true},
		{"ws://192.168.0.10:8080/ws/agent", false}, // sem TLS fora do loopback
		{"https://asm.exemplo.com.br", false},
		{"wss://", false},
		{"::nao-e-url", false},
	}
	for _, tc := range tests {
		_, err := FromEnv(env(map[string]string{"ASM_SERVER_URL": tc.url}))
		if (err == nil) != tc.wantOK {
			t.Errorf("ASM_SERVER_URL=%q: err = %v, quer ok=%v", tc.url, err, tc.wantOK)
		}
	}
}

func TestLogLevel(t *testing.T) {
	if _, err := FromEnv(env(map[string]string{"ASM_LOG_LEVEL": "trace"})); err == nil {
		t.Error("nível inválido deveria falhar")
	}
	c, err := FromEnv(env(map[string]string{"ASM_LOG_LEVEL": "debug"}))
	if err != nil || c.LogLevel != "debug" {
		t.Errorf("debug: c=%+v err=%v", c, err)
	}
}
