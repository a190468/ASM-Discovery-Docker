package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestRunStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, func(string) string { return "" }, &out, &errOut) }()

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("código %d, quer 0; stderr: %s", code, errOut.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agente não encerrou após cancelar o contexto")
	}
	if !strings.Contains(errOut.String(), "asm-agent iniciado") {
		t.Fatalf("log de início ausente: %s", errOut.String())
	}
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
