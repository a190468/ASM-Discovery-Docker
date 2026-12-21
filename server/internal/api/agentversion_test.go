package api

import (
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/agents"
)

func TestAgentVersionStatus(t *testing.T) {
	if got := agentVersionStatus("v0.2.0", "v0.2.0", 1); got != agents.VersionCurrent {
		t.Fatalf("mesma versão: %q", got)
	}
	if got := agentVersionStatus("v0.1.0", "v0.2.0", 0); got != agents.VersionOutdated {
		t.Fatalf("agente offline mais antigo: %q", got)
	}
	if got := agentVersionStatus("dev", "dev", 1); got != agents.VersionUnknown {
		t.Fatalf("build de desenvolvimento: %q", got)
	}
}
