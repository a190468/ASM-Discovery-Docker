//go:build linux

package discovery

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery/oui"
)

// TestLiveSystemNet roda o Collector de verdade na rede do host. Não roda no CI:
// faz parte do checklist manual (docs/discovery-lan-checklist.md).
//
//	sudo ASM_DISCOVERY_LIVE=192.168.1.0/24 go test -run TestLiveSystemNet -v ./internal/discovery/
func TestLiveSystemNet(t *testing.T) {
	cidrs := os.Getenv("ASM_DISCOVERY_LIVE")
	if cidrs == "" {
		t.Skip("defina ASM_DISCOVERY_LIVE=<cidr>[,<cidr>] para varrer a rede real")
	}
	db, err := oui.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(Options{Net: SystemNet{}, OUI: db}).Scan(context.Background(), "live", strings.Split(cidrs, ","))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	t.Logf("%s", out)
	for _, w := range res.Warnings {
		t.Errorf("aviso: %s", w)
	}
}
