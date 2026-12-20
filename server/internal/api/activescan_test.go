package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"testing/fstest"

	"github.com/a190468/asm-discovery-docker/server/internal/ai"
	"github.com/a190468/asm-discovery-docker/server/internal/control"
)

// Sem agente conectado, a tela recebe o motivo (no_agent) e o POST recusa;
// o próprio computador do agente e quem só lê também são barrados.
func TestActiveScanAPI(t *testing.T) {
	env, svc := newAnalysisAPI(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	broker := control.NewBroker()
	ctrl := control.New(env.inv, broker, log)
	bg, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	sc := ai.NewActiveScanner(bg, svc, ctrl, nil, ctrl.PublishActive, log)
	env.h = NewRouter(Options{UI: fstest.MapFS{}, Logger: log, Auth: env.auth, Inventory: env.inv, Broker: broker, AI: svc,
		Control: ctrl, ActiveScanner: sc})
	devs, err := env.inv.Devices(ctx, "net_default")
	if err != nil {
		t.Fatal(err)
	}
	var mac, agentDev string
	for _, d := range devs {
		if d.IP == "192.168.50.12" {
			mac = d.ID
		}
		if d.IsAgent {
			agentDev = d.ID
		}
	}
	c := env.login("admin", adminPass)
	st := decode[ActiveScanState](t, env.do(http.MethodGet, "/api/devices/"+mac+"/active-scan", "", withCookie(c)))
	if st.Blocker != "no_agent" || st.IP != "192.168.50.12" || !st.CanRun || st.Run != nil {
		t.Fatalf("estado = %+v", st)
	}
	rec := env.do(http.MethodPost, "/api/devices/"+mac+"/active-scan", `{"lang":"pt","authorized":true}`, withCookie(c))
	if rec.Code != http.StatusConflict || decode[map[string]string](t, rec)["error"] != "no_agent" {
		t.Fatalf("começar sem agente: %d %s", rec.Code, rec.Body.String())
	}
	if agentDev != "" {
		st = decode[ActiveScanState](t, env.do(http.MethodGet, "/api/devices/"+agentDev+"/active-scan", "", withCookie(c)))
		if st.Blocker != "is_agent" {
			t.Fatalf("computador do agente: %+v", st)
		}
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+mac+"/active-scan/stop", "{}", withCookie(c)); rec.Code != http.StatusNotFound {
		t.Fatalf("parar sem scan: %d", rec.Code)
	}
	viewer := addUser(t, env, "leitor", "viewer")
	st = decode[ActiveScanState](t, env.do(http.MethodGet, "/api/devices/"+mac+"/active-scan", "", withCookie(viewer)))
	if st.CanRun {
		t.Fatal("leitura não pode rodar scan ativo")
	}
	if rec := env.do(http.MethodPost, "/api/devices/"+mac+"/active-scan", `{"authorized":true}`, withCookie(viewer)); rec.Code != http.StatusForbidden {
		t.Fatalf("leitura começou scan: %d", rec.Code)
	}
}
