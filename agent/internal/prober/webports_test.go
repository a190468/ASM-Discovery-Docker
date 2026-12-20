package prober

import (
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
)

var updateWeb = flag.Bool("update-web", false, "regrava web/src/probePorts.json a partir do catálogo")

// webPortsFile é a cópia do catálogo que a interface usa na janela "Portas de
// cada modo" (a interface não fala com o agente).
const webPortsFile = "../../../web/src/probePorts.json"

// webGroups são os grupos que a interface sabe nomear (web/src/components/ProbePortsWindow.tsx).
var webGroups = []string{"remoto", "web", "camera", "impressao", "arquivos", "casa", "roteador", "email", "banco", "rede", "industria"}

type webPort struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	// Service é o nome curto, mostrado em inglês (o "why" é só PT-BR).
	Service string `json:"service"`
	Why     string `json:"why"`
	Mode    string `json:"mode"`
	Group   string `json:"group"`
}

type webCatalog struct {
	Catalog    string      `json:"catalog"`
	DeepRanges []PortRange `json:"deep_ranges"`
	Ports      []webPort   `json:"ports"`
}

func webCatalogFrom(c *Catalog) webCatalog {
	w := webCatalog{Catalog: c.Version, DeepRanges: c.DeepRanges}
	for _, t := range c.TCP {
		w.Ports = append(w.Ports, webPort{t.Port, "tcp", t.Service, t.Why, cmp.Or(t.Mode, proto.ProbeModeQuick), t.Group})
	}
	for _, u := range c.UDP {
		// No UDP o "why" detalha o pedido; a janela mostra só a 1ª frase.
		why, _, _ := strings.Cut(u.Why, ". ")
		w.Ports = append(w.Ports, webPort{u.Port, "udp", u.Service, why, cmp.Or(u.Mode, proto.ProbeModeQuick), u.Group})
	}
	return w
}

// A janela da interface lista exatamente as portas do catálogo, com modo e
// grupo. Para regravar depois de mudar o catalog.yaml:
//
//	go test ./internal/prober -run TestWebPortList -update-web
func TestWebPortList(t *testing.T) {
	c, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	w := webCatalogFrom(c)
	for _, p := range w.Ports {
		if !slices.Contains(webGroups, p.Group) {
			t.Errorf("%s/%d: grupo %q desconhecido pela interface", p.Proto, p.Port, p.Group)
		}
	}
	want, err := json.MarshalIndent(w, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *updateWeb {
		if err := os.WriteFile(webPortsFile, want, 0o644); err != nil { //nolint:gosec // arquivo do repositório
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(webPortsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s desatualizado em relação ao catalog.yaml; rode: go test ./internal/prober -run TestWebPortList -update-web", webPortsFile)
	}
}
