package inventory

import (
	"errors"
	"sort"
	"testing"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) firmwareFindings() []string {
	te.t.Helper()
	list, err := te.e.Findings(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	var out []string
	for _, f := range list {
		if f.RuleKey == RuleRouterKEV || f.RuleKey == RuleRouterCVE {
			out = append(out, f.RuleKey+" "+f.Severity+" "+f.Confidence+" "+f.Status)
		}
	}
	sort.Strings(out)
	return out
}

func TestRouterFirmwareTargetAndFindings(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}})
	te.router("res_r1", proto.RouterResult{CheckID: "r1", GatewayIsDefault: true, UPnP: proto.UPnPYes,
		Manufacturer: "TP-LINK TECHNOLOGIES CO.,LTD.", ModelName: "Archer C6", ModelNumber: "3.0"})
	infos, err := te.e.RouterInfos(ctx, DefaultNetwork)
	if err != nil || len(infos) != 1 {
		t.Fatal(infos, err)
	}
	rid := infos[0].RouterID

	tg, err := te.e.RouterFirmwareTarget(ctx, DefaultNetwork, rid)
	if err != nil {
		t.Fatal(err)
	}
	// "3.0" é revisão de hardware, não modelo.
	if tg.Source != "upnp" || len(tg.Models) != 1 || tg.Models[0] != "Archer C6" || tg.Version != "" {
		t.Fatalf("alvo UPnP: %+v", tg)
	}

	if _, err := te.e.SetRouterFirmware(ctx, DefaultNetwork, rid, "u1", RouterFirmware{Version: "1.0.\x01"}); !errors.Is(err, ErrBadFirmware) {
		t.Fatalf("controle: %v", err)
	}
	if _, err := te.e.SetRouterFirmware(ctx, DefaultNetwork, "nada", "u1", RouterFirmware{Version: "1"}); !errors.Is(err, ErrRouterNotFound) {
		t.Fatalf("roteador: %v", err)
	}
	if _, err := te.e.SetRouterFirmware(ctx, DefaultNetwork, rid, "u1", RouterFirmware{Version: " 1.0.2 Build 2020 "}); err != nil {
		t.Fatal(err)
	}
	tg, _ = te.e.RouterFirmwareTarget(ctx, DefaultNetwork, rid)
	if tg.Version != "1.0.2 Build 2020" || tg.Models[0] != "Archer C6" {
		t.Fatalf("versão: %+v", tg)
	}
	// Modelo digitado vale mais que o do UPnP.
	if _, err := te.e.SetRouterFirmware(ctx, DefaultNetwork, rid, "u1", RouterFirmware{Model: "Archer C7", Version: "1.0.2"}); err != nil {
		t.Fatal(err)
	}
	tg, _ = te.e.RouterFirmwareTarget(ctx, DefaultNetwork, rid)
	if tg.Source != "manual" || tg.Models[0] != "Archer C7" || tg.Vendor != "TP-LINK TECHNOLOGIES CO.,LTD." {
		t.Fatalf("manual: %+v", tg)
	}

	// Achados: KEV confirmado + CVE comum.
	if err := te.e.SaveRouterVulns(ctx, DefaultNetwork, rid, tg.GatewayDeviceID, map[string]any{"state": "affected_kev"},
		FirmwareFindings{KEVAffected: []string{"CVE-2023-1389"}, CVEAffected: []string{"CVE-2022-1"}, MaxCVSS: 7.5, Version: "1.0.2"}); err != nil {
		t.Fatal(err)
	}
	eq(t, te.firmwareFindings(), []string{"router_cve medium high open", "router_kev high certain open"})
	infos, _ = te.e.RouterInfos(ctx, DefaultNetwork)
	if string(infos[0].Vulns) != `{"state":"affected_kev"}` || infos[0].Firmware == nil || infos[0].Firmware.By != "u1" {
		t.Fatalf("info: %s %+v", infos[0].Vulns, infos[0].Firmware)
	}
	// Busca que falhou não mexe nos achados.
	if err := te.e.SaveRouterVulns(ctx, DefaultNetwork, rid, tg.GatewayDeviceID, map[string]any{"state": "error"},
		FirmwareFindings{Keep: true}); err != nil {
		t.Fatal(err)
	}
	eq(t, te.firmwareFindings(), []string{"router_cve medium high open", "router_kev high certain open"})
	// Só KEV do modelo (sem versão): alto, provável; o CVE comum resolve.
	if err := te.e.SaveRouterVulns(ctx, DefaultNetwork, rid, tg.GatewayDeviceID, map[string]any{"state": "model_kev"},
		FirmwareFindings{KEVModel: []string{"CVE-2023-1389"}}); err != nil {
		t.Fatal(err)
	}
	eq(t, te.firmwareFindings(), []string{"router_cve medium high resolved", "router_kev high medium open"})
	// Versão limpa: tudo resolvido.
	if err := te.e.SaveRouterVulns(ctx, DefaultNetwork, rid, tg.GatewayDeviceID, map[string]any{"state": "clean"}, FirmwareFindings{}); err != nil {
		t.Fatal(err)
	}
	eq(t, te.firmwareFindings(), []string{"router_cve medium high resolved", "router_kev high medium resolved"})

	// Apagar tudo.
	if _, err := te.e.SetRouterFirmware(ctx, DefaultNetwork, rid, "u1", RouterFirmware{}); err != nil {
		t.Fatal(err)
	}
	if f, _ := te.e.RouterFirmwareOf(ctx, rid); f != nil {
		t.Fatalf("apagado: %+v", f)
	}
}

func TestIsGenericModel(t *testing.T) {
	for s, want := range map[string]bool{"": true, "Wireless Router": true, "Linux IGD": true, "3.0": true, "V2": true,
		"Archer C6": false, "TL-WR840N": false, "RT-AX58U": false, "Internet Box 4": false, "UniFi Dream Router": false, "GPON ONT": true} {
		if got := isGenericModel(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}
