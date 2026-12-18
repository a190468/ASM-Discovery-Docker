package inventory

import (
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// riskFindings devolve "regra alvo severidade confiança status" dos achados de risco.
func (te *tenv) riskFindings() []string {
	te.t.Helper()
	list, err := te.e.Findings(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	var out []string
	for _, f := range list {
		if f.Source == "config" || f.Source == "internet" {
			out = append(out, f.RuleKey+" "+f.Target+" "+f.Severity+" "+f.Confidence+" "+f.Status)
		}
	}
	sort.Strings(out)
	return out
}

func (te *tenv) risk(id string, rr proto.RiskResult) {
	te.t.Helper()
	te.now = te.now.Add(time.Minute)
	te.ingest(proto.KindRisk, id, te.now, rr)
}

func TestRiskTasks(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"))
	tcp := []int{21, 23, 80, 443, 445, 5555, 8080}
	te.probe(tcp, []int{161, 1900},
		proto.ProbeTarget{IP: "192.168.0.1", Responsive: true, TCPOpen: []int{80, 443}},
		proto.ProbeTarget{IP: "192.168.0.10", Responsive: true, TCPOpen: []int{21, 23, 445, 5555, 8080},
			UDP: []proto.ProbeUDP{{Port: 161, Service: "snmp", State: proto.UDPOpen}}},
		proto.ProbeTarget{IP: "192.168.0.11", Responsive: true})
	tasks, n, err := te.e.RiskTasks(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tk := range tasks {
		got = append(got, tk.IP+" "+tk.Check+" "+strconv.Itoa(tk.Port))
	}
	eq(t, got, []string{
		"192.168.0.1 http_admin 80",
		"192.168.0.1 tls 443",
		"192.168.0.1 upnp_igd 1900",
		"192.168.0.10 ftp 21",
		"192.168.0.10 telnet 23",
		"192.168.0.10 smb1 445",
		"192.168.0.10 adb 5555",
		"192.168.0.10 http_admin 8080",
		"192.168.0.10 snmp_public 161",
	})
	if n != 2 {
		t.Fatalf("aparelhos: %d", n)
	}
}

func TestRiskResultFindings(t *testing.T) {
	te := newTest(t)
	te.scan(proto.ScanDevice{IP: "192.168.0.1", MAC: gwMAC, IsGateway: true, Sources: []string{proto.SourceARPSweep}},
		dev("192.168.0.10", "00:aa:00:00:00:10"))
	past := te.now.Add(-48 * time.Hour).UnixMilli()

	te.risk("res_k1", proto.RiskResult{CheckID: "k1", Tasks: []proto.RiskTaskResult{
		{IP: "192.168.0.10", Check: proto.RiskCheckTelnet, Port: 23, Reached: true, Connected: true, Banner: "login:"},
		{IP: "192.168.0.10", Check: proto.RiskCheckFTP, Port: 21, Reached: true, Connected: true, Banner: "220 ready"},
		{IP: "192.168.0.10", Check: proto.RiskCheckSMB1, Port: 445, Reached: true, Connected: true, SMB1: false},
		{IP: "192.168.0.10", Check: proto.RiskCheckSNMPPublic, Port: 161, Reached: true, SNMPReply: true, SNMPDescr: "Linux"},
		{IP: "192.168.0.1", Check: proto.RiskCheckHTTPAdmin, Port: 80, Reached: true, Connected: true,
			HTTP: &proto.RiskHTTP{StatusLine: "HTTP/1.1 200 OK", Status: 200, Title: "Router Login", PasswordField: true}},
		{IP: "192.168.0.1", Check: proto.RiskCheckHTTPAdmin, Port: 8080, Reached: true, Connected: true,
			HTTP: &proto.RiskHTTP{StatusLine: "HTTP/1.1 302 Found", Status: 302, Location: "https://192.168.0.1/"}},
		{IP: "192.168.0.1", Check: proto.RiskCheckTLS, Port: 443, Reached: true, Connected: true,
			TLS: &proto.RiskTLS{NotAfter: past, Issuer: "x", TLS10Tested: true, TLS10: true, TLS10Cipher: "TLS_RSA_WITH_AES_128_CBC_SHA"}},
		{IP: "192.168.0.1", Check: proto.RiskCheckUPnPIGD, Port: 1900, Reached: true, UPnP: &proto.RiskUPnP{Reply: true, IGD: true}},
		{IP: "192.168.0.99", Check: proto.RiskCheckTelnet, Port: 23, Reached: true, Connected: true}, // fora do inventário
	}})
	eq(t, te.riskFindings(), []string{
		"cert_expired 443 low certain open",
		"ftp 21 medium certain open",
		"http_admin 80 medium high open",
		"snmp_public  medium certain open",
		"telnet 23 high certain open",
		"tls_old 443 low certain open",
		"upnp_igd  medium certain open",
	})

	// Telnet não respondeu (timeout): continua aberto. FTP recusou: resolvido.
	// SNMP calado conta como verificado (UDP): resolvido.
	te.risk("res_k2", proto.RiskResult{CheckID: "k2", Tasks: []proto.RiskTaskResult{
		{IP: "192.168.0.10", Check: proto.RiskCheckTelnet, Port: 23, Reached: false, Error: "timeout"},
		{IP: "192.168.0.10", Check: proto.RiskCheckFTP, Port: 21, Reached: true, Connected: false},
		{IP: "192.168.0.10", Check: proto.RiskCheckSNMPPublic, Port: 161, Reached: true},
	}})
	eq(t, te.riskFindings(), []string{
		"cert_expired 443 low certain open",
		"ftp 21 medium certain resolved",
		"http_admin 80 medium high open",
		"snmp_public  medium certain resolved",
		"telnet 23 high certain open",
		"tls_old 443 low certain open",
		"upnp_igd  medium certain open",
	})

	v, err := te.e.Risks(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	if v.LastRun == nil || v.LastRun.Checks != 3 || v.LastRun.Resolved != 2 || v.Counts["high"] != 1 ||
		v.Counts["medium"] != 2 || v.Counts["low"] != 2 || len(v.Findings) != 5 || v.Findings[0].RuleKey != RuleTelnet ||
		v.Findings[0].DeviceIP != "192.168.0.10" {
		t.Fatalf("view: %+v", v)
	}
}

func TestInternetFindings(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"))
	if c, _ := te.e.InternetConsent(ctx, DefaultNetwork); c != "" {
		t.Fatalf("consentimento inicial: %q", c)
	}
	if err := te.e.SetInternetConsent(ctx, DefaultNetwork, true); err != nil {
		t.Fatal(err)
	}
	vulns := []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-7", "CVE-8", "CVE-9"}
	if err := te.e.ApplyInternet(ctx, DefaultNetwork, "203.0.113.5", 200,
		&InternetDB{Ports: []int{443, 7547}, Vulns: vulns, Tags: []string{"cloud", "compromised"}}, ""); err != nil {
		t.Fatal(err)
	}
	eq(t, te.riskFindings(), []string{
		"inet_port 443 medium medium open",
		"inet_port 7547 high medium open",
		"inet_tag compromised high medium open",
		"inet_vulns  medium low open",
	})
	// Erro de rede: nada muda.
	if err := te.e.ApplyInternet(ctx, DefaultNetwork, "203.0.113.5", 0, nil, "timeout"); err != nil {
		t.Fatal(err)
	}
	v, _ := te.e.Risks(ctx, DefaultNetwork)
	if v.Internet == nil || v.Internet.Status != "error" || v.Counts["inet_ports"] != 2 || v.Consent != "1" {
		t.Fatalf("view: %+v %+v", v, v.Internet)
	}
	for _, f := range v.Findings {
		if f.RuleKey == RuleInetVulns && len(f.Detail["vulns"].([]any)) != 8 {
			t.Fatalf("vulns: %+v", f.Detail)
		}
	}
	// 404: o Shodan não vê nada; tudo resolvido.
	if err := te.e.ApplyInternet(ctx, DefaultNetwork, "203.0.113.5", 404, nil, ""); err != nil {
		t.Fatal(err)
	}
	eq(t, te.riskFindings(), []string{
		"inet_port 443 medium medium resolved",
		"inet_port 7547 high medium resolved",
		"inet_tag compromised high medium resolved",
		"inet_vulns  medium low resolved",
	})
	v, _ = te.e.Risks(ctx, DefaultNetwork)
	if v.Internet.Status != "clean" {
		t.Fatalf("estado: %+v", v.Internet)
	}
	// Agente com consulta desligada pela política local.
	te.risk("res_k9", proto.RiskResult{CheckID: "k9", PublicIP: &proto.PublicIPInfo{Status: proto.PublicIPDisabled}})
	v, _ = te.e.Risks(ctx, DefaultNetwork)
	if v.Internet.Status != "disabled" {
		t.Fatalf("estado: %+v", v.Internet)
	}
}
