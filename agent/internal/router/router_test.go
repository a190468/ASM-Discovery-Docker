package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/proto"
)

const descXML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>Roteador
   da Sala</friendlyName>
  <manufacturer>TP-Link</manufacturer>
  <modelName>Archer C6</modelName>
  <modelNumber>2.0</modelNumber>
  <serviceList><service>
   <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
   <controlURL>/ctl/L3F</controlURL>
  </service></serviceList>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <friendlyName>WANDevice</friendlyName>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>/ctl/PPP</controlURL>
     </service>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <controlURL>/ctl/IPConn</controlURL>
     </service>
    </serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>`

type igd struct {
	mu      sync.Mutex
	maps    []string // corpos de GetGenericPortMappingEntry
	actions []string
	paths   []string
	mapErr  int // status para o índice depois do último (padrão 500)
}

func (g *igd) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.paths = append(g.paths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rootDesc.xml":
			_, _ = io.WriteString(w, descXML)
		case r.Method == http.MethodPost && r.URL.Path == "/ctl/IPConn":
			body, _ := io.ReadAll(r.Body)
			action := r.Header.Get("SOAPAction")
			g.actions = append(g.actions, action)
			if strings.Contains(action, "AddPortMapping") || strings.Contains(action, "DeletePortMapping") {
				t.Errorf("ação de escrita enviada: %s", action)
			}
			switch {
			case strings.HasSuffix(action, `#GetExternalIPAddress"`):
				_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>100.64.12.7</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
			case strings.HasSuffix(action, `#GetGenericPortMappingEntry"`):
				var idx int
				s := string(body)
				i := strings.Index(s, "<NewPortMappingIndex>")
				_, _ = fmt.Sscanf(s[i+len("<NewPortMappingIndex>"):], "%d", &idx)
				if idx < len(g.maps) {
					_, _ = io.WriteString(w, g.maps[idx])
					return
				}
				code := g.mapErr
				if code == 0 {
					code = http.StatusInternalServerError
				}
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>713</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

func mapping(ext, proto, client string, in int, enabled, desc string) string {
	return `<s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse>` +
		`<NewRemoteHost></NewRemoteHost><NewExternalPort>` + ext + `</NewExternalPort><NewProtocol>` + proto + `</NewProtocol>` +
		`<NewInternalPort>` + fmt.Sprint(in) + `</NewInternalPort><NewInternalClient>` + client + `</NewInternalClient>` +
		`<NewEnabled>` + enabled + `</NewEnabled><NewPortMappingDescription>` + desc + `</NewPortMappingDescription>` +
		`<NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`
}

var gw = netip.MustParseAddr("127.0.0.1")

func newChecker(t *testing.T, location string, replies []Reply, files map[string]string) (*Checker, *[][]byte) {
	t.Helper()
	var sent [][]byte
	return New(Options{
		UDP: func(_ context.Context, dst netip.AddrPort, payloads [][]byte, _, _ time.Duration) ([]Reply, error) {
			if dst != netip.AddrPortFrom(gw, 1900) {
				t.Errorf("SSDP para %s", dst)
			}
			sent = append(sent, payloads...)
			out := make([]Reply, 0, len(replies))
			for _, r := range replies {
				out = append(out, Reply{Src: r.Src, Data: []byte(strings.ReplaceAll(string(r.Data), "{LOC}", location))})
			}
			return out, nil
		},
		LookupPTR: func(_ context.Context, ip string) ([]string, error) {
			if ip == "200.204.0.10" {
				return []string{"dns1.telesp.net.br."}, nil
			}
			return nil, errors.New("sem PTR")
		},
		ResolvFiles: []string{"/a", "/b"},
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := files[p]; ok {
				return []byte(s), nil
			}
			return nil, errors.New("não existe")
		},
		DefaultRoutes: func() ([]discovery.Route, error) {
			return []discovery.Route{{Device: "eth0", Gateway: gw}}, nil
		},
	}), &sent
}

func ssdpReply(src netip.Addr) Reply {
	return Reply{Src: src, Data: []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: " + igdSearchTarg +
		"\r\nLOCATION: {LOC}\r\nSERVER: Linux/4.9 UPnP/1.0 MiniUPnPd/2.1\r\n\r\n")}
}

func TestCheckFullIGD(t *testing.T) {
	g := &igd{maps: []string{
		mapping("37777", "TCP", "192.168.1.50", 37777, "1", "DVR &#9;  remoto"),
		mapping("", "TCP", "192.168.1.51", 80, "1", "sem porta externa"),
		mapping("3074", "udp", "192.168.1.60", 3074, "0", "Xbox"),
	}}
	srv := httptest.NewServer(g.handler(t))
	defer srv.Close()
	loc := srv.URL + "/rootDesc.xml"
	c, sent := newChecker(t, loc, []Reply{
		ssdpReply(netip.MustParseAddr("192.168.1.99")), // outro aparelho: ignorado
		ssdpReply(gw),
	}, map[string]string{"/a": "nameserver 127.0.0.53\n", "/b": "search lan\nnameserver 127.0.0.1\nnameserver 200.204.0.10\nnameserver 8.8.8.8\nnameserver 2001:db8::1\n"})

	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw})
	if len(*sent) != 2 || !strings.Contains(string((*sent)[0]), "ST: "+igdSearchTarg) || !strings.Contains(string((*sent)[0]), "HOST: 127.0.0.1:1900") {
		t.Fatalf("M-SEARCH: %q", *sent)
	}
	if res.UPnP != proto.UPnPYes || !res.GatewayIsDefault || res.Server != "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1" || res.Location != loc {
		t.Fatalf("SSDP: %+v", res)
	}
	if res.FriendlyName != "Roteador da Sala" || res.Manufacturer != "TP-Link" || res.ModelName != "Archer C6" || res.ModelNumber != "2.0" {
		t.Fatalf("descrição: %+v", res)
	}
	if res.ServiceType != "urn:schemas-upnp-org:service:WANIPConnection:1" || res.WANIP != "100.64.12.7" {
		t.Fatalf("WAN: %q %q", res.ServiceType, res.WANIP)
	}
	if !res.MapsDone || len(res.Maps) != 2 {
		t.Fatalf("regras: done=%v %+v", res.MapsDone, res.Maps)
	}
	m := res.Maps[0]
	if m.ExternalPort != 37777 || m.Protocol != "TCP" || m.InternalClient != "192.168.1.50" || !m.Enabled || m.Description != "DVR remoto" {
		t.Fatalf("regra 0: %+v", m)
	}
	if res.Maps[1].Protocol != "UDP" || res.Maps[1].Enabled {
		t.Fatalf("regra 1: %+v", res.Maps[1])
	}
	if res.DNS == nil || res.DNS.File != "/b" || len(res.DNS.Servers) != 2 ||
		res.DNS.Servers[0] != (proto.DNSServer{IP: "200.204.0.10", PTR: "dns1.telesp.net.br"}) || res.DNS.Servers[1].IP != "8.8.8.8" {
		t.Fatalf("DNS: %+v", res.DNS)
	}
	if res.PublicIP == nil || res.PublicIP.Status != proto.PublicIPNotRequested {
		t.Fatalf("IP público: %+v", res.PublicIP)
	}
	if len(res.Notes) != 0 {
		t.Fatalf("notas: %v", res.Notes)
	}
	for _, a := range g.actions {
		if !strings.Contains(a, "urn:schemas-upnp-org:service:WANIPConnection:1#Get") {
			t.Fatalf("ação inesperada: %s", a)
		}
	}
}

func TestCheckNoUPnP(t *testing.T) {
	c, _ := newChecker(t, "", nil, map[string]string{"/b": "nameserver 127.0.0.53\n"})
	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw})
	if res.UPnP != proto.UPnPNo || res.MapsDone || len(res.Maps) != 0 {
		t.Fatalf("%+v", res)
	}
	if res.DNS == nil || !res.DNS.LoopbackOnly || len(res.DNS.Servers) != 0 {
		t.Fatalf("DNS: %+v", res.DNS)
	}
}

func TestCheckLocationOtherHostIgnored(t *testing.T) {
	g := &igd{}
	srv := httptest.NewServer(g.handler(t))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	other := "http://127.0.0.2:" + u.Port() + "/rootDesc.xml"
	c, _ := newChecker(t, other, []Reply{ssdpReply(gw)}, nil)
	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw})
	if res.UPnP != proto.UPnPYes || res.FriendlyName != "" || len(g.paths) != 0 {
		t.Fatalf("buscou LOCATION de outro host: %+v %v", res, g.paths)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "não aponta para o roteador") {
		t.Fatalf("notas: %v", res.Notes)
	}
}

func TestCheckMappingsIncomplete(t *testing.T) {
	g := &igd{maps: []string{mapping("8080", "TCP", "192.168.1.5", 80, "1", "web")}, mapErr: http.StatusForbidden}
	srv := httptest.NewServer(g.handler(t))
	defer srv.Close()
	c, _ := newChecker(t, srv.URL+"/rootDesc.xml", []Reply{ssdpReply(gw)}, nil)
	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw})
	if res.MapsDone || len(res.Maps) != 1 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "HTTP 403") {
		t.Fatalf("%+v", res)
	}
}

func TestCheckPortNotAllowed(t *testing.T) {
	c, sent := newChecker(t, "", []Reply{ssdpReply(gw)}, nil)
	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw, PortAllowed: func(p int) bool { return p != 1900 }})
	if res.UPnP != proto.UPnPSkipped || len(*sent) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestCheckGatewayNotDefault(t *testing.T) {
	c, sent := newChecker(t, "", []Reply{ssdpReply(gw)}, nil)
	res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: netip.MustParseAddr("10.0.0.1")})
	if res.GatewayIsDefault || res.UPnP != proto.UPnPSkipped || len(*sent) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestPublicIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "189.45.120.12\n")
	}))
	defer srv.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html>")
	}))
	defer bad.Close()
	for _, tc := range []struct {
		name           string
		url            string
		asked, allowed bool
		status, wantIP string
	}{
		{"ok", srv.URL, true, true, proto.PublicIPOK, "189.45.120.12"},
		{"política desliga", srv.URL, true, false, proto.PublicIPDisabled, ""},
		{"não pedido", srv.URL, false, true, proto.PublicIPNotRequested, ""},
		{"resposta inválida", bad.URL, true, true, proto.PublicIPError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newChecker(t, "", nil, nil)
			c.o.IPifyURL = tc.url
			res := c.Check(context.Background(), Request{CheckID: "rtr_1", Gateway: gw, PublicIP: tc.asked, InternetAllowed: tc.allowed})
			if res.PublicIP.Status != tc.status || res.PublicIP.IP != tc.wantIP {
				t.Fatalf("%+v", res.PublicIP)
			}
		})
	}
}

func TestPrintable(t *testing.T) {
	if got := printable("  a\r\n\tb\x00 é  ", 60); got != "a b é" {
		t.Fatalf("%q", got)
	}
	if got := printable("abcdef", 3); got != "abc" {
		t.Fatalf("%q", got)
	}
}

func TestUDPExchangeLoopback(t *testing.T) {
	// Servidor SSDP falso em loopback: responde a cada M-SEARCH.
	srv, err := netListenUDP()
	if err != nil {
		t.Skip("sem UDP em loopback:", err)
	}
	defer func() { _ = srv.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if strings.HasPrefix(string(buf[:n]), "M-SEARCH") {
				_, _ = srv.WriteToUDPAddrPort([]byte("HTTP/1.1 200 OK\r\nSERVER: x\r\n\r\n"), from)
			}
		}
	}()
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	got, err := udpExchange(context.Background(), dst, [][]byte{igdSearch(gw), igdSearch(gw)}, 50*time.Millisecond, 300*time.Millisecond)
	if err != nil || len(got) != 2 || got[0].Src != gw {
		t.Fatalf("%v %+v", err, got)
	}
}

func netListenUDP() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}
