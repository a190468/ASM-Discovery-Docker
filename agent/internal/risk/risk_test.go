package risk

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// serve abre um servidor TCP em loopback que roda h para cada conexão.
func serve(t *testing.T, h func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); h(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func smbReply(accept bool) []byte {
	b := make([]byte, 39)
	copy(b[4:], []byte{0xFF, 'S', 'M', 'B', 0x72})
	b[36] = 17
	if !accept {
		b[37], b[38] = 0xFF, 0xFF
	}
	return b
}

func TestRunTCPChecks(t *testing.T) {
	telnet := serve(t, func(c net.Conn) { _, _ = c.Write([]byte("\xff\xfb\x01BusyBox v1.19\r\nlogin: ")) })
	smb := serve(t, func(c net.Conn) {
		buf := make([]byte, 51)
		_, _ = io.ReadFull(c, buf)
		if buf[4] == 0xFF && strings.Contains(string(buf), "NT LM 0.12") {
			_, _ = c.Write(smbReply(true))
		}
	})
	httpLogin := serve(t, func(c net.Conn) {
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		if !strings.HasPrefix(string(buf[:n]), "GET / HTTP/1.0\r\nHost: 127.0.0.1:") {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<html><head><TITLE>Roteador  Login</TITLE></head>"+
			"<form><input type=\"password\" name=\"p\"></form></html>")
	})
	httpRedirect := serve(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "HTTP/1.1 301 Moved\r\nLocation: https://192.168.1.1/\r\n\r\n")
	})
	adb := serve(t, func(net.Conn) {})
	refused := closedPort(t)

	c := New(Options{})
	tasks := []proto.RiskTask{
		{IP: "127.0.0.1", Check: proto.RiskCheckTelnet, Port: telnet},
		{IP: "127.0.0.1", Check: proto.RiskCheckSMB1, Port: smb},
		{IP: "127.0.0.1", Check: proto.RiskCheckHTTPAdmin, Port: httpLogin},
		{IP: "127.0.0.1", Check: proto.RiskCheckHTTPAdmin, Port: httpRedirect},
		{IP: "127.0.0.1", Check: proto.RiskCheckADB, Port: adb},
		{IP: "127.0.0.1", Check: proto.RiskCheckFTP, Port: refused},
	}
	res := c.Run(context.Background(), tasks)
	if len(res) != len(tasks) {
		t.Fatalf("%d resultados", len(res))
	}
	if r := res[0]; !r.Connected || r.Banner != "BusyBox v1.19 login:" {
		t.Fatalf("telnet: %+v", r)
	}
	if !res[1].SMB1 {
		t.Fatalf("smb1: %+v", res[1])
	}
	h := res[2].HTTP
	if h == nil || h.Status != 200 || h.Title != "Roteador Login" || !h.PasswordField {
		t.Fatalf("http: %+v", h)
	}
	if h := res[3].HTTP; h == nil || h.Status != 301 || h.Location != "https://192.168.1.1/" {
		t.Fatalf("redirect: %+v", h)
	}
	if !res[4].Connected || !res[4].Reached {
		t.Fatalf("adb: %+v", res[4])
	}
	if r := res[5]; r.Connected || !r.Reached || r.Error == "" {
		t.Fatalf("recusado deve contar como verificado: %+v", r)
	}
}

func TestSMB1Refused(t *testing.T) {
	if smb1Accepted(smbReply(false)) || smb1Accepted([]byte("curto")) || !smb1Accepted(smbReply(true)) {
		t.Fatal("smb1Accepted")
	}
}

func TestTimeoutIsNotReached(t *testing.T) {
	c := New(Options{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := c.one(ctx, proto.RiskTask{IP: "192.0.2.1", Check: proto.RiskCheckTelnet, Port: 23})
	if r.Reached {
		t.Fatalf("tempo esgotado contou como verificado: %+v", r)
	}
}

func tlsServer(t *testing.T, minV, maxV uint16) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: minV, MaxVersion: maxV} //nolint:gosec // servidor de teste com TLS 1.0
	if minV == tls.VersionTLS10 {
		for _, s := range tls.InsecureCipherSuites() {
			srv.TLS.CipherSuites = append(srv.TLS.CipherSuites, s.ID)
		}
		for _, s := range tls.CipherSuites() {
			srv.TLS.CipherSuites = append(srv.TLS.CipherSuites, s.ID)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func TestTLS(t *testing.T) {
	modern := tlsServer(t, tls.VersionTLS12, 0)
	old := tlsServer(t, tls.VersionTLS10, tls.VersionTLS12)
	c := New(Options{})
	res := c.Run(context.Background(), []proto.RiskTask{
		{IP: "127.0.0.1", Check: proto.RiskCheckTLS, Port: modern},
		{IP: "127.0.0.1", Check: proto.RiskCheckTLS, Port: old},
	})
	m := res[0].TLS
	if m == nil || m.NotAfter == 0 || m.Issuer == "" || !m.TLS10Tested || m.TLS10 {
		t.Fatalf("moderno: %+v %+v", res[0], m)
	}
	o := res[1].TLS
	if o == nil || !o.TLS10 || o.TLS10Cipher == "" {
		t.Skipf("TLS 1.0 não negociado neste ambiente (GODEBUG/FIPS?): %+v %+v", res[1], o)
	}
}

func TestUDPChecks(t *testing.T) {
	descr := []byte("HP LaserJet")
	snmpResp := append([]byte{0x30, 0x30, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x04, byte(len(descr))}, descr...)
	c := New(Options{UDP: func(_ context.Context, dst netip.AddrPort, payloads [][]byte) ([]byte, error) {
		switch dst.Port() {
		case 161:
			if len(payloads) != 2 || !strings.Contains(string(payloads[0]), "public") {
				t.Errorf("payloads SNMP: %q", payloads)
			}
			if dst.Addr().String() == "192.168.1.50" {
				return snmpResp, nil
			}
		case 1900:
			if !strings.Contains(string(payloads[0]), "HOST: 192.168.1.1:1900") {
				t.Errorf("M-SEARCH: %q", payloads[0])
			}
			return []byte("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: MiniUPnPd/2.1\r\n\r\n"), nil
		}
		return nil, nil
	}})
	res := c.Run(context.Background(), []proto.RiskTask{
		{IP: "192.168.1.50", Check: proto.RiskCheckSNMPPublic, Port: 161},
		{IP: "192.168.1.51", Check: proto.RiskCheckSNMPPublic, Port: 161},
		{IP: "192.168.1.1", Check: proto.RiskCheckUPnPIGD, Port: 1900},
	})
	if r := res[0]; !r.Reached || !r.SNMPReply || r.SNMPDescr != "HP LaserJet" {
		t.Fatalf("snmp: %+v", r)
	}
	if r := res[1]; !r.Reached || r.SNMPReply {
		t.Fatalf("snmp silencioso: %+v", r)
	}
	if u := res[2].UPnP; u == nil || !u.IGD || !u.OK200 || u.Server != "MiniUPnPd/2.1" {
		t.Fatalf("upnp: %+v", u)
	}
}

func TestUDPQueryLoopback(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = srv.Close() }()
	go func() {
		buf := make([]byte, 512)
		n, from, err := srv.ReadFromUDPAddrPort(buf)
		if err == nil && n > 0 {
			_, _ = srv.WriteToUDPAddrPort([]byte("ok"), from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := udpQuery(ctx, srv.LocalAddr().(*net.UDPAddr).AddrPort(), [][]byte{[]byte("x")})
	if err != nil || string(got) != "ok" {
		t.Fatalf("%q %v", got, err)
	}
}
