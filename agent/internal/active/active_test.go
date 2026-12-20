package active

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// listen abre um servidor TCP em 127.0.0.1 que roda serve em cada conexão.
func listen(t *testing.T, serve func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				serve(c)
			}()
		}
	}()
	return portOf(t, l.Addr().String())
}

// closedPort devolve uma porta que acabou de ser liberada (recusa conexão).
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := portOf(t, l.Addr().String())
	_ = l.Close()
	return p
}

func TestClean(t *testing.T) {
	got, cut := Clean([]byte("SSH-2.0 em 192.168.0.10\r\nmac AA:BB:CC:DD:EE:FF\x00\xff fim"), 200, "192.168.0.10")
	if got != "SSH-2.0 em [IP] \nmac [MAC].. fim" || cut {
		t.Fatalf("Clean = %q %v", got, cut)
	}
	got, cut = Clean([]byte(strings.Repeat("a", 10)), 4, "")
	if got != "aaaa" || !cut {
		t.Fatalf("corte = %q %v", got, cut)
	}
	if got, _ := Clean([]byte("gw 10.0.0.1 e fe80::1"), 100, "fe80::1"); got != "gw [IP] e [IP]" {
		t.Fatalf("alvo IPv6 = %q", got)
	}
}

func TestTCPConnect(t *testing.T) {
	var sent atomic.Int32
	open := listen(t, func(c net.Conn) {
		buf := make([]byte, 8)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, _ := c.Read(buf); n > 0 {
			sent.Add(1)
		}
	})
	ch := &Checker{}
	r := ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckTCPConnect, Target: "127.0.0.1", Port: open})
	if r.State != proto.ActiveOpen {
		t.Fatalf("aberta: %+v", r)
	}
	time.Sleep(250 * time.Millisecond)
	if sent.Load() != 0 {
		t.Fatal("tcp_connect não pode enviar nada")
	}
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckTCPConnect, Target: "127.0.0.1", Port: closedPort(t)})
	if r.State != proto.ActiveClosed {
		t.Fatalf("fechada: %+v", r)
	}
	// Sem resposta: o dial fica pendurado até o prazo.
	slow := &Checker{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	r = slow.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckTCPConnect, Target: "192.168.0.10", Port: 23, TimeoutMS: 50})
	if r.State != proto.ActiveNoResponse || r.ElapsedMS < 40 {
		t.Fatalf("sem resposta: %+v", r)
	}
}

func TestBannerGrab(t *testing.T) {
	ssh := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-dropbear_2019.78 host 127.0.0.1 aa:bb:cc:dd:ee:ff\r\n"))
		time.Sleep(time.Second)
	})
	ch := &Checker{}
	r := ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "127.0.0.1", Port: ssh, TimeoutMS: 300})
	if r.State != proto.ActiveBanner || r.Banner != "SSH-2.0-dropbear_2019.78 host [IP] [MAC] \n" || r.Truncated {
		t.Fatalf("banner: %+v", r)
	}
	// Serviço que fala demais: corta em 1 KB e marca.
	big := listen(t, func(c net.Conn) { _, _ = c.Write([]byte(strings.Repeat("x", 4000))) })
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "127.0.0.1", Port: big})
	if r.State != proto.ActiveBanner || len(r.Banner) != BannerMax || !r.Truncated {
		t.Fatalf("1 KB: %d %v", len(r.Banner), r.Truncated)
	}
	// Serviço mudo (HTTP): conectou, nada veio no prazo.
	mute := listen(t, func(net.Conn) { time.Sleep(time.Second) })
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "127.0.0.1", Port: mute, TimeoutMS: 150})
	if r.State != proto.ActiveBanner || r.Banner != "" {
		t.Fatalf("mudo: %+v", r)
	}
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckBannerGrab, Target: "127.0.0.1", Port: closedPort(t)})
	if r.State != proto.ActiveClosed {
		t.Fatalf("fechada: %+v", r)
	}
}

func TestHTTPGet(t *testing.T) {
	var seen atomic.Value
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Method + " " + r.URL.Path + " ua=" + r.UserAgent() + " cookie=" + r.Header.Get("Cookie") + " auth=" + r.Header.Get("Authorization"))
		if r.URL.Path == "/admin" {
			http.Redirect(w, r, "http://192.168.0.1/login", http.StatusFound)
			return
		}
		w.Header().Set("Server", "lighttpd/1.4.35")
		w.Header().Set("WWW-Authenticate", `Basic realm="TP-LINK aa:bb:cc:dd:ee:ff"`)
		w.Header().Set("Set-Cookie", "sid=segredo")
		_, _ = w.Write([]byte("<html><head><TITLE>Roteador 192.168.0.1</TITLE></head><body>" + strings.Repeat("z", 3000) + "</body></html>"))
	})
	plain := httptest.NewServer(h)
	t.Cleanup(plain.Close)
	tlsSrv := httptest.NewTLSServer(h) // certificado autoassinado
	t.Cleanup(tlsSrv.Close)
	ch := &Checker{}

	r := ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "127.0.0.1", Port: portOf(t, plain.Listener.Addr().String()), Path: "/"})
	if r.State != proto.ActiveHTTP || r.Status != 200 || r.Headers["Server"] != "lighttpd/1.4.35" ||
		r.Headers["WWW-Authenticate"] != `Basic realm="TP-LINK [MAC]"` || r.Title != "Roteador [IP]" || len(r.Body) > BodyMax || !strings.HasPrefix(r.Body, "<html>") || !r.Truncated {
		t.Fatalf("http: %+v", r)
	}
	if _, ok := r.Headers["Set-Cookie"]; ok {
		t.Fatal("Set-Cookie não volta")
	}
	if got := seen.Load().(string); got != "GET / ua="+UserAgent+" cookie= auth=" {
		t.Fatalf("pedido = %q", got)
	}
	// Redirecionamento não é seguido: volta o Location.
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "127.0.0.1", Port: portOf(t, plain.Listener.Addr().String()), Path: "/admin"})
	if r.Status != http.StatusFound || r.Headers["Location"] != "http://[IP]/login" {
		t.Fatalf("redirect: %+v", r)
	}
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "127.0.0.1", Port: portOf(t, tlsSrv.Listener.Addr().String()), Path: "/robots.txt", HTTPS: true})
	if r.State != proto.ActiveHTTP || r.Status != 200 || !r.HTTPS || r.Path != "/robots.txt" {
		t.Fatalf("https autoassinado: %+v", r)
	}
	r = ch.Run(context.Background(), proto.ActiveCheck{Check: proto.CheckHTTPGet, Target: "127.0.0.1", Port: closedPort(t), Path: "/"})
	if r.State != proto.ActiveClosed {
		t.Fatalf("fechada: %+v", r)
	}
}

// As travas do agente valem mesmo se o guard deixasse passar.
func TestHTTPGetLocks(t *testing.T) {
	var dials atomic.Int32
	ch := &Checker{Dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, net.ErrClosed
	}}
	for _, c := range []proto.ActiveCheck{
		{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: 80, Path: "/cgi-bin/;reboot"},
		{Check: proto.CheckHTTPGet, Target: "192.168.0.10", Port: proto.ActiveRawPrintPort, Path: "/"},
		{Check: "exploit", Target: "192.168.0.10", Port: 80},
	} {
		if r := ch.Run(context.Background(), c); r.State != proto.ActiveError || r.Error == "" {
			t.Fatalf("%+v passou: %+v", c, r)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("tocou a rede")
	}
}
