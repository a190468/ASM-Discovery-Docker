package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func TestDescriptionURL(t *testing.T) {
	src := ip("192.168.1.1")
	for loc, ok := range map[string]bool{
		"http://192.168.1.1:5000/rootDesc.xml":    true,
		" http://192.168.1.1/desc.xml ":           true,
		"http://192.168.1.2:5000/rootDesc.xml":    false, // outro aparelho
		"http://router.lan:5000/rootDesc.xml":     false, // nome, não IP
		"https://192.168.1.1/desc.xml":            false,
		"http://user:x@192.168.1.1/desc.xml":      false,
		"file:///etc/passwd":                      false,
		"http://[::ffff:192.168.1.1]:80/desc.xml": true,
		"": false,
	} {
		if _, got := descriptionURL(src, loc); got != ok {
			t.Errorf("%q: aceito=%v, esperava %v", loc, got, ok)
		}
	}
}

func TestParseDescription(t *testing.T) {
	var info proto.SSDPInfo
	err := parseDescription([]byte(`<root><device><deviceType>urn:x:device:MediaRenderer:1</deviceType>
<friendlyName>TV&#9;&#9; da
  Sala</friendlyName><modelName>`+strings.Repeat("M", 300)+`</modelName></device></root>`), &info)
	if err != nil {
		t.Fatal(err)
	}
	if info.FriendlyName != "TV da Sala" || len(info.ModelName) != upnpMaxField || info.DeviceType != "urn:x:device:MediaRenderer:1" {
		t.Errorf("%+v", info)
	}
	// Entidade externa não é resolvida (encoding/xml não faz XXE).
	var x proto.SSDPInfo
	_ = parseDescription([]byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>
<root><device><friendlyName>&e;</friendlyName></device></root>`), &x)
	if strings.Contains(x.FriendlyName, "root:") {
		t.Fatalf("XXE: %q", x.FriendlyName)
	}
	if err := parseDescription([]byte(`<html>404</html>`), &x); err == nil {
		t.Error("XML sem <device> deveria falhar")
	}
}

func TestDefaultHTTPGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/desc.xml":
			_, _ = w.Write([]byte(strings.Repeat("x", upnpMaxBody+100)))
		case "/redir":
			http.Redirect(w, r, "/desc.xml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	get := defaultHTTPGet()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, err := get(ctx, srv.URL+"/desc.xml")
	if err != nil || len(body) != upnpMaxBody {
		t.Fatalf("corpo limitado: %d bytes, err=%v", len(body), err)
	}
	if _, err := get(ctx, srv.URL+"/redir"); err == nil {
		t.Error("redirecionamento não deveria ser seguido")
	}
	if _, err := get(ctx, srv.URL+"/nada"); err == nil {
		t.Error("404 deveria ser erro")
	}
}

func TestRTT(t *testing.T) {
	r := newRTTTracker()
	a, b := ip("10.0.0.1"), ip("10.0.0.2")
	out := []Datagram{{Dst: netip.AddrPortFrom(a, 137)}, {Dst: netip.AddrPortFrom(b, 137)}}
	base := time.Unix(100, 0)
	e1 := r.exchange(out)
	e1.onSent(0, base)
	e1.onSent(1, base)
	e1.onSent(7, base) // índice inválido: ignorado
	e1.observe([]Packet{
		{Src: a, At: base.Add(4 * time.Millisecond)},
		{Src: a, At: base.Add(1 * time.Millisecond)}, // não é a 1ª resposta deste IP
		{Src: ip("10.0.0.9"), At: base.Add(time.Millisecond)},
	})
	e2 := r.exchange(out[:1])
	e2.onSent(0, base)
	e2.observe([]Packet{{Src: a, At: base.Add(1200 * time.Microsecond)}}) // mDNS direto mais rápido
	got := r.result()
	if len(got) != 1 || rttMs(got[a]) != 1.2 {
		t.Fatalf("rtt: %v", got)
	}
	if rttMs(10*time.Microsecond) != 0.1 || rttMs(2549*time.Microsecond) != 2.5 {
		t.Error("arredondamento de rttMs")
	}
}
