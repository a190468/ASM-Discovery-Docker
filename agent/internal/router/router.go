// Package router faz a verificação do roteador (ROUTER_CHECK), como o
// RouterChecker da v0.8.5 (/mnt/project-files/xojo-v085/roteador.md):
//
//  1. o gateway pedido precisa ser a rota padrão de alguma interface do host;
//  2. DNS: servidores do resolv.conf do host e o nome reverso (PTR) de cada um;
//  3. SSDP: M-SEARCH IGD unicast para gateway:1900 (2 envios, 1 s, prazo 3 s),
//     só aceitando resposta do próprio gateway;
//  4. descrição UPnP no LOCATION, só se o host for o gateway;
//  5. SOAP só de leitura no serviço WANIPConnection/WANPPPConnection:
//     GetExternalIPAddress e GetGenericPortMappingEntry de 0 a 63 (HTTP 500,
//     erro 713, marca o fim da lista);
//  6. opcional: IP público por https://api.ipify.org, se o servidor pedir e a
//     política local tiver internet_lookup_enabled.
//
// Nada é alterado no roteador: não há AddPortMapping nem DeletePortMapping.
// A classificação do DNS (roteador, rede local, provedor, desconhecido) e os
// achados ficam no servidor.
package router

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/a190468/asm-discovery-docker/agent/internal/discovery"
	"github.com/a190468/asm-discovery-docker/proto"
)

// Prazos e limites (os do original, onde ele define).
const (
	ssdpSends     = 2
	ssdpInterval  = time.Second
	ssdpWait      = 3 * time.Second
	descTimeout   = 6 * time.Second
	soapTimeout   = 4 * time.Second
	ptrTimeout    = time.Second
	ipifyTimeout  = 15 * time.Second
	maxMappings   = 64
	maxBody       = 256 << 10
	maxNotes      = 20
	ipifyURL      = "https://api.ipify.org"
	igdSearchTarg = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
)

// DefaultResolvFiles: o resolv.conf do systemd-resolved (lista real, se o
// operador montar /run/systemd/resolve) e o do container, que o Docker copia
// do host em network_mode: host.
var DefaultResolvFiles = []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"}

// Reply é um datagrama recebido.
type Reply struct {
	Src  netip.Addr
	Data []byte
}

// Options troca as dependências de rede nos testes. Campos nil usam o sistema.
type Options struct {
	// UDP manda os payloads para dst (com interval entre eles) e devolve as
	// respostas recebidas até wait depois do primeiro envio.
	UDP func(ctx context.Context, dst netip.AddrPort, payloads [][]byte, interval, wait time.Duration) ([]Reply, error)
	// LAN faz requisições HTTP ao roteador (sem proxy, sem redirecionamento).
	LAN *http.Client
	// Internet faz a consulta ao ipify (proxy do ambiente, se houver).
	Internet      *http.Client
	IPifyURL      string
	LookupPTR     func(ctx context.Context, ip string) ([]string, error)
	ResolvFiles   []string
	ReadFile      func(string) ([]byte, error)
	DefaultRoutes func() ([]discovery.Route, error)
	Now           func() time.Time
	Logger        *slog.Logger
}

// Checker executa ROUTER_CHECK.
type Checker struct{ o Options }

// New cria o Checker.
func New(o Options) *Checker {
	if o.UDP == nil {
		o.UDP = udpExchange
	}
	if o.LAN == nil {
		o.LAN = &http.Client{
			Transport: &http.Transport{
				Proxy:                 nil, // a LAN não passa pelo proxy do host
				DialContext:           (&net.Dialer{Timeout: soapTimeout}).DialContext,
				ResponseHeaderTimeout: descTimeout,
				DisableKeepAlives:     true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if o.Internet == nil {
		o.Internet = &http.Client{Timeout: ipifyTimeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	}
	if o.IPifyURL == "" {
		o.IPifyURL = ipifyURL
	}
	if o.LookupPTR == nil {
		o.LookupPTR = net.DefaultResolver.LookupAddr
	}
	if o.ResolvFiles == nil {
		o.ResolvFiles = DefaultResolvFiles
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	if o.DefaultRoutes == nil {
		o.DefaultRoutes = discovery.SystemNet{}.DefaultRoutes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Checker{o: o}
}

// Request é um ROUTER_CHECK já validado pelo guard.
type Request struct {
	CheckID string
	Gateway netip.Addr
	// PublicIP: o servidor pediu o IP público. InternetAllowed: a política
	// local deixa (internet_lookup_enabled).
	PublicIP        bool
	InternetAllowed bool
	// PortAllowed aplica allowed_ports. nil = todas.
	PortAllowed func(port int) bool
}

type run struct {
	c   *Checker
	req Request
	res *proto.RouterResult
}

func (r *run) note(format string, args ...any) {
	if len(r.res.Notes) < maxNotes {
		r.res.Notes = append(r.res.Notes, fmt.Sprintf(format, args...))
	}
}

func (r *run) portOK(p int) bool { return r.req.PortAllowed == nil || r.req.PortAllowed(p) }

// Check roda a verificação. Nunca falha inteira: o que não deu certo vira nota.
func (c *Checker) Check(ctx context.Context, req Request) *proto.RouterResult {
	r := &run{c: c, req: req, res: &proto.RouterResult{
		CheckID: req.CheckID, StartedAt: c.o.Now().UnixMilli(), GatewayIP: req.Gateway.String(),
		UPnP: proto.UPnPSkipped, Maps: []proto.UPnPMapping{},
	}}
	var wg sync.WaitGroup
	// DNS e IP público não falam com o roteador: rodam em paralelo com o UPnP.
	wg.Go(func() { r.res.DNS = c.dns(ctx) })
	pub := &proto.PublicIPInfo{Status: proto.PublicIPNotRequested}
	if req.PublicIP {
		if !req.InternetAllowed {
			pub.Status = proto.PublicIPDisabled
		} else {
			wg.Go(func() { *pub = c.PublicIP(ctx) })
		}
	}
	r.res.GatewayIsDefault = c.isDefault(req.Gateway)
	if !r.res.GatewayIsDefault {
		r.note("o gateway %s não é a rota padrão de nenhuma interface do host; UPnP não verificado", req.Gateway)
	} else {
		r.upnp(ctx)
	}
	wg.Wait()
	r.res.PublicIP = pub
	r.res.FinishedAt = c.o.Now().UnixMilli()
	return r.res
}

func (c *Checker) isDefault(gw netip.Addr) bool {
	routes, err := c.o.DefaultRoutes()
	if err != nil {
		c.o.Logger.Warn("rotas padrão não lidas", "err", err)
		return false
	}
	return slices.ContainsFunc(routes, func(rt discovery.Route) bool { return rt.Gateway.Unmap() == gw })
}

// --- UPnP ---

func igdSearch(gw netip.Addr) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: " + gw.String() + ":1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: " + igdSearchTarg + "\r\n\r\n")
}

func (r *run) upnp(ctx context.Context) {
	if !r.portOK(1900) {
		r.note("porta 1900 fora de allowed_ports; UPnP não verificado")
		return
	}
	gw := r.req.Gateway
	q := igdSearch(gw)
	replies, err := r.c.o.UDP(ctx, netip.AddrPortFrom(gw, 1900), slices.Repeat([][]byte{q}, ssdpSends), ssdpInterval, ssdpWait)
	if err != nil {
		r.note("SSDP falhou: %v", err)
	}
	r.res.UPnP = proto.UPnPNo
	location := ""
	for _, rep := range replies {
		if rep.Src.Unmap() != gw {
			continue // só o próprio roteador
		}
		r.res.UPnP = proto.UPnPYes
		h := ssdpHeaders(rep.Data)
		if location == "" {
			location = h["location"]
		}
		if r.res.Server == "" {
			r.res.Server = printable(h["server"], 100)
		}
	}
	if r.res.UPnP != proto.UPnPYes || location == "" {
		return
	}
	r.res.Location = printable(location, 200)
	desc, ok := r.sameHostURL(location)
	if !ok {
		r.note("LOCATION do UPnP não aponta para o roteador; descrição não lida")
		return
	}
	if !r.portOK(urlPort(desc)) {
		r.note("porta %d da descrição UPnP fora de allowed_ports", urlPort(desc))
		return
	}
	status, body, err := r.c.do(ctx, descTimeout, http.MethodGet, desc.String(), nil, nil)
	if err != nil || status != http.StatusOK {
		r.note("descrição UPnP não abriu (%s)", httpWhy(status, err))
		return
	}
	d, err := parseDescription(body)
	if err != nil {
		r.note("descrição UPnP ilegível: %v", err)
		return
	}
	r.res.FriendlyName, r.res.Manufacturer = d.friendly, d.manufacturer
	r.res.ModelName, r.res.ModelNumber = d.model, d.modelNumber
	control, service := r.controlURL(desc, d)
	if control == nil {
		r.note("o roteador não expõe a lista de portas pelo UPnP")
		return
	}
	if !r.portOK(urlPort(control)) {
		r.note("porta %d do controle UPnP fora de allowed_ports", urlPort(control))
		return
	}
	r.res.ServiceType = service
	r.soap(ctx, control.String(), service)
}

// ssdpHeaders lê os cabeçalhos da resposta (nomes em minúsculas).
func ssdpHeaders(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if _, seen := out[k]; !seen {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// sameHostURL aceita só http:// no IP do próprio gateway (resposta forjada não
// faz o agente buscar URLs arbitrárias).
func (r *run) sameHostURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.User != nil {
		return nil, false
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || host.Unmap() != r.req.Gateway {
		return nil, false
	}
	return u, true
}

func urlPort(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	return 80
}

type description struct {
	urlBase                                    string
	friendly, manufacturer, model, modelNumber string
	services                                   []service
}

type service struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

// parseDescription lê o aparelho raiz e todos os <service> do XML (os de WAN
// ficam em dispositivos aninhados). encoding/xml não resolve entidades
// externas: XML hostil não lê arquivos nem faz requisições.
func parseDescription(body []byte) (*description, error) {
	d := &description{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	depthDevice := 0
	rootDone := false
	var path []string
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if name == "service" {
				var s service
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				d.services = append(d.services, service{Type: strings.TrimSpace(s.Type), Control: strings.TrimSpace(s.Control)})
				continue
			}
			path = append(path, name)
			if name == "device" {
				depthDevice++
			}
		case xml.EndElement:
			if len(path) > 0 {
				if path[len(path)-1] == "device" {
					depthDevice--
					if depthDevice == 0 {
						rootDone = true
					}
				}
				path = path[:len(path)-1]
			}
		case xml.CharData:
			if len(path) == 0 {
				continue
			}
			v := string(t)
			switch leaf := path[len(path)-1]; {
			case leaf == "URLBase" && len(path) == 2:
				d.urlBase = strings.TrimSpace(v)
			case depthDevice == 1 && !rootDone && len(path) >= 2 && path[len(path)-2] == "device":
				switch leaf {
				case "friendlyName":
					d.friendly = printable(v, 60)
				case "manufacturer":
					d.manufacturer = printable(v, 60)
				case "modelName":
					d.model = printable(v, 60)
				case "modelNumber":
					d.modelNumber = printable(v, 60)
				}
			}
		}
	}
	if d.friendly == "" && d.manufacturer == "" && d.model == "" && len(d.services) == 0 {
		return nil, errors.New("XML sem <device>")
	}
	return d, nil
}

// controlURL escolhe o serviço WANIPConnection (preferido) ou WANPPPConnection
// e resolve o controlURL contra URLBase ou o LOCATION. Só aceita o próprio
// gateway.
func (r *run) controlURL(location *url.URL, d *description) (*url.URL, string) {
	base := location
	if d.urlBase != "" {
		if b, ok := r.sameHostURL(d.urlBase); ok {
			base = b
		}
	}
	var best *url.URL
	bestType := ""
	for _, s := range d.services {
		isIP := strings.Contains(s.Type, "WANIPConnection")
		if (!isIP && !strings.Contains(s.Type, "WANPPPConnection")) || s.Control == "" {
			continue
		}
		ref, err := url.Parse(s.Control)
		if err != nil {
			continue
		}
		u, ok := r.sameHostURL(base.ResolveReference(ref).String())
		if !ok {
			continue
		}
		if best == nil || (isIP && !strings.Contains(bestType, "WANIPConnection")) {
			best, bestType = u, s.Type
		}
	}
	return best, bestType
}

func soapBody(service, action, args string) []byte {
	return []byte(`<?xml version="1.0"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + action + ` xmlns:u="` + xmlEscape(service) + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`)
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// soap faz só as duas ações de leitura do IGD.
func (r *run) soap(ctx context.Context, control, service string) {
	call := func(action, args string) (int, []byte, error) {
		h := map[string]string{
			"Content-Type": `text/xml; charset="utf-8"`,
			"SOAPAction":   `"` + service + "#" + action + `"`,
		}
		return r.c.do(ctx, soapTimeout, http.MethodPost, control, h, soapBody(service, action, args))
	}
	if status, body, err := call("GetExternalIPAddress", ""); err == nil && status == http.StatusOK {
		if ip, err := netip.ParseAddr(xmlTag(body, "NewExternalIPAddress")); err == nil && ip.Is4() {
			r.res.WANIP = ip.String()
		}
	}
	for i := range maxMappings {
		status, body, err := call("GetGenericPortMappingEntry", "<NewPortMappingIndex>"+strconv.Itoa(i)+"</NewPortMappingIndex>")
		switch {
		case err != nil:
			r.note("lista de portas do UPnP não respondeu (%v)", err)
			return
		case status == http.StatusInternalServerError:
			// Erro 713 (SpecifiedArrayIndexInvalid): é assim que o IGD diz "não há mais".
			r.res.MapsDone = true
			return
		case status != http.StatusOK:
			r.note("lista de portas do UPnP não respondeu (HTTP %d)", status)
			return
		}
		if m, ok := parseMapping(body); ok {
			r.res.Maps = append(r.res.Maps, m)
		}
	}
	r.res.MapsDone = true // teto de 64 regras, como no original
}

func parseMapping(body []byte) (proto.UPnPMapping, bool) {
	ext, err := strconv.Atoi(xmlTag(body, "NewExternalPort"))
	if err != nil || ext < 1 || ext > 65535 {
		return proto.UPnPMapping{}, false
	}
	in, _ := strconv.Atoi(xmlTag(body, "NewInternalPort"))
	lease, _ := strconv.Atoi(xmlTag(body, "NewLeaseDuration"))
	en := strings.ToLower(xmlTag(body, "NewEnabled"))
	client := xmlTag(body, "NewInternalClient")
	if ip, err := netip.ParseAddr(client); err == nil {
		client = ip.Unmap().String()
	} else {
		client = printable(client, 60)
	}
	return proto.UPnPMapping{
		RemoteHost:     printable(xmlTag(body, "NewRemoteHost"), 60),
		ExternalPort:   ext,
		Protocol:       strings.ToUpper(printable(xmlTag(body, "NewProtocol"), 8)),
		InternalPort:   max(in, 0),
		InternalClient: client,
		Enabled:        en != "0" && en != "false",
		Description:    printable(xmlTag(body, "NewPortMappingDescription"), 60),
		LeaseSeconds:   max(lease, 0),
	}, true
}

// xmlTag devolve o texto do primeiro elemento com esse nome local.
func xmlTag(body []byte, name string) string {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if st, ok := tok.(xml.StartElement); ok && st.Name.Local == name {
			var v string
			if err := dec.DecodeElement(&v, &st); err != nil {
				return ""
			}
			return strings.TrimSpace(v)
		}
	}
}

func (c *Checker) do(ctx context.Context, timeout time.Duration, method, u string, headers map[string]string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "asm-agent")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.o.LAN.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, b, err
}

func httpWhy(status int, err error) string {
	if err != nil {
		return err.Error()
	}
	return "HTTP " + strconv.Itoa(status)
}

// --- DNS ---

func (c *Checker) dns(ctx context.Context) *proto.RouterDNS {
	var fallback *proto.RouterDNS
	for _, f := range c.o.ResolvFiles {
		b, err := c.o.ReadFile(f)
		if err != nil {
			continue
		}
		servers, loopback := parseResolvConf(b)
		d := &proto.RouterDNS{Source: proto.DNSSourceResolvConf, File: f, Servers: []proto.DNSServer{}}
		if len(servers) == 0 {
			if loopback && fallback == nil {
				d.LoopbackOnly = true
				fallback = d
			}
			continue
		}
		d.Servers = c.ptrs(ctx, servers)
		return d
	}
	return fallback
}

// parseResolvConf devolve os nameserver IPv4 que não são loopback e se havia
// algum de loopback (ex.: 127.0.0.53 do systemd-resolved).
func parseResolvConf(b []byte) (servers []netip.Addr, loopback bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil || !ip.Unmap().Is4() {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() {
			loopback = true
			continue
		}
		if !slices.Contains(servers, ip) {
			servers = append(servers, ip)
		}
	}
	return servers, loopback
}

func (c *Checker) ptrs(ctx context.Context, ips []netip.Addr) []proto.DNSServer {
	out := make([]proto.DNSServer, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		out[i].IP = ip.String()
		wg.Go(func() {
			pctx, cancel := context.WithTimeout(ctx, ptrTimeout)
			defer cancel()
			names, err := c.o.LookupPTR(pctx, ip.String())
			if err == nil && len(names) > 0 {
				out[i].PTR = printable(strings.TrimSuffix(names[0], "."), 80)
			}
		})
	}
	wg.Wait()
	return out
}

// --- IP público ---

// PublicIP consulta o IP público (api.ipify.org). Quem chama confere a política.
func (c *Checker) PublicIP(ctx context.Context) proto.PublicIPInfo {
	ctx, cancel := context.WithTimeout(ctx, ipifyTimeout)
	defer cancel()
	fail := func(format string, args ...any) proto.PublicIPInfo {
		return proto.PublicIPInfo{Status: proto.PublicIPError, Error: printable(fmt.Sprintf(format, args...), 200)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.o.IPifyURL, nil)
	if err != nil {
		return fail("%v", err)
	}
	req.Header.Set("User-Agent", "asm-agent")
	resp, err := c.o.Internet.Do(req)
	if err != nil {
		return fail("sem conexão com api.ipify.org (%v)", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	ip, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if resp.StatusCode != http.StatusOK || err != nil || !ip.Is4() {
		return fail("não consegui descobrir o IP público (HTTP %d)", resp.StatusCode)
	}
	return proto.PublicIPInfo{Status: proto.PublicIPOK, IP: ip.String()}
}

// --- utilitários ---

// printable deixa o texto vindo do roteador numa linha: sem controles, espaços
// juntados, no máximo maxLen caracteres (RiskChecks.Printable do original, mas
// mantendo acentos).
func printable(s string, maxLen int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == unicode.ReplacementChar
	}), " ")
	if r := []rune(s); len(r) > maxLen {
		s = strings.TrimSpace(string(r[:maxLen]))
	}
	return s
}

// udpExchange usa um socket UDP comum de porta efêmera (sem NET_RAW).
func udpExchange(ctx context.Context, dst netip.AddrPort, payloads [][]byte, interval, wait time.Duration) ([]Reply, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)
	to := net.UDPAddrFromAddrPort(dst)
	go func() {
		for i, p := range payloads {
			if i > 0 {
				select {
				case <-time.After(interval):
				case <-ctx.Done():
					return
				}
			}
			_, _ = conn.WriteToUDP(p, to)
		}
	}()
	var out []Reply
	buf := make([]byte, 8192)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return out, nil
			}
			// ICMP de porta fechada chega como erro de leitura: segue até o prazo.
			if time.Now().Before(deadline) && ctx.Err() == nil {
				continue
			}
			return out, nil
		}
		out = append(out, Reply{Src: from.Addr().Unmap(), Data: slices.Clone(buf[:n])})
	}
}
