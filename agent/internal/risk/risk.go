// Package risk executa as checagens do Centro de Riscos (RISK_CHECK), como o
// RiskChecker da v0.8.5 (/mnt/project-files/xojo-v085/riscos.md). Nada aqui
// faz login, envia senha ou muda configuração: são conexões, leitura de
// anúncio, um GET /, apertos de mão TLS, uma negociação SMB, uma leitura SNMP
// com "public" e um M-SEARCH do UPnP. O agente devolve os fatos; gravidade,
// confiança e achados ficam no servidor.
package risk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/a190468/asm-discovery-docker/proto"
)

// MaxParallel: checagens simultâneas no agente (MaxParallel do original).
const MaxParallel = 6

// Prazos por checagem (os do original).
var timeouts = map[string]time.Duration{
	proto.RiskCheckTelnet:     4 * time.Second,
	proto.RiskCheckFTP:        4 * time.Second,
	proto.RiskCheckADB:        3 * time.Second,
	proto.RiskCheckSMB1:       5 * time.Second,
	proto.RiskCheckHTTPAdmin:  6 * time.Second,
	proto.RiskCheckTLS:        20 * time.Second,
	proto.RiskCheckSNMPPublic: 3 * time.Second,
	proto.RiskCheckUPnPIGD:    3 * time.Second,
}

// Known diz se a checagem é da lista fixa.
func Known(check string) bool { _, ok := timeouts[check]; return ok }

// smbNegotiate: pedido SMB1 oferecendo só o dialeto "NT LM 0.12".
var smbNegotiate = mustHex("0000002F" + "FF534D4272000000001801280000000000000000000000000000FFFE00000000" + "00" + "0C00" + "024E54204C4D20302E313200")

// snmpPublic: GetRequest do sysDescr com a comunidade "public", v2c e v1.
var snmpPublic = [][]byte{
	mustHex("302902010104067075626C6963A01C020412345679020100020100300E300C06082B060102010101000500"),
	mustHex("302902010004067075626C6963A01C02041234567A020100020100300E300C06082B060102010101000500"),
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Options troca as dependências de rede nos testes.
type Options struct {
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// UDP manda os payloads (reenvia uma vez após 1 s) e devolve a primeira
	// resposta vinda do IP do alvo, ou nil no prazo.
	UDP func(ctx context.Context, dst netip.AddrPort, payloads [][]byte) ([]byte, error)
	Now func() time.Time
}

// Checker executa RISK_CHECK.
type Checker struct{ o Options }

// New cria o Checker.
func New(o Options) *Checker {
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	if o.UDP == nil {
		o.UDP = udpQuery
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Checker{o: o}
}

// Run executa as tarefas (já validadas pelo guard) com no máximo MaxParallel
// simultâneas e devolve um resultado por tarefa, na ordem pedida.
func (c *Checker) Run(ctx context.Context, tasks []proto.RiskTask) []proto.RiskTaskResult {
	out := make([]proto.RiskTaskResult, len(tasks))
	sem := make(chan struct{}, MaxParallel)
	var wg sync.WaitGroup
	for i, t := range tasks {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			for j := i; j < len(tasks); j++ {
				out[j] = proto.RiskTaskResult{IP: tasks[j].IP, Check: tasks[j].Check, Port: tasks[j].Port, Error: "cancelado"}
			}
			wg.Wait()
			return out
		}
		wg.Go(func() {
			defer func() { <-sem }()
			tctx, cancel := context.WithTimeout(ctx, timeouts[t.Check])
			defer cancel()
			out[i] = c.one(tctx, t)
		})
	}
	wg.Wait()
	return out
}

func (c *Checker) one(ctx context.Context, t proto.RiskTask) proto.RiskTaskResult {
	r := proto.RiskTaskResult{IP: t.IP, Check: t.Check, Port: t.Port}
	addr := net.JoinHostPort(t.IP, strconv.Itoa(t.Port))
	switch t.Check {
	case proto.RiskCheckSNMPPublic, proto.RiskCheckUPnPIGD:
		c.udp(ctx, t, &r)
		return r
	case proto.RiskCheckTLS:
		c.tls(ctx, addr, &r)
		return r
	}
	conn, err := c.o.Dial(ctx, "tcp", addr)
	if err != nil {
		// Recusado conta como verificado; só o prazo esgotado não.
		r.Reached = !isTimeout(err) && ctx.Err() == nil
		r.Error = shortErr(err)
		return r
	}
	defer func() { _ = conn.Close() }()
	r.Reached, r.Connected = true, true
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	switch t.Check {
	case proto.RiskCheckTelnet, proto.RiskCheckFTP:
		r.Banner = printableASCII(readUpTo(conn, 512), 160)
	case proto.RiskCheckSMB1:
		if _, err := conn.Write(smbNegotiate); err == nil {
			r.SMB1 = smb1Accepted(readUpTo(conn, 39))
		}
	case proto.RiskCheckHTTPAdmin:
		if _, err := conn.Write(httpRequest(t.IP, t.Port)); err == nil {
			r.HTTP = parseHTTP(readUpTo(conn, 16384))
		}
	}
	return r
}

// readUpTo lê até n bytes ou até o prazo/fechamento.
func readUpTo(conn net.Conn, n int) []byte {
	buf := make([]byte, 0, n)
	tmp := make([]byte, n)
	for len(buf) < n {
		k, err := conn.Read(tmp[:n-len(buf)])
		buf = append(buf, tmp[:k]...)
		if err != nil {
			break
		}
	}
	return buf
}

// smb1Accepted: 4 bytes NetBIOS, FF 'SMB', comando 0x72, status 0 e índice
// de dialeto diferente de FFFF.
func smb1Accepted(b []byte) bool {
	if len(b) < 39 || !bytes.Equal(b[4:8], []byte{0xFF, 'S', 'M', 'B'}) || b[8] != 0x72 {
		return false
	}
	if b[9] != 0 || b[10] != 0 || b[11] != 0 || b[12] != 0 || b[36] == 0 {
		return false
	}
	return b[37] != 0xFF || b[38] != 0xFF
}

// httpRequest: GET / cru, sem cookies e sem seguir redirecionamento, para um
// 301 para https não contar como painel em HTTP.
func httpRequest(ip string, port int) []byte {
	host := ip
	if port != 80 {
		host += ":" + strconv.Itoa(port)
	}
	return []byte("GET / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: asm-agent-riscos\r\nAccept: text/html\r\nConnection: close\r\n\r\n")
}

// parseHTTP extrai da resposta os fatos que o servidor usa na regra http_admin.
func parseHTTP(raw []byte) *proto.RiskHTTP {
	if len(raw) == 0 {
		return nil
	}
	text := latin1(raw)
	lower := strings.ToLower(text)
	if !strings.HasPrefix(lower, "http/") {
		return &proto.RiskHTTP{StatusLine: printable(firstLine(text), 80)}
	}
	body, headRaw := "", text
	if i := strings.Index(lower, "\r\n\r\n"); i >= 0 {
		body, headRaw = lower[i:], text[:i]
	} else if i := strings.Index(lower, "\n\n"); i >= 0 {
		body, headRaw = lower[i:], text[:i]
	}
	h := &proto.RiskHTTP{StatusLine: printable(firstLine(text), 80)}
	if f := strings.Fields(h.StatusLine); len(f) >= 2 {
		h.Status, _ = strconv.Atoi(f[1])
	}
	for _, ln := range strings.Split(headRaw, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "location":
			h.Location = printable(v, 200)
		case "www-authenticate":
			h.WWWAuth = printable(v, 80)
		}
	}
	if a := strings.Index(body, "<title"); a >= 0 {
		if a2 := strings.Index(body[a:], ">"); a2 >= 0 {
			start := len(text) - len(body) + a + a2 + 1
			if b := strings.Index(body[a:], "</title>"); b > a2 {
				end := len(text) - len(body) + a + b
				h.Title = printable(text[start:end], 80)
			}
		}
	}
	h.PasswordField = strings.Contains(body, `type="password"`) || strings.Contains(body, `type='password'`) ||
		strings.Contains(body, "type=password")
	return h
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// latin1 lê bytes como ISO-8859-1 (como o original), para nunca falhar.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// tls lê o certificado no aperto de mão normal e testa se o serviço aceita
// TLS 1.0. Só aperto de mão: nenhum dado de aplicação é enviado.
func (c *Checker) tls(ctx context.Context, addr string, r *proto.RiskTaskResult) {
	info := &proto.RiskTLS{}
	conn, err := c.handshake(ctx, addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // só lê o certificado
	if err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			r.Reached = !isTimeout(err) && ctx.Err() == nil
			r.Error = shortErr(err)
			return
		}
		r.Error = shortErr(err)
	} else {
		st := conn.ConnectionState()
		info.Version = tls.VersionName(st.Version)
		if len(st.PeerCertificates) > 0 {
			cert := st.PeerCertificates[0]
			info.NotAfter = cert.NotAfter.UnixMilli()
			info.Issuer = printable(cert.Issuer.String(), 120)
		}
		_ = conn.Close()
	}
	r.Reached, r.Connected = true, true
	suites := make([]uint16, 0, 32)
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	conn, err = c.handshake(ctx, addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, //nolint:gosec // teste de versão
		MaxVersion: tls.VersionTLS10, CipherSuites: suites})
	switch {
	case err == nil:
		st := conn.ConnectionState()
		info.TLS10Tested, info.TLS10 = true, st.Version == tls.VersionTLS10
		info.TLS10Cipher = tls.CipherSuiteName(st.CipherSuite)
		_ = conn.Close()
	case !isTimeout(err) && ctx.Err() == nil:
		info.TLS10Tested = true // recusou a versão: resposta conclusiva
	}
	r.TLS = info
}

func (c *Checker) handshake(ctx context.Context, addr string, cfg *tls.Config) (*tls.Conn, error) {
	raw, err := c.o.Dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Checker) udp(ctx context.Context, t proto.RiskTask, r *proto.RiskTaskResult) {
	ip, err := netip.ParseAddr(t.IP)
	if err != nil {
		r.Error = "IP inválido"
		return
	}
	var payloads [][]byte
	if t.Check == proto.RiskCheckSNMPPublic {
		payloads = snmpPublic
	} else {
		payloads = [][]byte{igdSearch(t.IP)}
	}
	reply, err := c.o.UDP(ctx, netip.AddrPortFrom(ip.Unmap(), uint16(t.Port)), payloads) //nolint:gosec // porta validada pelo guard
	if err != nil {
		r.Error = shortErr(err)
		return
	}
	// UDP: silêncio é a resposta "boa" (não aceita public, não é IGD). Conta
	// como verificado, como no original.
	r.Reached = true
	if len(reply) == 0 {
		return
	}
	if t.Check == proto.RiskCheckSNMPPublic {
		r.SNMPReply, r.SNMPDescr = true, sysDescr(reply)
		return
	}
	txt := printable(string(reply), 1500)
	lower := strings.ToLower(txt)
	u := &proto.RiskUPnP{Reply: true, IGD: strings.Contains(lower, "internetgatewaydevice"), OK200: strings.HasPrefix(lower, "http/1.1 200")}
	for _, ln := range strings.Split(string(reply), "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "server") {
			u.Server = printable(v, 80)
			break
		}
	}
	r.UPnP = u
}

func igdSearch(ip string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: " + ip + ":1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
}

// sysDescr procura o OID 1.3.6.1.2.1.1.1.0 seguido de OCTET STRING.
func sysDescr(b []byte) string {
	oid := []byte{0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	i := bytes.Index(b, oid)
	if i < 0 {
		return ""
	}
	i += len(oid)
	if i+2 > len(b) || b[i] != 0x04 {
		return ""
	}
	n, start := int(b[i+1]), i+2
	switch {
	case n == 0x81 && i+3 <= len(b):
		n, start = int(b[i+2]), i+3
	case n == 0x82 && i+4 <= len(b):
		n, start = int(b[i+2])<<8|int(b[i+3]), i+4
	}
	if start+n > len(b) {
		n = len(b) - start
	}
	if n <= 0 {
		return ""
	}
	return printable(latin1OrUTF8(b[start:start+n]), 200)
}

func latin1OrUTF8(b []byte) string {
	s := string(b)
	if strings.ToValidUTF8(s, "\uFFFD") == s {
		return s
	}
	return latin1(b)
}

// printable deixa o texto numa linha: sem controles, espaços juntados, no
// máximo maxLen caracteres.
func printable(s string, maxLen int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == unicode.ReplacementChar
	}), " ")
	if r := []rune(s); len(r) > maxLen {
		s = strings.TrimSpace(string(r[:maxLen]))
	}
	return s
}

// printableASCII é o Printable do original para anúncios: só ASCII visível
// (descarta, por exemplo, a negociação IAC do Telnet).
func printableASCII(b []byte, maxLen int) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		switch {
		case c >= 32 && c < 127:
			out = append(out, c)
		case c == '\n' || c == '\r' || c == '\t':
			out = append(out, ' ')
		}
	}
	return printable(string(out), maxLen)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func shortErr(err error) string { return printable(err.Error(), 120) }

// udpQuery: socket UDP comum de porta efêmera; reenvia uma vez após 1 s e
// devolve a primeira resposta vinda do IP do alvo.
func udpQuery(ctx context.Context, dst netip.AddrPort, payloads [][]byte) ([]byte, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetReadDeadline(deadline)
	to := net.UDPAddrFromAddrPort(dst)
	send := func() {
		for _, p := range payloads {
			_, _ = conn.WriteToUDP(p, to)
		}
	}
	send()
	resent := time.AfterFunc(time.Second, send)
	defer resent.Stop()
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isTimeout(err) {
				return nil, nil
			}
			if time.Now().Before(deadline) && ctx.Err() == nil {
				continue // ICMP de porta fechada: segue até o prazo
			}
			return nil, nil
		}
		if from.Addr().Unmap() == dst.Addr() {
			return bytes.Clone(buf[:n]), nil
		}
	}
}
