// Package active executa as verificações do Scan Ativo (EXEC_ACTIVE_CHECK),
// como o ActiveScanWindow da v0.8.5:
//
//   - tcp_connect: abre e fecha uma conexão TCP, sem enviar nada (2,5 s);
//   - banner_grab: conecta e lê o que o serviço manda sozinho, até 1 KB,
//     sem enviar nada (3,5 s no total);
//   - http_get: GET sem login nem cookie num caminho da lista fixa do agente,
//     sem seguir redirecionamento; com https aceita certificado autoassinado
//     (8 s). Nunca na porta 9100 (impressão crua).
//
// Tudo o que vem do aparelho sai limpo daqui, antes de deixar a rede local:
// só ASCII imprimível, o IP do alvo e qualquer IPv4 viram [IP] e MAC vira
// [MAC]. O guard já validou o comando (kill-switch, alvo, porta, caminho); o
// executor repete as travas da lista de caminhos e da 9100 por defesa.
package active

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Prazos e limites do original.
const (
	ConnectTimeout = 2500 * time.Millisecond
	BannerTimeout  = 3500 * time.Millisecond
	HTTPTimeout    = 8 * time.Second
	BannerMax      = 1024
	HeaderMax      = 200
	TitleMax       = 200
	BodyMax        = 1500
	httpReadMax    = 64 << 10
	UserAgent      = "ASM-Discovery-scan-ativo"
)

// HTTPHeaders são os cabeçalhos devolvidos ao servidor.
var HTTPHeaders = []string{"Server", "WWW-Authenticate", "X-Powered-By", "Content-Type", "Location"}

// Checker executa as verificações. Dial nil usa net.Dialer.
type Checker struct {
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Now  func() time.Time
}

func (c *Checker) dial(ctx context.Context, addr string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Run executa uma verificação e sempre devolve um resultado (erro vai em State/Error).
func (c *Checker) Run(ctx context.Context, cmd proto.ActiveCheck) *proto.ActiveCheckResult {
	start := c.now()
	res := &proto.ActiveCheckResult{Check: cmd.Check, Port: cmd.Port}
	addr := net.JoinHostPort(cmd.Target, strconv.Itoa(cmd.Port))
	timeout := func(def time.Duration) time.Duration {
		if cmd.TimeoutMS > 0 {
			return time.Duration(cmd.TimeoutMS) * time.Millisecond
		}
		return def
	}
	switch cmd.Check {
	case proto.CheckTCPConnect:
		c.connect(ctx, addr, timeout(ConnectTimeout), res)
	case proto.CheckBannerGrab:
		c.banner(ctx, addr, cmd.Target, timeout(BannerTimeout), res)
	case proto.CheckHTTPGet:
		res.Path, res.HTTPS = cmd.Path, cmd.HTTPS
		switch {
		case !slices.Contains(proto.ActiveHTTPPaths, cmd.Path):
			res.State, res.Error = proto.ActiveError, "caminho fora da lista fixa"
		case cmd.Port == proto.ActiveRawPrintPort:
			res.State, res.Error = proto.ActiveError, "http_get bloqueado na porta 9100 (impressão crua)"
		default:
			c.httpGet(ctx, cmd, timeout(HTTPTimeout), res)
		}
	default:
		res.State, res.Error = proto.ActiveError, fmt.Sprintf("verificação %q fora da lista fixa", cmd.Check)
	}
	res.ElapsedMS = c.now().Sub(start).Milliseconds()
	return res
}

func (c *Checker) connect(ctx context.Context, addr string, timeout time.Duration, res *proto.ActiveCheckResult) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.dial(ctx, addr)
	if err != nil {
		res.State, res.Error = dialState(ctx, err)
		return
	}
	_ = conn.Close()
	res.State = proto.ActiveOpen
}

func (c *Checker) banner(ctx context.Context, addr, target string, timeout time.Duration, res *proto.ActiveCheckResult) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.dial(ctx, addr)
	if err != nil {
		res.State, res.Error = dialState(ctx, err)
		return
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, 0, BannerMax+1)
	tmp := make([]byte, 512)
	for len(buf) <= BannerMax {
		n, err := conn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	res.State = proto.ActiveBanner
	res.Banner, res.Truncated = Clean(buf, BannerMax, target)
}

func (c *Checker) httpGet(ctx context.Context, cmd proto.ActiveCheck, timeout time.Duration, res *proto.ActiveCheckResult) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	scheme := "http"
	if cmd.HTTPS {
		scheme = "https"
	}
	url := scheme + "://" + net.JoinHostPort(cmd.Target, strconv.Itoa(cmd.Port)) + cmd.Path
	tr := &http.Transport{
		Proxy:             nil, // direto ao aparelho da LAN, nunca por proxy
		DialContext:       func(ctx context.Context, _, addr string) (net.Conn, error) { return c.dial(ctx, addr) },
		DisableKeepAlives: true,
		// Aparelhos de casa usam certificado autoassinado; nada sensível é enviado.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // decisão do original (http_get com https=true)
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		res.State, res.Error = proto.ActiveError, err.Error()
		return
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		res.State, res.Error = dialState(ctx, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, httpReadMax))
	res.State, res.Status = proto.ActiveHTTP, resp.StatusCode
	trunc := false
	for _, h := range HTTPHeaders {
		if v := resp.Header.Get(h); v != "" {
			if res.Headers == nil {
				res.Headers = map[string]string{}
			}
			var t bool
			res.Headers[h], t = Clean([]byte(v), HeaderMax, cmd.Target)
			trunc = trunc || t
		}
	}
	if title := titleOf(body); title != nil {
		var t bool
		res.Title, t = Clean(title, TitleMax, cmd.Target)
		trunc = trunc || t
	}
	var t bool
	res.Body, t = Clean(body, BodyMax, cmd.Target)
	res.Truncated = trunc || t
}

// titleOf devolve o texto entre <title ...> e </title>, como o original.
func titleOf(body []byte) []byte {
	low := bytes.ToLower(body)
	a := bytes.Index(low, []byte("<title"))
	if a < 0 {
		return nil
	}
	a2 := bytes.IndexByte(low[a:], '>')
	if a2 < 0 {
		return nil
	}
	a2 += a
	b := bytes.Index(low[a2:], []byte("</title>"))
	if b <= 0 {
		return nil
	}
	return body[a2+1 : a2+b]
}

// dialState traduz o erro de rede no estado do original: recusou = fechada,
// prazo = sem resposta, o resto = erro.
func dialState(ctx context.Context, err error) (string, string) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return proto.ActiveClosed, ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return proto.ActiveNoResponse, ""
	}
	return proto.ActiveError, shortErr(err)
}

// shortErr tira endereços da mensagem de erro (ela também vai para a IA).
func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	t, _ := Clean([]byte(s), HeaderMax, "")
	return t
}

var (
	reMAC  = regexp.MustCompile(`\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\b`)
	reIPv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
)

// Clean deixa só ASCII imprimível (CR vira espaço, o resto vira ponto), corta
// em max bytes e troca o IP do alvo, qualquer IPv4 e MAC por [IP] e [MAC]
// (ActiveScanWindow.Clean). O segundo retorno diz se cortou.
func Clean(raw []byte, max int, target string) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	n := min(len(raw), max)
	out := make([]byte, n)
	for i, c := range raw[:n] {
		switch {
		case c == '\n' || c == '\t' || (c >= 32 && c <= 126):
			out[i] = c
		case c == '\r':
			out[i] = ' '
		default:
			out[i] = '.'
		}
	}
	t := string(out)
	if target != "" {
		t = strings.ReplaceAll(t, target, "[IP]")
	}
	t = reMAC.ReplaceAllString(t, "[MAC]")
	t = reIPv4.ReplaceAllString(t, "[IP]")
	return t, len(raw) > max
}
