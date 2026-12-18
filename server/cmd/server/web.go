package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/webtls"
)

// certRefreshInterval: de quanto em quanto tempo o servidor confere se o
// certificado próprio mudou ou se o autoassinado precisa de renovação.
const certRefreshInterval = time.Hour

func webTLSOptions(ac agentConfig, logger *slog.Logger) webtls.Options {
	return webtls.Options{DataDir: ac.DataDir, CustomDir: ac.WebTLSDir, Hosts: ac.SANs, Logger: logger}
}

// redirectToHTTPS é o único handler da porta HTTP quando o HTTPS está ligado:
// manda o navegador para o mesmo caminho em https://, na porta pública.
// Não há HSTS de propósito: com certificado autoassinado e acesso por nome,
// o HSTS faria o navegador esconder o botão de "continuar mesmo assim".
func redirectToHTTPS(publicPort string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if !validHost(host) {
			http.Error(w, "use https://", http.StatusBadRequest)
			return
		}
		authority := host
		if publicPort != "" && publicPort != "443" {
			authority = net.JoinHostPort(host, publicPort)
		} else if strings.Contains(host, ":") {
			authority = "[" + host + "]"
		}
		// O destino é o mesmo host que o navegador pediu (validado acima), só
		// troca o esquema e a porta: não leva a um site de terceiros.
		http.Redirect(w, r, "https://"+authority+r.URL.RequestURI(), http.StatusTemporaryRedirect) //nolint:gosec // G710: ver comentário acima
	})
}

// validHost aceita um IP ou um nome DNS (letras, dígitos, "-" e ".").
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, c := range h {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// healthURL converte o endereço de escuta em uma URL de loopback para /healthz.
func healthURL(scheme, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("endereço de escuta inválido %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/healthz", nil
}

// healthcheck consulta /healthz no listener que serve a interface: o HTTPS
// quando ligado (sem validar o certificado: é o próprio processo, em
// loopback), senão o HTTP.
func healthcheck(httpAddr, httpsAddr string) error {
	scheme, addr := "https", httpsAddr
	if httpsAddr == "off" {
		scheme, addr = "http", httpAddr
	}
	url, err := healthURL(scheme, addr)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // loopback, só confere se o processo responde
		},
		// O HTTP redireciona para o HTTPS; o healthcheck quer a resposta direta.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(url) //nolint:noctx // timeout do client basta para um healthcheck de processo curto
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s devolveu %d", url, resp.StatusCode)
	}
	return nil
}

// runTLSInfo implementa `asm-server tls-info`: mostra o certificado HTTPS em
// uso, para o técnico comparar a impressão digital com a do navegador.
func runTLSInfo(ac agentConfig, stdout, stderr io.Writer) int {
	info, err := webtls.ReadInfo(webTLSOptions(ac, nil))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "certificado HTTPS:", err)
		_, _ = fmt.Fprintln(stderr, "(o autoassinado é criado na primeira subida do servidor)")
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Certificado HTTPS da interface\n"+
		"  tipo:         %s\n"+
		"  impressão digital SHA-256:\n    %s\n"+
		"  nomes e IPs:  %s\n"+
		"  válido de:    %s\n"+
		"  válido até:   %s\n"+
		"  arquivo:      %s\n",
		info.Mode, info.Fingerprint, strings.Join(info.Names, ", "),
		info.NotBefore.Format(time.DateOnly), info.NotAfter.Format(time.DateOnly), info.CertPath)
	return 0
}
