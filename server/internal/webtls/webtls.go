// Package webtls cuida do certificado HTTPS da interface web.
//
// Há dois modos:
//
//   - Próprio: se o diretório do certificado do cliente (ASM_WEB_TLS_DIR) tem
//     cert.pem e key.pem, eles são usados como estão. O servidor relê os
//     arquivos quando mudam, sem precisar reiniciar.
//   - Autoassinado (padrão): na primeira subida o servidor gera um certificado
//     autoassinado e guarda no diretório de dados, para não mudar a cada
//     restart (o navegador pediria para aceitar de novo). Ele é refeito só
//     quando falta pouco para vencer ou quando um nome/IP configurado em
//     ASM_TLS_SANS não está nele.
//
// Este certificado é independente da CA interna dos agentes (pacote crypto):
// a interface é acessada por navegadores, o listener de agentes por mTLS.
package webtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Nomes dos arquivos, tanto no diretório do cliente quanto no de dados.
const (
	CertFile = "cert.pem"
	KeyFile  = "key.pem"
)

// Modos do certificado em uso.
const (
	ModeSelfSigned = "autoassinado"
	ModeCustom     = "próprio"
)

const (
	// Validade do autoassinado. 397 dias fica dentro do limite que o macOS e
	// o iOS aceitam para certificados TLS (825 dias) e do usual de 398 dias.
	selfSignedValidity = 397 * 24 * time.Hour
	// Refaz o autoassinado quando faltar menos que isto para vencer.
	renewBefore = 30 * 24 * time.Hour
)

// Options configura a Source.
type Options struct {
	// DataDir guarda o autoassinado em DataDir/web-tls/.
	DataDir string
	// CustomDir é onde o cliente põe o próprio cert.pem e key.pem. Vazio ou
	// sem os arquivos = autoassinado.
	CustomDir string
	// Hosts são os nomes e IPs que o autoassinado precisa cobrir, além de
	// localhost, 127.0.0.1 e ::1.
	Hosts []string
	// Now permite fixar o relógio em testes. Padrão: time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// Info descreve o certificado em uso, para log e para `asm-server tls-info`.
type Info struct {
	Mode        string
	Fingerprint string // SHA-256 do certificado, em hex com ":" (como o navegador mostra)
	Subject     string
	Names       []string // SANs DNS e IP
	NotBefore   time.Time
	NotAfter    time.Time
	CertPath    string
}

// Source entrega o certificado ao tls.Config e o mantém em dia.
type Source struct {
	o Options

	mu      sync.RWMutex
	cert    *tls.Certificate
	info    Info
	modTime time.Time // modo próprio: mtime do cert.pem + key.pem já carregados
}

// New carrega (ou gera) o certificado. Falha se o modo próprio estiver
// incompleto ou ilegível, para o técnico ver o erro ao subir.
func New(o Options) (*Source, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Source{o: o}
	if _, err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}

// GetCertificate é o tls.Config.GetCertificate.
func (s *Source) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert, nil
}

// TLSConfig devolve a configuração TLS da interface (TLS 1.2+).
func (s *Source) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.GetCertificate}
}

// Info descreve o certificado em uso.
func (s *Source) Info() Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.info
}

// Refresh relê o certificado próprio se os arquivos mudaram, ou renova o
// autoassinado se estiver perto de vencer. Devolve true se trocou.
func (s *Source) Refresh() (bool, error) { return s.refresh() }

// Run chama Refresh a cada interval até done fechar. Erros vão para o log e o
// certificado anterior continua em uso.
func (s *Source) Run(done <-chan struct{}, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if _, err := s.refresh(); err != nil {
				s.o.Logger.Error("certificado HTTPS: falha ao atualizar; o anterior continua em uso", "err", err)
			}
		}
	}
}

func (s *Source) refresh() (bool, error) {
	custom, err := customFiles(s.o.CustomDir)
	if err != nil {
		return false, err
	}
	if custom {
		return s.loadCustom()
	}
	return s.loadSelfSigned()
}

// customFiles diz se o diretório do cliente tem o par completo. Só um dos dois
// é erro: o técnico esqueceu um arquivo e precisa saber.
func customFiles(dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	certOK, keyOK := exists(filepath.Join(dir, CertFile)), exists(filepath.Join(dir, KeyFile))
	switch {
	case certOK && keyOK:
		return true, nil
	case certOK || keyOK:
		return false, fmt.Errorf("certificado próprio incompleto em %s: são necessários os dois arquivos, %s e %s "+
			"(ou nenhum, para usar o autoassinado)", dir, CertFile, KeyFile)
	}
	return false, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (s *Source) loadCustom() (bool, error) {
	certPath, keyPath := filepath.Join(s.o.CustomDir, CertFile), filepath.Join(s.o.CustomDir, KeyFile)
	mt := latestModTime(certPath, keyPath)
	s.mu.RLock()
	same := s.cert != nil && s.info.Mode == ModeCustom && mt.Equal(s.modTime)
	s.mu.RUnlock()
	if same {
		return false, nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return false, fmt.Errorf("certificado próprio em %s: sem permissão de leitura. O servidor roda como "+
				"o usuário 10001; no host, rode: sudo chown 10001 %s %s && sudo chmod 600 %s: %w",
				s.o.CustomDir, CertFile, KeyFile, KeyFile, err)
		}
		return false, fmt.Errorf("certificado próprio em %s: %w", s.o.CustomDir, err)
	}
	info := describe(cert.Leaf, ModeCustom, certPath)
	s.set(&cert, info, mt)
	s.o.Logger.Info("certificado HTTPS próprio carregado", logAttrs(info)...)
	if now := s.o.Now(); now.After(info.NotAfter) {
		s.o.Logger.Warn("o certificado HTTPS próprio está vencido: os navegadores vão mostrar aviso. Troque os arquivos.",
			"not_after", info.NotAfter)
	}
	return true, nil
}

func latestModTime(paths ...string) time.Time {
	var t time.Time
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

func (s *Source) selfSignedPaths() (string, string) {
	dir := filepath.Join(s.o.DataDir, "web-tls")
	return filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
}

func (s *Source) loadSelfSigned() (bool, error) {
	certPath, keyPath := s.selfSignedPaths()
	s.mu.RLock()
	current := s.cert
	mode := s.info.Mode
	s.mu.RUnlock()
	if current == nil || mode != ModeSelfSigned {
		// Primeira carga (ou o cliente tirou o próprio): tenta o que está no disco.
		if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			current = &cert
		} else if !errors.Is(err, os.ErrNotExist) {
			s.o.Logger.Warn("certificado HTTPS autoassinado ilegível; gerando outro", "err", err)
		}
	}
	if current != nil && current.Leaf != nil {
		reason := s.needsRenewal(current.Leaf)
		if reason == "" && mode == ModeSelfSigned {
			return false, nil
		}
		if reason == "" {
			info := describe(current.Leaf, ModeSelfSigned, certPath)
			s.set(current, info, time.Time{})
			s.o.Logger.Info("certificado HTTPS autoassinado carregado", logAttrs(info)...)
			return true, nil
		}
		s.o.Logger.Info("refazendo o certificado HTTPS autoassinado", "motivo", reason)
	}

	cert, err := generate(certPath, keyPath, s.hosts(), s.o.Now())
	if err != nil {
		return false, fmt.Errorf("gerar certificado HTTPS autoassinado: %w", err)
	}
	info := describe(cert.Leaf, ModeSelfSigned, certPath)
	s.set(cert, info, time.Time{})
	s.o.Logger.Info("certificado HTTPS autoassinado gerado; o navegador vai pedir para aceitá-lo uma vez",
		logAttrs(info)...)
	return true, nil
}

func (s *Source) set(cert *tls.Certificate, info Info, mt time.Time) {
	s.mu.Lock()
	s.cert, s.info, s.modTime = cert, info, mt
	s.mu.Unlock()
}

// hosts são os nomes que o autoassinado cobre, sem repetição.
func (s *Source) hosts() []string {
	out := []string{"localhost", "127.0.0.1", "::1"}
	for _, h := range s.o.Hosts {
		if h = normalizeHost(h); h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.ToLower(h)
}

// needsRenewal devolve o motivo para refazer o autoassinado, ou "".
func (s *Source) needsRenewal(leaf *x509.Certificate) string {
	if s.o.Now().Add(renewBefore).After(leaf.NotAfter) {
		return "vence em menos de 30 dias"
	}
	names := leafNames(leaf)
	for _, h := range s.hosts() {
		if !slices.Contains(names, h) {
			return "o nome ou IP " + h + " não está no certificado"
		}
	}
	return ""
}

func leafNames(leaf *x509.Certificate) []string {
	names := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	for _, d := range leaf.DNSNames {
		names = append(names, strings.ToLower(d))
	}
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// generate cria chave ECDSA P-256 e certificado autoassinado e grava os dois.
// O certificado é de folha (CA:FALSE): o Firefox recusa um certificado de CA
// usado como certificado de servidor.
func generate(certPath, keyPath string, hosts []string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	cn := "ASM-Discovery"
	if len(hosts) > 3 { // o primeiro nome configurado, além dos de loopback
		cn = "ASM-Discovery (" + hosts[3] + ")"
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"ASM-Discovery"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	// Chave antes do certificado: se cair no meio, o par fica ilegível e é
	// refeito na próxima subida, em vez de um certificado sem a chave certa.
	if err := writeAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func describe(leaf *x509.Certificate, mode, path string) Info {
	return Info{
		Mode:        mode,
		Fingerprint: Fingerprint(leaf.Raw),
		Subject:     leaf.Subject.CommonName,
		Names:       leafNames(leaf),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		CertPath:    path,
	}
}

// Fingerprint é o SHA-256 do certificado DER em hex maiúsculo separado por
// ":", o mesmo formato que Chrome, Firefox e Safari mostram.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b bytes.Buffer
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

func logAttrs(i Info) []any {
	return []any{"modo", i.Mode, "sha256", i.Fingerprint, "nomes", i.Names,
		"valido_ate", i.NotAfter.Format(time.DateOnly), "arquivo", i.CertPath}
}

// ReadInfo descreve o certificado que o servidor usaria, sem gerar nem gravar
// nada. Para `asm-server tls-info`.
func ReadInfo(o Options) (Info, error) {
	custom, err := customFiles(o.CustomDir)
	if err != nil {
		return Info{}, err
	}
	certPath := filepath.Join(o.DataDir, "web-tls", CertFile)
	mode := ModeSelfSigned
	if custom {
		certPath, mode = filepath.Join(o.CustomDir, CertFile), ModeCustom
	}
	data, err := os.ReadFile(certPath) //nolint:gosec // caminho da configuração do próprio servidor
	if err != nil {
		return Info{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return Info{}, fmt.Errorf("%s não tem um certificado PEM", certPath)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Info{}, err
	}
	return describe(leaf, mode, certPath), nil
}
