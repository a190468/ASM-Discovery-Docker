package webtls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func newSource(t *testing.T, o Options) *Source {
	t.Helper()
	s, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestSelfSignedGeneratedPersistedAndReused(t *testing.T) {
	dir := t.TempDir()
	o := Options{DataDir: dir, Hosts: []string{"192.168.68.10", " ASM.Lan ", "192.168.68.10"}}
	s := newSource(t, o)
	info := s.Info()
	if info.Mode != ModeSelfSigned {
		t.Fatalf("modo = %q", info.Mode)
	}
	for _, want := range []string{"localhost", "127.0.0.1", "::1", "192.168.68.10", "asm.lan"} {
		if !slices.Contains(info.Names, want) {
			t.Errorf("SAN sem %q: %v", want, info.Names)
		}
	}
	if len(info.Names) != 5 {
		t.Errorf("SANs repetidas: %v", info.Names)
	}
	leaf := s.cert.Leaf
	if leaf.IsCA || !leaf.BasicConstraintsValid {
		t.Error("autoassinado deve ser certificado de folha (CA:FALSE)")
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Error("falta EKU serverAuth")
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d > 398*24*time.Hour {
		t.Errorf("validade %v acima de 398 dias", d)
	}
	st, err := os.Stat(filepath.Join(dir, "web-tls", KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key.pem com modo %v, quer 0600", st.Mode().Perm())
	}

	// Restart: o mesmo certificado volta do disco.
	again := newSource(t, o)
	if again.Info().Fingerprint != info.Fingerprint {
		t.Fatal("o certificado mudou entre reinícios")
	}
	// Ordem diferente dos mesmos nomes também não refaz.
	o.Hosts = []string{"asm.lan", "192.168.68.10"}
	if newSource(t, o).Info().Fingerprint != info.Fingerprint {
		t.Fatal("reordenar ASM_TLS_SANS não deveria refazer o certificado")
	}
}

func TestSelfSignedRegeneratedForNewHostOrExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	first := newSource(t, Options{DataDir: dir, Now: clock}).Info()

	withHost := newSource(t, Options{DataDir: dir, Now: clock, Hosts: []string{"10.0.0.5"}}).Info()
	if withHost.Fingerprint == first.Fingerprint || !slices.Contains(withHost.Names, "10.0.0.5") {
		t.Fatalf("novo IP em ASM_TLS_SANS deveria refazer o certificado: %v", withHost.Names)
	}

	// Perto de vencer: o Refresh periódico renova.
	s := newSource(t, Options{DataDir: dir, Now: clock, Hosts: []string{"10.0.0.5"}})
	if changed, err := s.Refresh(); err != nil || changed {
		t.Fatalf("Refresh sem motivo: changed=%v err=%v", changed, err)
	}
	now = now.Add(370 * 24 * time.Hour)
	if changed, err := s.Refresh(); err != nil || !changed {
		t.Fatalf("Refresh a menos de 30 dias do vencimento: changed=%v err=%v", changed, err)
	}
	if s.Info().Fingerprint == withHost.Fingerprint {
		t.Fatal("o certificado não foi renovado")
	}
}

func TestCustomCertificate(t *testing.T) {
	custom := t.TempDir()
	data := t.TempDir()
	// Um par válido qualquer, gerado como se fosse do cliente.
	if _, err := generate(filepath.Join(custom, CertFile), filepath.Join(custom, KeyFile),
		[]string{"localhost", "127.0.0.1", "::1", "asm.cliente.com.br"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	s := newSource(t, Options{DataDir: data, CustomDir: custom})
	info := s.Info()
	if info.Mode != ModeCustom || !slices.Contains(info.Names, "asm.cliente.com.br") {
		t.Fatalf("info = %+v", info)
	}
	if _, err := os.Stat(filepath.Join(data, "web-tls")); !os.IsNotExist(err) {
		t.Error("com certificado próprio, não deveria gerar o autoassinado")
	}
	got, err := ReadInfo(Options{DataDir: data, CustomDir: custom})
	if err != nil || got.Fingerprint != info.Fingerprint {
		t.Fatalf("ReadInfo = %+v, %v", got, err)
	}

	// Troca dos arquivos: o Refresh pega sem reiniciar.
	if _, err := generate(filepath.Join(custom, CertFile), filepath.Join(custom, KeyFile),
		[]string{"localhost", "127.0.0.1", "::1", "novo.cliente.com.br"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	for _, f := range []string{CertFile, KeyFile} {
		if err := os.Chtimes(filepath.Join(custom, f), future, future); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := s.Refresh(); err != nil || !changed {
		t.Fatalf("Refresh após trocar os arquivos: changed=%v err=%v", changed, err)
	}
	if !slices.Contains(s.Info().Names, "novo.cliente.com.br") {
		t.Fatalf("certificado novo não carregado: %v", s.Info().Names)
	}

	// Cliente tirou os arquivos: volta ao autoassinado.
	for _, f := range []string{CertFile, KeyFile} {
		if err := os.Remove(filepath.Join(custom, f)); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := s.Refresh(); err != nil || !changed || s.Info().Mode != ModeSelfSigned {
		t.Fatalf("sem arquivos próprios deveria voltar ao autoassinado: changed=%v err=%v modo=%s",
			changed, err, s.Info().Mode)
	}
}

func TestCustomIncompleteOrInvalid(t *testing.T) {
	custom := t.TempDir()
	if err := os.WriteFile(filepath.Join(custom, CertFile), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{DataDir: t.TempDir(), CustomDir: custom}); err == nil {
		t.Fatal("só cert.pem deveria falhar")
	}
	if err := os.WriteFile(filepath.Join(custom, KeyFile), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{DataDir: t.TempDir(), CustomDir: custom}); err == nil {
		t.Fatal("par inválido deveria falhar")
	}
}

func TestCorruptSelfSignedIsRegenerated(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "web-tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{CertFile, KeyFile} {
		if err := os.WriteFile(filepath.Join(dir, "web-tls", f), []byte("lixo"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s := newSource(t, Options{DataDir: dir}); s.Info().Mode != ModeSelfSigned {
		t.Fatal("deveria ter gerado um autoassinado novo")
	}
}

// Um cliente TLS que confia só no certificado gerado consegue falar com o
// servidor pelo IP de loopback: a SAN está certa.
func TestServesTLSWithValidSAN(t *testing.T) {
	s := newSource(t, Options{DataDir: t.TempDir()})
	// httptest.StartTLS põe o próprio certificado; aqui o listener é o nosso.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", s.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	pool := x509.NewCertPool()
	pool.AddCert(s.cert.Leaf)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, host := range []string{"127.0.0.1", "localhost"} {
		resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/")
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		_ = resp.Body.Close()
	}
}

func TestFingerprintFormat(t *testing.T) {
	fp := Fingerprint([]byte("abc"))
	if len(fp) != 32*3-1 || fp[2] != ':' {
		t.Fatalf("fingerprint = %q", fp)
	}
}
