package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const renewAgentID = "agt_000000000000000000000001"

// renewEnv é um servidor que exige certificado de cliente e devolve o que
// reply montar a partir do certificado apresentado.
type renewEnv struct {
	*httptest.Server
	caKey *ecdsa.PrivateKey
	ca    *x509.Certificate
	dir   string
	calls atomic.Int32
	reply func(w http.ResponseWriter, leaf *x509.Certificate)
}

func newRenewEnv(t *testing.T) *renewEnv {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	e := &renewEnv{caKey: k, ca: ca, dir: t.TempDir()}
	e.reply = func(w http.ResponseWriter, leaf *x509.Certificate) {
		e.write(w, leaf.Subject.CommonName, e.issue(t, leaf.PublicKey, leaf.Subject.CommonName, time.Now(), 365*24*time.Hour))
	}
	e.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != proto.RenewPath || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "inesperado", http.StatusTeapot)
			return
		}
		e.reply(w, r.TLS.PeerCertificates[0])
	}))
	e.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	e.StartTLS()
	t.Cleanup(e.Close)
	return e
}

func (e *renewEnv) write(w http.ResponseWriter, id string, certPEM []byte) {
	_ = json.NewEncoder(w).Encode(proto.RenewResponse{AgentID: id, CertPEM: string(certPEM)})
}

func (e *renewEnv) issue(t *testing.T, pub any, cn string, from time.Time, life time.Duration) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: from, NotAfter: from.Add(life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, e.ca, pub, e.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// keeper grava em disco uma identidade com a idade dada (de 365 dias) e a abre.
func (e *renewEnv) keeper(t *testing.T, age time.Duration, log io.Writer) *Keeper {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(k)
	for name, b := range map[string][]byte{
		keyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		certFile: e.issue(t, &k.PublicKey, renewAgentID, time.Now().Add(-age), 365*24*time.Hour),
	} {
		if err := os.WriteFile(filepath.Join(e.dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	id, err := Load(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.Certificate())
	return NewKeeper(id, KeeperOptions{Dir: e.dir, URL: e.URL + proto.RenewPath,
		TLS:    &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
		Logger: slog.New(slog.NewTextHandler(log, nil))})
}

func presented(t *testing.T, k *Keeper) *x509.Certificate {
	t.Helper()
	c, err := k.ClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf
}

const day = 24 * time.Hour

func TestKeeperRenewsOnlyInLastThird(t *testing.T) {
	for _, tc := range []struct {
		name  string
		age   time.Duration
		calls int32
	}{
		{"novo", day, 0},
		{"antes do último terço", 240 * day, 0},
		{"no último terço", 250 * day, 1},
		{"véspera do vencimento", 364 * day, 1},
		{"vencido: só pareando de novo", 366 * day, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRenewEnv(t)
			var log bytes.Buffer
			k := e.keeper(t, tc.age, &log)
			before := presented(t, k)
			k.Check(context.Background())
			if n := e.calls.Load(); n != tc.calls {
				t.Fatalf("pedidos = %d, quer %d (%s)", n, tc.calls, log.String())
			}
			after := presented(t, k)
			if renewed := after.NotAfter.After(before.NotAfter); renewed != (tc.calls == 1) {
				t.Fatalf("renovado = %v (%s)", renewed, log.String())
			}
			// O que está em uso é o que sobrevive a um reinício.
			saved, err := Load(e.dir)
			if err != nil || !saved.Cert.Leaf.Equal(after) || saved.AgentID != renewAgentID {
				t.Fatalf("identidade em disco difere da em uso: %v", err)
			}
			if tc.age > 365*day && !strings.Contains(log.String(), "venceu") {
				t.Fatalf("vencimento sem aviso: %s", log.String())
			}
		})
	}
}

// Resposta ruim ou recusa: o certificado atual continua valendo, em memória e
// em disco.
func TestKeeperKeepsCurrentCertOnFailure(t *testing.T) {
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, reply := range map[string]func(e *renewEnv, w http.ResponseWriter, leaf *x509.Certificate){
		"servidor antigo": func(_ *renewEnv, w http.ResponseWriter, _ *x509.Certificate) {
			http.Error(w, "404", http.StatusNotFound)
		},
		"agente removido": func(_ *renewEnv, w http.ResponseWriter, _ *x509.Certificate) {
			http.Error(w, "agente removido deste servidor", http.StatusForbidden)
		},
		"certificado lixo": func(e *renewEnv, w http.ResponseWriter, _ *x509.Certificate) {
			e.write(w, renewAgentID, []byte("lixo"))
		},
		"outra chave": func(e *renewEnv, w http.ResponseWriter, _ *x509.Certificate) {
			e.write(w, renewAgentID, e.issue(t, &other.PublicKey, renewAgentID, time.Now(), 365*day))
		},
		"outro agente": func(e *renewEnv, w http.ResponseWriter, leaf *x509.Certificate) {
			e.write(w, "agt_outro", e.issue(t, leaf.PublicKey, "agt_outro", time.Now(), 365*day))
		},
		"prazo não aumenta": func(e *renewEnv, w http.ResponseWriter, leaf *x509.Certificate) {
			e.write(w, renewAgentID, e.issue(t, leaf.PublicKey, renewAgentID, time.Now(), day))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRenewEnv(t)
			e.reply = func(w http.ResponseWriter, leaf *x509.Certificate) { reply(e, w, leaf) }
			var log bytes.Buffer
			k := e.keeper(t, 300*day, &log)
			before := presented(t, k)
			k.Check(context.Background())
			if e.calls.Load() != 1 {
				t.Fatalf("pedidos = %d", e.calls.Load())
			}
			if !presented(t, k).Equal(before) {
				t.Fatal("trocou o certificado em uso")
			}
			if saved, err := Load(e.dir); err != nil || !saved.Cert.Leaf.Equal(before) {
				t.Fatalf("trocou o certificado em disco: %v", err)
			}
			if !strings.Contains(log.String(), "level=WARN") {
				t.Fatalf("falha sem aviso: %s", log.String())
			}
		})
	}
}

// Run confere já na partida e tenta de novo depois de uma falha.
func TestKeeperRunRetries(t *testing.T) {
	e := newRenewEnv(t)
	good := e.reply
	e.reply = func(w http.ResponseWriter, leaf *x509.Certificate) {
		if e.calls.Load() == 1 {
			http.Error(w, "indisponível", http.StatusBadGateway)
			return
		}
		good(w, leaf)
	}
	k := e.keeper(t, 300*day, io.Discard)
	k.o.Every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { k.Run(ctx) })
	defer func() { cancel(); wg.Wait() }()
	before := presented(t, k)
	for deadline := time.Now().Add(5 * time.Second); !presented(t, k).NotAfter.After(before.NotAfter); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("não renovou depois da falha (pedidos = %d)", e.calls.Load())
		}
	}
}
