package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const (
	// renewCheckEvery é o intervalo entre conferências do prazo e, se a
	// renovação falhar, entre tentativas.
	renewCheckEvery = time.Hour
	renewTimeout    = 30 * time.Second
)

// KeeperOptions configura o Keeper.
type KeeperOptions struct {
	Dir    string      // onde Load e Enroll guardam a identidade
	URL    string      // rota de renovação do servidor
	TLS    *tls.Config // autentica o servidor (CA ou pin); o Keeper acrescenta o certificado do agente
	Logger *slog.Logger
	Every  time.Duration // padrão: renewCheckEvery
}

// Keeper guarda o certificado em uso e o renova no último terço da validade
// (cerca de 4 meses antes, com certificados de 365 dias), para que um agente
// que fique semanas sem servidor ainda tenha tempo de renovar.
type Keeper struct {
	o KeeperOptions

	mu sync.Mutex
	id *Identity
}

// NewKeeper cria o Keeper com a identidade carregada.
func NewKeeper(id *Identity, o KeeperOptions) *Keeper {
	if o.Every <= 0 {
		o.Every = renewCheckEvery
	}
	k := &Keeper{o: o, id: id}
	k.o.TLS = o.TLS.Clone()
	k.o.TLS.GetClientCertificate = k.ClientCertificate
	return k
}

// ClientCertificate serve de tls.Config.GetClientCertificate: cada conexão nova
// usa o certificado mais recente.
func (k *Keeper) ClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return &k.current().Cert, nil
}

func (k *Keeper) current() *Identity {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.id
}

// Run confere o prazo na partida e a cada Every, até ctx terminar.
func (k *Keeper) Run(ctx context.Context) {
	t := time.NewTicker(k.o.Every)
	defer t.Stop()
	for {
		k.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Check renova o certificado se já for hora. Em qualquer falha, o atual
// continua em uso e a próxima chamada tenta de novo.
func (k *Keeper) Check(ctx context.Context) {
	cur := k.current()
	now := time.Now()
	leaf := cur.Cert.Leaf
	switch {
	case now.After(leaf.NotAfter):
		k.o.Logger.Error("o certificado do agente venceu e o servidor não o aceita mais; pareie de novo: "+
			"apague o volume de dados do agente e use um token novo", "not_after", leaf.NotAfter)
		return
	case now.Before(leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)):
		return
	}
	id, err := k.renew(ctx, cur)
	if err != nil {
		if ctx.Err() == nil {
			k.o.Logger.Warn("não foi possível renovar o certificado do agente; o atual continua valendo",
				"err", err, "not_after", leaf.NotAfter, "retry_in", k.o.Every.String())
		}
		return
	}
	k.mu.Lock()
	k.id = id
	k.mu.Unlock()
	k.o.Logger.Info("certificado do agente renovado", "old_not_after", leaf.NotAfter, "not_after", id.NotAfter)
}

// renew pede o certificado novo e o grava no lugar do atual. A chave privada
// não muda, então só um arquivo é trocado, de forma atômica.
func (k *Keeper) renew(ctx context.Context, cur *Identity) (*Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.o.URL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: k.o.TLS, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("o servidor ainda não renova certificados; atualize o asm-server")
	default:
		return nil, fmt.Errorf("servidor recusou a renovação (HTTP %d): %s", resp.StatusCode, bytes.TrimSpace(data))
	}
	var rr proto.RenewResponse
	if err := json.Unmarshal(data, &rr); err != nil {
		return nil, fmt.Errorf("resposta de renovação inválida: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(k.o.Dir, keyFile))
	if err != nil {
		return nil, err
	}
	id, err := fromPEM([]byte(rr.CertPEM), keyPEM) // recusa certificado de outra chave
	if err != nil {
		return nil, err
	}
	if id.AgentID != cur.AgentID {
		return nil, fmt.Errorf("certificado renovado é de outro agente: %q", id.AgentID)
	}
	if !id.NotAfter.After(cur.NotAfter) {
		return nil, fmt.Errorf("certificado renovado não aumenta o prazo (vence em %s)", id.NotAfter)
	}
	if err := writeAtomic(filepath.Join(k.o.Dir, certFile), []byte(rr.CertPEM), 0o644); err != nil {
		return nil, err
	}
	return id, nil
}
