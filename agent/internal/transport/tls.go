package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
)

// SPKIPin calcula o pin "sha256/<base64>" da chave pública de um certificado.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// TLSConfig monta a configuração TLS do agente.
//
//   - caFile: CA interna do servidor. Substitui as CAs do sistema: o agente só
//     confia no que foi emitido por ela.
//   - pin: "sha256/<base64>" da chave pública do servidor. Com CA, é uma
//     verificação extra; sem CA, é a única (cenário de proxy que termina TLS).
//   - cert: certificado de cliente para mTLS (nil durante o pareamento).
func TLSConfig(caFile, pin string, cert *tls.Certificate) (*tls.Config, error) {
	if caFile == "" && pin == "" {
		return nil, errors.New("sem CA nem pin, o agente não tem como autenticar o servidor")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	if caFile != "" {
		pemData, err := os.ReadFile(caFile) //nolint:gosec // caminho vem da configuração do operador
		if err != nil {
			return nil, fmt.Errorf("ler CA do servidor: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("%s não contém certificado PEM", caFile)
		}
		cfg.RootCAs = pool
	} else {
		// Sem CA: a cadeia não é validada, mas VerifyConnection abaixo exige o
		// pin da chave do servidor, que é mais estrito que uma cadeia pública.
		cfg.InsecureSkipVerify = true //nolint:gosec // substituído pela verificação de pin
	}
	if pin != "" {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("servidor sem certificado")
			}
			if got := SPKIPin(cs.PeerCertificates[0]); got != pin {
				return fmt.Errorf("pin do servidor não confere: recebido %s", got)
			}
			return nil
		}
	}
	return cfg, nil
}
