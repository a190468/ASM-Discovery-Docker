package prober

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Tamanho esperado do catálogo (ARCHITECTURE.md §3.2: 94 TCP + 10 UDP).
const (
	ExpectedTCP = 94
	ExpectedUDP = 10
)

//go:embed catalog.yaml
var catalogYAML []byte

// TCPPort é uma porta TCP do catálogo.
type TCPPort struct {
	Port    int    `yaml:"port" json:"port"`
	Service string `yaml:"service" json:"service"`
	Why     string `yaml:"why" json:"why"`
}

// UDPService é um serviço UDP do catálogo, com o(s) payload(s) que provocam resposta.
// Use payload_hex, payload_text ou payloads (lista, quando o original manda mais
// de um pedido). Marcadores como {rand:2} e {target_ip} estão em payload.go.
type UDPService struct {
	Port        int           `yaml:"port" json:"port"`
	Service     string        `yaml:"service" json:"service"`
	Why         string        `yaml:"why" json:"why"`
	PayloadHex  string        `yaml:"payload_hex" json:"payload_hex,omitempty"`
	PayloadText string        `yaml:"payload_text" json:"payload_text,omitempty"`
	Payloads    []PayloadSpec `yaml:"payloads" json:"payloads,omitempty"`

	tmpls []payloadTmpl
}

// Catalog é a lista de portas que o agente sabe sondar. O servidor só consegue
// pedir um subconjunto dela.
type Catalog struct {
	Version string       `yaml:"version" json:"version"`
	TCP     []TCPPort    `yaml:"tcp" json:"tcp"`
	UDP     []UDPService `yaml:"udp" json:"udp"`
}

// DefaultCatalog lê o catálogo embutido no binário (catalog.yaml).
func DefaultCatalog() (*Catalog, error) {
	return ParseCatalog(catalogYAML)
}

// ParseCatalog lê e valida um catálogo em YAML. Campos desconhecidos são erro,
// para que um erro de digitação na troca da lista não passe despercebido.
func ParseCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("catálogo de portas inválido: %w", err)
	}
	if c.Version == "" {
		return nil, errors.New("catálogo de portas sem version")
	}
	seen := map[int]bool{}
	for _, p := range c.TCP {
		if err := checkEntry("tcp", p.Port, p.Service, seen); err != nil {
			return nil, err
		}
	}
	seen = map[int]bool{}
	for i := range c.UDP {
		u := &c.UDP[i]
		if err := checkEntry("udp", u.Port, u.Service, seen); err != nil {
			return nil, err
		}
		specs := u.Payloads
		single := u.PayloadHex != "" || u.PayloadText != ""
		switch {
		case single && len(specs) > 0:
			return nil, fmt.Errorf("udp/%d: use payload_hex, payload_text ou payloads, não mais de um", u.Port)
		case u.PayloadHex != "" && u.PayloadText != "":
			return nil, fmt.Errorf("udp/%d: use payload_hex ou payload_text, não os dois", u.Port)
		case single:
			specs = []PayloadSpec{{Hex: u.PayloadHex, Text: u.PayloadText}}
		case len(specs) == 0:
			return nil, fmt.Errorf("udp/%d: sem payload (o serviço só responde a um pedido específico)", u.Port)
		}
		for i, sp := range specs {
			t, err := parsePayload(sp)
			if err != nil {
				return nil, fmt.Errorf("udp/%d: payload %d inválido: %w", u.Port, i+1, err)
			}
			u.tmpls = append(u.tmpls, t)
		}
	}
	return &c, nil
}

func checkEntry(proto string, port int, service string, seen map[int]bool) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s: porta inválida %d", proto, port)
	}
	if service == "" {
		return fmt.Errorf("%s/%d: sem service", proto, port)
	}
	if seen[port] {
		return fmt.Errorf("%s/%d: porta repetida", proto, port)
	}
	seen[port] = true
	return nil
}

func (c *Catalog) tcp(port int) (TCPPort, bool) {
	for _, p := range c.TCP {
		if p.Port == port {
			return p, true
		}
	}
	return TCPPort{}, false
}

func (c *Catalog) udp(port int) (UDPService, bool) {
	for _, u := range c.UDP {
		if u.Port == port {
			return u, true
		}
	}
	return UDPService{}, false
}
