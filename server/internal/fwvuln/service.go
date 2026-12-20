package fwvuln

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
)

// ErrRunning: já há uma busca para este roteador.
var ErrRunning = errors.New("busca em andamento")

// ErrNoModel: não há modelo para procurar.
var ErrNoModel = errors.New("sem modelo")

// Hosts para onde a busca vai (a janela de confirmação mostra).
const (
	HostNVD = "services.nvd.nist.gov"
)

// Preview diz o que vai sair do servidor antes de o técnico confirmar.
type Preview struct {
	Vendor  string   `json:"vendor,omitempty"`
	Models  []string `json:"models"`
	Version string   `json:"version,omitempty"`
	Source  string   `json:"source,omitempty"`
	// Queries: o texto exato que vai para o NVD (busca do produto).
	Queries []string `json:"queries"`
	NVDHost string   `json:"nvd_host"`
	// KEVHosts: de onde o catálogo seria baixado (vazio = guardado de hoje, nada a baixar).
	KEVHosts []string `json:"kev_hosts"`
	KEV      KEVInfo  `json:"kev"`
}

// Service roda as buscas em segundo plano, uma por roteador.
type Service struct {
	lookup *Lookup
	engine *inventory.Engine
	log    *slog.Logger
	bg     context.Context
	now    func() time.Time

	mu      sync.Mutex
	running map[string]bool
}

// NewService cria o serviço. bg é cancelado no desligamento.
func NewService(bg context.Context, l *Lookup, engine *inventory.Engine, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{lookup: l, engine: engine, log: log, bg: bg, now: l.NVD.Now, running: map[string]bool{}}
}

// KEV é o catálogo (para o Analisar aparelho e o Shodan).
func (s *Service) KEV() *KEV { return s.lookup.KEV }

// Running diz se há busca em andamento para o roteador.
func (s *Service) Running(routerID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[routerID]
}

func queriesOf(models []string) []string {
	out := []string{}
	for _, m := range models {
		out = append(out, strings.ToLower(strings.TrimSpace(m)))
	}
	return out
}

// Preview monta o que vai sair, sem ir à internet.
func (s *Service) Preview(ctx context.Context, networkID, routerID string) (Preview, error) {
	t, err := s.engine.RouterFirmwareTarget(ctx, networkID, routerID)
	if err != nil {
		return Preview{}, err
	}
	p := Preview{Vendor: t.Vendor, Models: t.Models, Version: t.Version, Source: t.Source, Queries: queriesOf(t.Models),
		NVDHost: HostNVD, KEVHosts: []string{}, KEV: s.lookup.KEV.Info(ctx)}
	if p.Models == nil {
		p.Models = []string{}
	}
	if !p.KEV.Fresh {
		for _, u := range s.lookup.KEV.urls {
			p.KEVHosts = append(p.KEVHosts, host(u))
		}
	}
	return p, nil
}

// Start começa a busca em segundo plano e devolve o que vai sair.
func (s *Service) Start(ctx context.Context, networkID, routerID string) (Preview, error) {
	p, err := s.Preview(ctx, networkID, routerID)
	if err != nil {
		return p, err
	}
	if len(p.Models) == 0 {
		return p, ErrNoModel
	}
	t, err := s.engine.RouterFirmwareTarget(ctx, networkID, routerID)
	if err != nil {
		return p, err
	}
	s.mu.Lock()
	if s.running[routerID] {
		s.mu.Unlock()
		return p, ErrRunning
	}
	s.running[routerID] = true
	s.mu.Unlock()
	go s.run(networkID, *t)
	return p, nil
}

func (s *Service) run(networkID string, t inventory.FirmwareTarget) {
	defer func() {
		s.mu.Lock()
		delete(s.running, t.RouterID)
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(s.bg, 10*time.Minute)
	defer cancel()
	res := s.lookup.Run(ctx, Input{Vendor: t.Vendor, Models: t.Models, Version: t.Version}, s.now(), nil)
	if ctx.Err() != nil {
		return
	}
	f := inventory.FirmwareFindings{Version: res.Version}
	if len(res.Products) > 0 {
		f.Product = res.Products[0]
	} else if len(res.Models) > 0 {
		f.Product = res.Models[0]
	}
	f.Keep = res.State == StateError
	if !f.Keep {
		for _, c := range res.CVEs {
			switch {
			case c.KEVAdded != "" && c.Status == CVEAffected:
				f.KEVAffected = append(f.KEVAffected, c.ID)
			case c.KEVAdded != "" && c.Status == CVEUnknown:
				f.KEVModel = append(f.KEVModel, c.ID)
			case c.Status == CVEAffected:
				f.CVEAffected = append(f.CVEAffected, c.ID)
				f.MaxCVSS = max(f.MaxCVSS, c.CVSS)
			}
		}
	}
	if err := s.engine.SaveRouterVulns(ctx, networkID, t.RouterID, t.GatewayDeviceID, res, f); err != nil {
		s.log.Error("guardar cruzamento do firmware", "router", t.RouterID, "err", err)
	}
}
