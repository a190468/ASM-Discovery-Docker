// Package scanauth é a trava da primeira varredura: o agente reconhece a rede
// em que está (pelo MAC do gateway), avisa o servidor e só varre, sonda ou
// verifica aparelhos depois que alguém autoriza aquela rede na interface.
//
// A lista de redes autorizadas vem na POLICY assinada e fica gravada na pasta
// de dados, para o agente seguir monitorando sem conexão. Sem lista nenhuma
// (agente recém-instalado), nada é varrido.
package scanauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// FileName fica na pasta de dados do agente.
const FileName = "scan-auth.json"

const (
	// fresh é por quanto tempo vale o último reconhecimento da rede.
	fresh = 10 * time.Second
	// watchEvery é o intervalo do Watch.
	watchEvery = 30 * time.Second
	// detectTimeout limita um reconhecimento.
	detectTimeout = 15 * time.Second
)

// Options configura o Gate.
type Options struct {
	Dir string // pasta de dados do agente
	// Detect reconhece as redes do host (discovery.LocalNetworks).
	Detect func(context.Context) ([]proto.LocalNetwork, error)
	Logger *slog.Logger
	Now    func() time.Time
}

// state é o que fica no arquivo. Enforce false = o servidor é antigo e não
// pergunta pela autorização: o agente varre como antes.
type state struct {
	Enforce  bool     `json:"enforce"`
	Networks []string `json:"networks"`
}

// Gate decide o que pode ser varrido. É seguro para uso concorrente.
type Gate struct {
	o Options

	detectMu sync.Mutex // um reconhecimento por vez

	mu   sync.Mutex
	st   state
	nets []proto.LocalNetwork
	at   time.Time // último reconhecimento que deu certo
}

// Open lê a lista gravada. Sem arquivo, nenhuma rede está autorizada.
func Open(o Options) (*Gate, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	g := &Gate{o: o, st: state{Enforce: true}}
	data, err := os.ReadFile(g.path())
	if errors.Is(err, fs.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ler redes autorizadas: %w", err)
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		// Arquivo cortado: fica travado até a próxima POLICY, que o regrava.
		o.Logger.Warn("redes autorizadas ilegíveis; aguardando o servidor", "err", err)
		return g, nil
	}
	g.st = st
	return g, nil
}

func (g *Gate) path() string { return filepath.Join(g.o.Dir, FileName) }

// Apply troca a lista pela da POLICY (nil = servidor antigo). gained diz que
// uma rede em que o host está passou a poder ser varrida.
func (g *Gate) Apply(a *proto.ScanAuth) (gained bool, err error) {
	st := state{Enforce: a != nil}
	if a != nil {
		st.Networks = slices.Clone(a.Networks)
	}
	nets := g.current()
	g.mu.Lock()
	old := g.st
	g.st = st
	g.mu.Unlock()
	for _, n := range nets {
		if st.allows(n.Key) && !old.allows(n.Key) {
			gained = true
		}
	}
	if old.Enforce == st.Enforce && slices.Equal(old.Networks, st.Networks) {
		if _, err := os.Stat(g.path()); err == nil {
			return gained, nil
		}
	}
	return gained, g.save(st)
}

func (g *Gate) save(st state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := g.path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.path())
}

func (s state) allows(key string) bool { return !s.Enforce || slices.Contains(s.Networks, key) }

// Networks devolve as redes do último reconhecimento, sem tocar a rede.
func (g *Gate) Networks() []proto.LocalNetwork {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.nets)
}

// current reconhece as redes de novo se o último reconhecimento é velho. Se
// falhar, não há rede conhecida: nada é varrido.
func (g *Gate) current() []proto.LocalNetwork {
	g.detectMu.Lock()
	defer g.detectMu.Unlock()
	g.mu.Lock()
	nets, at := g.nets, g.at
	g.mu.Unlock()
	if !at.IsZero() && g.o.Now().Sub(at) < fresh {
		return nets
	}
	ctx, cancel := context.WithTimeout(context.Background(), detectTimeout)
	defer cancel()
	nets, err := g.o.Detect(ctx)
	if err != nil {
		g.o.Logger.Warn("reconhecer a rede", "err", err)
		nets, at = nil, time.Time{}
	} else {
		at = g.o.Now()
	}
	g.mu.Lock()
	g.nets, g.at = nets, at
	g.mu.Unlock()
	return nets
}

// Filter devolve os alvos (IPs ou CIDRs) que estão numa rede autorizada. Alvo
// que cruza também uma rede sem autorização (a mesma faixa em duas
// interfaces) fica de fora: a varredura sairia pelas duas.
func (g *Gate) Filter(targets []string) []string {
	g.mu.Lock()
	enforce := g.st.Enforce
	g.mu.Unlock()
	if !enforce {
		return targets
	}
	nets := g.current()
	g.mu.Lock()
	st := g.st
	g.mu.Unlock()
	out := []string{}
	for _, t := range targets {
		ok, denied := false, false
		for _, n := range nets {
			if !Overlaps(n.Subnet, t) {
				continue
			}
			if st.allows(n.Key) {
				ok = true
			} else {
				denied = true
			}
		}
		if ok && !denied {
			out = append(out, t)
		}
	}
	return out
}

// Watch refaz o reconhecimento a cada watchEvery e chama changed quando o host
// muda de rede, para o servidor perguntar logo pela autorização.
func (g *Gate) Watch(ctx context.Context, changed func()) {
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	var last []proto.LocalNetwork
	for {
		if nets := g.current(); !slices.Equal(nets, last) {
			last = slices.Clone(nets)
			changed()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Overlaps diz se duas faixas (IP ou CIDR) se cruzam. Texto inválido = não.
func Overlaps(a, b string) bool {
	pa, oka := prefix(a)
	pb, okb := prefix(b)
	return oka && okb && pa.Overlaps(pb)
}

func prefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), true
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), true
}
