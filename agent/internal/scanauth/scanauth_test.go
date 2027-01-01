package scanauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

type env struct {
	nets []proto.LocalNetwork
	err  error
	now  time.Time
	dir  string
}

func (e *env) open(t *testing.T) *Gate {
	t.Helper()
	g, err := Open(Options{Dir: e.dir, Now: func() time.Time { return e.now },
		Detect: func(context.Context) ([]proto.LocalNetwork, error) { return e.nets, e.err }})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func net(key, subnet string) proto.LocalNetwork { return proto.LocalNetwork{Key: key, Subnet: subnet} }

func TestGate(t *testing.T) {
	e := &env{dir: t.TempDir(), now: time.Unix(1000, 0), nets: []proto.LocalNetwork{net("aa", "192.168.0.0/24"), net("bb", "10.0.0.0/24")}}
	g := e.open(t)
	all := []string{"192.168.0.0/24", "10.0.0.7"}
	want := func(what string, g *Gate, want ...string) {
		t.Helper()
		if got := g.Filter(all); !slices.Equal(got, want) {
			t.Fatalf("%s: %v, quer %v", what, got, want)
		}
	}
	want("recém-instalado", g)

	// Uma rede pendente não para a outra já autorizada.
	if gained, err := g.Apply(&proto.ScanAuth{Networks: []string{"aa"}}); err != nil || !gained {
		t.Fatalf("Apply: %v %v", gained, err)
	}
	want("só aa", g, "192.168.0.0/24")
	if gained, _ := g.Apply(&proto.ScanAuth{Networks: []string{"aa", "zz"}}); gained {
		t.Fatal("zz não está aqui: não há o que varrer")
	}

	// Reinício sem servidor: vale a lista gravada.
	g = e.open(t)
	want("depois de reiniciar", g, "192.168.0.0/24")

	// Mesma faixa, outro roteador (o computador foi para outro lugar).
	e.nets = []proto.LocalNetwork{net("cc", "192.168.0.0/24")}
	e.now = e.now.Add(time.Minute)
	want("outro lugar com a mesma faixa", g)

	// A mesma faixa em duas interfaces, só uma autorizada.
	e.nets = []proto.LocalNetwork{net("aa", "192.168.0.0/24"), net("cc", "192.168.0.0/24")}
	e.now = e.now.Add(time.Minute)
	want("faixa repetida", g)

	// Sem conseguir reconhecer a rede, não varre.
	e.err = errors.New("falhou")
	e.now = e.now.Add(time.Minute)
	want("falha ao reconhecer", g)
	e.err = nil

	// Retirada.
	e.nets = []proto.LocalNetwork{net("aa", "192.168.0.0/24")}
	e.now = e.now.Add(time.Minute)
	want("de volta", g, "192.168.0.0/24")
	if _, err := g.Apply(&proto.ScanAuth{}); err != nil {
		t.Fatal(err)
	}
	want("retirada", g)

	// Servidor antigo não manda a lista: varre como antes.
	if gained, err := g.Apply(nil); err != nil || !gained {
		t.Fatalf("servidor antigo: %v %v", gained, err)
	}
	want("servidor antigo", g, all...)
	want("servidor antigo, depois de reiniciar", e.open(t), all...)

	// Arquivo cortado: fecha.
	if err := os.WriteFile(filepath.Join(e.dir, FileName), []byte(`{"enf`), 0o600); err != nil {
		t.Fatal(err)
	}
	want("arquivo cortado", e.open(t))
}
