// Package scheduler é o Local Scheduler do agente (ARCHITECTURE.md §3.2): roda
// a varredura de descoberta sozinho a cada scan_interval_seconds da política,
// mesmo sem conexão com o servidor (o resultado vai para o buffer), e mantém a
// atividade atual do agente (ocioso, varrendo, sondando portas) para o cartão
// de Monitoramento da UI, como o rodapé da barra lateral da v0.8.5
// (MainWindow.UpdateSidebarStatus: "Varrendo…", "Sondando portas…",
// "Monitorando · Próxima varredura em N min").
//
// Como no original, o relógio da próxima varredura recomeça a cada varredura,
// automática ou pedida ("Varrer agora").
package scheduler

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// DefaultInterval vale enquanto a política do servidor não diz outro (o
// "10 min" da repetição automática da v0.8.5).
const DefaultInterval = 10 * time.Minute

// Executor roda um comando já autorizado (commands.Runner).
type Executor interface {
	Execute(ctx context.Context, cmdID string, cmd any) (*proto.Result, error)
}

// Status é a atividade do agente num instante.
type Status struct {
	Activity   string
	NextScanAt time.Time // zero = sem agendamento
	Interval   time.Duration
}

// Tracker guarda a atividade e avisa quem estiver ouvindo quando ela muda.
// Também envolve o Executor, para que varreduras e sondagens pedidas pelo
// servidor contem como atividade e recomecem o relógio.
type Tracker struct {
	Exec Executor
	Now  func() time.Time
	// OnChange é chamada (fora do lock) a cada mudança de atividade ou da
	// próxima varredura.
	OnChange func(Status)

	mu       sync.Mutex
	scans    int // varreduras em andamento
	probes   int
	next     time.Time
	interval time.Duration
	kick     chan struct{} // avisa o laço do scheduler que o relógio recomeçou
}

func (t *Tracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Status devolve a atividade atual.
func (t *Tracker) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusLocked()
}

func (t *Tracker) statusLocked() Status {
	a := proto.ActivityIdle
	switch {
	case t.scans > 0:
		a = proto.ActivityScanning
	case t.probes > 0:
		a = proto.ActivityProbing
	}
	return Status{Activity: a, NextScanAt: t.next, Interval: t.interval}
}

func (t *Tracker) changed() {
	if t.OnChange != nil {
		t.OnChange(t.Status())
	}
}

func (t *Tracker) kickCh() chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.kick == nil {
		t.kick = make(chan struct{}, 1)
	}
	return t.kick
}

// Execute implementa transport.Executor: marca a atividade durante RUN_SCAN e
// PROBE_PORTS. Uma varredura recomeça o relógio da próxima automática.
func (t *Tracker) Execute(ctx context.Context, cmdID string, cmd any) (*proto.Result, error) {
	var counter *int
	switch cmd.(type) {
	case *proto.RunScan:
		counter = &t.scans
	case *proto.ProbePorts:
		counter = &t.probes
	default:
		return t.Exec.Execute(ctx, cmdID, cmd)
	}
	kick := t.kickCh()
	t.mu.Lock()
	*counter++
	if counter == &t.scans && t.interval > 0 {
		t.next = t.now().Add(t.interval)
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	t.mu.Unlock()
	t.changed()
	defer func() {
		t.mu.Lock()
		*counter--
		t.mu.Unlock()
		t.changed()
	}()
	return t.Exec.Execute(ctx, cmdID, cmd)
}

// Options configura o laço do scheduler.
type Options struct {
	Tracker *Tracker
	// Interval devolve o intervalo em vigor (scan_interval_seconds da
	// política efetiva). <= 0 = DefaultInterval.
	Interval func() time.Duration
	// Targets devolve os CIDRs da varredura automática (as sub-redes das
	// interfaces que a política permite). Vazio = pula a rodada.
	Targets func() []string
	// Emit grava o resultado no buffer e envia se houver sessão.
	Emit   func(context.Context, proto.Result) error
	Logger *slog.Logger
}

// Run roda a varredura automática até ctx acabar. A primeira rodada é logo no
// início: o agente começa a monitorar sem esperar um intervalo inteiro.
func Run(ctx context.Context, o Options) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	t := o.Tracker
	kick := t.kickCh()
	interval := func() time.Duration {
		if o.Interval != nil {
			if d := o.Interval(); d > 0 {
				return d
			}
		}
		return DefaultInterval
	}
	t.mu.Lock()
	t.interval = interval()
	t.next = t.now()
	t.mu.Unlock()
	t.changed()
	for {
		t.mu.Lock()
		// A política pode ter mudado o intervalo: vale a partir da próxima conta.
		if iv := interval(); iv != t.interval {
			t.next = t.next.Add(iv - t.interval)
			t.interval = iv
		}
		wait := t.next.Sub(t.now())
		t.mu.Unlock()
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-kick:
				timer.Stop()
				continue
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		if t.Status().Activity == proto.ActivityScanning {
			// Varredura pedida em andamento: ela já recomeçou o relógio.
			t.mu.Lock()
			t.next = t.now().Add(t.interval)
			t.mu.Unlock()
			continue
		}
		cidrs := o.Targets()
		if len(cidrs) == 0 {
			o.Logger.Warn("varredura automática pulada: nenhuma sub-rede permitida nas interfaces")
			t.mu.Lock()
			t.next = t.now().Add(t.interval)
			t.mu.Unlock()
			t.changed()
			continue
		}
		res, err := t.Execute(ctx, "", &proto.RunScan{ScanID: proto.NewID("scan"), CIDRs: cidrs})
		if err != nil || res == nil {
			o.Logger.Error("varredura automática falhou", "err", err)
			continue
		}
		if err := o.Emit(ctx, *res); err != nil {
			o.Logger.Error("varredura automática: falha ao registrar resultado", "err", err)
		}
	}
}
