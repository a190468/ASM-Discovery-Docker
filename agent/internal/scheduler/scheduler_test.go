package scheduler

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// fakeExec segura cada comando até o teste liberar.
type fakeExec struct {
	mu      sync.Mutex
	scans   []*proto.RunScan
	release chan struct{}
}

func (f *fakeExec) Execute(_ context.Context, cmdID string, cmd any) (*proto.Result, error) {
	if c, ok := cmd.(*proto.RunScan); ok {
		f.mu.Lock()
		f.scans = append(f.scans, c)
		f.mu.Unlock()
	}
	if f.release != nil {
		<-f.release
	}
	raw, _ := json.Marshal(map[string]any{})
	return &proto.Result{ResultID: proto.NewID("res"), CmdID: cmdID, Kind: proto.KindScan, Data: raw}, nil
}

func (f *fakeExec) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.scans)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("tempo esgotado esperando: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Varre logo no início e de novo a cada intervalo, com os alvos da política,
// e o resultado vai para o Emit (buffer).
func TestRunScansAtStartAndEveryInterval(t *testing.T) {
	ex := &fakeExec{}
	tr := &Tracker{Exec: ex}
	var mu sync.Mutex
	var emitted []proto.Result
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, Options{
		Tracker:  tr,
		Interval: func() time.Duration { return 40 * time.Millisecond },
		Targets:  func() []string { return []string{"192.168.68.0/24"} },
		Emit: func(_ context.Context, r proto.Result) error {
			mu.Lock()
			emitted = append(emitted, r)
			mu.Unlock()
			return nil
		},
	})
	waitFor(t, "3 varreduras", func() bool { return ex.count() >= 3 })
	cancel()
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if ex.scans[0].CIDRs[0] != "192.168.68.0/24" || ex.scans[0].ScanID == "" {
		t.Fatalf("RUN_SCAN = %+v", ex.scans[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(emitted) < 2 {
		t.Fatalf("emitidos = %d", len(emitted))
	}
}

// A atividade muda durante a varredura e a sondagem, e "Varrer agora"
// recomeça o relógio da próxima automática.
func TestTrackerActivityAndManualScanResetsClock(t *testing.T) {
	ex := &fakeExec{release: make(chan struct{})}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var seen []string
	tr := &Tracker{Exec: ex, Now: func() time.Time { return now }, OnChange: func(s Status) {
		mu.Lock()
		seen = append(seen, s.Activity)
		mu.Unlock()
	}}
	tr.interval = 10 * time.Minute
	tr.next = now.Add(3 * time.Minute)

	done := make(chan struct{})
	go func() {
		_, _ = tr.Execute(context.Background(), "cmd_1", &proto.RunScan{ScanID: "s"})
		close(done)
	}()
	waitFor(t, "varrendo", func() bool { return tr.Status().Activity == proto.ActivityScanning })
	if got := tr.Status().NextScanAt; !got.Equal(now.Add(10 * time.Minute)) {
		t.Fatalf("próxima = %v, quero agora + 10 min", got)
	}
	ex.release <- struct{}{}
	<-done
	if a := tr.Status().Activity; a != proto.ActivityIdle {
		t.Fatalf("depois da varredura: %s", a)
	}

	go func() { _, _ = tr.Execute(context.Background(), "cmd_2", &proto.ProbePorts{ProbeID: "p"}) }()
	waitFor(t, "sondando", func() bool { return tr.Status().Activity == proto.ActivityProbing })
	if got := tr.Status().NextScanAt; !got.Equal(now.Add(10 * time.Minute)) {
		t.Fatalf("sondagem mexeu no relógio: %v", got)
	}
	ex.release <- struct{}{}
	waitFor(t, "ocioso", func() bool { return tr.Status().Activity == proto.ActivityIdle })

	mu.Lock()
	defer mu.Unlock()
	want := []string{proto.ActivityScanning, proto.ActivityIdle, proto.ActivityProbing, proto.ActivityIdle}
	if len(seen) != len(want) {
		t.Fatalf("mudanças = %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("mudanças = %v, quero %v", seen, want)
		}
	}
}

// Sem sub-rede permitida, a rodada é pulada sem executar nada.
func TestRunSkipsWithoutTargets(t *testing.T) {
	ex := &fakeExec{}
	tr := &Tracker{Exec: ex}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	Run(ctx, Options{Tracker: tr, Interval: func() time.Duration { return 20 * time.Millisecond },
		Targets: func() []string { return nil }, Emit: func(context.Context, proto.Result) error { return nil }})
	if ex.count() != 0 {
		t.Fatalf("varreu sem alvos: %d", ex.count())
	}
	if tr.Status().NextScanAt.IsZero() {
		t.Fatal("sem próxima varredura agendada")
	}
}

// Política com auto_scan_paused: o laço para, o status diz "pausado" sem
// próxima varredura, e ao religar varre na hora.
func TestRunPausedByPolicy(t *testing.T) {
	ex := &fakeExec{}
	tr := &Tracker{Exec: ex}
	var paused sync.Mutex
	isPaused := true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, Options{
		Tracker:  tr,
		Interval: func() time.Duration { return time.Hour },
		Paused: func() bool {
			paused.Lock()
			defer paused.Unlock()
			return isPaused
		},
		Targets: func() []string { return []string{"192.168.68.0/24"} },
		Emit:    func(context.Context, proto.Result) error { return nil },
	})
	waitFor(t, "status pausado", func() bool { st := tr.Status(); return st.Paused && st.NextScanAt.IsZero() })
	time.Sleep(30 * time.Millisecond)
	if n := ex.count(); n != 0 {
		t.Fatalf("varreu pausado: %d", n)
	}
	// "Varrer agora" continua valendo e não religa o relógio.
	if _, err := tr.Execute(ctx, "c1", &proto.RunScan{ScanID: "s1"}); err != nil {
		t.Fatal(err)
	}
	if st := tr.Status(); !st.NextScanAt.IsZero() {
		t.Fatalf("varredura manual agendou a próxima pausado: %v", st.NextScanAt)
	}
	paused.Lock()
	isPaused = false
	paused.Unlock()
	// Uma POLICY nova passa pelo Tracker e acorda o laço.
	if _, err := tr.Execute(ctx, "c2", &proto.Policy{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "varredura ao religar", func() bool { return ex.count() >= 2 })
	waitFor(t, "próxima agendada", func() bool { st := tr.Status(); return !st.Paused && !st.NextScanAt.IsZero() })
}

// Partida com a repetição desligada na última vez: não varre até o servidor
// religar, e a escolha nova fica gravada para a próxima partida.
func TestPauseSurvivesRestart(t *testing.T) {
	file := NewPauseFile(t.TempDir())
	if p, err := file.Load(); err != nil || p {
		t.Fatalf("primeira partida: %v (%v), quer ligada", p, err)
	}
	start := func() (*fakeExec, *Tracker, *atomic.Bool) {
		t.Helper()
		paused := &atomic.Bool{}
		p, err := file.Load()
		if err != nil {
			t.Fatal(err)
		}
		paused.Store(p)
		ex := &fakeExec{}
		tr := &Tracker{Exec: ex, OnPolicy: func(p *proto.Policy) {
			paused.Store(p.AutoScanPaused)
			if err := file.Save(p.AutoScanPaused); err != nil {
				t.Error(err)
			}
		}}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go Run(ctx, Options{Tracker: tr, Paused: paused.Load, Targets: func() []string { return []string{"192.168.0.0/24"} },
			Emit: func(context.Context, proto.Result) error { return nil }})
		return ex, tr, paused
	}
	policy := func(tr *Tracker, paused bool) {
		t.Helper()
		if _, err := tr.Execute(context.Background(), "cmd", &proto.Policy{AutoScanPaused: paused}); err != nil {
			t.Fatal(err)
		}
	}

	ex, tr, _ := start()
	waitFor(t, "varredura da primeira partida", func() bool { return ex.count() == 1 })
	policy(tr, true)
	policy(tr, true)

	ex, tr, _ = start()
	waitFor(t, "agente pausado", func() bool { return tr.Status().Paused })
	if n := ex.count(); n != 0 {
		t.Fatalf("varreu %d vez(es) ao ligar com a repetição desligada", n)
	}
	policy(tr, false)
	waitFor(t, "varredura ao religar", func() bool { return ex.count() == 1 })

	ex, _, _ = start()
	waitFor(t, "varredura da partida com a repetição ligada", func() bool { return ex.count() == 1 })
}

// Rede sem autorização: a rodada é pulada, e a autorização (RunNow) faz varrer
// na hora, sem esperar o intervalo.
func TestRunNowAfterAuthorization(t *testing.T) {
	ex := &fakeExec{}
	tr := &Tracker{Exec: ex}
	var allowed atomic.Bool
	var rounds atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, Options{Tracker: tr, Interval: func() time.Duration { return time.Hour },
		Targets: func() []string {
			defer rounds.Add(1)
			if allowed.Load() {
				return []string{"192.168.0.0/24"}
			}
			// A autorização chega enquanto os alvos são escolhidos.
			allowed.Store(true)
			tr.RunNow()
			return nil
		},
		Emit: func(context.Context, proto.Result) error { return nil }})
	waitFor(t, "varredura depois da autorização", func() bool { return ex.count() == 1 })
	if n := rounds.Load(); n != 2 {
		t.Fatalf("rodadas = %d", n)
	}
}
