package vendors

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAutoAgenda(t *testing.T) {
	dir := t.TempDir()
	f := &fake{files: csvs(56000)}
	now := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	s := newStore(t, f, dir)
	s.now = func() time.Time { return now }

	// Padrão: ligado; a embutida (dez/2026) já passou de 15 dias em mar/2027.
	st := s.Auto()
	if !st.Enabled || st.NextAt == "" || !s.Due(now) {
		t.Fatalf("padrão: %+v", st)
	}

	// Sucesso: próxima em 15 dias.
	res, err := s.Download(context.Background(), AutoUser)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAuto(res, nil); err != nil {
		t.Fatal(err)
	}
	st = s.Auto()
	if !st.LastOK || st.LastOrigin != OriginIEEE || st.NextAt != now.Add(AutoEvery).Format(time.RFC3339) || s.Due(now.Add(14*24*time.Hour)) {
		t.Fatalf("depois do sucesso: %+v", st)
	}
	if !s.Due(now.Add(AutoEvery)) {
		t.Fatal("deveria vencer em 15 dias")
	}

	// Falha: nova tentativa 1 dia depois dela.
	later := now.Add(AutoEvery)
	s.now = func() time.Time { return later }
	if err := s.RecordAuto(nil, errors.New("IEEE fora do ar")); err != nil {
		t.Fatal(err)
	}
	st = s.Auto()
	if st.LastOK || st.LastError != "IEEE fora do ar" || s.Due(later.Add(23*time.Hour)) || !s.Due(later.Add(AutoRetry)) {
		t.Fatalf("depois da falha: %+v", st)
	}

	// Desligar: nunca vence, e o estado sobrevive a reabrir.
	if _, err := s.SetAuto(false, "ana"); err != nil {
		t.Fatal(err)
	}
	if s.Due(later.Add(365 * 24 * time.Hour)) {
		t.Fatal("desligado venceu")
	}
	s2 := newStore(t, &fake{}, dir)
	if st := s2.Auto(); st.Enabled || st.ChangedBy != "ana" || st.NextAt != "" || st.LastError != "IEEE fora do ar" {
		t.Fatalf("reaberto: %+v", st)
	}
}

func TestRunAuto(t *testing.T) {
	f := &fake{files: csvs(56000)}
	s := newStore(t, f, t.TempDir())
	s.now = func() time.Time { return time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go s.RunAuto(ctx, time.Millisecond, func(res *Result, err error) {
		if err == nil && res.Info.By != AutoUser {
			err = errors.New("quem: " + res.Info.By)
		}
		got <- err
		cancel()
	})
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("não rodou")
	}
	if st := s.Auto(); !st.LastOK {
		t.Fatalf("estado: %+v", st)
	}
}
