package buffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func result(t *testing.T, id string, size int) *proto.Envelope {
	t.Helper()
	data, _ := json.Marshal(map[string]string{"pad": strings.Repeat("a", size)})
	e, err := proto.New(proto.TypeResult, 1, time.Now(), proto.Result{ResultID: id, Kind: proto.KindScan, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func open(t *testing.T, path string, o Options) *Store {
	t.Helper()
	s, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func ids(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	err := s.ForEachPending(context.Background(), func(e *proto.Envelope) error {
		var r proto.Result
		if err := e.DecodePayload(&r); err != nil {
			return err
		}
		out = append(out, r.ResultID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPutPendingAckPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := s.Put(result(t, fmt.Sprintf("res_%d", i), 10)); err != nil {
			t.Fatal(err)
		}
	}
	// Regravar o mesmo result_id não duplica.
	if err := s.Put(result(t, "res_0", 10)); err != nil || s.Len() != 5 {
		t.Fatalf("len=%d err=%v", s.Len(), err)
	}
	if err := s.Ack([]string{"res_1", "res_3", "res_desconhecido"}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	// Reabrir simula reinício do agente: a ordem e o conteúdo sobrevivem.
	s2 := open(t, path, Options{})
	if got := fmt.Sprint(ids(t, s2)); got != "[res_0 res_2 res_4]" {
		t.Fatalf("pending = %v", got)
	}
	if err := s2.Put(result(t, "res_5", 10)); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, s2); got[len(got)-1] != "res_5" {
		t.Fatalf("novo item fora de ordem: %v", got)
	}
}

// O reenvio lê em páginas: com mais itens que uma página, todos saem em ordem.
func TestForEachPendingPagesInOrder(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), FileName), Options{})
	n := pageSize*2 + 5
	for i := range n {
		if err := s.Put(result(t, fmt.Sprintf("res_%04d", i), 1)); err != nil {
			t.Fatal(err)
		}
	}
	got := ids(t, s)
	if len(got) != n {
		t.Fatalf("%d itens, quer %d", len(got), n)
	}
	for i, id := range got {
		if id != fmt.Sprintf("res_%04d", i) {
			t.Fatalf("posição %d = %s", i, id)
		}
	}
	stop := errors.New("parar")
	count := 0
	err := s.ForEachPending(context.Background(), func(*proto.Envelope) error {
		count++
		if count == 3 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || count != 3 {
		t.Fatalf("err=%v count=%d", err, count)
	}
}

func TestMaxBytesDropsOldestAndPersistsDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s, err := Open(path, Options{MaxBytes: 1500})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		if err := s.Put(result(t, fmt.Sprintf("res_%d", i), 300)); err != nil {
			t.Fatal(err)
		}
	}
	got := ids(t, s)
	if len(got) == 0 || got[len(got)-1] != "res_5" || got[0] == "res_0" {
		t.Fatalf("deveria descartar os mais antigos: %v", got)
	}
	dropped := s.Dropped()
	if dropped != int64(6-len(got)) {
		t.Fatalf("dropped=%d, restaram %d", dropped, len(got))
	}
	_ = s.Close()
	if s2 := open(t, path, Options{MaxBytes: 1500}); s2.Dropped() != dropped {
		t.Fatalf("dropped não sobreviveu ao reinício: %d", s2.Dropped())
	}
}

func TestMaxAgeDropsOld(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), FileName)
	s, _ := Open(path, Options{MaxAge: time.Hour, Now: func() time.Time { return now }})
	if err := s.Put(result(t, "res_velho", 1)); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	later := now.Add(2 * time.Hour)
	s2 := open(t, path, Options{MaxAge: time.Hour, Now: func() time.Time { return later }})
	if s2.Len() != 0 || s2.Dropped() != 1 {
		t.Fatalf("len=%d dropped=%d", s2.Len(), s2.Dropped())
	}
}

func TestRejectsBadResult(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), FileName), Options{})
	if err := s.Put(result(t, "", 1)); err == nil {
		t.Fatal("result_id vazio deveria falhar")
	}
	if err := s.Put(&proto.Envelope{Type: proto.TypeResult}); err == nil {
		t.Fatal("RESULT sem payload deveria falhar")
	}
}

func TestCorruptRowIsDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s := open(t, path, Options{})
	if err := s.Put(result(t, "res_ok", 1)); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO results(result_id, created_ms, size, envelope) VALUES ('res_ruim', ?, 1, '{')`,
		time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if got := ids(t, s); len(got) != 1 || got[0] != "res_ok" || s.Dropped() != 1 || s.Len() != 1 {
		t.Fatalf("got=%v dropped=%d len=%d", got, s.Dropped(), s.Len())
	}
}
