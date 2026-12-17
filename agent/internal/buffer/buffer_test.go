package buffer

import (
	"encoding/json"
	"fmt"
	"os"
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

func ids(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	for _, e := range s.Pending() {
		var r proto.Result
		if err := e.DecodePayload(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r.ResultID)
	}
	return out
}

func TestPutPendingAckPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := s.Put(result(t, fmt.Sprintf("res_%d", i), 10)); err != nil {
			t.Fatal(err)
		}
	}
	s.Ack([]string{"res_1", "res_3", "res_desconhecido"})

	// Reabrir simula reinício do agente: a ordem e o conteúdo sobrevivem.
	s2, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := ids(t, s2)
	want := []string{"res_0", "res_2", "res_4"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("pending = %v, quer %v", got, want)
	}
	if err := s2.Put(result(t, "res_5", 10)); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, s2); got[len(got)-1] != "res_5" {
		t.Fatalf("novo item fora de ordem: %v", got)
	}
}

func TestMaxBytesDropsOldest(t *testing.T) {
	s, err := Open(t.TempDir(), Options{MaxBytes: 1000})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		if err := s.Put(result(t, fmt.Sprintf("res_%d", i), 300)); err != nil {
			t.Fatal(err)
		}
	}
	if s.Dropped() == 0 {
		t.Fatal("limite de bytes não descartou nada")
	}
	got := ids(t, s)
	if got[len(got)-1] != "res_5" || got[0] == "res_0" {
		t.Fatalf("deveria descartar os mais antigos: %v", got)
	}
}

func TestMaxAgeDropsOld(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, _ := Open(dir, Options{MaxAge: time.Hour, Now: func() time.Time { return now }})
	if err := s.Put(result(t, "res_velho", 1)); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Hour)
	s2, _ := Open(dir, Options{MaxAge: time.Hour, Now: func() time.Time { return later }})
	if s2.Len() != 0 || s2.Dropped() != 1 {
		t.Fatalf("len=%d dropped=%d", s2.Len(), s2.Dropped())
	}
}

func TestRejectsBadIDAndCleansTemp(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".tmp-123"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".tmp-123")); !os.IsNotExist(err) {
		t.Fatal("temporário de gravação interrompida não foi limpo")
	}
	if err := s.Put(result(t, "../../etc/passwd", 1)); err == nil {
		t.Fatal("result_id com caminho deveria falhar")
	}
}

func TestCorruptFileIsDropped(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, Options{})
	if err := s.Put(result(t, "res_ok", 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "00000000000000000099-1-res_ruim.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(dir, Options{})
	if got := ids(t, s2); len(got) != 1 || got[0] != "res_ok" || s2.Dropped() != 1 {
		t.Fatalf("got=%v dropped=%d", got, s2.Dropped())
	}
}
