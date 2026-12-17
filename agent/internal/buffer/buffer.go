// Package buffer guarda os resultados do agente até o servidor confirmar (ACK).
//
// Cada resultado é um arquivo JSON no volume do agente, gravado de forma atômica
// (arquivo temporário + rename) e apagado só depois do ACK. Assim uma queda do
// link ou um reinício do agente não perde resultados (ARCHITECTURE.md §3.2).
// Limites: idade máxima e tamanho total; ao estourar, descarta os mais antigos e
// conta a perda em Dropped.
//
// Formato do nome: <seq 20 dígitos>-<criado em ms>-<result_id>.json
package buffer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

// Limites padrão (ARCHITECTURE.md §6.6: 7 dias ou 200 MB).
const (
	DefaultMaxAge   = 7 * 24 * time.Hour
	DefaultMaxBytes = 200 << 20
)

var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Options configura o Store.
type Options struct {
	MaxAge   time.Duration
	MaxBytes int64
	Now      func() time.Time
}

type item struct {
	seq     uint64
	created int64 // ms
	id      string
	size    int64
	name    string
}

// Store é o buffer persistente. Seguro para uso concorrente.
type Store struct {
	dir  string
	opts Options

	mu      sync.Mutex
	items   []item // em ordem de seq
	bytes   int64
	nextSeq uint64
	dropped int64
}

// Open abre (ou cria) o buffer em dir e carrega o que sobrou da execução anterior.
func Open(dir string, o Options) (*Store, error) {
	if o.MaxAge <= 0 {
		o.MaxAge = DefaultMaxAge
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("criar buffer em %s: %w", dir, err)
	}
	s := &Store{dir: dir, opts: o, nextSeq: 1}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, ".tmp-") {
			_ = os.Remove(filepath.Join(dir, name)) // gravação interrompida
			continue
		}
		it, ok := parseName(name)
		if !ok {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		it.size = info.Size()
		s.items = append(s.items, it)
		s.bytes += it.size
		s.nextSeq = max(s.nextSeq, it.seq+1)
	}
	sort.Slice(s.items, func(i, j int) bool { return s.items[i].seq < s.items[j].seq })
	s.mu.Lock()
	s.enforceLimitsLocked()
	s.mu.Unlock()
	return s, nil
}

func parseName(name string) (item, bool) {
	base, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return item{}, false
	}
	parts := strings.SplitN(base, "-", 3)
	if len(parts) != 3 || !validID.MatchString(parts[2]) {
		return item{}, false
	}
	seq, err1 := strconv.ParseUint(parts[0], 10, 64)
	created, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return item{}, false
	}
	return item{seq: seq, created: created, id: parts[2], name: name}, true
}

// Put grava um envelope RESULT. O result_id do payload identifica o item no ACK.
func (s *Store) Put(e *proto.Envelope) error {
	var r proto.Result
	if err := e.DecodePayload(&r); err != nil {
		return err
	}
	if !validID.MatchString(r.ResultID) {
		return fmt.Errorf("result_id inválido %q", r.ResultID)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	it := item{seq: s.nextSeq, created: s.opts.Now().UnixMilli(), id: r.ResultID, size: int64(len(data))}
	it.name = fmt.Sprintf("%020d-%d-%s.json", it.seq, it.created, it.id)

	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.dir, it.name)); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	s.nextSeq++
	s.items = append(s.items, it)
	s.bytes += it.size
	s.enforceLimitsLocked()
	return nil
}

// Pending devolve os envelopes ainda sem ACK, na ordem em que foram gravados.
// Arquivos ilegíveis são descartados e contados como perda.
func (s *Store) Pending() []*proto.Envelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*proto.Envelope, 0, len(s.items))
	kept := s.items[:0]
	for _, it := range s.items {
		data, err := os.ReadFile(filepath.Join(s.dir, it.name))
		var e proto.Envelope
		if err == nil {
			err = json.Unmarshal(data, &e)
		}
		if err != nil {
			s.bytes -= it.size
			s.dropped++
			_ = os.Remove(filepath.Join(s.dir, it.name))
			continue
		}
		kept = append(kept, it)
		out = append(out, &e)
	}
	s.items = kept
	return out
}

// Ack remove do buffer os resultados confirmados pelo servidor.
func (s *Store) Ack(resultIDs []string) {
	if len(resultIDs) == 0 {
		return
	}
	ids := make(map[string]bool, len(resultIDs))
	for _, id := range resultIDs {
		ids[id] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.items[:0]
	for _, it := range s.items {
		if ids[it.id] {
			if err := os.Remove(filepath.Join(s.dir, it.name)); err == nil || errors.Is(err, os.ErrNotExist) {
				s.bytes -= it.size
				continue
			}
		}
		kept = append(kept, it)
	}
	s.items = kept
}

// Len é o número de resultados aguardando ACK.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

// Dropped conta resultados descartados pelos limites desde a abertura.
func (s *Store) Dropped() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

func (s *Store) enforceLimitsLocked() {
	cut := s.opts.Now().Add(-s.opts.MaxAge).UnixMilli()
	for len(s.items) > 0 {
		oldest := s.items[0]
		if oldest.created >= cut && s.bytes <= s.opts.MaxBytes {
			return
		}
		_ = os.Remove(filepath.Join(s.dir, oldest.name))
		s.items = s.items[1:]
		s.bytes -= oldest.size
		s.dropped++
	}
}
