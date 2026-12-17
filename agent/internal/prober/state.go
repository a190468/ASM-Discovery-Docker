package prober

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // driver "sqlite", puro Go
)

// UDPMemo é o que o agente lembra de um serviço UDP que já respondeu.
type UDPMemo struct {
	LastResponseMS int64 // última resposta, ms Unix
	Misses         int   // sondagens seguidas sem resposta desde então
}

// StateStore guarda, entre rodadas, os serviços UDP que já responderam. É o que
// permite a regra das 2 falhas: um serviço só "parou de responder" depois de 2
// sondagens seguidas sem resposta, mesmo com o agente reiniciando no meio.
//
// A chave é o aparelho (ver DeviceKey: "mac:<mac>" quando o MAC é conhecido,
// senão "ip:<ip>"), não o IP: com DHCP, um IP pode passar para outro aparelho.
type StateStore interface {
	LoadUDP(device string, port int) (UDPMemo, bool, error)
	SaveUDP(device string, port int, m UDPMemo) error
	DeleteUDP(device string, port int) error
}

// DeviceKey é a chave de estado de um aparelho: o MAC quando conhecido, senão o IP.
func DeviceKey(ip netip.Addr, mac string) string {
	if mac != "" {
		return "mac:" + strings.ToLower(mac)
	}
	return "ip:" + ip.String()
}

type udpKey struct {
	device string
	port   int
}

// MemoryState é um StateStore em memória (CLI sem diretório de dados e testes).
type MemoryState struct {
	mu sync.Mutex
	m  map[udpKey]UDPMemo
}

// NewMemoryState cria um MemoryState vazio.
func NewMemoryState() *MemoryState { return &MemoryState{m: map[udpKey]UDPMemo{}} }

// LoadUDP implementa StateStore.
func (s *MemoryState) LoadUDP(device string, port int) (UDPMemo, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.m[udpKey{device, port}]
	return m, ok, nil
}

// SaveUDP implementa StateStore.
func (s *MemoryState) SaveUDP(device string, port int, m UDPMemo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[udpKey{device, port}] = m
	return nil
}

// DeleteUDP implementa StateStore.
func (s *MemoryState) DeleteUDP(device string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, udpKey{device, port})
	return nil
}

// StateFileName é o banco de estado dentro do diretório de dados do agente.
const StateFileName = "probe_state.db"

// stateRetention: memória de serviço que não responde há mais que isso é
// apagada ao abrir o banco (aparelho que saiu da rede ou trocou de IP).
const stateRetention = 30 * 24 * time.Hour

var bg = context.Background()

// SQLiteState é o StateStore persistente do agente (SQLite em WAL, como o buffer).
type SQLiteState struct {
	db *sql.DB
}

// OpenSQLiteState abre (ou cria) o banco de estado em path.
func OpenSQLiteState(path string, now time.Time) (*SQLiteState, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `CREATE TABLE IF NOT EXISTS udp_state (
		device           TEXT    NOT NULL,
		port             INTEGER NOT NULL,
		last_response_ms INTEGER NOT NULL,
		misses           INTEGER NOT NULL,
		PRIMARY KEY (device, port)
	)`
	if _, err := db.ExecContext(bg, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("criar estado da sondagem: %w", err)
	}
	cut := now.Add(-stateRetention).UnixMilli()
	if _, err := db.ExecContext(bg, `DELETE FROM udp_state WHERE last_response_ms < ?`, cut); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &SQLiteState{db: db}, nil
}

// Close fecha o banco.
func (s *SQLiteState) Close() error { return s.db.Close() }

// LoadUDP implementa StateStore.
func (s *SQLiteState) LoadUDP(device string, port int) (UDPMemo, bool, error) {
	var m UDPMemo
	err := s.db.QueryRowContext(bg, `SELECT last_response_ms, misses FROM udp_state WHERE device = ? AND port = ?`,
		device, port).Scan(&m.LastResponseMS, &m.Misses)
	if errors.Is(err, sql.ErrNoRows) {
		return m, false, nil
	}
	return m, err == nil, err
}

// SaveUDP implementa StateStore.
func (s *SQLiteState) SaveUDP(device string, port int, m UDPMemo) error {
	_, err := s.db.ExecContext(bg, `INSERT INTO udp_state(device, port, last_response_ms, misses) VALUES (?, ?, ?, ?)
		ON CONFLICT(device, port) DO UPDATE SET last_response_ms = excluded.last_response_ms, misses = excluded.misses`,
		device, port, m.LastResponseMS, m.Misses)
	return err
}

// DeleteUDP implementa StateStore.
func (s *SQLiteState) DeleteUDP(device string, port int) error {
	_, err := s.db.ExecContext(bg, `DELETE FROM udp_state WHERE device = ? AND port = ?`, device, port)
	return err
}
