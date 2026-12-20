// Package params guarda os Parâmetros do servidor: o tempo de inatividade da
// interface web e o intervalo da varredura automática. Valem para o servidor
// inteiro (tabela settings) e só o dono do servidor muda.
package params

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Chaves em settings.
const (
	keyIdle         = "params.idle_minutes"
	keyScanInterval = "params.scan_interval_minutes"
)

// Padrões e limites, em minutos.
const (
	DefaultIdleMinutes = 30
	MinIdleMinutes     = 5
	MaxIdleMinutes     = 720 // 12 h, o limite fixo de antes

	DefaultScanIntervalMinutes = 10 // o "Repetir a cada 10 min" da v0.8.5
	MinScanIntervalMinutes     = 5
	MaxScanIntervalMinutes     = 1440 // 24 h
)

// Params são os parâmetros em vigor.
type Params struct {
	// IdleMinutes: minutos sem uso até a interface web encerrar a sessão.
	IdleMinutes int `json:"idle_minutes"`
	// ScanIntervalMinutes: minutos entre uma varredura automática e a próxima.
	ScanIntervalMinutes int `json:"scan_interval_minutes"`
}

// Defaults devolve os parâmetros de fábrica.
func Defaults() Params {
	return Params{IdleMinutes: DefaultIdleMinutes, ScanIntervalMinutes: DefaultScanIntervalMinutes}
}

// ErrInvalid indica um valor fora dos limites.
var ErrInvalid = errors.New("parâmetro fora dos limites")

// Validate confere os limites.
func (p Params) Validate() error {
	if p.IdleMinutes < MinIdleMinutes || p.IdleMinutes > MaxIdleMinutes {
		return fmt.Errorf("%w: tempo de inatividade deve ficar entre %d e %d minutos", ErrInvalid, MinIdleMinutes, MaxIdleMinutes)
	}
	if p.ScanIntervalMinutes < MinScanIntervalMinutes || p.ScanIntervalMinutes > MaxScanIntervalMinutes {
		return fmt.Errorf("%w: intervalo da varredura deve ficar entre %d e %d minutos", ErrInvalid, MinScanIntervalMinutes, MaxScanIntervalMinutes)
	}
	return nil
}

// Service lê e grava os parâmetros, com cópia em memória (a sessão é
// conferida a cada requisição).
type Service struct {
	db  *store.DB
	mu  sync.RWMutex
	cur Params
}

// Open carrega os parâmetros gravados. Valor ausente ou inválido no banco
// fica com o padrão.
func Open(ctx context.Context, db *store.DB) (*Service, error) {
	s := &Service{db: db, cur: Defaults()}
	idle, err := s.read(ctx, keyIdle)
	if err != nil {
		return nil, err
	}
	scan, err := s.read(ctx, keyScanInterval)
	if err != nil {
		return nil, err
	}
	if idle >= MinIdleMinutes && idle <= MaxIdleMinutes {
		s.cur.IdleMinutes = idle
	}
	if scan >= MinScanIntervalMinutes && scan <= MaxScanIntervalMinutes {
		s.cur.ScanIntervalMinutes = scan
	}
	return s, nil
}

func (s *Service) read(ctx context.Context, key string) (int, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(v)
	return n, nil
}

// Get devolve os parâmetros em vigor.
func (s *Service) Get() Params {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Set valida e grava os parâmetros.
func (s *Service) Set(ctx context.Context, p Params) error {
	if err := p.Validate(); err != nil {
		return err
	}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		for k, v := range map[string]int{keyIdle: p.IdleMinutes, keyScanInterval: p.ScanIntervalMinutes} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, strconv.Itoa(v)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cur = p
	s.mu.Unlock()
	return nil
}
