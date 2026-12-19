package vendors

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Atualização automática (pedido do André, 2026-12-19): a cada 15 dias o
// servidor baixa a base sozinho, das mesmas fontes que a janela mostra. O
// interruptor vem ligado; deixá-lo ligado vale como a permissão para baixar.
const (
	AutoEvery = 15 * 24 * time.Hour
	// AutoRetry: depois de uma falha, tenta de novo no dia seguinte.
	AutoRetry = 24 * time.Hour
)

// AutoState é o estado do agendamento, salvo em <dados>/oui/auto.json.
type AutoState struct {
	Enabled   bool   `json:"enabled"`
	ChangedBy string `json:"changed_by,omitempty"`
	ChangedAt string `json:"changed_at,omitempty"`
	// Última tentativa automática.
	LastAt     string `json:"last_at,omitempty"`
	LastOK     bool   `json:"last_ok"`
	LastError  string `json:"last_error,omitempty"`
	LastOrigin string `json:"last_origin,omitempty"`
	// NextAt é calculado (não salvo): quando o servidor vai tentar de novo.
	NextAt string `json:"next_at,omitempty"`
}

func (s *Store) autoPath() string { return filepath.Join(s.dir, "auto.json") }

// loadAuto lê o estado salvo. Sem arquivo, o padrão é ligado.
func (s *Store) loadAuto() AutoState {
	st := AutoState{Enabled: true}
	if s.dir == "" {
		return st
	}
	raw, err := os.ReadFile(s.autoPath())
	if err != nil {
		return st
	}
	var saved AutoState
	if json.Unmarshal(raw, &saved) == nil {
		st = saved
	}
	return st
}

func (s *Store) saveAuto(st AutoState) error {
	if s.dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return err
	}
	st.NextAt = ""
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.autoPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.autoPath())
}

// Auto devolve o estado do agendamento com a próxima data calculada.
func (s *Store) Auto() AutoState {
	s.mu.RLock()
	st := s.auto
	info := s.info
	s.mu.RUnlock()
	if next, ok := nextAuto(st, info); ok {
		st.NextAt = next.UTC().Format(time.RFC3339)
	}
	return st
}

// nextAuto: 15 dias depois da data da base em uso; se a última tentativa
// falhou, no mínimo 1 dia depois dela.
func nextAuto(st AutoState, info Info) (time.Time, bool) {
	if !st.Enabled {
		return time.Time{}, false
	}
	base, err := time.Parse(time.RFC3339, info.UpdatedAt)
	if err != nil {
		base, err = time.Parse("2006-01-02", info.Date)
		if err != nil {
			return time.Time{}, false
		}
	}
	next := base.Add(AutoEvery)
	if !st.LastOK && st.LastAt != "" {
		if last, err := time.Parse(time.RFC3339, st.LastAt); err == nil && last.Add(AutoRetry).After(next) {
			next = last.Add(AutoRetry)
		}
	}
	return next, true
}

// Due diz se já é hora da atualização automática.
func (s *Store) Due(now time.Time) bool {
	s.mu.RLock()
	st, info := s.auto, s.info
	s.mu.RUnlock()
	next, ok := nextAuto(st, info)
	return ok && !now.Before(next)
}

// SetAuto liga ou desliga a atualização automática.
func (s *Store) SetAuto(enabled bool, by string) (AutoState, error) {
	s.mu.Lock()
	st := s.auto
	st.Enabled = enabled
	st.ChangedBy = by
	st.ChangedAt = s.now().UTC().Format(time.RFC3339)
	if err := s.saveAuto(st); err != nil {
		s.mu.Unlock()
		return AutoState{}, err
	}
	s.auto = st
	s.mu.Unlock()
	return s.Auto(), nil
}

// RecordAuto guarda o resultado de uma tentativa automática.
func (s *Store) RecordAuto(res *Result, runErr error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.auto
	st.LastAt = s.now().UTC().Format(time.RFC3339)
	st.LastOK = runErr == nil
	st.LastError, st.LastOrigin = "", ""
	switch {
	case runErr != nil:
		var inv *ErrInvalid
		if errors.As(runErr, &inv) {
			st.LastError = inv.Msg
		} else {
			st.LastError = runErr.Error()
		}
	case res != nil:
		st.LastOrigin = res.Info.Origin
	}
	if err := s.saveAuto(st); err != nil {
		return err
	}
	s.auto = st
	return nil
}

// AutoCheck é o intervalo em que o servidor confere se chegou a hora.
const AutoCheck = time.Hour

// RunAuto confere de hora em hora se chegou a hora da atualização automática
// e, se chegou, baixa (mesmas fontes e validações do "Baixar agora"). done
// recebe o resultado para recalcular os aparelhos e registrar na auditoria.
func (s *Store) RunAuto(ctx context.Context, firstCheck time.Duration, done func(*Result, error)) {
	t := time.NewTimer(firstCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.Due(s.now()) {
			dctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			res, err := s.Download(dctx, AutoUser)
			cancel()
			if errors.Is(err, ErrBusy) || ctx.Err() != nil {
				// Alguém está atualizando à mão (ou o servidor está parando).
				t.Reset(AutoCheck)
				continue
			}
			_ = s.RecordAuto(res, err)
			if done != nil {
				done(res, err)
			}
		}
		t.Reset(AutoCheck)
	}
}

// AutoUser é o "quem" das atualizações automáticas.
const AutoUser = "automático"
