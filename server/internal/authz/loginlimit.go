package authz

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Limites de tentativas de login (ARCHITECTURE.md §6.3). São três:
//
//   - conta + IP: MaxFailures falhas bloqueiam aquele IP naquela conta, com
//     tempo crescente. Quem erra de fora não tranca a conta para os outros;
//   - IP: IPMaxFailures falhas em IPWindow, somando todos os nomes;
//   - conta: AccountMaxFailures falhas seguidas, somando todos os IPs (ataque
//     distribuído). Fica no banco (users.failed_logins/locked_until).
//
// Os dois últimos não valem para um IP de onde o usuário já entrou (knownFor):
// assim um ataque não tranca o dono fora do escritório, nem um escritório
// inteiro atrás do mesmo IP. O limite conta + IP vale sempre.
const (
	IPMaxFailures      = 30
	IPWindow           = 15 * time.Minute
	AccountMaxFailures = 50

	// knownFor: por quanto tempo um login com sucesso torna o IP conhecido.
	knownFor = 30 * 24 * time.Hour
	// attemptTTL: falhas de conta + IP são esquecidas depois disto sem tentativas.
	attemptTTL = 24 * time.Hour
	// maxAttemptEntries limita a memória usada pelo limitador.
	maxAttemptEntries = 20_000
)

// lockFor é o tempo de bloqueio ao chegar a failures falhas com limite limit:
// LockBase, dobrando a cada nova falha até LockMax. 0 = ainda sem bloqueio.
func lockFor(failures, limit int) time.Duration {
	if failures < limit {
		return 0
	}
	return min(LockBase<<min(failures-limit, 4), LockMax)
}

// ipKey agrupa o IP para o limite: IPv4 inteiro, IPv6 pela rede /64 (um único
// cliente costuma ter a /64 toda).
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

type attempts struct {
	failures int
	first    time.Time // início da janela (limite por IP)
	last     time.Time
	until    time.Time // bloqueado até
	reported time.Time // bloqueio (until) que já foi para a auditoria
	secret   string    // hash da senha quando as falhas aconteceram
}

// loginLimiter conta as tentativas em memória. Cada tentativa é contada como
// falha antes de a senha ser conferida e devolvida se der certo; assim
// tentativas simultâneas não passam todas pelo mesmo contador.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*attempts
	// known: "usuário|IP" → último login com sucesso. nil = ainda não lido.
	known map[string]time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{entries: map[string]*attempts{}} }

func (l *loginLimiter) entry(key string, now time.Time) *attempts {
	e := l.entries[key]
	if e != nil {
		return e
	}
	if len(l.entries) >= maxAttemptEntries {
		oldest := ""
		for k, v := range l.entries {
			if now.Sub(v.last) > attemptTTL {
				delete(l.entries, k)
			} else if oldest == "" || v.last.Before(l.entries[oldest].last) {
				oldest = k
			}
		}
		if len(l.entries) >= maxAttemptEntries {
			delete(l.entries, oldest)
		}
	}
	e = &attempts{first: now, last: now}
	l.entries[key] = e
	return e
}

// attempt é uma tentativa em andamento.
type attempt struct{ pair, ip string }

// begin conta a tentativa de entrar em account a partir de ip. secret é o hash
// atual da senha: se mudou (senha redefinida, até por outro processo), as
// falhas antigas não valem. Devolve o bloqueio, se houver; report diz se é a
// primeira recusa dele (vai para a auditoria).
func (l *loginLimiter) begin(now time.Time, account, ip, secret string, known bool) (at attempt, until time.Time, report bool) {
	at = attempt{pair: "conta:" + account + "|" + ip, ip: "ip:" + ip}
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := l.entries[at.pair]; p != nil {
		if p.secret != secret || now.Sub(p.last) > attemptTTL {
			delete(l.entries, at.pair)
		} else if now.Before(p.until) {
			return at, p.until, p.firstReport()
		}
	}
	if i := l.entries[at.ip]; i != nil {
		if now.Sub(i.first) >= IPWindow {
			delete(l.entries, at.ip)
		} else if i.failures >= IPMaxFailures && !known {
			i.until = i.first.Add(IPWindow)
			return at, i.until, i.firstReport()
		}
	}
	p := l.entry(at.pair, now)
	p.failures, p.last, p.secret = p.failures+1, now, secret
	if d := lockFor(p.failures, MaxFailures); d > 0 {
		p.until = now.Add(d)
	}
	i := l.entry(at.ip, now)
	i.failures, i.last = i.failures+1, now
	return at, time.Time{}, false
}

func (a *attempts) firstReport() bool {
	first := !a.reported.Equal(a.until)
	a.reported = a.until
	return first
}

// reportAccount diz se o bloqueio da conta inteira ainda não foi auditado.
func (l *loginLimiter) reportAccount(now time.Time, account string, until time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entry("bloqueio:"+account, now)
	e.last, e.until = now, until
	return e.firstReport()
}

// succeed desfaz a contagem da tentativa que deu certo e torna o IP conhecido.
// As outras falhas do IP continuam valendo.
func (l *loginLimiter) succeed(now time.Time, at attempt, userID, sourceIP string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, at.pair)
	if i := l.entries[at.ip]; i != nil && i.failures > 0 {
		i.failures--
	}
	if sourceIP != "" && l.known != nil {
		l.known[userID+"|"+sourceIP] = now
	}
}

// knownIP diz se o usuário entrou por este IP nos últimos knownFor. A lista
// vem da auditoria na primeira consulta, então vale depois de reiniciar.
func (s *Service) knownIP(ctx context.Context, userID, sourceIP string) (bool, error) {
	if sourceIP == "" {
		return false, nil
	}
	l, now := s.limiter, s.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.known == nil {
		known := map[string]time.Time{}
		rows, err := s.db.QueryContext(ctx, `SELECT actor_user_id, source_ip, MAX(created_at) FROM audit_log
			WHERE created_at >= ? AND action = 'auth.login' AND actor_user_id IS NOT NULL AND source_ip IS NOT NULL
			GROUP BY actor_user_id, source_ip`, store.FormatTime(now.Add(-knownFor)))
		if err != nil {
			return false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var user, ip, at string
			if err := rows.Scan(&user, &ip, &at); err != nil {
				return false, err
			}
			if t, err := store.ParseTime(at); err == nil {
				known[user+"|"+ip] = t
			}
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		l.known = known
	}
	t, ok := l.known[userID+"|"+sourceIP]
	return ok && now.Sub(t) <= knownFor, nil
}
