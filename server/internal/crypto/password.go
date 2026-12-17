package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Parâmetros do Argon2id (ARCHITECTURE.md §6.3). 64 MiB, 2 passadas e 1 thread
// ficam acima do mínimo da OWASP (19 MiB, t=2, p=1) e levam ~0,1 s num x86 e
// ~0,5 s num Raspberry Pi 4. Os parâmetros vão no próprio hash, então mudar
// estes valores não invalida senhas antigas.
const (
	argonMemoryKiB = 64 * 1024
	argonTime      = 2
	argonThreads   = 1
	argonSaltLen   = 16
	argonKeyLen    = 32
)

// Limites aceitos ao verificar um hash gravado: evita que um hash adulterado
// no banco faça o servidor alocar memória sem limite.
const (
	maxMemoryKiB = 256 * 1024
	maxTime      = 10
	maxThreads   = 8
)

// ErrBadHash indica um hash de senha em formato desconhecido.
var ErrBadHash = errors.New("hash de senha em formato inválido")

var b64 = base64.RawStdEncoding

// HashPassword devolve o hash Argon2id da senha em formato PHC:
// $argon2id$v=19$m=65536,t=2,p=1$<sal>$<hash>.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword compara a senha com um hash de HashPassword em tempo constante.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", sal, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrBadHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrBadHash
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, ErrBadHash
	}
	if m == 0 || m > maxMemoryKiB || t == 0 || t > maxTime || p == 0 || p > maxThreads {
		return false, ErrBadHash
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, ErrBadHash
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, ErrBadHash
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want))) //nolint:gosec // G115: len(want) ≤ 64
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
