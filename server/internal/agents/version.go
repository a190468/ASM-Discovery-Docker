package agents

import (
	"strconv"
	"strings"
)

// Situação da versão de um agente em relação ao servidor.
const (
	VersionCurrent  = "current"
	VersionOutdated = "outdated"
	VersionUnknown  = "unknown"
)

// version é uma versão de build: X.Y.Z e a distância em commits depois da
// tag (git describe "v0.2.0-3-gabc1234" → 0.2.0+3; sem tag,
// "0.0.0-dev.142" → 0.0.0+142).
type version struct{ parts [4]int }

func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	s = strings.TrimSuffix(s, "-dirty")
	base, rest, _ := strings.Cut(s, "-")
	nums := strings.Split(base, ".")
	if len(nums) != 3 {
		return version{}, false
	}
	var v version
	for i, n := range nums {
		x, err := strconv.Atoi(n)
		if err != nil || x < 0 {
			return version{}, false
		}
		v.parts[i] = x
	}
	switch {
	case rest == "":
	case strings.HasPrefix(rest, "dev."):
		x, err := strconv.Atoi(strings.TrimPrefix(rest, "dev."))
		if err != nil {
			return version{}, false
		}
		v.parts[3] = x
	default:
		// git describe: <distância>-g<hash>; outro sufixo conta como a própria tag.
		if d, _, ok := strings.Cut(rest, "-"); ok {
			if x, err := strconv.Atoi(d); err == nil {
				v.parts[3] = x
			}
		}
	}
	return v, true
}

func (v version) less(o version) bool {
	for i := range v.parts {
		if v.parts[i] != o.parts[i] {
			return v.parts[i] < o.parts[i]
		}
	}
	return false
}

// VersionStatus compara a versão do agente com a do servidor. Agente e
// servidor saem do mesmo repositório e da mesma tag, então agente abaixo do
// servidor está desatualizado. "dev" ou formato desconhecido de qualquer lado
// dá VersionUnknown (sem alerta).
func VersionStatus(agent, server string) string {
	a, ok1 := parseVersion(agent)
	s, ok2 := parseVersion(server)
	if !ok1 || !ok2 {
		return VersionUnknown
	}
	if a.less(s) {
		return VersionOutdated
	}
	return VersionCurrent
}
