// Package fwvuln cruza o firmware do roteador com as falhas conhecidas: CVEs
// do NVD (faixas de versão afetadas, pelo CPE do produto) e o catálogo KEV da
// CISA (falhas que atacantes já usam de verdade). Nada do cliente sai daqui:
// só o nome do modelo vai para o NVD, e o catálogo KEV é um download anônimo.
package fwvuln

import (
	"regexp"
	"strconv"
	"strings"
)

var versionRe = regexp.MustCompile(`\d+(?:[._-]\d+)*`)

// ParseVersion lê os números da primeira sequência numérica da versão:
// "V1.0.2 Build 220101" → [1 0 2]; "3.16.0_0.9.1 v6016" → [3 16 0]. nil =
// sem número nenhum (não dá para comparar).
func ParseVersion(s string) []int {
	m := versionRe.FindString(strings.TrimSpace(s))
	if m == "" {
		return nil
	}
	var out []int
	for _, p := range strings.FieldsFunc(m, func(r rune) bool { return r == '.' || r == '_' || r == '-' }) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// CompareVersions devolve -1, 0 ou 1 (a < b, igual, a > b). Partes que
// faltam contam como zero (1.2 == 1.2.0).
func CompareVersions(a, b []int) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

// norm deixa só letras e números, em minúsculas: "TL-WR840N" → "tlwr840n".
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
