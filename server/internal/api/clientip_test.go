package api

import (
	"net/http/httptest"
	"testing"
)

// O proxy acrescenta o IP de quem conectou nele no fim do X-Forwarded-For; o
// que vem antes foi o próprio cliente que mandou e não vale.
func TestClientIPUsesProxyEntry(t *testing.T) {
	a := &app{o: Options{TrustProxy: true}}
	for _, tc := range []struct {
		name string
		xff  []string
		want string
	}{
		{"um IP", []string{"203.0.113.9"}, "203.0.113.9"},
		{"cliente forjou o primeiro", []string{"10.0.0.1, 203.0.113.9"}, "203.0.113.9"},
		{"cliente mandou outro cabeçalho", []string{"10.0.0.1", "203.0.113.9"}, "203.0.113.9"},
		{"ilegível", []string{"203.0.113.9, lixo"}, "192.0.2.1"},
		{"ausente", nil, "192.0.2.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil) // RemoteAddr 192.0.2.1:1234
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := a.clientIP(r); got != tc.want {
			t.Errorf("%s: %q, quer %q", tc.name, got, tc.want)
		}
	}
	a.o.TrustProxy = false
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := a.clientIP(r); got != "192.0.2.1" {
		t.Errorf("sem ASM_TRUST_PROXY: %q", got)
	}
}
