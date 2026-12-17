package oui

import (
	"net"
	"strings"
	"testing"
)

func mac(s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func TestDefault(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if db.Len() < 40000 {
		t.Fatalf("base embutida pequena demais: %d", db.Len())
	}
	for m, want := range map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"00:1b:a9:0a:0b:0c": "Brother",
		"f4:f5:d8:aa:bb:cc": "Google",
	} {
		if got := db.Lookup(mac(m)); !strings.Contains(got, want) {
			t.Errorf("%s = %q, quer conter %q", m, got, want)
		}
	}
	// MAC privado (LAA) não tem fabricante, mesmo que o prefixo case.
	if got := db.Lookup(mac("3a:1f:9e:44:55:66")); got != "" {
		t.Errorf("LAA devolveu %q", got)
	}
}

func TestPrefixoMaisLongo(t *testing.T) {
	db, err := ParseTSV(strings.NewReader("70B3D5\tIEEE Registration Authority\n70B3D5F\tFabricante MA-M\n70B3D5F2A\tFabricante MA-S\n"))
	if err != nil {
		t.Fatal(err)
	}
	for m, want := range map[string]string{
		"70:b3:d5:f2:a0:01": "Fabricante MA-S",
		"70:b3:d5:f1:00:01": "Fabricante MA-M",
		"70:b3:d5:01:00:01": "IEEE Registration Authority",
		"00:00:01:00:00:00": "",
	} {
		if got := db.Lookup(mac(m)); got != want {
			t.Errorf("%s = %q, quer %q", m, got, want)
		}
	}
}

const ieeeCSV = "Registry,Assignment,Organization Name,Organization Address\r\n" +
	"MA-L,B827EB,Raspberry Pi Foundation,Mitchell Wood House Caldecote Cambridgeshire US CB23 7NU \r\n" +
	"MA-L,001BA9,\"Brother industries, LTD.\",\"15-1, Naeshiro-cho Nagoya Aichi JP 467-8561 \"\r\n"

const ieeeTXT = `OUI/MA-L                                                    Organization
company_id                                                  Organization
                                                            Address

B8-27-EB   (hex)		Raspberry Pi Foundation
B827EB     (base 16)		Raspberry Pi Foundation
				Mitchell Wood House
				Caldecote Cambridgeshire  CB23 7NU
				GB

00-1B-A9   (hex)		Brother industries, LTD.
001BA9     (base 16)		Brother industries, LTD.
`

func TestParseFormatosIEEE(t *testing.T) {
	for name, in := range map[string]string{"csv": ieeeCSV, "csv com BOM": "\xef\xbb\xbf" + ieeeCSV, "txt": ieeeTXT} {
		db, err := Parse(strings.NewReader(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if db.Len() != 2 || db.Lookup(mac("00:1b:a9:00:00:01")) != "Brother industries, LTD." ||
			db.Lookup(mac("b8:27:eb:00:00:01")) != "Raspberry Pi Foundation" {
			t.Fatalf("%s: len=%d", name, db.Len())
		}
	}
	if _, err := Parse(strings.NewReader("nada útil\n")); err == nil {
		t.Fatal("arquivo sem prefixos deveria falhar")
	}
}
