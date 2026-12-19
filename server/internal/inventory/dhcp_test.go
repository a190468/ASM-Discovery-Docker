package inventory

import (
	"testing"
)

func TestParseDHCPList(t *testing.T) {
	text := "Nome\tIP\tMAC\r\n" +
		"iPhone-Ana\t192.168.0.10\tAA:BB:CC:00:00:10\n" +
		"TV 192.168.0.11 aa-bb-cc-00-00-11 2h\n" +
		"cisco 192.168.0.12 aabb.cc00.0012\n" +
		"colado sem separador AABBCC000013 192.168.0.13\n" +
		"só IP 192.168.0.14 máscara 255.255.255.0\n" +
		"repetido 192.168.0.99 aa:bb:cc:00:00:10\n" +
		"broadcast 192.168.0.255 ff:ff:ff:ff:ff:ff\n" +
		"gateway 0.0.0.0\n" +
		"arp do macOS ? (192.168.0.15) at 0:1a:2b:3:4:5 on en0\n" +
		"WAN 200.100.50.25\n" +
		"DNS 8.8.8.8 hora 12:30:45\n" +
		"linha sem nada\n"
	got := ParseDHCPList(text)
	want := []DHCPEntry{
		{MAC: "aa:bb:cc:00:00:10", IP: "192.168.0.10"},
		{MAC: "aa:bb:cc:00:00:11", IP: "192.168.0.11"},
		{MAC: "aa:bb:cc:00:00:12", IP: "192.168.0.12"},
		{MAC: "aa:bb:cc:00:00:13", IP: "192.168.0.13"},
		{IP: "192.168.0.14"},
		{MAC: "00:1a:2b:03:04:05", IP: "192.168.0.15"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("linha %d: %+v, quer %+v", i, got[i], want[i])
		}
	}
}

func TestCompareDHCP(t *testing.T) {
	te := newTest(t)
	a := dev("192.168.0.10", "aa:aa:aa:aa:aa:01") // na lista pelo MAC, online
	b := dev("192.168.0.11", "aa:aa:aa:aa:aa:02") // na lista, ausente
	c := dev("192.168.0.12", "aa:aa:aa:aa:aa:03") // na lista só pelo IP, online
	d := dev("192.168.0.13", "aa:aa:aa:aa:aa:04") // só o app vê
	te.scan(a, b, c, d)
	te.scan(a, c, d)
	te.scan(a, c, d) // b fica ausente

	if got, err := te.e.LastDHCPCompare(ctx, DefaultNetwork); err != nil || got != nil {
		t.Fatalf("antes: %+v %v", got, err)
	}
	list := "192.168.0.10 AA:AA:AA:AA:AA:01\n" +
		"192.168.0.50 aa:aa:aa:aa:aa:02\n" + // IP mudou: casa pelo MAC
		"192.168.0.12\n" +
		"192.168.0.77 aa:aa:aa:aa:aa:77\n" // nunca visto
	res, err := te.e.CompareDHCP(ctx, DefaultNetwork, ParseDHCPList(list), "roteador.txt", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 4 || res.Matched != 2 || res.Absent != 1 || res.Never != 1 || res.AppOnly < 1 || res.Percent != 50 || res.OK {
		t.Fatalf("resultado: %+v", res)
	}
	if res.Rows[0].Status != DHCPOnly || res.Rows[0].IP != "192.168.0.77" || res.Rows[1].Status != DHCPAbsent || res.Rows[1].IP != "192.168.0.50" {
		t.Fatalf("ordem: %+v", res.Rows)
	}
	last, err := te.e.LastDHCPCompare(ctx, DefaultNetwork)
	if err != nil || last == nil || last.Matched != 2 || last.By != "admin" || last.FileName != "roteador.txt" {
		t.Fatalf("gravado: %+v %v", last, err)
	}

}

func TestDHCPCoverage(t *testing.T) {
	for _, tc := range []struct {
		m, n, pct int
		ok        bool
	}{{19, 20, 95, true}, {18, 20, 90, false}, {26, 28, 93, false}, {1, 1, 100, true}, {0, 0, 0, false}} {
		if pct, ok := dhcpCoverage(tc.m, tc.n); pct != tc.pct || ok != tc.ok {
			t.Fatalf("%d/%d: %d %v", tc.m, tc.n, pct, ok)
		}
	}
}

// Lista do Deco: MAC "Não visível", cruza só pelo IP. Um aparelho que saiu
// deixou o IP para outro: vale o que está online agora (bug achado no teste
// do André na VM, 2026-12-19).
func TestCompareDHCPSameIPPrefersOnline(t *testing.T) {
	te := newTest(t)
	old := dev("192.168.68.100", "00:0c:29:5c:be:82") // wazuh, desligado
	keep := dev("192.168.68.101", "aa:aa:aa:aa:aa:01")
	te.scan(old, keep)
	te.scan(keep)
	te.scan(keep)                                     // old fica ausente com o IP .100
	now := dev("192.168.68.100", "aa:aa:aa:aa:aa:02") // asm-docker pegou o .100
	te.scan(keep, now)

	list := "| Nome | IP | MAC address |\n|---|---|---|\n" +
		"| asm-docker | 192.168.68.100 | Não visível |\n" +
		"| Android | 192.168.68.101 | Não visível |\n"
	entries := ParseDHCPList(list)
	if len(entries) != 2 || entries[0].MAC != "" {
		t.Fatalf("lista do Deco: %+v", entries)
	}
	res, err := te.e.CompareDHCP(ctx, DefaultNetwork, entries, "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 2 || res.Absent != 0 || res.AppOnly != 0 || res.NoMAC != 2 {
		t.Fatalf("resultado: %+v", res)
	}
}
