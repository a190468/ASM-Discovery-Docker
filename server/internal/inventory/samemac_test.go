package inventory

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

const hostMAC = "c4:d0:e3:cd:ca:4e"

func named(ip, mac, netbios string) proto.ScanDevice {
	d := dev(ip, mac)
	if netbios != "" {
		d.NetBIOS = &proto.NetBIOSInfo{Name: netbios}
	}
	return d
}

// tableOnly: IP que só está na tabela ARP do kernel, sem responder na rodada.
func tableOnly(ip, mac string) proto.ScanDevice {
	return proto.ScanDevice{IP: ip, MAC: mac, Sources: []string{proto.SourceARPTable}}
}

// inventory devolve "ip mac nome estado" de cada aparelho, por IP.
func (te *tenv) inventory() []string {
	te.t.Helper()
	ds, err := te.e.Devices(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	var out []string
	for _, d := range ds {
		out = append(out, strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s", d.IP, d.MAC, d.Name, d.State)), " "))
	}
	slices.Sort(out)
	return out
}

func (te *tenv) idByIP(ip string) string {
	te.t.Helper()
	var id string
	if err := te.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE current_ip = ? AND merged_into IS NULL ORDER BY last_seen_at DESC LIMIT 1`, ip).Scan(&id); err != nil {
		te.t.Fatalf("IP %s sem aparelho: %v", ip, err)
	}
	return id
}

func (te *tenv) ipChanges() int {
	return te.count(`SELECT COUNT(*) FROM device_history WHERE kind = 'changed' AND field = 'ip'`)
}

func TestSameMACManyIPsBecomeSeparateDevices(t *testing.T) {
	te := newTest(t)
	for range 5 {
		te.scan(dev("192.168.0.100", hostMAC), named("192.168.0.108", hostMAC, "DEKKO-DELL"), dev("192.168.0.190", hostMAC))
	}
	eq(t, te.inventory(), []string{
		"192.168.0.100 " + hostMAC + " online",
		"192.168.0.108 " + hostMAC + " DEKKO-DELL online",
		"192.168.0.190 " + hostMAC + " online",
	})
	if n := te.ipChanges(); n != 0 {
		t.Fatalf("%d trocas de IP falsas", n)
	}
	// Cada um recebe sondagem de portas.
	ips, err := te.e.ProbeTargets(ctx, agentID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ips, []string{"192.168.0.100", "192.168.0.108", "192.168.0.190"})
}

// Banco vindo da versão anterior: um registro só, com o nome de uma máquina e o
// IP de outra. O nome decide quem fica com ele (e com o que o técnico digitou).
func TestSplitKeepsRecordWithMatchingName(t *testing.T) {
	te := newTest(t)
	te.scan(named("192.168.0.190", hostMAC, "DEKKO-DELL"))
	old := te.idByIP("192.168.0.190")
	te.scan(dev("192.168.0.100", hostMAC), named("192.168.0.108", hostMAC, "DEKKO-DELL"), dev("192.168.0.190", hostMAC))
	if got := te.idByIP("192.168.0.108"); got != old {
		t.Fatalf("registro antigo foi para outro IP")
	}
	eq(t, te.inventory(), []string{
		"192.168.0.100 " + hostMAC + " new",
		"192.168.0.108 " + hostMAC + " DEKKO-DELL online",
		"192.168.0.190 " + hostMAC + " new",
	})
}

// O registro antigo pode ter o hostname de outra máquina do mesmo MAC.
func TestSplitDropsNamesOfTheOtherMachine(t *testing.T) {
	te := newTest(t)
	mixed := named("192.168.0.190", hostMAC, "DEKKO-DELL")
	mixed.MDNS = &proto.MDNSInfo{Instances: []string{"DEKKO-DELL"}, Hostname: "asm-discovery.local"}
	te.scan(mixed)
	vm := dev("192.168.0.190", hostMAC)
	vm.MDNS = &proto.MDNSInfo{Hostname: "asm-discovery.local"}
	te.scan(named("192.168.0.108", hostMAC, "DEKKO-DELL"), vm)
	var host string
	if err := te.db.QueryRowContext(ctx, `SELECT COALESCE(detected_hostname,'') FROM devices WHERE id = ?`,
		te.idByIP("192.168.0.108")).Scan(&host); err != nil || host != "" {
		t.Fatalf("hostname %q %v", host, err)
	}
}

func TestSameMACOneIPChange(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.190", hostMAC))
	id := te.idByIP("192.168.0.108")
	te.scan(dev("192.168.0.130", hostMAC), dev("192.168.0.190", hostMAC))
	if te.idByIP("192.168.0.130") != id || te.ipChanges() != 1 {
		t.Fatalf("troca de IP real não reconhecida: %q", te.inventory())
	}
}

// VM desligada: só ela fica ausente, e o host continua o mesmo registro.
func TestSameMACOneMachineLeaves(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.190", hostMAC))
	te.scan(dev("192.168.0.108", hostMAC))
	te.scan(dev("192.168.0.108", hostMAC))
	eq(t, te.inventory(), []string{"192.168.0.108 " + hostMAC + " online", "192.168.0.190 " + hostMAC + " absent"})
	if te.ipChanges() != 0 {
		t.Fatal("troca de IP falsa")
	}
}

// VM nova no lugar de uma que já saiu não herda o registro (nem a autorização).
func TestNewMachineDoesNotInheritAbsentRecord(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.190", hostMAC))
	gone := te.idByIP("192.168.0.190")
	te.scan(dev("192.168.0.108", hostMAC))
	te.scan(dev("192.168.0.108", hostMAC))
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.191", hostMAC))
	if te.idByIP("192.168.0.191") == gone {
		t.Fatal("VM nova herdou o registro da antiga")
	}
}

// Celular que trocou de IP: o IP velho ainda está na tabela ARP do kernel, mas
// não respondeu. É troca de IP, não um segundo aparelho.
func TestStaleARPEntryIsNotASecondDevice(t *testing.T) {
	const mac = "32:ab:0d:d7:11:4d"
	te := newTest(t)
	te.scan(dev("192.168.0.113", mac))
	te.scan(dev("192.168.0.102", mac), tableOnly("192.168.0.113", mac))
	te.scan(dev("192.168.0.102", mac), tableOnly("192.168.0.113", mac))
	eq(t, te.inventory(), []string{"192.168.0.102 " + mac + " online"})
	if n := te.ipChanges(); n != 1 {
		t.Fatalf("%d trocas", n)
	}
}

// Máquina Linux com cabo e Wi-Fi na mesma rede: as duas placas respondem pelos
// dois IPs. Cada IP fica com uma placa, sempre a mesma.
func TestTwoCardsAnsweringForBothIPs(t *testing.T) {
	const eth, wlan = "e8:ff:1e:dd:7d:a1", "70:68:71:5e:fb:f4"
	want := []string{"192.168.0.107 " + eth + " online", "192.168.0.119 " + wlan + " online"}
	te := newTest(t)
	flux := func(ip, first, second string) proto.ScanDevice {
		d := dev(ip, first)
		d.AltMACs = []string{second}
		return d
	}
	te.scan(flux("192.168.0.107", eth, wlan), flux("192.168.0.119", eth, wlan))
	te.scan(flux("192.168.0.107", wlan, eth), flux("192.168.0.119", eth, wlan))
	eq(t, te.inventory(), want)
	// Rodada em que só a placa com cabo respondeu.
	te.scan(dev("192.168.0.107", eth), dev("192.168.0.119", eth))
	eq(t, te.inventory(), want)
	if te.ipChanges() != 0 || te.count(`SELECT COUNT(*) FROM device_history WHERE kind = 'mac_changed'`) != 0 {
		t.Fatal("eventos falsos")
	}
}

// Proxy ARP: um equipamento que responde por muitos IPs não vira dezenas de
// aparelhos. O mesmo vale para o MAC do gateway.
func TestProxyARPIsNotSplit(t *testing.T) {
	te := newTest(t)
	var many []proto.ScanDevice
	for i := range maxSameMAC + 1 {
		many = append(many, dev(fmt.Sprintf("192.168.0.%d", 50+i), hostMAC))
	}
	gw := dev("192.168.0.1", gwMAC)
	gw.IsGateway = true
	many = append(many, dev("192.168.0.9", gwMAC), gw)
	te.scan(many...)
	te.scan(many...)
	eq(t, te.inventory(), []string{"192.168.0.1 " + gwMAC + " online", "192.168.0.50 " + hostMAC + " online"})
	if te.ipChanges() != 0 {
		t.Fatal("trocas de IP falsas")
	}
}

func TestDevicesListSharedMAC(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.190", hostMAC), dev("192.168.0.20", "aa:aa:aa:aa:aa:01"))
	ds, err := te.e.Devices(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range ds {
		got[d.IP] = d.SameMAC
	}
	eq(t, got["192.168.0.108"], []string{te.idByIP("192.168.0.190")})
	eq(t, got["192.168.0.190"], []string{te.idByIP("192.168.0.108")})
	eq(t, got["192.168.0.20"], nil)
}

// O roteador lista o MAC real da VM, que a varredura não vê: vale o IP. Só para
// quem divide o MAC; nos demais, MAC desconhecido continua "só no DHCP".
func TestCompareDHCPSharedMAC(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), dev("192.168.0.190", hostMAC), dev("192.168.0.20", "aa:aa:aa:aa:aa:01"))
	res, err := te.e.CompareDHCP(ctx, DefaultNetwork, ParseDHCPList("192.168.0.108 "+hostMAC+"\n"+
		"192.168.0.190 00:0c:29:00:00:01\n192.168.0.20 00:0c:29:00:00:02\n"), "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 2 || res.Never != 1 || res.AppOnly != 1 {
		t.Fatalf("%+v", res)
	}
	for _, r := range res.Rows {
		if r.IP == "192.168.0.108" && r.DeviceID != te.idByIP("192.168.0.108") {
			t.Fatal(".108 casou com outra máquina do mesmo MAC")
		}
	}
}

// Trocar o roteador não pode juntar as máquinas que dividem um MAC.
func TestReplaceRouterKeepsSharedMACApart(t *testing.T) {
	te := newTest(t)
	te.scanGW(gwMAC, named("192.168.0.108", hostMAC, "DEKKO-DELL"), dev("192.168.0.190", hostMAC))
	host, vm := te.idByIP("192.168.0.108"), te.idByIP("192.168.0.190")
	oldID := te.routers(DefaultNetwork)[0].ID
	te.scanGW(newGwMAC, named("192.168.0.120", hostMAC, "DEKKO-DELL"), dev("192.168.0.190", hostMAC), dev("192.168.0.121", hostMAC))
	var newID string
	for _, r := range te.routers(DefaultNetwork) {
		if r.ID != oldID {
			newID = r.ID
		}
	}
	if _, err := te.e.ReplaceRouter(ctx, DefaultNetwork, newID, oldID); err != nil {
		t.Fatal(err)
	}
	if te.idByIP("192.168.0.120") != host || te.idByIP("192.168.0.190") != vm {
		t.Fatalf("registros trocados: %q", te.inventory())
	}
	if n := len(te.inventory()); n != 3 {
		t.Fatalf("%d aparelhos: %q", n, te.inventory())
	}
}

// Uma VM saiu e outra, com outro nome, entrou na mesma rodada.
func TestDifferentNameIsNotAnIPChange(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.108", hostMAC), named("192.168.0.190", hostMAC, "VM-A"))
	a := te.idByIP("192.168.0.190")
	te.scan(dev("192.168.0.108", hostMAC), named("192.168.0.191", hostMAC, "VM-B"))
	if te.idByIP("192.168.0.191") == a {
		t.Fatal("VM-B herdou o registro da VM-A")
	}
}
