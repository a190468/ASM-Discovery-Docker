package inventory

import (
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) detectedType(id string) string {
	te.t.Helper()
	var typ string
	if err := te.db.QueryRowContext(ctx, `SELECT detected_type FROM devices WHERE id = ?`, id).Scan(&typ); err != nil {
		te.t.Fatal(err)
	}
	return typ
}

// O fabricante UPnP só pontua na rodada em que respondeu. Sem ele, "Computador"
// e "Computador ou NAS" empatam, e o tipo oscilava a cada varredura.
func TestTypeDoesNotFlapBetweenComputerAndNAS(t *testing.T) {
	const mac = "00:d7:6d:44:d2:7f"
	te := newTest(t)
	for i := range 4 {
		d := dev("192.168.0.126", mac)
		d.Vendor = "Intel Corporate"
		d.NetBIOS = &proto.NetBIOSInfo{Name: "DELL-NINA"}
		if i%2 == 0 {
			d.SSDP = &proto.SSDPInfo{Manufacturer: "Microsoft Corporation"}
		}
		te.scan(d)
	}
	id := te.deviceByMAC(mac)
	eq(t, te.history(id), []string{"new →192.168.0.126 " + mac})
	if typ := te.detectedType(id); typ != "Computador" {
		t.Fatalf("tipo %q", typ)
	}
}

// O modelo da Apple vem em "am" (RAOP) ou "rpmd" (companion-link) quando o
// "model" do AirPlay não chega.
func TestAppleModelFromTXT(t *testing.T) {
	for _, key := range []string{"model", "am", "rpmd"} {
		d := dev("192.168.0.104", "d0:11:e5:00:00:01")
		d.MDNS = &proto.MDNSInfo{TXT: map[string]string{key: "Mac16,10"}}
		if s := signalsFrom(&d); s.model != "Mac16,10" {
			t.Errorf("%s: modelo %q", key, s.model)
		}
	}
	// O modelo do UPnP é mais claro que o "am" de uma TV com AirPlay.
	d := dev("192.168.0.127", "70:09:71:00:00:01")
	d.MDNS = &proto.MDNSInfo{TXT: map[string]string{"am": "AppleTV3,2"}}
	d.SSDP = &proto.SSDPInfo{ModelName: "QN85BA"}
	if s := signalsFrom(&d); s.model != "QN85BA" {
		t.Errorf("modelo %q, esperava o do UPnP", s.model)
	}
}

// O agente grava as chaves TXT em minúsculas.
func TestPrinterModelFromUSBTXT(t *testing.T) {
	d := dev("192.168.0.111", "14:cb:19:00:00:01")
	d.MDNS = &proto.MDNSInfo{TXT: map[string]string{"usb_mdl": "DeskJet Plus 6400"}}
	if s := signalsFrom(&d); s.model != "DeskJet Plus 6400" {
		t.Errorf("modelo %q", s.model)
	}
}

// Mac com MAC privado e sem mDNS: as portas 5000, 7000 e 137/udp dizem que é um
// computador, e desligar o receptor AirPlay depois não o devolve a celular.
func TestMacWithPrivateMACDetectedByPorts(t *testing.T) {
	const mac = "7e:a7:22:99:66:e7"
	te := newTest(t)
	d := dev("192.168.0.112", mac)
	d.PrivateMAC = true
	te.scan(d)
	id := te.deviceByMAC(mac)
	probe := func(ref string, tcp []int, udp []proto.ProbeUDP) {
		te.now = te.now.Add(time.Minute)
		te.ingest(proto.KindProbe, ref, te.now, proto.ProbeResult{TCPPorts: []int{5000, 7000}, UDPPorts: []int{137},
			Targets: []proto.ProbeTarget{{IP: "192.168.0.112", Responsive: true, TCPOpen: tcp, UDP: udp}}})
	}
	// Sem o 137/udp não basta.
	probe("p1", []int{5000, 7000}, nil)
	te.scan(d)
	if typ := te.detectedType(id); typ != "Celular ou computador (MAC privado)" {
		t.Fatalf("sem 137/udp: %q", typ)
	}
	probe("p2", []int{5000, 7000}, []proto.ProbeUDP{{Port: 137, State: proto.UDPOpen}})
	te.scan(d)
	if typ := te.detectedType(id); typ != "Computador (Mac)" {
		t.Fatalf("com as três portas: %q", typ)
	}
	probe("p3", []int{}, nil)
	te.scan(d)
	if typ := te.detectedType(id); typ != "Computador (Mac)" {
		t.Fatalf("depois de fechar as portas: %q", typ)
	}
}
