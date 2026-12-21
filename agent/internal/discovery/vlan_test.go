package discovery

import (
	"strings"
	"testing"
)

func TestVLAN(t *testing.T) {
	proc := "VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\nlan.iot        | 30  | eth0\neth0.20        | 20  | eth0\n"
	known := parseProcNetVLAN(strings.NewReader(proc))
	for name, want := range map[string]int{
		"lan.iot": 30, // nome livre: só o /proc sabe
		"eth0.20": 20,
		"eth1.40": 40, // sem /proc: pelo nome
		"vlan100": 100,
		"eth0":    0,
		"wlan0":   0,
		"br.x":    0,
		"eth0.0":  0,
	} {
		if got := vlanID(name, known); got != want {
			t.Errorf("vlanID(%q) = %d, quer %d", name, got, want)
		}
	}
}
