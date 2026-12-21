package discovery

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// parseProcNetVLAN lê /proc/net/vlan/config (módulo 8021q do kernel):
//
//	VLAN Dev name    | VLAN ID
//	Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD
//	eth0.20        | 20  | eth0
func parseProcNetVLAN(r io.Reader) map[string]int {
	out := map[string]int{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "|")
		if len(f) < 2 {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSpace(f[1]))
		if err != nil || id < 1 || id > 4094 {
			continue
		}
		out[strings.TrimSpace(f[0])] = id
	}
	return out
}

// vlanID devolve o ID 802.1Q da interface: pelo /proc/net/vlan/config ou,
// sem ele (módulo sem procfs, container), pelo nome "eth0.20" ou "vlan20".
func vlanID(name string, known map[string]int) int {
	if id, ok := known[name]; ok {
		return id
	}
	var tail string
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		tail = name[i+1:]
	} else if rest, ok := strings.CutPrefix(name, "vlan"); ok {
		tail = rest
	}
	id, err := strconv.Atoi(tail)
	if err != nil || id < 1 || id > 4094 {
		return 0
	}
	return id
}
