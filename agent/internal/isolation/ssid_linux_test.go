//go:build linux

package isolation

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSSIDAttr(t *testing.T) {
	msg := append([]byte{unix.NL80211_CMD_NEW_INTERFACE, 1, 0, 0}, nlAttr(unix.NL80211_ATTR_IFNAME, []byte("wlo1\x00"))...)
	msg = append(msg, nlAttr(unix.NL80211_ATTR_SSID, []byte("napster_Guest"))...)
	if v, ok := findAttr(msg, unix.NL80211_ATTR_SSID); !ok || string(v) != "napster_Guest" {
		t.Fatalf("SSID: %q %v", v, ok)
	}
	if _, ok := findAttr(msg[:10], unix.NL80211_ATTR_SSID); ok {
		t.Fatal("mensagem cortada")
	}
	if _, ok := findAttr(nil, unix.NL80211_ATTR_SSID); ok {
		t.Fatal("mensagem vazia")
	}
}

// Interface sem Wi-Fi (ou host sem nl80211): vazio, sem erro.
func TestSSIDOfLoopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	if s := wifiSSID(lo.Index); s != "" {
		t.Fatalf("SSID da lo: %q", s)
	}
}

// Fala com o kernel de verdade: nlctrl existe em todo Linux com generic netlink.
func TestGenlFamily(t *testing.T) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		t.Skip("sem generic netlink:", err)
	}
	defer func() { _ = unix.Close(fd) }()
	if id, ok := genlFamily(fd, "nlctrl"); !ok || id != unix.GENL_ID_CTRL {
		t.Fatalf("nlctrl: %d %v", id, ok)
	}
	if _, ok := genlFamily(fd, "nao-existe"); ok {
		t.Fatal("família inexistente")
	}
}
