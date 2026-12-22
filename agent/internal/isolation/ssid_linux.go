//go:build linux

package isolation

import (
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Nome do Wi-Fi (SSID) de uma interface, por generic netlink: acha o id da
// família nl80211 e pede NL80211_CMD_GET_INTERFACE, que não exige privilégio.

const (
	nlHeaderLen   = 16
	genlHeaderLen = 4
	attrHeaderLen = 4
	attrTypeMask  = 0x3fff // sem NLA_F_NESTED e NLA_F_NET_BYTEORDER
)

func nlAlign(n int) int { return (n + 3) &^ 3 }

func nlAttr(typ uint16, data []byte) []byte {
	b := make([]byte, nlAlign(attrHeaderLen+len(data)))
	binary.NativeEndian.PutUint16(b[0:], uint16(attrHeaderLen+len(data))) //nolint:gosec // atributos pequenos
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[attrHeaderLen:], data)
	return b
}

// findAttr procura um atributo numa mensagem generic netlink (com o cabeçalho
// genl, sem o nlmsghdr).
func findAttr(msg []byte, typ uint16) ([]byte, bool) {
	if len(msg) < genlHeaderLen {
		return nil, false
	}
	b := msg[genlHeaderLen:]
	for len(b) >= attrHeaderLen {
		n := int(binary.NativeEndian.Uint16(b))
		if n < attrHeaderLen || n > len(b) {
			return nil, false
		}
		if binary.NativeEndian.Uint16(b[2:])&attrTypeMask == typ {
			return b[attrHeaderLen:n], true
		}
		b = b[min(nlAlign(n), len(b)):]
	}
	return nil, false
}

// genlRequest manda um comando e devolve a primeira resposta (sem nlmsghdr).
func genlRequest(fd int, family uint16, cmd uint8, attr []byte) []byte {
	b := make([]byte, nlHeaderLen+genlHeaderLen, nlHeaderLen+genlHeaderLen+len(attr))
	b = append(b, attr...)
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b))) //nolint:gosec // mensagem pequena
	binary.NativeEndian.PutUint16(b[4:], family)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	b[nlHeaderLen], b[nlHeaderLen+1] = cmd, 1
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil
	}
	buf := make([]byte, 16<<10)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil || n < nlHeaderLen {
		return nil
	}
	size := int(binary.NativeEndian.Uint32(buf))
	if size < nlHeaderLen || size > n || binary.NativeEndian.Uint16(buf[4:]) != family {
		return nil // NLMSG_ERROR ou resposta de outra família
	}
	return buf[nlHeaderLen:size]
}

func genlFamily(fd int, name string) (uint16, bool) {
	id, ok := findAttr(genlRequest(fd, unix.GENL_ID_CTRL, unix.CTRL_CMD_GETFAMILY,
		nlAttr(unix.CTRL_ATTR_FAMILY_NAME, append([]byte(name), 0))), unix.CTRL_ATTR_FAMILY_ID)
	if !ok || len(id) < 2 {
		return 0, false
	}
	return binary.NativeEndian.Uint16(id), true
}

func wifiSSID(ifindex int) string {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return ""
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.NsecToTimeval(time.Second.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return ""
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return ""
	}
	family, ok := genlFamily(fd, "nl80211")
	if !ok {
		return "" // host sem Wi-Fi
	}
	idx := make([]byte, 4)
	binary.NativeEndian.PutUint32(idx, uint32(ifindex)) //nolint:gosec // índice de interface
	ssid, _ := findAttr(genlRequest(fd, family, unix.NL80211_CMD_GET_INTERFACE,
		nlAttr(unix.NL80211_ATTR_IFINDEX, idx)), unix.NL80211_ATTR_SSID)
	// O nome vem do ar (até 32 bytes quaisquer): só texto legível.
	s := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, string(ssid))
	return strings.TrimSpace(s)
}
