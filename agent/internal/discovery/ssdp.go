package discovery

import (
	"bufio"
	"bytes"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// SSDP/UPnP (UPnP Device Architecture 2.0 §1.3): M-SEARCH multicast saindo de
// porta efêmera; os aparelhos respondem em unicast para ela.

var ssdpGroup = netip.AddrPortFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), 1900)

// ssdpMX é o atraso máximo (s) que o aparelho pode esperar antes de responder.
const ssdpMX = 2

func ssdpSearch(st string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: " + st + "\r\n" +
		"USER-AGENT: Linux/1 UPnP/2.0 asm-agent/1\r\n\r\n")
}

// ssdpQueries: ssdp:all pega quase tudo; upnp:rootdevice reforça os aparelhos
// que ignoram ssdp:all.
func ssdpQueries() [][]byte {
	return [][]byte{ssdpSearch("ssdp:all"), ssdpSearch("upnp:rootdevice")}
}

type ssdpCollector struct {
	m map[netip.Addr]*proto.SSDPInfo
}

func newSSDPCollector() *ssdpCollector {
	return &ssdpCollector{m: map[netip.Addr]*proto.SSDPInfo{}}
}

// Add lê uma resposta "HTTP/1.1 200 OK" (ou NOTIFY) e guarda os cabeçalhos úteis.
func (c *ssdpCollector) Add(src netip.Addr, payload []byte) {
	r := bufio.NewReader(bytes.NewReader(payload))
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "HTTP/1.1 200") && !strings.HasPrefix(line, "NOTIFY ") {
		return
	}
	h := http.Header{}
	for {
		l, err := r.ReadString('\n')
		l = strings.TrimSpace(l)
		if k, v, ok := strings.Cut(l, ":"); ok {
			h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
		if err != nil || l == "" {
			break
		}
	}
	usn := h.Get("USN")
	if usn == "" {
		return
	}
	info := c.m[src]
	if info == nil {
		info = &proto.SSDPInfo{}
		c.m[src] = info
	}
	if info.UUID == "" {
		info.UUID = uuidFromUSN(usn)
	}
	if info.Server == "" {
		info.Server = h.Get("SERVER")
	}
	if info.Location == "" {
		info.Location = h.Get("LOCATION")
	}
	st := h.Get("ST")
	if st == "" {
		st = h.Get("NT")
	}
	if st != "" && !strings.HasPrefix(st, "uuid:") && !slices.Contains(info.Types, st) {
		info.Types = append(info.Types, st)
	}
}

func (c *ssdpCollector) Result() map[netip.Addr]*proto.SSDPInfo {
	for _, info := range c.m {
		slices.Sort(info.Types)
	}
	return c.m
}

// uuidFromUSN: "uuid:2fac1234-...::urn:schemas-upnp-org:device:..." → "2fac1234-...".
func uuidFromUSN(usn string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(usn), "uuid:")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "::")
	return strings.ToLower(id)
}
