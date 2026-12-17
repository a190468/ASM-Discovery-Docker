package discovery

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// WS-Discovery (OASIS WS-Discovery 1.1, perfil DPWS / ONVIF): Probe multicast em
// 239.255.255.250:3702; os ProbeMatch voltam em unicast para a porta efêmera.
// Acha impressoras, PCs Windows e câmeras ONVIF.

var wsdGroup = netip.AddrPortFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), 3702)

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// wsdProbe monta um Probe sem filtro de tipo (todos os alvos respondem).
func wsdProbe(messageID string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"` +
		` xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"` +
		` xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header>` +
		`<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + messageID + `</wsa:MessageID>` +
		`</soap:Header>` +
		`<soap:Body><wsd:Probe/></soap:Body>` +
		`</soap:Envelope>`)
}

type wsdCollector struct {
	m map[netip.Addr]*proto.WSDInfo
}

func newWSDCollector() *wsdCollector {
	return &wsdCollector{m: map[netip.Addr]*proto.WSDInfo{}}
}

// Add lê um ProbeMatches. O parser só olha nomes locais dos elementos, porque
// cada fabricante usa prefixos e versões de namespace diferentes. Entidades
// externas não são resolvidas pelo encoding/xml (sem XXE).
func (c *wsdCollector) Add(src netip.Addr, payload []byte) {
	if len(payload) > 64<<10 {
		return
	}
	dec := xml.NewDecoder(bytes.NewReader(payload))
	dec.Strict = false
	var (
		path    []string
		matched bool
		info    proto.WSDInfo
	)
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			if t.Name.Local == "ProbeMatch" {
				matched = true
			}
		case xml.EndElement:
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case xml.CharData:
			if !matched || len(path) < 2 {
				continue
			}
			text := strings.TrimSpace(string(t))
			if text == "" {
				continue
			}
			switch path[len(path)-1] {
			case "Address":
				if path[len(path)-2] == "EndpointReference" && info.UUID == "" {
					info.UUID = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(text, "urn:uuid:"), "uuid:"))
				}
			case "Types":
				info.Types = append(info.Types, strings.Fields(text)...)
			case "XAddrs":
				info.XAddrs = append(info.XAddrs, strings.Fields(text)...)
			}
		}
	}
	if !matched || (info.UUID == "" && len(info.Types) == 0) {
		return
	}
	prev := c.m[src]
	if prev == nil {
		c.m[src] = &info
		return
	}
	for _, t := range info.Types {
		if !slices.Contains(prev.Types, t) {
			prev.Types = append(prev.Types, t)
		}
	}
	for _, x := range info.XAddrs {
		if !slices.Contains(prev.XAddrs, x) {
			prev.XAddrs = append(prev.XAddrs, x)
		}
	}
}

func (c *wsdCollector) Result() map[netip.Addr]*proto.WSDInfo { return c.m }
