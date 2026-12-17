package discovery

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// mDNS/DNS-SD (RFC 6762/6763) em modo "legacy unicast": a consulta sai de uma
// porta efêmera, e o respondedor responde em unicast para ela (RFC 6762 §6.7).
// Assim o agente não precisa escutar 5353 (que costuma estar com o avahi do host)
// nem de capability além de NET_RAW.

var mdnsGroup = netip.AddrPortFrom(netip.AddrFrom4([4]byte{224, 0, 0, 251}), 5353)

const mdnsServicesEnum = "_services._dns-sd._udp.local"

// Tipos de serviço consultados sempre, além da enumeração: a lista do original
// (NetUtil.CommonServiceTypes da v0.8.5), na mesma ordem, mais _device-info, que
// o original lê para o modelo Apple. Vários deles são evidência nas regras de
// tipo do servidor (apple-mobdev2, rdlink, adisk, meshcop, sleep-proxy, miio).
var mdnsCommonServices = []string{
	"_airplay._tcp", "_raop._tcp", "_googlecast._tcp",
	"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
	"_uscan._tcp", "_scanner._tcp", "_hap._tcp", "_homekit._tcp",
	"_companion-link._tcp", "_apple-mobdev2._tcp", "_rdlink._tcp",
	"_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp", "_ssh._tcp",
	"_workstation._tcp", "_http._tcp", "_spotify-connect._tcp", "_sonos._tcp",
	"_amzn-wplay._tcp", "_androidtvremote2._tcp", "_matter._tcp", "_matterc._udp",
	"_meshcop._udp", "_hue._tcp", "_sleep-proxy._udp", "_esphomelib._tcp",
	"_miio._udp", "_mqtt._tcp",
	"_device-info._tcp",
}

// Chaves TXT mantidas: identificam modelo/nome amigável sem trazer dados demais.
var mdnsTXTKeys = map[string]bool{"md": true, "model": true, "fn": true, "ty": true, "am": true,
	"usb_mdl": true, "usb_mfg": true, "manufacturer": true, "rpmd": true, "vendor": true}

// mdnsQuestionsPerPacket: o original manda 8 nomes por consulta.
const mdnsQuestionsPerPacket = 8

func mdnsQuestionsPTR(names []string) [][]byte {
	var out [][]byte
	for chunk := range slices.Chunk(names, mdnsQuestionsPerPacket) {
		qs := make([]dnsQuestion, 0, len(chunk))
		for _, n := range chunk {
			qs = append(qs, dnsQuestion{Name: n, Type: dnsTypePTR, Class: dnsClassIN | dnsUnicastQ})
		}
		out = append(out, buildDNSQuery(0, qs))
	}
	return out
}

// mdnsBrowseQueries: enumeração de tipos + tipos comuns.
func mdnsBrowseQueries() [][]byte {
	names := []string{mdnsServicesEnum}
	for _, s := range mdnsCommonServices {
		names = append(names, s+".local")
	}
	return mdnsQuestionsPTR(names)
}

// mdnsReverseQueries pede o nome de cada IP (PTR em in-addr.arpa).
func mdnsReverseQueries(ips []netip.Addr) [][]byte {
	names := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip.Is4() {
			names = append(names, reverseName(ip))
		}
	}
	return mdnsQuestionsPTR(names)
}

// mdnsDirectQueries: "mDNS direto" do original (RFC 6762 §5.5), um PTR reverso
// enviado ao próprio aparelho na porta 5353. Quem tem Bonjour/Avahi responde na
// hora, em unicast: serve para o nome e para medir o tempo de resposta.
func mdnsDirectQueries(ips []netip.Addr) []Datagram {
	out := make([]Datagram, 0, len(ips))
	for i, ip := range ips {
		if !ip.Is4() {
			continue
		}
		q := buildDNSQuery(uint16(i+1), []dnsQuestion{{Name: reverseName(ip), Type: dnsTypePTR, Class: dnsClassIN}}) //nolint:gosec // id só varia
		out = append(out, Datagram{Dst: netip.AddrPortFrom(ip, mdnsGroup.Port()), Payload: q})
	}
	return out
}

func reverseName(ip netip.Addr) string {
	a := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", a[3], a[2], a[1], a[0])
}

func parseReverseName(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(strings.ToLower(name), ".in-addr.arpa")
	if !ok {
		return netip.Addr{}, false
	}
	p := strings.Split(rest, ".")
	if len(p) != 4 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(p[3] + "." + p[2] + "." + p[1] + "." + p[0])
	return ip, err == nil && ip.Is4()
}

// mdnsCollector junta as respostas de todas as rodadas e atribui cada dado ao IP
// certo: pelo registro A do host (SRV → A) e, sem ele, pelo IP de origem.
type mdnsCollector struct {
	ipHost   map[netip.Addr]string
	hostIPs  map[string][]netip.Addr
	srv      map[string]string // instância → host
	ptr      map[string][]string
	txt      map[string][]string
	instSrc  map[string]netip.Addr
	svcTypes map[string]bool // tipos vindos da enumeração
}

func newMDNSCollector() *mdnsCollector {
	return &mdnsCollector{ipHost: map[netip.Addr]string{}, hostIPs: map[string][]netip.Addr{},
		srv: map[string]string{}, ptr: map[string][]string{}, txt: map[string][]string{},
		instSrc: map[string]netip.Addr{}, svcTypes: map[string]bool{}}
}

// Add processa uma resposta. Pacotes que não são resposta DNS válida são ignorados.
func (c *mdnsCollector) Add(src netip.Addr, payload []byte) {
	m, err := parseDNS(payload)
	if err != nil || !m.Response {
		return
	}
	for _, r := range m.Records {
		name := strings.ToLower(r.Name)
		switch r.Type {
		case dnsTypeA:
			ip := netip.AddrFrom4(r.A)
			if _, ok := c.ipHost[ip]; !ok {
				c.ipHost[ip] = name
			}
			if !slices.Contains(c.hostIPs[name], ip) {
				c.hostIPs[name] = append(c.hostIPs[name], ip)
			}
		case dnsTypePTR:
			target := r.Target
			if ip, ok := parseReverseName(name); ok {
				c.ipHost[ip] = strings.ToLower(target)
				continue
			}
			if name == mdnsServicesEnum {
				c.svcTypes[strings.ToLower(target)] = true
				continue
			}
			if !slices.Contains(c.ptr[name], target) {
				c.ptr[name] = append(c.ptr[name], target)
			}
			if _, ok := c.instSrc[strings.ToLower(target)]; !ok {
				c.instSrc[strings.ToLower(target)] = src
			}
		case dnsTypeSRV:
			c.srv[name] = strings.ToLower(r.Target)
			if _, ok := c.instSrc[name]; !ok {
				c.instSrc[name] = src
			}
		case dnsTypeTXT:
			c.txt[name] = r.TXT
		}
	}
}

// NewServiceTypes devolve tipos anunciados na enumeração que ainda não foram
// consultados, para uma rodada extra.
func (c *mdnsCollector) NewServiceTypes() []string {
	var out []string
	for t := range c.svcTypes {
		base := strings.TrimSuffix(t, ".local")
		if !slices.Contains(mdnsCommonServices, base) && strings.HasSuffix(t, ".local") {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// Result agrega por IP.
func (c *mdnsCollector) Result() map[netip.Addr]*proto.MDNSInfo {
	out := map[netip.Addr]*proto.MDNSInfo{}
	get := func(ip netip.Addr) *proto.MDNSInfo {
		if out[ip] == nil {
			out[ip] = &proto.MDNSInfo{}
		}
		return out[ip]
	}
	for svc, insts := range c.ptr {
		svcShort := strings.TrimSuffix(svc, ".local")
		for _, inst := range insts {
			key := strings.ToLower(inst)
			ip, ok := c.instanceIP(key)
			if !ok {
				continue
			}
			info := get(ip)
			if !slices.Contains(info.Services, svcShort) {
				info.Services = append(info.Services, svcShort)
			}
			label := inst
			if i := strings.LastIndex(strings.ToLower(inst), "."+svc); i > 0 {
				label = inst[:i]
			}
			if label != "" && !slices.Contains(info.Instances, label) {
				info.Instances = append(info.Instances, label)
			}
			for _, kv := range c.txt[key] {
				k, v, _ := strings.Cut(kv, "=")
				k = strings.ToLower(k)
				if mdnsTXTKeys[k] && v != "" {
					if info.TXT == nil {
						info.TXT = map[string]string{}
					}
					if _, dup := info.TXT[k]; !dup {
						info.TXT[k] = v
					}
				}
			}
		}
	}
	// Registro A e PTR reverso valem mesmo vindos de outro IP (ex.: sleep proxy
	// respondendo por um Mac dormindo).
	for ip, host := range c.ipHost {
		get(ip).Hostname = host
	}
	for _, info := range out {
		slices.Sort(info.Services)
		slices.Sort(info.Instances)
	}
	return out
}

func (c *mdnsCollector) instanceIP(inst string) (netip.Addr, bool) {
	if host, ok := c.srv[inst]; ok {
		if ips := c.hostIPs[host]; len(ips) > 0 {
			return ips[0], true
		}
	}
	ip, ok := c.instSrc[inst]
	return ip, ok
}
