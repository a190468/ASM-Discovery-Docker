package inventory

import (
	"slices"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
	"github.com/a190468/asm-discovery-docker/server/internal/classify"
)

// signals são os sinais de identidade de um aparelho numa rodada, montados como
// no DeviceScanner do ASM v0.8.5 (ver xojo-v085/eventos-e-persistencia.md §7).
type signals struct {
	services  []string
	model     string
	hostname  string // com .local
	friendly  string // nome mDNS amigável
	netbios   string
	ssdpName  string
	ssdpMaker string
	vendor    string
	isSelf    bool
	isGateway bool
	private   bool
	macPorts  bool // portas que só um Mac abre juntas (hasMacPorts)
}

// shortService: "_googlecast._tcp" ou "_googlecast._tcp.local" → "googlecast".
func shortService(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	s = strings.TrimSuffix(s, ".local")
	s = strings.TrimSuffix(s, "._tcp")
	s = strings.TrimSuffix(s, "._udp")
	return strings.TrimPrefix(s, "_")
}

// upnpType: "urn:schemas-upnp-org:device:MediaRenderer:1" → "upnp:MediaRenderer".
func upnpType(st string) string {
	i := strings.Index(st, ":device:")
	if i < 0 {
		return ""
	}
	rest := st[i+len(":device:"):]
	if j := strings.Index(rest, ":"); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		return ""
	}
	return "upnp:" + rest
}

func addUnique(list []string, v string) []string {
	if v == "" || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func signalsFrom(d *proto.ScanDevice) signals {
	s := signals{
		vendor:    d.Vendor,
		isGateway: d.IsGateway,
		private:   d.PrivateMAC,
		isSelf:    slices.Contains(d.Sources, proto.SourceSelf),
	}
	if m := d.MDNS; m != nil {
		for _, svc := range m.Services {
			s.services = addUnique(s.services, shortService(svc))
		}
		s.hostname = m.Hostname
		for _, k := range []string{"md", "model", "ty", "usb_mdl"} {
			if v := strings.TrimSpace(m.TXT[k]); v != "" {
				s.model = v
				break
			}
		}
		if fn := strings.TrimSpace(m.TXT["fn"]); fn != "" {
			s.friendly = fn
		} else if len(m.Instances) > 0 {
			label := m.Instances[0]
			if i := strings.Index(label, "@"); i >= 0 { // RAOP: "MAC@Nome"
				label = label[i+1:]
			}
			s.friendly = strings.TrimSpace(label)
		}
	}
	if u := d.SSDP; u != nil {
		for _, st := range u.Types {
			s.services = addUnique(s.services, upnpType(st))
			if strings.Contains(strings.ToLower(st), "dial") {
				s.services = addUnique(s.services, "dial")
			}
		}
		s.services = addUnique(s.services, upnpType(u.DeviceType))
		if s.model == "" {
			s.model = strings.TrimSpace(u.ModelName + " " + u.ModelNumber)
		}
		s.ssdpName = u.FriendlyName
		s.ssdpMaker = u.Manufacturer
	}
	// Modelo Apple do RAOP ("am") e do companion-link ("rpmd"). Só na falta dos
	// outros: TVs com AirPlay também mandam "am", com um modelo menos claro.
	if m := d.MDNS; m != nil && s.model == "" {
		s.model = firstNonEmpty(strings.TrimSpace(m.TXT["am"]), strings.TrimSpace(m.TXT["rpmd"]))
	}
	if d.NetBIOS != nil {
		s.netbios = d.NetBIOS.Name
	}
	if (s.vendor == "" || s.private) && s.ssdpMaker != "" {
		s.vendor = s.ssdpMaker + " (UPnP)"
	}
	return s
}

// merge aplica a rodada sobre o que já se sabia (MergeFrom do original): campo
// vazio não apaga, serviços acumulam, gateway é OR. O nome salvo volta como
// "nome mDNS amigável" (peculiaridade do LoadAsset do original, mantida por
// paridade). Fabricante é recalculado a cada rodada.
func merge(old *deviceRow, s signals) signals {
	if old == nil {
		return s
	}
	out := s
	out.services = nil
	for _, v := range strings.Fields(old.services) {
		out.services = addUnique(out.services, v)
	}
	for _, v := range s.services {
		out.services = addUnique(out.services, v)
	}
	if out.model == "" {
		out.model = old.model
	}
	if out.hostname == "" {
		out.hostname = old.hostname
	}
	if out.friendly == "" {
		out.friendly = old.name
	}
	if out.netbios == "" {
		out.netbios = old.netbios
	}
	out.isGateway = s.isGateway || old.isGateway
	return out
}

// name segue o UpdateName do original.
func (s signals) name() string {
	for _, v := range []string{s.friendly, s.ssdpName, strings.TrimSuffix(s.hostname, ".local"), s.netbios} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func (s signals) classify() classify.Result {
	return classify.Classify(classify.Input{
		IsSelf: s.isSelf, IsGateway: s.isGateway, Services: s.services, Model: s.model,
		NetBIOS: s.netbios, Hostname: s.hostname, Friendly: s.friendly, SSDPName: s.ssdpName,
		Vendor: s.vendor, SSDPMaker: s.ssdpMaker, PrivateMAC: s.private, MacPorts: s.macPorts,
	})
}
