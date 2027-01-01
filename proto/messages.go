package proto

import (
	"encoding/json"
	"strings"
)

// Hello é a primeira mensagem do agente após abrir o WebSocket.
type Hello struct {
	AgentVersion string `json:"agent_version"`
	ProtoMin     int    `json:"proto_min"`
	ProtoMax     int    `json:"proto_max"`
	// ActiveScanEnabled é o estado do kill-switch local. O servidor só lê.
	ActiveScanEnabled bool `json:"active_scan_enabled"`
	// Buffered é quantos resultados aguardam ACK no buffer local.
	Buffered int `json:"buffered"`
	// ScanAuth: o agente só varre rede autorizada (Policy.ScanAuth). false =
	// agente antigo, que varre sem perguntar.
	ScanAuth bool `json:"scan_auth,omitempty"`
}

// HelloAck confirma a sessão e a versão negociada.
type HelloAck struct {
	Proto            int    `json:"proto"`
	AgentID          string `json:"agent_id"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
}

// UpgradeRequired é enviado quando não há versão comum. O agente segue operando
// offline (buffer) até ser atualizado.
type UpgradeRequired struct {
	ServerProtoMin int `json:"server_proto_min"`
	ServerProtoMax int `json:"server_proto_max"`
}

// Heartbeat é enviado pelo agente a cada HelloAck.HeartbeatSeconds.
type Heartbeat struct {
	UptimeSeconds int64 `json:"uptime_seconds"`
	Buffered      int   `json:"buffered"`
	// Dropped conta resultados descartados pelo limite do buffer desde o início.
	Dropped int64 `json:"dropped"`
	// Activity é o que o agente está fazendo agora (ActivityIdle,
	// ActivityScanning, ActivityProbing), para o cartão de Monitoramento da UI.
	// O agente manda um HEARTBEAT extra sempre que a atividade muda.
	// Vazio = agente antigo.
	Activity string `json:"activity,omitempty"`
	// NextScanAt é quando a varredura automática do scheduler local roda de novo
	// (ms Unix); ScanIntervalSeconds, o intervalo dela. 0 = sem agendamento.
	NextScanAt          int64 `json:"next_scan_at,omitempty"`
	ScanIntervalSeconds int   `json:"scan_interval_seconds,omitempty"`
	// AutoScanPaused: a varredura automática está desligada pela política do
	// servidor (interruptor "Repetir a cada 10 min" da UI).
	AutoScanPaused bool `json:"auto_scan_paused,omitempty"`
	// Networks são as redes em que o host do agente está agora, reconhecidas
	// sem varrer (só o MAC do gateway). O servidor pergunta pela autorização
	// das que ainda não têm resposta.
	Networks []LocalNetwork `json:"networks,omitempty"`
}

// LocalNetwork é uma rede em que o host do agente está.
type LocalNetwork struct {
	Key        string `json:"key"` // NetworkKey
	Interface  string `json:"interface"`
	VLANID     int    `json:"vlan_id,omitempty"`
	Subnet     string `json:"subnet"`
	GatewayIP  string `json:"gateway_ip,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
}

// NetworkKey identifica a rede: o MAC do gateway ou, sem ele, a sub-rede. É a
// mesma chave dos roteadores no servidor.
func NetworkKey(gatewayMAC, subnet string) string {
	if gatewayMAC != "" {
		return strings.ToLower(gatewayMAC)
	}
	return "subnet:" + subnet
}

// Atividades do agente (Heartbeat.Activity).
const (
	ActivityIdle     = "idle"
	ActivityScanning = "scanning"
	ActivityProbing  = "probing"
)

// Tipos de resultado (Result.Kind).
const (
	KindPong        = "pong"
	KindScan        = "scan"
	KindActiveCheck = "active_check"
	KindProbe       = "probe"
	KindRouter      = "router"
	KindRisk        = "risk"
	KindIsolation   = "isolation"
)

// Result carrega um resultado produzido pelo agente. É idempotente por ResultID:
// o servidor deduplica reenvios do buffer e processa por ObservedAt.
type Result struct {
	ResultID   string          `json:"result_id"`
	CmdID      string          `json:"cmd_id,omitempty"`
	Kind       string          `json:"kind"`
	ObservedAt int64           `json:"observed_at"` // ms Unix, relógio do agente
	Data       json.RawMessage `json:"data,omitempty"`
}

// Ack confirma resultados recebidos; o agente os apaga do buffer.
type Ack struct {
	ResultIDs []string `json:"result_ids"`
}

// Status de CmdAck.
const (
	CmdAccepted = "accepted"
	CmdRejected = "rejected"
)

// CmdAck é a resposta do agente a todo comando, aceito ou recusado.
type CmdAck struct {
	CmdID  string `json:"cmd_id"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`   // ver Reject*
	Reason string `json:"reason,omitempty"` // texto para log/UI
}

// Códigos de recusa de comando (CmdAck.Code).
const (
	RejectUnsigned      = "unsigned"
	RejectBadSignature  = "bad_signature"
	RejectUnknownKey    = "unknown_key"
	RejectExpired       = "expired"
	RejectNotYetValid   = "not_yet_valid"
	RejectTTLTooLong    = "ttl_too_long"
	RejectReplay        = "replay"
	RejectWrongAgent    = "wrong_agent"
	RejectProtoMismatch = "proto_mismatch"
	RejectUnknownType   = "unknown_type"
	RejectBadPayload    = "bad_payload"
	RejectPolicyDenied  = "policy_denied"
	RejectKillSwitch    = "kill_switch"
	// RejectNotAuthorized: ninguém autorizou a varredura desta rede.
	RejectNotAuthorized = "not_authorized"
)

// Policy é a política do site publicada pelo servidor. O agente aplica a
// interseção com a política local; nenhum campo daqui amplia a política local.
type Policy struct {
	ScanIntervalSeconds int      `json:"scan_interval_seconds"`
	AllowedCIDRs        []string `json:"allowed_cidrs,omitempty"`
	MaxTargetsPerCmd    int      `json:"max_targets_per_cmd,omitempty"`
	MaxConcurrentConns  int      `json:"max_concurrent_conns,omitempty"`
	AllowedPorts        []int    `json:"allowed_ports,omitempty"`
	ActiveScanEnabled   bool     `json:"active_scan_enabled"`
	// AutoScanPaused desliga a varredura automática do scheduler local (o
	// interruptor de repetição da v0.8.5). Só restringe: "Varrer agora"
	// continua valendo.
	AutoScanPaused bool `json:"auto_scan_paused,omitempty"`
	// ScanAuth são as redes com varredura autorizada. nil = servidor antigo,
	// que não pergunta: o agente varre como antes.
	ScanAuth *ScanAuth `json:"scan_auth,omitempty"`
}

// ScanAuth lista as redes (NetworkKey) que o agente pode varrer.
type ScanAuth struct {
	Networks []string `json:"networks"`
}

// Ping pede um RESULT kind=pong. Serve para provar o caminho assinado de ponta a ponta.
type Ping struct{}

// RunScan pede uma varredura imediata ("Varrer agora").
type RunScan struct {
	ScanID string   `json:"scan_id"`
	CIDRs  []string `json:"cidrs"`
}

// Checks permitidos no Scan Ativo (lista fixa, ARCHITECTURE.md §3.2).
const (
	CheckTCPConnect = "tcp_connect"
	CheckBannerGrab = "banner_grab"
	CheckHTTPGet    = "http_get"
)

// ActiveCheck pede uma verificação da lista fixa do Scan Ativo.
// Path e HTTPS só valem para http_get; o caminho precisa estar na lista fixa
// do agente (ActiveHTTPPaths), que o servidor não consegue ampliar.
type ActiveCheck struct {
	Check     string `json:"check"`
	Target    string `json:"target"` // IP
	Port      int    `json:"port"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
	Path      string `json:"path,omitempty"`
	HTTPS     bool   `json:"https,omitempty"`
}

// ActiveHTTPPaths são os únicos caminhos do http_get do Scan Ativo
// (ActiveScan.AllowedPaths da v0.8.5).
var ActiveHTTPPaths = []string{"/", "/robots.txt", "/index.html", "/login.html", "/login.htm", "/admin", "/cgi-bin/luci",
	"/description.xml", "/rootDesc.xml", "/setup.xml", "/server-status", "/.well-known/security.txt"}

// ActiveRawPrintPort é a impressão crua (RAW/JetDirect): qualquer texto
// enviado sai impresso, então o http_get nunca vai para ela.
const ActiveRawPrintPort = 9100

// Estados do ActiveCheckResult.
const (
	ActiveOpen       = "open"        // tcp_connect: aceitou conexão
	ActiveClosed     = "closed"      // recusou a conexão
	ActiveNoResponse = "no_response" // não respondeu no prazo (filtrada ou dormindo)
	ActiveBanner     = "banner"      // banner_grab: conectou (Banner pode vir vazio)
	ActiveHTTP       = "http"        // http_get: respondeu (Status)
	ActiveError      = "error"       // outro erro de rede (Error)
)

// ActiveCheckResult é a resposta do EXEC_ACTIVE_CHECK. Todo texto vindo do
// aparelho já sai limpo do agente: só ASCII imprimível, IPv4 vira [IP] e MAC
// vira [MAC]. Truncated indica que algum trecho foi cortado no limite.
type ActiveCheckResult struct {
	Check     string            `json:"check"`
	Port      int               `json:"port"`
	Path      string            `json:"path,omitempty"`
	HTTPS     bool              `json:"https,omitempty"`
	State     string            `json:"state"`
	Status    int               `json:"status,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Title     string            `json:"title,omitempty"`
	Body      string            `json:"body,omitempty"`
	Banner    string            `json:"banner,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Error     string            `json:"error,omitempty"`
	ElapsedMS int64             `json:"elapsed_ms"`
}

// Negotiate escolhe a maior versão comum entre agente e servidor.
func Negotiate(agentMin, agentMax, serverMin, serverMax int) (int, bool) {
	v := min(agentMax, serverMax)
	if v < max(agentMin, serverMin) || v < 1 {
		return 0, false
	}
	return v, true
}

// EnrollPath é a rota HTTPS de pareamento no listener de agentes do servidor.
const EnrollPath = "/v1/enroll"

// RenewPath é a rota HTTPS de renovação do certificado do agente, no mesmo
// listener. Não tem corpo: o certificado de cliente ainda válido diz quem é o
// agente e prova a posse da chave.
const RenewPath = "/v1/renew"

// AgentWSPath é a rota do WebSocket de agentes (exige certificado de cliente).
const AgentWSPath = "/ws/agent"

// EnrollRequest troca um token de pareamento de uso único por um certificado
// de cliente assinado pela CA interna do servidor. A chave privada é gerada no
// agente e nunca sai dele: só o CSR viaja.
type EnrollRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	AgentVersion string `json:"agent_version"`
	Hostname     string `json:"hostname,omitempty"`
}

// EnrollResponse devolve o agent_id (também o CN do certificado) e o certificado.
// CommandPubPEM (opcional) leva a chave pública de comando: o agente remoto que
// não recebeu ASM_COMMAND_PUBKEY_FILE guarda essa chave junto da identidade. O
// canal do pareamento já autentica o servidor pelo pin (ou pela CA), então a
// chave chega com a mesma confiança do pin, e o agente nunca a troca depois.
type EnrollResponse struct {
	AgentID       string `json:"agent_id"`
	CertPEM       string `json:"cert_pem"`
	CommandPubPEM string `json:"command_pub_pem,omitempty"`
}

// RenewResponse devolve o certificado novo, para o mesmo agent_id e a mesma
// chave do certificado apresentado.
type RenewResponse struct {
	AgentID string `json:"agent_id"`
	CertPEM string `json:"cert_pem"`
}

// ScanResult é o Result.Data de kind=scan (SCAN_RESULT em ARCHITECTURE.md §4.1).
// Um RUN_SCAN pode cobrir várias sub-redes; cada interface do host que cruza os
// alvos vira um ScanScope, com seu próprio gateway.
type ScanResult struct {
	ScanID     string      `json:"scan_id"`
	StartedAt  int64       `json:"started_at"`  // ms Unix
	FinishedAt int64       `json:"finished_at"` // ms Unix
	CIDRs      []string    `json:"cidrs"`       // alvos pedidos
	Scopes     []ScanScope `json:"scopes"`
	// Warnings lista falhas parciais (ex.: protocolo sem resposta, socket negado).
	// Uma varredura com avisos ainda é válida para o que foi coletado.
	Warnings []string `json:"warnings,omitempty"`
	// SessionSeq é a ordem desta varredura desde que o processo do agente
	// começou (1, 2, 3…): o "Varredura N desta sessão" do log da sessão.
	// 0 = agente antigo, sem contagem.
	SessionSeq int `json:"session_seq,omitempty"`
	// AuthChecked: o agente conferiu a autorização de cada rede antes de
	// varrer. false = agente antigo; o servidor confere ao receber.
	AuthChecked bool `json:"auth_checked,omitempty"`
}

// ScanStats são os números de diagnóstico de um escopo, mostrados no log da
// sessão como na v0.8.5 ("Pacotes: mDNS 103, SSDP 94, NetBIOS 15. Erros de
// socket: 0. Tabela ARP: …"). Campo opcional: agente antigo não manda.
type ScanStats struct {
	// Pacotes UDP recebidos por protocolo (inclui respostas repetidas).
	PacketsMDNS    int `json:"packets_mdns"`
	PacketsSSDP    int `json:"packets_ssdp"`
	PacketsNetBIOS int `json:"packets_netbios"`
	PacketsWSD     int `json:"packets_wsd"`
	// SocketErrors conta envios UDP que falharam (ex.: "no route to host");
	// LastSocketError é a mensagem do último.
	SocketErrors    int    `json:"socket_errors"`
	LastSocketError string `json:"last_socket_error,omitempty"`
	// ARPTable: entradas da tabela ARP do kernel nesta interface antes da
	// varredura; ARPSweep: IPs que responderam ao ARP ativo.
	ARPTable int `json:"arp_table"`
	ARPSweep int `json:"arp_sweep"`
}

// ScanScope é o recorte de uma interface do host (física ou VLAN 802.1Q).
type ScanScope struct {
	Interface  string `json:"interface"`
	Subnet     string `json:"subnet"`    // CIDR da interface, ex. 192.168.0.0/24
	AgentIP    string `json:"agent_ip"`  // IP do host do agente nesta interface
	AgentMAC   string `json:"agent_mac"` // MAC da interface
	GatewayIP  string `json:"gateway_ip,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	// VLANID é o ID 802.1Q quando a interface é uma VLAN do host (ex.: eth0.20).
	// Opcional (Marco 2, PR 4); 0 = sem VLAN ou desconhecido.
	VLANID int `json:"vlan_id,omitempty"`
	// Swept indica se o ARP sweep ativo rodou (false = só fontes passivas).
	Swept   bool         `json:"swept"`
	Devices []ScanDevice `json:"devices"`
	// Stats: números de diagnóstico do escopo (opcional).
	Stats *ScanStats `json:"stats,omitempty"`
}

// Fontes de descoberta (ScanDevice.Sources).
const (
	SourceSelf     = "self"      // o próprio host do agente
	SourceARPTable = "arp_table" // tabela ARP do kernel (passiva)
	SourceARPSweep = "arp_sweep" // resposta ao ARP ativo
	SourceMDNS     = "mdns"
	SourceSSDP     = "ssdp"
	SourceNetBIOS  = "netbios"
	SourceWSD      = "wsd"
)

// ScanDevice é um par IP/MAC visto na varredura, com os sinais de identidade que
// o servidor usa para nomear, classificar e agrupar MACs no mesmo aparelho lógico.
type ScanDevice struct {
	IP  string `json:"ip"`
	MAC string `json:"mac,omitempty"` // minúsculo, "aa:bb:cc:dd:ee:ff"; vazio se só visto por IP
	// AltMACs: outras placas que também responderam por este IP na rodada (Linux
	// com cabo e Wi-Fi na mesma rede). Opcional e aditivo no v1.
	AltMACs []string `json:"alt_macs,omitempty"`
	// Vendor vem da base OUI. Vazio para MAC aleatório ou prefixo desconhecido.
	Vendor string `json:"vendor,omitempty"`
	// PrivateMAC: bit LAA ligado (MAC local/aleatório, comum em celulares).
	PrivateMAC bool     `json:"private_mac,omitempty"`
	IsGateway  bool     `json:"is_gateway,omitempty"`
	Sources    []string `json:"sources"`
	// RTTMs é o tempo de resposta em ms (0,1 ms de resolução): a primeira resposta
	// às consultas unicast (NBSTAT e mDNS direto), como no original. 0 = sem medida.
	RTTMs float64 `json:"rtt_ms,omitempty"`

	MDNS    *MDNSInfo    `json:"mdns,omitempty"`
	SSDP    *SSDPInfo    `json:"ssdp,omitempty"`
	NetBIOS *NetBIOSInfo `json:"netbios,omitempty"`
	WSD     *WSDInfo     `json:"wsd,omitempty"`
}

// MDNSInfo resume o que o aparelho anunciou por mDNS/DNS-SD.
type MDNSInfo struct {
	Hostname  string   `json:"hostname,omitempty"`  // ex. "macbook-ana.local"
	Instances []string `json:"instances,omitempty"` // nomes amigáveis, ex. "Sala de Estar"
	Services  []string `json:"services,omitempty"`  // ex. "_googlecast._tcp"
	// TXT guarda só chaves úteis para identificar o modelo (md, model, fn, ty, am, usb_MDL).
	TXT map[string]string `json:"txt,omitempty"`
}

// SSDPInfo resume as respostas SSDP/UPnP ao M-SEARCH.
type SSDPInfo struct {
	UUID     string   `json:"uuid,omitempty"` // do USN, sinal de identidade estável
	Server   string   `json:"server,omitempty"`
	Location string   `json:"location,omitempty"`
	Types    []string `json:"types,omitempty"` // valores de ST
	// Campos do XML de descrição (LOCATION), buscado só no próprio aparelho.
	// Vazios se o XML não foi lido.
	FriendlyName string `json:"friendly_name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"model_name,omitempty"`
	ModelNumber  string `json:"model_number,omitempty"`
	DeviceType   string `json:"device_type,omitempty"` // ex. "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
}

// NetBIOSInfo vem da resposta NBSTAT (node status).
type NetBIOSInfo struct {
	Name      string `json:"name,omitempty"`
	Workgroup string `json:"workgroup,omitempty"`
	// MAC informado pelo próprio aparelho. Pode diferir do MAC da ARP (ex.: VM).
	MAC string `json:"mac,omitempty"`
}

// WSDInfo vem do ProbeMatch WS-Discovery.
type WSDInfo struct {
	UUID   string   `json:"uuid,omitempty"`
	Types  []string `json:"types,omitempty"` // ex. "wsdp:Device", "pub:Computer"
	XAddrs []string `json:"xaddrs,omitempty"`
}

// Modos da sondagem de portas (ARCHITECTURE.md §3.2.1). Cada um inclui o anterior.
const (
	ProbeModeQuick    = "quick"    // as 94 TCP e 10 UDP da v0.8.5
	ProbeModeStandard = "standard" // Rápido + portas comuns em casas e pequenos escritórios
	ProbeModeDeep     = "deep"     // Padrão + todas as TCP de 1 a 1024
)

// ValidProbeMode diz se m é um modo conhecido. Vazio vale como Rápido.
func ValidProbeMode(m string) bool {
	switch m {
	case "", ProbeModeQuick, ProbeModeStandard, ProbeModeDeep:
		return true
	}
	return false
}

// ProbePorts pede a sondagem de portas (PROBE_PORTS, ARCHITECTURE.md §3.2) dos
// aparelhos em Targets. Sem TCPPorts/UDPPorts, o agente usa as portas do modo
// Mode no catálogo embutido nele (vazio = Rápido, como agentes antigos); com
// eles, só a interseção com o catálogo (o servidor não consegue mandar sondar
// uma porta fora do catálogo).
type ProbePorts struct {
	ProbeID  string   `json:"probe_id"`
	Targets  []string `json:"targets"` // IPs
	TCPPorts []int    `json:"tcp_ports,omitempty"`
	UDPPorts []int    `json:"udp_ports,omitempty"`
	Mode     string   `json:"mode,omitempty"`
}

// ProbeProgress é enviado durante a sondagem (no máximo a cada ~2 s) e ao fim.
// É só para a UI: não vai para o buffer e pode se perder.
type ProbeProgress struct {
	ProbeID string `json:"probe_id"`
	CmdID   string `json:"cmd_id,omitempty"`
	Done    int    `json:"done"`  // sondagens concluídas (aparelho × porta)
	Total   int    `json:"total"` // sondagens previstas
	Open    int    `json:"open"`  // portas abertas achadas até agora
}

// Estados de um serviço UDP em ProbeUDP.State.
const (
	// UDPOpen: respondeu nesta rodada, ou já respondeu antes e só falhou 1 vez seguida.
	UDPOpen = "open"
	// UDPStoppedResponding: respondia e falhou 2 sondagens seguidas.
	UDPStoppedResponding = "stopped_responding"
)

// ProbeResult é o Result.Data de kind=probe (PROBE_RESULT em ARCHITECTURE.md §4.1).
type ProbeResult struct {
	ProbeID    string `json:"probe_id"`
	StartedAt  int64  `json:"started_at"`  // ms Unix
	FinishedAt int64  `json:"finished_at"` // ms Unix
	// Catalog identifica a lista de portas usada (versão do arquivo de dados).
	Catalog string `json:"catalog"`
	// Mode é o modo da sondagem (ProbeMode*). Vazio em agentes antigos = Rápido.
	Mode string `json:"mode,omitempty"`
	// TCPPorts/UDPPorts são as portas de fato sondadas, já filtradas pela
	// política local. Porta fora daqui não foi testada (não é "fechada").
	TCPPorts []int         `json:"tcp_ports"`
	UDPPorts []int         `json:"udp_ports"`
	Targets  []ProbeTarget `json:"targets"`
	// Skipped lista portas pedidas e não sondadas, com o motivo.
	Skipped  []string `json:"skipped,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// ProbeTarget é o resultado de um aparelho.
type ProbeTarget struct {
	IP string `json:"ip"`
	// Responsive: o aparelho deu sinal de vida na rodada (alguma TCP aberta ou
	// recusada, ou algum UDP respondeu). Com false, o aparelho estava dormindo ou
	// fora: o servidor não deve tirar conclusões ("porta fechou") desta rodada, e
	// o agente não conta falha UDP.
	Responsive bool `json:"responsive"`
	// TCPOpen são as portas TCP que aceitaram conexão (handshake completo).
	TCPOpen []int `json:"tcp_open"`
	// TCPClosed conta as portas que recusaram (RST); TCPFiltered, as sem resposta
	// no prazo. Servem para diagnóstico ("aparelho sumiu" vs "tudo fechado").
	TCPClosed   int `json:"tcp_closed"`
	TCPFiltered int `json:"tcp_filtered"`
	// UDP traz só os serviços que respondem ou já responderam (estado guardado
	// no agente, por aparelho). Serviço que nunca respondeu não aparece, e
	// aparelho com Responsive false não traz UDP.
	UDP []ProbeUDP `json:"udp,omitempty"`
}

// ProbeUDP é o estado de um serviço UDP num aparelho.
type ProbeUDP struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	State   string `json:"state"` // UDPOpen ou UDPStoppedResponding
	// Misses conta as rodadas seguidas sem resposta com o aparelho vivo (0 se respondeu agora).
	Misses int `json:"misses"`
	// LastResponseAt é a última resposta vista (ms Unix), inclusive de rodadas anteriores.
	LastResponseAt int64 `json:"last_response_at"`
}

// RouterCheck pede a verificação do roteador (ROUTER_CHECK, ARCHITECTURE.md
// §3.2): DNS do host, UPnP IGD do gateway (descrição e consultas SOAP só de
// leitura) e, se PublicIP e a política local permitirem, o IP público pela
// internet (api.ipify.org). Nada é alterado no roteador.
type RouterCheck struct {
	CheckID   string `json:"check_id"`
	GatewayIP string `json:"gateway_ip"`
	// PublicIP pede a consulta do IP público. O agente só faz se a política
	// local tiver internet_lookup_enabled: true; senão responde "disabled".
	PublicIP bool `json:"public_ip,omitempty"`
}

// Estados de RouterResult.UPnP.
const (
	UPnPYes     = "yes"     // o gateway respondeu ao M-SEARCH IGD
	UPnPNo      = "no"      // sem resposta no prazo
	UPnPSkipped = "skipped" // não testado (porta 1900 fora de allowed_ports)
)

// Estados de PublicIPInfo.Status.
const (
	PublicIPOK           = "ok"
	PublicIPError        = "error"
	PublicIPDisabled     = "disabled"      // internet_lookup_enabled: false na política local
	PublicIPNotRequested = "not_requested" // o servidor não pediu
)

// RouterResult é o Result.Data de kind=router (ROUTER_RESULT).
type RouterResult struct {
	CheckID    string `json:"check_id"`
	StartedAt  int64  `json:"started_at"`  // ms Unix
	FinishedAt int64  `json:"finished_at"` // ms Unix
	GatewayIP  string `json:"gateway_ip"`
	// GatewayIsDefault: gateway_ip é a rota padrão de alguma interface do
	// host. Com false, o agente não fala com ele (UPnP vem "skipped").
	GatewayIsDefault bool `json:"gateway_is_default"`

	UPnP string `json:"upnp"` // UPnPYes, UPnPNo ou UPnPSkipped
	// Server e Location vêm da resposta SSDP do gateway.
	Server   string `json:"server,omitempty"`
	Location string `json:"location,omitempty"`
	// Campos do XML de descrição (vazios se não foi lido).
	FriendlyName string `json:"friendly_name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"model_name,omitempty"`
	ModelNumber  string `json:"model_number,omitempty"`
	// ServiceType é o serviço WAN com controlURL (WANIPConnection ou WANPPPConnection).
	ServiceType string `json:"service_type,omitempty"`
	// WANIP é o NewExternalIPAddress do roteador (pode ser IP de CGNAT).
	WANIP string `json:"wan_ip,omitempty"`
	// MapsDone: a lista de regras de porta foi lida até o fim (erro 713 ou
	// teto). Com false, Maps pode estar incompleta e o servidor não deve
	// resolver achados de regras que não vieram.
	MapsDone bool          `json:"maps_done"`
	Maps     []UPnPMapping `json:"maps"`

	DNS      *RouterDNS    `json:"dns,omitempty"`
	PublicIP *PublicIPInfo `json:"public_ip,omitempty"`
	// Notes são observações para o técnico ("descrição UPnP não abriu (HTTP 404)").
	Notes []string `json:"notes,omitempty"`
}

// UPnPMapping é uma regra lida com GetGenericPortMappingEntry.
type UPnPMapping struct {
	RemoteHost     string `json:"remote_host,omitempty"`
	ExternalPort   int    `json:"external_port"`
	Protocol       string `json:"protocol"` // TCP ou UDP
	InternalPort   int    `json:"internal_port"`
	InternalClient string `json:"internal_client"`
	Enabled        bool   `json:"enabled"`
	Description    string `json:"description,omitempty"`
	LeaseSeconds   int    `json:"lease_seconds,omitempty"`
}

// Fontes de RouterDNS.Source.
const (
	DNSSourceResolvConf = "resolv_conf" // resolv.conf do host (Docker em network_mode host)
)

// RouterDNS são os servidores DNS que o host do agente usa.
type RouterDNS struct {
	Source  string      `json:"source"`
	File    string      `json:"file,omitempty"` // arquivo lido
	Servers []DNSServer `json:"servers"`
	// LoopbackOnly: o arquivo só tinha resolvedores locais (ex.: 127.0.0.53 do
	// systemd-resolved), que não dizem qual DNS o roteador entrega.
	LoopbackOnly bool `json:"loopback_only,omitempty"`
}

// DNSServer é um servidor DNS e seu nome reverso (PTR), se houver.
type DNSServer struct {
	IP  string `json:"ip"`
	PTR string `json:"ptr,omitempty"`
}

// PublicIPInfo é o resultado da consulta do IP público.
type PublicIPInfo struct {
	Status string `json:"status"`
	IP     string `json:"ip,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Checagens do Centro de Riscos (RiskTask.Check), lista fixa da v0.8.5. Todas
// sem senha e sem exploit: conexão, leitura de anúncio, GET /, aperto de mão
// TLS, negociação SMB, leitura SNMP com "public" e M-SEARCH do UPnP.
const (
	RiskCheckTelnet     = "telnet"      // TCP: conecta e lê o anúncio
	RiskCheckFTP        = "ftp"         // TCP: conecta e lê o anúncio
	RiskCheckADB        = "adb"         // TCP: só conecta
	RiskCheckSMB1       = "smb1"        // TCP: Negotiate SMB1 só com "NT LM 0.12"
	RiskCheckHTTPAdmin  = "http_admin"  // TCP: GET / HTTP/1.0, sem seguir redirecionamento
	RiskCheckTLS        = "tls"         // TCP: certificado e se aceita TLS 1.0
	RiskCheckSNMPPublic = "snmp_public" // UDP 161: GetRequest sysDescr com "public"
	RiskCheckUPnPIGD    = "upnp_igd"    // UDP 1900: M-SEARCH InternetGatewayDevice
)

// RiskCheck pede as checagens do Centro de Riscos (RISK_CHECK). O servidor
// monta Tasks a partir das portas que a sondagem já achou abertas. PublicIP
// pede o IP público (api.ipify.org), como no ROUTER_CHECK.
type RiskCheck struct {
	CheckID  string     `json:"check_id"`
	Tasks    []RiskTask `json:"tasks"`
	PublicIP bool       `json:"public_ip,omitempty"`
}

// RiskTask é uma checagem num aparelho.
type RiskTask struct {
	IP    string `json:"ip"`
	Check string `json:"check"`
	Port  int    `json:"port"`
}

// RiskResult é o Result.Data de kind=risk (RISK_RESULT). O agente manda os
// fatos; as regras (gravidade, confiança, achados) ficam no servidor.
type RiskResult struct {
	CheckID    string           `json:"check_id"`
	StartedAt  int64            `json:"started_at"`
	FinishedAt int64            `json:"finished_at"`
	Tasks      []RiskTaskResult `json:"tasks"`
	PublicIP   *PublicIPInfo    `json:"public_ip,omitempty"`
	// Skipped lista checagens pedidas e não feitas, com o motivo.
	Skipped []string `json:"skipped,omitempty"`
}

// RiskTaskResult é o resultado de uma checagem.
type RiskTaskResult struct {
	IP    string `json:"ip"`
	Check string `json:"check"`
	Port  int    `json:"port"`
	// Reached: a checagem foi até o fim (TCP conectou ou foi recusado; UDP
	// enviado ao aparelho). Só tempo esgotado = false: aparelho dormindo ou
	// porta filtrada, e o servidor não resolve achados antigos por ela.
	Reached   bool      `json:"reached"`
	Connected bool      `json:"connected,omitempty"`
	Banner    string    `json:"banner,omitempty"` // telnet/ftp: anúncio em texto simples
	SMB1      bool      `json:"smb1,omitempty"`   // aceitou o dialeto NT LM 0.12
	HTTP      *RiskHTTP `json:"http,omitempty"`
	TLS       *RiskTLS  `json:"tls,omitempty"`
	// SNMPReply: respondeu à leitura com "public"; SNMPDescr é o sysDescr.
	SNMPReply bool      `json:"snmp_reply,omitempty"`
	SNMPDescr string    `json:"snmp_descr,omitempty"`
	UPnP      *RiskUPnP `json:"upnp,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// RiskHTTP são os fatos da resposta ao GET /.
type RiskHTTP struct {
	StatusLine string `json:"status_line"`
	Status     int    `json:"status"`
	Location   string `json:"location,omitempty"`
	WWWAuth    string `json:"www_authenticate,omitempty"`
	Title      string `json:"title,omitempty"`
	// PasswordField: o HTML tem <input type="password">.
	PasswordField bool `json:"password_field,omitempty"`
}

// RiskTLS são os fatos do aperto de mão TLS.
type RiskTLS struct {
	NotAfter int64  `json:"not_after,omitempty"` // ms Unix; 0 = certificado não lido
	Issuer   string `json:"issuer,omitempty"`
	Version  string `json:"version,omitempty"` // versão negociada no aperto de mão normal
	// TLS10Tested: o teste de TLS 1.0 teve resposta conclusiva (aceitou ou
	// recusou). TLS10 = aceitou, com a cifra em TLS10Cipher.
	TLS10Tested bool   `json:"tls10_tested,omitempty"`
	TLS10       bool   `json:"tls10,omitempty"`
	TLS10Cipher string `json:"tls10_cipher,omitempty"`
}

// RiskUPnP são os fatos da resposta ao M-SEARCH IGD.
type RiskUPnP struct {
	Reply  bool   `json:"reply"`
	IGD    bool   `json:"igd,omitempty"`    // a resposta cita InternetGatewayDevice
	OK200  bool   `json:"ok_200,omitempty"` // começa com HTTP/1.1 200
	Server string `json:"server,omitempty"`
}

// Teste de isolamento da rede de visitantes (ISOLATION_TEST, modo "2ª
// interface"): o host do agente tem uma interface na rede de visitantes,
// declarada na política local (guest_interfaces). Saindo por ela, o agente
// tenta alcançar os aparelhos da rede principal (1 ping e até 3 portas TCP já
// vistas abertas em cada um) e a página do roteador principal. Só conexão:
// nada é enviado além do SYN e do eco ICMP. O veredito fica no servidor.

// Limites do ISOLATION_TEST (IsolationTester do v0.8.5).
const (
	MaxIsolationTargets = 61 // 60 aparelhos + o roteador principal
	MaxIsolationPorts   = 3
)

// IsolationTest pede o teste. Com DetectOnly, o agente só informa onde a
// interface de visitantes está (passo "Conectar"), sem tocar em ninguém.
type IsolationTest struct {
	TestID     string            `json:"test_id"`
	DetectOnly bool              `json:"detect_only,omitempty"`
	Targets    []IsolationTarget `json:"targets,omitempty"`
}

// IsolationTarget é um alvo na rede principal.
type IsolationTarget struct {
	IP    string `json:"ip"`
	Ports []int  `json:"ports,omitempty"` // TCP, no máximo MaxIsolationPorts
}

// Erros de IsolationResult.Error.
const (
	IsolationNoInterface = "no_guest_interface" // guest_interfaces vazio ou nenhuma está ligada
	IsolationNoAddress   = "no_address"         // interface ligada, sem IPv4 (sem DHCP?)
	IsolationNoGateway   = "no_gateway"         // sem rota padrão nem MAC do gateway na interface
	IsolationSocket      = "socket"             // falha ao abrir o socket bruto
)

// IsolationResult é o Result.Data de kind=isolation.
type IsolationResult struct {
	TestID     string `json:"test_id"`
	DetectOnly bool   `json:"detect_only,omitempty"`
	StartedAt  int64  `json:"started_at"`  // ms Unix
	FinishedAt int64  `json:"finished_at"` // ms Unix
	// Error: o teste não rodou (IsolationNo*); os campos abaixo trazem o que
	// deu para ver.
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`

	Interface       string `json:"interface,omitempty"`
	GuestIP         string `json:"guest_ip,omitempty"`
	GuestSubnet     string `json:"guest_subnet,omitempty"`
	GuestGatewayIP  string `json:"guest_gateway_ip,omitempty"`
	GuestGatewayMAC string `json:"guest_gateway_mac,omitempty"`
	// SSID é o nome do Wi-Fi em que a interface está (vazio em cabo, VLAN ou se
	// o agente não conseguiu ler).
	SSID string `json:"ssid,omitempty"`

	Targets []IsolationTargetResult `json:"targets,omitempty"`
}

// IsolationTargetResult é o que respondeu de um alvo. SeenMAC só vem para
// alvos na mesma sub-rede da interface de visitantes (quem respondeu ao ARP),
// para o servidor separar o aparelho da casa de outro com o mesmo IP.
type IsolationTargetResult struct {
	IP      string `json:"ip"`
	Ping    bool   `json:"ping"`
	Open    []int  `json:"open,omitempty"`
	SeenMAC string `json:"seen_mac,omitempty"`
	// SeenMACs traz todos os MACs quando mais de um respondeu pelo IP.
	SeenMACs []string `json:"seen_macs,omitempty"`
	// ViaGateway: na mesma sub-rede, ninguém respondeu ao ARP e a tentativa foi
	// pelo roteador da interface de visitantes.
	ViaGateway bool `json:"via_gateway,omitempty"`
	// Online: se o alvo respondeu ao ARP pela interface da rede principal, na
	// hora do teste. nil = não verificado (agente antigo ou alvo fora das
	// sub-redes do host).
	Online *bool `json:"online,omitempty"`
	// Skipped: portas fora de allowed_ports, não testadas.
	Skipped []int `json:"skipped,omitempty"`
}
