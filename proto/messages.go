package proto

import "encoding/json"

// Hello é a primeira mensagem do agente após abrir o WebSocket.
type Hello struct {
	AgentVersion string `json:"agent_version"`
	ProtoMin     int    `json:"proto_min"`
	ProtoMax     int    `json:"proto_max"`
	// ActiveScanEnabled é o estado do kill-switch local. O servidor só lê.
	ActiveScanEnabled bool `json:"active_scan_enabled"`
	// Buffered é quantos resultados aguardam ACK no buffer local.
	Buffered int `json:"buffered"`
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
}

// Tipos de resultado (Result.Kind).
const (
	KindPong        = "pong"
	KindScan        = "scan"
	KindActiveCheck = "active_check"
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
type ActiveCheck struct {
	Check     string `json:"check"`
	Target    string `json:"target"` // IP
	Port      int    `json:"port"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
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
type EnrollResponse struct {
	AgentID string `json:"agent_id"`
	CertPEM string `json:"cert_pem"`
}
