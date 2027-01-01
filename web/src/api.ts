import type { Criticality } from './criticality';
/** Cliente da API do asm-server. A sessão vai no cookie HttpOnly (same-origin). */

export type Role = 'admin' | 'technician' | 'viewer';
export type Action =
  | 'network.view'
  | 'scan.run'
  | 'devices.approve'
  | 'network.manage'
  | 'internet.consent'
  | 'guide.run'
  | 'ai.analyze'
  | 'active_scan.run'
  | 'scan.authorize';

export interface User {
  id: string;
  username: string;
  is_owner: boolean;
  /** Conta nova ou senha redefinida pelo dono: troca antes de usar o app. */
  must_change_password?: boolean;
}

/** Linha da tela Usuários e acesso (só o dono do servidor vê). */
export interface UserInfo {
  id: string;
  username: string;
  is_owner: boolean;
  disabled: boolean;
  must_change_password: boolean;
  created_at: string;
  last_login_at?: string;
  /** Papel em cada rede (network_id → papel); rede ausente = sem acesso. */
  roles: Record<string, Role>;
}

export interface UsersResponse {
  users: UserInfo[];
  networks: { id: string; name: string }[];
  min_password: number;
}

/** Linha da tela Auditoria (GET /api/audit). */
export interface AuditEntry {
  id: number;
  created_at: string;
  user_id?: string;
  username?: string;
  agent_id?: string;
  agent_name?: string;
  network_id?: string;
  network_name?: string;
  action: string;
  target_type?: string;
  target_id?: string;
  source_ip?: string;
  detail?: Record<string, unknown>;
}

/** Filtros da auditoria; vazios = sem filtro. action com "." no fim filtra pelo grupo. */
export interface AuditQuery {
  network?: string;
  action?: string;
  user?: string;
  from?: string;
  to?: string;
  before_id?: number;
}

export interface AuditResponse {
  entries: AuditEntry[];
  /** Passe como before_id para a página seguinte (0 = acabou). */
  next_before_id: number;
  facets?: { actions: string[]; users: { id: string; username: string }[]; networks: { id: string; name: string }[] };
}

/** Query string da auditoria, sem os campos vazios. */
export function auditParams(q: AuditQuery, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== '' && v !== 0) p.set(k, String(v));
  for (const [k, v] of Object.entries(extra)) p.set(k, v);
  const s = p.toString();
  return s ? '?' + s : '';
}

export interface NetworkRole {
  id: string;
  name: string;
  role: Role;
  can: Action[];
}

export interface Me {
  user: User;
  networks: NetworkRole[];
  /** Última rede escolhida por este usuário; ausente se ele não escolheu ou perdeu o acesso. */
  last_network?: string;
}

export type PresenceState = 'new' | 'online' | 'absent' | 'unknown';

export interface Port {
  port: number;
  proto: 'tcp' | 'udp';
  miss1?: boolean;
}

export interface Device {
  id: string;
  router_id: string;
  ip: string;
  mac: string;
  private_mac: boolean;
  name: string;
  detected_name: string;
  hostname: string;
  netbios?: string;
  type: string;
  detected_type: string;
  model: string;
  vendor: string;
  custom_name?: string;
  custom_type?: string;
  room: string;
  owner: string;
  purchase?: string;
  notes?: string;
  /** Criticidade para a empresa; "" = ainda não informada. */
  criticality?: Criticality;
  /** O que para na empresa se o aparelho parar. */
  impact?: string;
  /** Estrago se os dados do aparelho vazarem, nos mesmos níveis. */
  leak?: Criticality;
  /** Que dados são. */
  leak_data?: string;
  favorite: boolean;
  is_gateway: boolean;
  is_agent: boolean;
  state: PresenceState;
  rtt_ms: number | null;
  first_seen_at: string;
  last_seen_at: string;
  ports_checked_at?: string;
  ports: Port[];
  /** Fontes da última rodada (arp, mdns, ssdp…) e serviços mDNS: vão para o CSV. */
  sources?: string[];
  services?: string[];
  /** Outros aparelhos presentes com o mesmo MAC (computador e suas máquinas virtuais). */
  same_mac?: string[];
  /** As outras placas de rede do aparelho (cabo e Wi-Fi, por exemplo). */
  cards?: Card[];
}

export interface Card {
  ip: string;
  mac: string;
  private_mac: boolean;
  /** Respondeu nas últimas varreduras. */
  present: boolean;
}

/** Campos da janela Editar: "" volta ao que a varredura detectou. */
export interface DeviceEdit {
  name: string;
  type: string;
  room: string;
  owner: string;
  purchase: string;
  notes: string;
  criticality: Criticality;
  impact: string;
  leak: Criticality;
  leak_data: string;
}

export interface ScanPoint {
  observed_at: string;
  online: number;
  total: number;
  types: number | null;
  open_ports: number | null;
  avg_rtt_ms: number | null;
  rtt_count: number;
}

export interface Summary {
  scans: ScanPoint[];
  types: { type: string; count: number }[];
}

export interface AgentView {
  id: string;
  hostname?: string;
  version?: string;
  status: 'online' | 'offline';
  last_seen_at?: string;
  offline_since?: string;
  connected: boolean;
  buffered: number;
  /** Atividade do agente (scheduler local); ausente com agente antigo. */
  activity?: 'idle' | 'scanning' | 'probing';
  next_scan_at?: string;
  scan_interval_seconds?: number;
  /** O agente confirmou a pausa da varredura automática. */
  auto_scan_paused?: boolean;
  /** Parado até alguém dizer quem autorizou a varredura da rede em que ele está. */
  waiting_auth?: boolean;
  /** Local onde o agente foi pareado; diferente do local aberto quando ele enxerga um roteador movido para cá. */
  network_id?: string;
  /** Versão do agente contra a do servidor: outdated pede atualização; unknown = build de desenvolvimento. */
  version_status?: 'current' | 'outdated' | 'unknown';
  /** Versão do servidor, para o aviso de agente desatualizado. */
  server_version?: string;
}

/** Como a varredura foi autorizada: dono da rede, por escrito ou verbal. */
export type ScanBasis = 'own' | 'written' | 'verbal';

/** Uma rede encontrada pelo agente e a autorização para varrê-la. */
export interface ScanAuth {
  key: string;
  /** Rede do agente, onde a resposta é gravada. Pode não ser a que está na tela. */
  network_id?: string;
  /** Roteador que o ASM não conhece: falta dizer de que rede é. */
  ask_place?: boolean;
  /** Redes do usuário que já têm este roteador (sugestão). */
  known_in?: { id: string; name: string }[];
  /** legacy: já era varrida antes de o ASM perguntar. */
  status: 'pending' | 'authorized' | 'denied' | 'legacy';
  subnet?: string;
  gateway_ip?: string;
  gateway_mac?: string;
  vendor?: string;
  interface?: string;
  vlan_id?: number;
  basis?: ScanBasis;
  authorized_by?: string;
  reference?: string;
  ai_allowed: boolean | null;
  decided_at?: string;
  decided_by?: string;
  /** Um agente conectado está nesta rede agora. */
  here: boolean;
}

export interface ScanAuthState {
  networks: ScanAuth[];
  /** O agente desta rede está ligado em outra: nada aqui está sendo varrido. */
  elsewhere?: boolean;
  /** Rede em que ficou o roteador novo desta resposta. */
  placed_in?: string;
}

/** De que rede é o roteador novo: uma rede nova ou uma já cadastrada. */
export type ScanPlace = { new_name: string } | { network_id: string; replaces?: string };

export interface ScanAuthAnswer {
  keys: string[];
  allow: boolean;
  declared?: boolean;
  basis?: ScanBasis;
  authorized_by?: string;
  reference?: string;
  ai_allowed?: boolean;
  place?: ScanPlace;
}

/** Local (rede de cliente) em Gerenciar locais e no seletor. */
export interface Site {
  id: string;
  name: string;
  contact: string;
  address: string;
  notes: string;
  archived: boolean;
  /** Índice 0..6 na paleta SITE_COLORS. */
  color: number;
  role: Role;
  routers: number;
  devices: number;
  last_scan_at?: string;
  agents: number;
  agents_online: number;
  /** Um agente online está nesta rede agora (pela última varredura dele). */
  agent_here?: boolean;
  /** Por que não dá para excluir: 'main' (rede da instalação) ou 'agents' (tem agente pareado). */
  delete_block?: 'main' | 'agents';
}

/** Resultado de Excluir rede. */
export interface DeletedSite {
  name: string;
  routers: number;
  devices: number;
  events: number;
}

/** Roteador de um local (Gerenciar locais). */
export interface SiteRouter {
  id: string;
  nickname?: string;
  subnet?: string;
  gateway_mac?: string;
  gateway_ip?: string;
  devices: number;
  last_scan_at?: string;
  /** Roteador novo ainda sem resposta do admin ("É novo" ou "Substituiu outro"). */
  pending?: boolean;
  /** Um agente viu este roteador na última varredura: a faixa não pode ser removida. */
  in_use?: boolean;
  /** Fabricante do gateway. */
  vendor?: string;
  created_at: string;
  /** Por onde os agentes enxergam o roteador (interface e VLAN do host). */
  scopes?: RouterScope[];
}

/** Interface de agente que cobre um roteador (AGENT_SCOPES). */
export interface RouterScope {
  agent_id: string;
  hostname?: string;
  interface: string;
  vlan_id?: number;
  last_scan_at?: string;
}

/** Resultado de Importar rede. */
export interface ImportedSite {
  id: string;
  name: string;
  exported_at: string;
  routers: number;
  devices: number;
  events: number;
}

/** O que há no arquivo de Importar, antes de gravar. Os ids são os do arquivo. */
export interface ImportPreview {
  name: string;
  exported_at: string;
  routers: Pick<SiteRouter, 'id' | 'nickname' | 'subnet' | 'gateway_mac' | 'gateway_ip' | 'last_scan_at' | 'devices'>[];
}

export interface SiteDetails {
  name: string;
  contact: string;
  address: string;
  notes: string;
}

/** Convite de pareamento pendente (Agentes desta rede). */
export interface PairingToken {
  id: string;
  network_id: string;
  label?: string;
  created_by?: string;
  created_at: string;
  expires_at: string;
}

/** GET /api/networks/{id}/agent-tokens. */
export interface PairingInfo {
  server_url: string;
  server_pin: string;
  tokens: PairingToken[];
}

/** Convite recém-gerado: o token aparece só aqui, dentro do .env do agente. */
export interface IssuedToken extends PairingToken {
  token: string;
  server_url: string;
  server_pin: string;
  env_file: string;
}

/** Linha do painel de eventos (sino da barra superior). */
export interface EventLine extends HistoryLine {
  unread: boolean;
}

/** Eventos de um aparelho no painel do sino (EventTimelineView do original). */
export interface EventGroup {
  device_id: string;
  name: string;
  ip: string;
  mac: string;
  absent: boolean;
  unread: number;
  lines: EventLine[];
}

export interface EventsResponse {
  groups: EventGroup[];
  unread: number;
  read_until: string;
  newest?: string;
}

/** GET /api/about: janelas Sobre e Relatar problema. */
export interface About {
  version: string;
  commit: string;
  schema_version: number;
  support_email?: string;
}

export interface HistoryLine {
  at: string;
  kind: string;
  yellow?: boolean;
  text: string;
  hint?: string;
}

export interface LiveEvent {
  type:
    | 'scan_started'
    | 'scan_finished'
    | 'probe_started'
    | 'probe_finished'
    | 'probe_progress'
    | 'isolation_started'
    | 'isolation_finished'
    | 'agent_status'
    | 'router_check_started'
    | 'router_check_finished'
    | 'risk_check_started'
    | 'risk_check_finished'
    | 'internet_check_finished'
    | 'active_scan';
  network_id: string;
  /** Em active_scan: o aparelho cujo Scan ativo mudou. */
  device_id?: string;
  agent_id?: string;
  scan_id?: string;
  probe_id?: string;
  check_id?: string;
  /** Só em probe_progress. */
  done?: number;
  total?: number;
  open?: number;
}

/** Números de diagnóstico do agente num escopo (pacotes, erros de socket, ARP). */
export interface ScanStats {
  packets_mdns: number;
  packets_ssdp: number;
  packets_netbios: number;
  packets_wsd: number;
  socket_errors: number;
  last_socket_error?: string;
  arp_table: number;
  arp_sweep: number;
}

/** Última rodada da rede, para o Log da sessão (RecordScan + OnScanFinished do v0.8.5). */
export interface SessionScan {
  observed_at: string;
  total: number;
  session_seq?: number;
  duration_ms: number;
  responded: number;
  source_arp: number;
  source_mdns: number;
  source_ssdp: number;
  source_netbios: number;
  source_wsd: number;
  named: number;
  with_vendor: number;
  private_mac: number;
  unknown: number;
  new: number;
  returned: number;
  absent: number;
  changed: number;
  stats?: ScanStats;
  warnings?: string[];
}

/** Modo da sondagem de portas (ARCHITECTURE.md §3.2.1). */
export type ProbeMode = 'quick' | 'standard' | 'deep';

/** Sondagem de portas depois da rodada (RecordPortRun do v0.8.5). */
export interface SessionProbe {
  observed_at: string;
  kind: 'new' | 'daily';
  /** Ausente em sondagens antigas (= quick). */
  mode?: ProbeMode;
  checked: number;
  duration_ms: number;
  open: number;
  udp_open: number;
  opened: number;
  closed: number;
  silent: number;
  skipped: number;
}

export interface SessionLog {
  scan: SessionScan | null;
  probe: SessionProbe | null;
}

export type ApprovalStatus = 'authorized' | 'pending' | 'unrecognized' | 'removed';

export interface Baseline {
  approved_at: string;
  approved_by: string;
  technician: string;
  note: string;
  device_count: number;
}

export interface DeviceApproval {
  device_id: string;
  status: ApprovalStatus;
  decided_at: string;
  decided_by: string;
  note: string;
  flagged_at?: string;
}

export type MergeWhy = 'mdns' | 'hostname' | 'name' | 'vendor' | 'model' | 'type' | 'ports' | 'ip' | 'cards';

export interface MergeSuggestion {
  old_id: string;
  new_id: string;
  score: number;
  why: MergeWhy[];
  confidence: 'high' | 'medium' | 'low';
}

export interface Approvals {
  baseline: Baseline | null;
  counts: { authorized: number; pending: number; unrecognized: number; absent: number };
  devices: DeviceApproval[];
  merges: MergeSuggestion[];
}

export interface UPnPMapping {
  remote_host?: string;
  external_port: number;
  protocol: string;
  internal_port: number;
  internal_client: string;
  enabled: boolean;
  description?: string;
}

export interface RouterResult {
  check_id: string;
  gateway_ip: string;
  gateway_is_default: boolean;
  upnp: 'yes' | 'no' | 'skipped';
  server?: string;
  friendly_name?: string;
  manufacturer?: string;
  model_name?: string;
  model_number?: string;
  wan_ip?: string;
  maps_done: boolean;
  maps: UPnPMapping[] | null;
  dns?: { source: string; file?: string; servers: { ip: string; ptr?: string }[] | null; loopback_only?: boolean };
  notes?: string[];
}

export interface DNSClass {
  ip: string;
  ptr?: string;
  status: 'ok' | 'isp' | 'unknown';
  reason: 'router' | 'lan' | 'expected' | 'known' | 'isp' | 'unknown';
  name?: string;
}

export interface RouterInfo {
  router_id: string;
  gateway_ip?: string;
  nickname?: string;
  gateway_device_id?: string;
  gateway_name?: string;
  expected_dns: string[];
  checked_at?: string;
  result?: RouterResult;
  dns: DNSClass[];
  client_names?: Record<string, string>;
  /** wps, wpa: hora em que o técnico conferiu no painel ("" = não conferido). */
  manual: Record<string, string>;
  /** Modelo e versão do firmware digitados pelo técnico. */
  firmware?: RouterFirmware;
  /** Último cruzamento do firmware com CVE (NVD) e KEV (CISA). */
  vulns?: FirmwareVulns;
  vulns_running?: boolean;
}

export interface RouterFirmware {
  vendor?: string;
  model?: string;
  version?: string;
  at?: string;
  by?: string;
}

export type FirmwareState =
  | 'no_model'
  | 'not_in_nvd'
  | 'affected_kev'
  | 'affected'
  | 'model_kev'
  | 'model_cves'
  | 'unknown_kev'
  | 'unknown'
  | 'clean'
  | 'none'
  | 'error';

export interface FirmwareCVE {
  id: string;
  cvss: number;
  severity?: string;
  published?: string;
  desc?: string;
  status: 'affected' | 'not_affected' | 'unknown';
  why?: string;
  fixed?: string;
  kev_added?: string;
  kev_due?: string;
  ransomware?: boolean;
  from_kev?: boolean;
}

export interface KEVInfo {
  version?: string;
  fetched_at?: string;
  count: number;
  fresh: boolean;
}

export interface FirmwareVulns {
  checked_at: string;
  vendor?: string;
  models: string[];
  version?: string;
  version_ok: boolean;
  state: FirmwareState;
  products: string[];
  cves: FirmwareCVE[];
  counts: { total: number; affected: number; not_affected: number; unknown: number; kev: number; kev_affected: number; kev_unknown: number };
  notes: string[];
  kev: KEVInfo;
}

/** O que a busca de falhas vai mandar para fora (janela de confirmação). */
export interface FirmwarePreview {
  vendor?: string;
  models: string[];
  version?: string;
  source?: 'manual' | 'upnp';
  queries: string[];
  nvd_host: string;
  kev_hosts: string[];
  kev: KEVInfo;
}

export type Severity = 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'certain' | 'high' | 'medium' | 'low';

export interface RiskFinding {
  id: number;
  device_id?: string;
  rule_key: string;
  target?: string;
  severity: Severity;
  confidence: Confidence;
  source: 'config' | 'internet' | 'router' | 'devices' | string;
  status: 'open' | 'resolved';
  detail: Record<string, unknown> | null;
  first_seen_at: string;
  last_seen_at: string;
  device_name?: string;
  device_ip?: string;
}

export interface RiskRun {
  at: string;
  devices: number;
  checks: number;
  new: number;
  resolved: number;
  skipped?: number;
}

export interface InternetState {
  status: 'ok' | 'clean' | 'error' | 'disabled';
  ip?: string;
  detail?: string;
  ports?: number[];
  at: string;
}

/** Interface de visitantes do agente (2ª interface). */
export interface GuestDetect {
  at: string;
  agent_id: string;
  error?: 'no_guest_interface' | 'no_address' | 'no_gateway' | 'socket' | string;
  detail?: string;
  interface?: string;
  guest_ip?: string;
  guest_subnet?: string;
  guest_gateway_ip?: string;
  guest_gateway_mac?: string;
  /** Wi-Fi em que a interface está; ausente em cabo, VLAN ou se o agente não conseguiu ler. */
  ssid?: string;
  /** none, main (mesma faixa e mesmo roteador), same (mesma faixa), other (pronto). */
  state: 'none' | 'main' | 'same' | 'other';
}

export interface IsolationRow {
  ip: string;
  device_id?: string;
  router?: boolean;
  ping: boolean;
  /** Respondeu ao ARP com o MAC dele (só com as duas redes na mesma faixa). */
  arp?: boolean;
  open?: number[];
  tested?: number[];
  verdict: 'yes' | 'no' | 'other' | 'offline';
}

export interface IsolationTest {
  id: number;
  test_id: string;
  guest_name: string;
  interface: string;
  guest_subnet: string;
  guest_gateway_mac?: string;
  started_at: string;
  finished_at: string;
  result: 'isolated' | 'leaks' | 'inconclusive';
  tested: number;
  reachable: number;
  same_subnet: boolean;
  rows: IsolationRow[];
}

export interface Isolation {
  main_subnet?: string;
  targets: number;
  detect?: GuestDetect;
  last?: IsolationTest;
  running: boolean;
  guest_name?: string;
  na?: { at: string; reason: string; by?: string };
}

/**
 * Uma semana (segunda a domingo) no painel Indicadores, montada pelo servidor
 * com as fotos diárias: pontos, altos, serviços e cobertura são da última foto
 * da semana; resolvidos e novos somam os dias. -1 = sem dado.
 */
export interface KPIVisit {
  /** Último dia com foto na semana (AAAA-MM-DD). */
  day: string;
  week_start: string;
  week_end: string;
  /** Dias com foto na semana. */
  days: number;
  at: string;
  version: string;
  version_changed: boolean;
  /** Semana em andamento (contém hoje). */
  current: boolean;
  points: number;
  high: number;
  services: number;
  resolved: number;
  new: number;
  new_check: number;
  cov_num: number;
  cov_den: number;
}

export interface Indicators {
  network_id: string;
  /** Rede com agente conectado: a foto de hoje foi atualizada agora. */
  live: boolean;
  max: number;
  /** Semanas, da mais antiga para a mais recente. */
  visits: KPIVisit[];
}

export interface Risks {
  last_run?: RiskRun;
  counts: { high: number; medium: number; low: number; inet_ports: number };
  /** "1" sim, "0" não, "" ainda não perguntado. */
  internet_consent: '' | '0' | '1';
  internet?: InternetState;
  findings: RiskFinding[];
}

/** Urgência da fila de prioridades (nomes da árvore SSVC da CISA). */
export type PriorityClass = 'act' | 'attend' | 'track_star' | 'track';
type Level = 'high' | 'medium' | 'low';

/** Um aparelho e uma CVE na fila. */
export interface PriorityItem {
  position: number;
  class: PriorityClass;
  /** Classe da tabela da CISA, só quando a nossa regra subiu o item. */
  cisa_class?: PriorityClass;
  cve: string;
  device_id?: string;
  device_name: string;
  device_ip: string;
  device_state?: string;
  /** false = provável, a conferir no aparelho. */
  confirmed: boolean;
  source: 'analysis' | 'firmware';
  exploitation: 'none' | 'poc' | 'active';
  exploitation_basis: 'kev' | 'cisa' | 'assumed';
  kev_added?: string;
  automatable: boolean;
  total_impact: boolean;
  impact_basis: 'cisa' | 'cvss' | 'assumed';
  importance: Level;
  importance_assumed: boolean;
  class_if_high?: PriorityClass;
  stop: Level | '';
  stop_note?: string;
  leak: Level | '';
  leak_note?: string;
  exposed: boolean;
  epss: number | null;
  epss_percentile: number | null;
  epss_date?: string;
  cvss: number | null;
  cvss_source?: string;
}

/** O que a próxima atualização vai pedir à internet. */
export interface PriorityDue {
  cves: string[];
  record_host: string;
  epss: boolean;
  epss_host: string;
  kev_hosts: string[];
}

export interface Priorities {
  rule_version: string;
  items: PriorityItem[];
  analyzed: number;
  devices: number;
  other_findings: number;
  facts_at?: string;
  due: PriorityDue;
  running: boolean;
  errors: string[];
}

/** Erro da API com o código estável devolvido pelo servidor ({"error": código}). */
/** Situação de um aparelho na comparação com a lista do roteador. */
export type DHCPStatus = 'ok' | 'absent' | 'dhcp' | 'app_only';

export interface DHCPRow {
  status: DHCPStatus;
  device_id?: string;
  mac?: string;
  ip?: string;
  name?: string;
  type?: string;
  vendor?: string;
}

/** Base de fabricantes (OUI) em uso no servidor (GET /api/vendors). */
export interface VendorsInfo {
  origin: 'embedded' | 'ieee' | 'project' | 'file';
  source: string;
  date: string;
  updated_at?: string;
  by?: string;
  prefixes: number;
  ma_l: number;
  ma_m: number;
  ma_s: number;
}

/** Atualização automática a cada 15 dias (ligada = permissão para baixar sozinho). */
export interface VendorsAuto {
  enabled: boolean;
  changed_by?: string;
  changed_at?: string;
  last_at?: string;
  last_ok: boolean;
  last_error?: string;
  last_origin?: string;
  next_at?: string;
}

export interface VendorSource {
  url: string;
  what: 'ma_l' | 'ma_m' | 'ma_s' | 'project';
}

export interface VendorsResult {
  info: VendorsInfo;
  previous: number;
  merged?: boolean;
  ieee_error?: string;
  changed: number;
}

/** Última comparação com DHCP da rede (GET /api/networks/{id}/dhcp). */
export interface DHCPCompare {
  at: string;
  by?: string;
  file_name?: string;
  total: number;
  matched: number;
  never: number;
  absent: number;
  app_only: number;
  /** Linhas da lista sem MAC (cruzadas só pelo IP). */
  no_mac?: number;
  percent: number;
  ok: boolean;
  rows: DHCPRow[];
}

/** Texto pronto nos dois idiomas (o servidor monta; a foto da conclusão guarda os dois). */
export interface LangText {
  pt: string;
  en: string;
}

export type GuideLineColor = 'green' | 'orange' | 'red' | 'grey';
export type GuideCritState = 'ok' | 'pending' | 'confirm';
/** Tela que corrige um critério (botão da etapa 6). */
export type GuideAction = 'comparar' | 'mostrar' | 'riscos' | 'varrer' | 'marcar' | 'autorizados' | 'roteador' | 'isolamento';

export interface GuideStep {
  n: number;
  key: 'discover' | 'identify' | 'ports' | 'risks' | 'claude' | 'network_ok';
  ok: boolean;
  optional?: boolean;
  skip?: { reason: string; by?: string; at: string };
  live: { color: GuideLineColor; text: LangText }[];
}

export interface GuideCriterion {
  key: string;
  state: GuideCritState;
  title: LangText;
  detail: LangText;
  action: GuideAction;
}

export interface GuideRun {
  id: number;
  done_at: string;
  username: string;
  technician?: string;
  client?: string;
  ok_count: number;
  total: number;
  exceptions?: string;
  reason?: string;
  days_since: number;
  valid_until: string;
  expired: boolean;
}

/** GET /api/networks/{id}/guide: o Guia do técnico recalculado agora. */
export interface Guide {
  network_id: string;
  network_name: string;
  computed_at: string;
  steps: GuideStep[];
  criteria: GuideCriterion[];
  ok_count: number;
  done_steps: number;
  first_pending_device_id?: string;
  mark?: { at: string; text: string; by?: string };
  last?: GuideRun;
  badge: '' | 'ok' | 'expired';
  valid_days: number;
  client_hint?: string;
}

/** Texto nos dois idiomas, pronto no servidor. */
export interface AIText {
  pt: string;
  en: string;
}

/** Nível da análise com Claude (Rápida, Padrão, Profunda). */
export interface AILevel {
  id: 'rapida' | 'padrao' | 'profunda';
  model: string;
  max_cves: number;
  desc_len: number;
  effort: string;
  max_tokens: number;
  out_guess: number;
  fallback: boolean;
  title: AIText;
  summary: AIText;
}

/** Ajustes da análise com Claude (GET /api/ai/settings). */
/** Parâmetros do servidor (GET /api/params). Minutos. */
export interface ServerParams {
  idle_minutes: number;
  scan_interval_minutes: number;
  defaults: { idle_minutes: number; scan_interval_minutes: number };
  limits: { min_idle_minutes: number; max_idle_minutes: number; min_scan_interval_minutes: number; max_scan_interval_minutes: number };
  can_manage: boolean;
}

export interface AISettings {
  enabled: boolean;
  key_source: 'none' | 'db' | 'env';
  key_masked?: string;
  can_store: boolean;
  vault_source?: 'file' | 'env' | 'generated';
  vault_error?: string;
  key_error?: boolean;
  can_manage: boolean;
  levels: AILevel[];
  scan_model: string;
  prices_date: string;
  prices: { model: string; in: number; out: number }[];
}

/** Teste da chave (GET /v1/models na Anthropic, sem custo). */
export interface AIKeyTest {
  state: 'ok' | 'invalid' | 'error' | 'no_key';
  status?: number;
}

export interface AIUsageTotal {
  count: number;
  cost_usd: number;
}

/** Consumo da API no mês corrente e últimos usos (GET /api/ai/usage). */
export interface AIUsage {
  month: string;
  all: AIUsageTotal;
  analysis: AIUsageTotal;
  scan: AIUsageTotal;
  recent: { at: string; kind: 'analise' | 'scan'; network_id?: string; device_name: string; model: string; cost_usd: number }[];
}

export type AILevelID = 'rapida' | 'padrao' | 'profunda';

/** Uma CVE avaliada pelo Claude (com a nota do NVD preenchida pelo servidor). */
export interface AIFinding {
  cve_id: string;
  applies: 'sim' | 'provavel' | 'improvavel';
  reason: string;
  plain_explanation: string;
  recommendation: string;
  cvss: number;
  severity: string;
  /** Data em que a CVE entrou no catálogo KEV da CISA (ausente = não está). */
  kev_added?: string;
}

/** Resultado de uma análise (o que a tela mostra depois do envio). */
export interface AIResult {
  summary: string;
  findings: AIFinding[];
  general_recommendations: string[];
  not_verified: string[];
  dropped: string[] | null;
  level: AILevelID;
  served_model: string;
  cost_usd: number;
  yes: number;
  likely: number;
  sent: number;
  analysis_id: number;
  saved: boolean;
}

/** Análise aberta no servidor (Analisar aparelho). */
export interface AnalysisSession {
  id: string;
  state: 'nvd' | 'ready' | 'sending' | 'done';
  network_id: string;
  device_id: string;
  device_name: string;
  lang: 'pt' | 'en';
  queries: string[];
  query_index: number;
  waiting: boolean;
  notes: string[];
  dossier: string[];
  candidates: number;
  texts?: Partial<Record<AILevelID, string>>;
  costs?: Partial<Record<AILevelID, number>>;
  level: AILevelID;
  fixed_bytes: number;
  known: string[] | null;
  system_prompt: string;
  schema: string;
  last_text?: string;
  sent_level?: AILevelID;
  error?: string;
  result?: AIResult;
}

/** Scan ativo com Claude (GET /api/devices/{id}/active-scan). */
export interface ActiveFinding {
  title: string;
  severity: 'alta' | 'media' | 'baixa' | 'info';
  evidence: string;
  plain_explanation: string;
  recommendation: string;
}

export interface ActiveReport {
  summary: string;
  findings: ActiveFinding[];
  not_verified: string[];
  high: number;
  medium: number;
  checks: number;
  served_model: string;
  cost_usd: number;
  analysis_id: number;
  saved: boolean;
}

export interface ActiveRun {
  id: string;
  state: 'running' | 'done' | 'stopped';
  device_id: string;
  device_name: string;
  started_at: string;
  step: string;
  checks: number;
  max_checks: number;
  turns: number;
  cost_usd: number;
  log: { at: string; kind: 'sent' | 'claude' | 'info' | 'error'; text: string }[];
  error?: string;
  report?: ActiveReport;
}

export interface ActiveScanState {
  blocker: '' | 'not_private' | 'is_agent' | 'ai_off' | 'no_agent' | 'kill_switch' | 'ai_not_authorized';
  ip: string;
  agent?: { agent_id: string; hostname?: string; connected: boolean; active_scan_enabled: boolean; last_rejection?: string };
  ai_ready: boolean;
  can_run: boolean;
  run: ActiveRun | null;
}

/** Análise gravada (GET /api/devices/{id}/analyses e /api/analyses/{id}). */
export interface SavedAnalysis {
  id: number;
  network_id: string;
  device_id: string;
  analyzed_at: string;
  level: AILevelID;
  model: string;
  served_model: string;
  status: 'ok' | 'failed';
  error?: string;
  summary: string;
  yes: number;
  likely: number;
  cves_sent: number;
  sent_text: string | null;
  sent_hash: string;
  sent_bytes: number;
  private_warning?: string;
  cost_usd: number;
  text_purged_at?: string;
  result?: AIResult;
}

/** Endereço do relatório A4 de uma verificação (HTML autocontido do servidor). */
export function guideReportURL(net: string, run: number | 'latest', lang: 'pt' | 'en', download = false): string {
  return `/api/networks/${encodeURIComponent(net)}/guide/runs/${run}/report?lang=${lang}` + (download ? '&download=1' : '');
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public body: Record<string, unknown> = {},
  ) {
    super(`${status} ${code}`);
  }
}

export type Fetch = typeof fetch;

async function call<T>(fetchFn: Fetch, method: string, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (body instanceof Blob) {
    init.headers = { ...init.headers, 'Content-Type': 'application/octet-stream' };
    init.body = body;
  } else if (body !== undefined) {
    init.headers = { ...init.headers, 'Content-Type': 'application/json' };
    init.body = JSON.stringify(body);
  }
  const res = await fetchFn(path, init);
  if (res.status === 204) return undefined as T;
  let data: Record<string, unknown> = {};
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    /* corpo vazio ou não-JSON */
  }
  if (!res.ok) {
    throw new ApiError(res.status, typeof data.error === 'string' ? data.error : 'http_' + res.status, data);
  }
  return data as T;
}

export function api(fetchFn: Fetch = (...a) => fetch(...a)) {
  return {
    setup: () => call<{ needs_admin: boolean }>(fetchFn, 'GET', '/api/auth/setup'),
    me: () => call<Me>(fetchFn, 'GET', '/api/me'),
    login: (username: string, password: string) => call<Me>(fetchFn, 'POST', '/api/auth/login', { username, password }),
    logout: () => call<void>(fetchFn, 'POST', '/api/auth/logout', {}),
    changePassword: (current: string, next: string) => call<Me>(fetchFn, 'POST', '/api/me/password', { current, new: next }),
    users: () => call<UsersResponse>(fetchFn, 'GET', '/api/users'),
    audit: (q: AuditQuery, facets = false) =>
      call<AuditResponse>(fetchFn, 'GET', '/api/audit' + auditParams(q, facets ? { facets: '1' } : {})),
    createUser: (username: string, password: string, roles: Record<string, Role>) =>
      call<UserInfo>(fetchFn, 'POST', '/api/users', { username, password, roles }),
    setUserRoles: (id: string, roles: Record<string, Role>) =>
      call<void>(fetchFn, 'PUT', `/api/users/${encodeURIComponent(id)}/roles`, { roles }),
    setUserDisabled: (id: string, disabled: boolean) =>
      call<void>(fetchFn, 'PUT', `/api/users/${encodeURIComponent(id)}/disabled`, { disabled }),
    resetUserPassword: (id: string, password: string) =>
      call<void>(fetchFn, 'POST', `/api/users/${encodeURIComponent(id)}/password`, { password }),
    devices: (net: string) =>
      call<{ devices: Device[] }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/devices`).then((r) => r.devices),
    summary: (net: string) => call<Summary>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/summary`),
    sessionLog: (net: string) => call<SessionLog>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/session-log`),
    agents: (net: string) =>
      call<{ agents: AgentView[]; server_version?: string }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/agents`).then((r) =>
        r.agents.map((a) => ({ ...a, server_version: r.server_version })),
      ),
    sites: () => call<{ sites: Site[]; can_create: boolean }>(fetchFn, 'GET', '/api/sites'),
    createSite: (name: string) => call<{ id: string; name: string }>(fetchFn, 'POST', '/api/sites', { name }),
    exportSite: async (id: string): Promise<Blob> => {
      const res = await fetchFn(`/api/sites/${encodeURIComponent(id)}/export`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      if (!res.ok) throw new ApiError(res.status, 'http_' + res.status);
      return res.blob();
    },
    previewImport: (file: Blob) => call<ImportPreview>(fetchFn, 'POST', '/api/sites/import/preview', file),
    /** only: ids das faixas que entram (de previewImport); vazio = todas. */
    importSite: (file: Blob, name: string, duplicate: boolean, only: string[] = []) => {
      const q = new URLSearchParams();
      for (const id of only) q.append('router', id);
      if (name) q.set('name', name);
      if (duplicate) q.set('duplicate', '1');
      return call<ImportedSite>(fetchFn, 'POST', '/api/sites/import' + (q.size ? `?${q}` : ''), file);
    },
    updateSite: (id: string, d: SiteDetails) => call<{ id: string; name: string }>(fetchFn, 'PUT', `/api/sites/${encodeURIComponent(id)}`, d),
    archiveSite: (id: string, archived: boolean) =>
      call<{ id: string; archived: boolean }>(fetchFn, 'PUT', `/api/sites/${encodeURIComponent(id)}/archived`, { archived }),
    deleteSite: (id: string, name: string) => call<DeletedSite>(fetchFn, 'POST', `/api/sites/${encodeURIComponent(id)}/delete`, { name }),
    siteRouters: (id: string) =>
      call<{ routers: SiteRouter[] }>(fetchFn, 'GET', `/api/sites/${encodeURIComponent(id)}/routers`).then((r) => r.routers),
    setRouterNickname: (id: string, router: string, nickname: string) =>
      call<{ id: string; nickname: string }>(
        fetchFn,
        'PUT',
        `/api/sites/${encodeURIComponent(id)}/routers/${encodeURIComponent(router)}/nickname`,
        { nickname },
      ),
    deleteRouter: (id: string, router: string) =>
      call<DeletedSite>(fetchFn, 'POST', `/api/sites/${encodeURIComponent(id)}/routers/${encodeURIComponent(router)}/delete`, {}),
    confirmRouter: (id: string, router: string) =>
      call<{ id: string }>(fetchFn, 'POST', `/api/sites/${encodeURIComponent(id)}/routers/${encodeURIComponent(router)}/confirm`, {}),
    replaceRouter: (id: string, router: string, oldRouter: string) =>
      call<{ id: string; merged: number; moved: number }>(
        fetchFn,
        'POST',
        `/api/sites/${encodeURIComponent(id)}/routers/${encodeURIComponent(router)}/replace`,
        { old_router_id: oldRouter },
      ),
    moveRouter: (id: string, router: string, networkId: string) =>
      call<{ id: string; network_id: string }>(
        fetchFn,
        'POST',
        `/api/sites/${encodeURIComponent(id)}/routers/${encodeURIComponent(router)}/move`,
        { network_id: networkId },
      ),
    pairingInfo: (net: string) => call<PairingInfo>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/agent-tokens`),
    issuePairingToken: (net: string, label: string, ttlHours: number) =>
      call<IssuedToken>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/agent-tokens`, { label, ttl_hours: ttlHours }),
    cancelPairingToken: (net: string, id: string) =>
      call<void>(fetchFn, 'DELETE', `/api/networks/${encodeURIComponent(net)}/agent-tokens/${encodeURIComponent(id)}`, {}),
    revokeAgent: (net: string, agent: string) =>
      call<void>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/agents/${encodeURIComponent(agent)}/revoke`, {}),
    scan: (net: string) => call<{ scans: unknown[] }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/scan`, {}),
    probe: (net: string, deviceId: string, mode: ProbeMode = 'quick') =>
      call<{ probes: { agent_id: string; probe_id: string; targets: number; mode: ProbeMode }[] }>(
        fetchFn,
        'POST',
        `/api/networks/${encodeURIComponent(net)}/probe`,
        { ...(deviceId ? { device_id: deviceId } : {}), ...(mode !== 'quick' ? { mode } : {}) },
      ),
    history: (device: string, period: '24h' | '7d') =>
      call<{ lines: HistoryLine[] }>(fetchFn, 'GET', `/api/devices/${encodeURIComponent(device)}/history?period=${period}`).then(
        (r) => r.lines,
      ),
    editDevice: (device: string, body: DeviceEdit) =>
      call<{ changed: number }>(fetchFn, 'PUT', `/api/devices/${encodeURIComponent(device)}`, body),
    setFavorite: (device: string, favorite: boolean) =>
      call<{ changed: number }>(fetchFn, 'PUT', `/api/devices/${encodeURIComponent(device)}`, { favorite }),
    renameNetwork: (net: string, name: string) =>
      call<{ id: string; name: string }>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}`, { name }),
    autoScan: (net: string) =>
      call<{ enabled: boolean }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/auto-scan`).then((r) => r.enabled),
    setAutoScan: (net: string, enabled: boolean) =>
      call<{ enabled: boolean }>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/auto-scan`, { enabled }).then((r) => r.enabled),
    scanAuth: (net: string) =>
      call<ScanAuthState>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/scan-auth`),
    setScanAuth: (net: string, answer: ScanAuthAnswer) =>
      call<ScanAuthState>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/scan-auth`, answer),
    about: () => call<About>(fetchFn, 'GET', '/api/about'),
    prefs: () => call<{ prefs: Record<string, string> }>(fetchFn, 'GET', '/api/me/prefs').then((r) => r.prefs),
    setPref: (key: string, value: string) => call<void>(fetchFn, 'PUT', '/api/me/prefs', { key, value }),
    events: (net: string, period: '24h' | '7d') =>
      call<EventsResponse>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/events?period=${period}`),
    markEventsRead: (net: string, until: string) =>
      call<void>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/events/read`, { until }),
    approvals: (net: string) => call<Approvals>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/approvals`),
    approveAll: (net: string, body: { approved_by: string; technician: string; note: string }) =>
      call<{ device_count: number }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/approvals/baseline`, body),
    setApproval: (
      device: string,
      body: { status: Exclude<ApprovalStatus, 'pending'>; decided_by?: string; note?: string; name?: string; owner?: string },
    ) => call<void>(fetchFn, 'POST', `/api/devices/${encodeURIComponent(device)}/approval`, body),
    merge: (net: string, body: { from: string; to: string; why: MergeWhy[] }) =>
      call<void>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/merges`, body),
    routers: (net: string) =>
      call<{ routers: RouterInfo[] }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/router`).then((r) => r.routers),
    checkRouter: (net: string, routerId: string, publicIP: boolean) =>
      call<{ checks: unknown[] }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/router/check`, {
        router_id: routerId,
        public_ip: publicIP,
      }),
    addExpectedDNS: (net: string, routerId: string, ips: string[]) =>
      call<{ expected_dns: string[] }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/router/expected-dns`, {
        router_id: routerId,
        ips,
      }),
    setRouterManual: (net: string, routerId: string, item: 'wps' | 'wpa', checked: boolean) =>
      call<{ checked_at: string }>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/router/manual`, {
        router_id: routerId,
        item,
        checked,
      }),
    setRouterFirmware: (net: string, routerId: string, f: { vendor?: string; model?: string; version?: string }) =>
      call<{ firmware: RouterFirmware }>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/router/firmware`, {
        router_id: routerId,
        ...f,
      }),
    routerVulnsPreview: (net: string, routerId: string) =>
      call<FirmwarePreview>(
        fetchFn,
        'GET',
        `/api/networks/${encodeURIComponent(net)}/router/vulns/preview?router_id=${encodeURIComponent(routerId)}`,
      ),
    startRouterVulns: (net: string, routerId: string) =>
      call<FirmwarePreview>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/router/vulns`, { router_id: routerId }),
    isolation: (net: string) => call<Isolation>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/isolation`),
    runIsolation: (net: string, guestName: string, detectOnly: boolean) =>
      call<{ test_id: string }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/isolation/test`, {
        guest_name: guestName,
        detect_only: detectOnly,
      }),
    setGuestNA: (net: string, reason: string) =>
      call<void>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/isolation/not-applicable`, { reason }),
    indicators: (net: string) => call<Indicators>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/indicators`),
    risks: (net: string) => call<Risks>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/risks`),
    checkRisks: (net: string) => call<{ checks: unknown[] }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/risks/check`, {}),
    priorities: (net: string) => call<Priorities>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/priorities`),
    refreshPriorities: (net: string) =>
      call<PriorityDue>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/priorities/refresh`, {}),
    setInternetConsent: (net: string, allow: boolean) =>
      call<void>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/risks/internet-consent`, { allow }),
    vendors: () =>
      call<{
        info: VendorsInfo;
        sources: VendorSource[];
        can_update: boolean;
        min_prefixes: number;
        auto: VendorsAuto;
        auto_days: number;
      }>(fetchFn, 'GET', '/api/vendors'),
    setVendorsAuto: (enabled: boolean) => call<VendorsAuto>(fetchFn, 'PUT', '/api/vendors/auto', { enabled }),
    vendorsDownload: () => call<VendorsResult>(fetchFn, 'POST', '/api/vendors/download', {}),
    vendorsImport: (files: { name: string; text: string }[]) => call<VendorsResult>(fetchFn, 'POST', '/api/vendors/import', { files }),
    recordExport: (net: string, body: { kind: 'devices' | 'history'; format: 'excel' | 'standard'; count: number; device?: string }) =>
      call<void>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/export`, body),
    dhcp: (net: string) =>
      call<{ last: DHCPCompare | null; goal: number }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/dhcp`),
    compareDHCP: (net: string, fileName: string, text: string) =>
      call<DHCPCompare>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/dhcp/compare`, { file_name: fileName, text }),
    guide: (net: string) => call<Guide>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/guide`),
    setGuideSkip: (net: string, step: number, reason: string) =>
      call<void>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/guide/skip`, { step, reason }),
    setGuideMark: (net: string, text: string) =>
      call<void>(fetchFn, 'PUT', `/api/networks/${encodeURIComponent(net)}/guide/passwords`, { text }),
    concludeGuide: (net: string, body: { technician: string; client: string; reason: string }) =>
      call<{ run: GuideRun; snapshot: Guide }>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/guide/conclude`, body),
    guideRuns: (net: string) => call<{ runs: GuideRun[] }>(fetchFn, 'GET', `/api/networks/${encodeURIComponent(net)}/guide/runs`),
    params: () => call<ServerParams>(fetchFn, 'GET', '/api/params'),
    setParams: (p: { idle_minutes: number; scan_interval_minutes: number }) => call<ServerParams>(fetchFn, 'PUT', '/api/params', p),
    aiSettings: () => call<AISettings>(fetchFn, 'GET', '/api/ai/settings'),
    setAIEnabled: (enabled: boolean) => call<AISettings>(fetchFn, 'PUT', '/api/ai/settings', { enabled }),
    setAIKey: (key: string) => call<AISettings>(fetchFn, 'PUT', '/api/ai/key', { key }),
    deleteAIKey: () => call<AISettings>(fetchFn, 'DELETE', '/api/ai/key', {}),
    testAIKey: () => call<AIKeyTest>(fetchFn, 'POST', '/api/ai/key/test', {}),
    aiUsage: (net?: string) => call<AIUsage>(fetchFn, 'GET', '/api/ai/usage' + (net ? `?network=${encodeURIComponent(net)}` : '')),
    startAnalysis: (deviceId: string, lang: 'pt' | 'en') =>
      call<AnalysisSession>(fetchFn, 'POST', `/api/devices/${encodeURIComponent(deviceId)}/analysis`, { lang }),
    analysisSession: (sid: string) => call<AnalysisSession>(fetchFn, 'GET', `/api/ai/analyses/${encodeURIComponent(sid)}`),
    sendAnalysis: (sid: string, level: AILevelID, text: string) =>
      call<AnalysisSession>(fetchFn, 'POST', `/api/ai/analyses/${encodeURIComponent(sid)}/send`, { level, text }),
    cancelAnalysis: (sid: string) => call<void>(fetchFn, 'DELETE', `/api/ai/analyses/${encodeURIComponent(sid)}`, {}),
    activeScan: (deviceId: string) => call<ActiveScanState>(fetchFn, 'GET', `/api/devices/${encodeURIComponent(deviceId)}/active-scan`),
    startActiveScan: (deviceId: string, lang: string) =>
      call<ActiveRun>(fetchFn, 'POST', `/api/devices/${encodeURIComponent(deviceId)}/active-scan`, { lang, authorized: true }),
    stopActiveScan: (deviceId: string) => call<void>(fetchFn, 'POST', `/api/devices/${encodeURIComponent(deviceId)}/active-scan/stop`, {}),
    deviceAnalyses: (deviceId: string) => call<SavedAnalysis[]>(fetchFn, 'GET', `/api/devices/${encodeURIComponent(deviceId)}/analyses`),
    savedAnalysis: (id: number) => call<SavedAnalysis>(fetchFn, 'GET', `/api/analyses/${id}`),
    rejectMerge: (net: string, a: string, b: string) =>
      call<void>(fetchFn, 'POST', `/api/networks/${encodeURIComponent(net)}/merge-rejects`, { a, b }),
  };
}

export type Api = ReturnType<typeof api>;
