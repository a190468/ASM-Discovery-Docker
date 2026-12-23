# proto/ — protocolo agente ↔ servidor, v1

Contrato versionado entre `asm-agent` e `asm-server` ([ARCHITECTURE.md §6.2 e §6.5](../docs/ARCHITECTURE.md)).
Este diretório é um módulo Go sem dependências externas, usado pelo `server/` e pelo
`agent/` (via `replace` no `go.mod`), para que os dois lados compilem contra o mesmo
contrato. Os testes `TestContract*` e os vetores em [`testdata/v1/`](testdata/v1) travam o
formato do fio.

## Transporte

```mermaid
sequenceDiagram
    participant A as asm-agent
    participant S as asm-server (:8443)

    Note over A,S: 1ª execução: pareamento (HTTPS, servidor autenticado por CA ou pin)
    A->>A: gera chave ECDSA P-256 (nunca sai do agente)
    A->>S: POST /v1/enroll {token de uso único, CSR}
    S-->>A: {agent_id, certificado de cliente (CN = agent_id)}

    Note over A,S: Sessão (WSS + mTLS, TLS 1.3)
    A->>S: HELLO {proto_min, proto_max, agent_version, active_scan_enabled, buffered}
    alt há versão comum
        S-->>A: HELLO_ACK {proto, agent_id, heartbeat_seconds}
        A->>S: RESULT … (reenvio do buffer, em ordem)
        S-->>A: POLICY (assinado)
        S-->>A: PING (assinado)
        A->>S: CMD_ACK {accepted | rejected + code}
        A->>S: RESULT {kind: pong}
        S-->>A: ACK {result_ids}
        loop a cada heartbeat_seconds
            A->>S: HEARTBEAT {uptime, buffered, dropped}
        end
    else sem versão comum
        S-->>A: UPGRADE_REQUIRED {server_proto_min, server_proto_max}
        Note over A: segue coletando offline (buffer) e tenta de novo com backoff máximo
    end
```

- **Conexão outbound:** o agente sempre abre a conexão. Nada escuta no agente.
- **Autenticação do servidor:** `ASM_SERVER_CA_FILE` (CA interna; substitui as CAs do
  sistema) e/ou `ASM_SERVER_PIN` (`sha256/<base64>` da chave pública do servidor). Sem um
  dos dois o agente não sobe.
- **Autenticação do agente:** certificado de cliente emitido pela CA interna no
  pareamento. O `agent_id` vem do CN do certificado, nunca de um campo da mensagem.
- **Token de pareamento:** uso único, guardado só como hash. Token recusado não é tentado
  de novo: o operador precisa gerar outro.
- **Renovação do certificado:** `POST /v1/renew`, sem corpo, no mesmo listener. O
  certificado de cliente ainda válido diz quem é o agente e prova a posse da chave. A
  resposta é `{agent_id, cert_pem}`: mesmo `agent_id`, mesma chave, mais 365 dias. O agente
  pede no último terço da validade (cerca de 4 meses antes) e tenta de novo a cada hora se
  falhar. Sem certificado: 401; agente removido: 403; vencido: o TLS recusa, e só um novo
  pareamento resolve. Servidor antigo responde 404, e o agente segue com o atual.
- **Reconexão:** backoff exponencial de 1 s a 60 s com jitter de ±20%. A sessão cai se o
  servidor não responder ao ping do WebSocket; o servidor derruba o agente após 90 s sem
  mensagens.

## Envelope

Toda mensagem é um objeto JSON:

| Campo | Tipo | Obrigatório | Descrição |
| :--- | :--- | :--- | :--- |
| `type` | string | sim | Tipo da mensagem (tabela abaixo) |
| `proto` | int | sim | Versão do protocolo da mensagem |
| `id` | string | sim | Único por mensagem. Em comandos, volta em `CMD_ACK.cmd_id` |
| `ts` | int64 | sim | Emissão, em ms Unix |
| `exp` | int64 | comandos | Validade, em ms Unix. `exp - ts` ≤ 5 min |
| `nonce` | string | comandos | Contra replay |
| `to` | string | comandos | `agent_id` de destino |
| `kid` | string | comandos | Id da chave de comando: 16 hex do SHA-256 da chave pública |
| `sig` | string | comandos | Ed25519, base64url sem padding |
| `payload` | objeto | conforme o tipo | Conteúdo do tipo, coberto byte a byte pela assinatura |

Campos novos entram como opcionais e todo receptor ignora campos que não conhece. Remover
um campo ou mudar seu significado exige nova versão maior.

## Mensagens

| Tipo | Sentido | Assinada | Payload |
| :--- | :--- | :--- | :--- |
| `HELLO` | agente → servidor | não | `agent_version`, `proto_min`, `proto_max`, `active_scan_enabled`, `buffered` |
| `HEARTBEAT` | agente → servidor | não | `uptime_seconds`, `buffered`, `dropped` e, opcionais, `activity` (`idle`, `scanning`, `probing`), `next_scan_at` (ms Unix), `scan_interval_seconds` e `auto_scan_paused` do scheduler local. O agente manda um extra quando a atividade muda |
| `RESULT` | agente → servidor | não | `result_id`, `cmd_id?`, `kind` (`pong`, `scan`, `probe`, `router`, `risk`, `isolation`, `active_check`), `observed_at`, `data` |
| `PROBE_PROGRESS` | agente → servidor | não | `probe_id`, `cmd_id`, `done`, `total`, `open` (efêmero: sem buffer e sem `ACK`; o servidor repassa à UI como `probe_progress`) |
| `CMD_ACK` | agente → servidor | não | `cmd_id`, `status` (`accepted`/`rejected`), `code`, `reason` |
| `HELLO_ACK` | servidor → agente | não | `proto`, `agent_id`, `heartbeat_seconds` |
| `UPGRADE_REQUIRED` | servidor → agente | não | `server_proto_min`, `server_proto_max` |
| `ACK` | servidor → agente | não | `result_ids` |
| `POLICY` | servidor → agente | **sim** | `scan_interval_seconds`, `allowed_cidrs`, `max_targets_per_cmd`, `max_concurrent_conns`, `allowed_ports`, `active_scan_enabled` e, opcional, `auto_scan_paused` (interruptor "Repetir a cada 10 min" da rede; o servidor reenvia a POLICY quando ele muda) |
| `PING` | servidor → agente | **sim** | `{}` |
| `RUN_SCAN` | servidor → agente | **sim** | `scan_id`, `cidrs` |
| `EXEC_ACTIVE_CHECK` | servidor → agente | **sim** | `check` (`tcp_connect`, `banner_grab`, `http_get`), `target`, `port`, `timeout_ms`, e só no `http_get` `path` (lista fixa do agente) e `https` |
| `PROBE_PORTS` | servidor → agente | **sim** | `probe_id`, `targets` (IPs), `tcp_ports?`, `udp_ports?` (subconjunto do catálogo; vazio = as portas do modo), `mode?` (`quick`, `standard` ou `deep`; vazio = `quick`) |
| `ROUTER_CHECK` | servidor → agente | **sim** | `check_id`, `gateway_ip`, `public_ip?` (pede o IP público; só vale com `internet_lookup_enabled: true` na política local) |
| `RISK_CHECK` | servidor → agente | **sim** | `check_id`, `tasks[]` (`ip`, `check`, `port`; no máximo 4096), `public_ip?` (como no `ROUTER_CHECK`) |
| `ISOLATION_TEST` | servidor → agente | **sim** | `test_id`, `detect_only?` (só descobre a interface de visitantes, sem alvos), `targets[]` (`ip`, `ports[]`; no máximo 61 alvos e 3 portas TCP cada) |

Mensagens agente → servidor dispensam assinatura porque o canal já é autenticado pelo
certificado mTLS do agente. Mensagens servidor → agente sem assinatura não mandam o
agente fazer nada na rede. Exemplos de cada uma estão em
[`testdata/v1/messages.jsonl`](testdata/v1/messages.jsonl).

`RUN_SCAN` roda o Discovery Collector do agente e devolve um `RESULT` com `kind: scan`
(o `SCAN_RESULT`). Com `cidrs` vazio (o "Varrer agora" antes de o servidor conhecer as
sub-redes do agente), o agente escolhe sozinho as sub-redes IPv4 das próprias interfaces,
cortando em /24 (a do host) as maiores que /22, e só usa as que a política local permite
inteiras; sem nenhuma, recusa com `policy_denied`. O `SCAN_RESULT` traz em `cidrs` as
sub-redes escolhidas. Agentes anteriores recusam `cidrs` vazio. `PROBE_PORTS` roda o Controlled Port Prober, manda `PROBE_PROGRESS`
durante a sondagem e devolve um `RESULT` com `kind: probe` (o `PROBE_RESULT`).
`ROUTER_CHECK` verifica o roteador (só leitura) e devolve um `RESULT` com `kind: router` (o
`ROUTER_RESULT`, abaixo). `RISK_CHECK` roda as checagens do Centro de Riscos e devolve um `RESULT` com
`kind: risk` (o `RISK_RESULT`, abaixo). `ISOLATION_TEST` testa, pela interface de visitantes, se a rede de
visitantes alcança a principal e devolve um `RESULT` com `kind: isolation` (o `ISOLATION_RESULT`, abaixo). `EXEC_ACTIVE_CHECK` roda uma verificação do Scan Ativo e devolve um `RESULT` com `kind: active_check` (o `ACTIVE_CHECK_RESULT`, abaixo).

### `ACTIVE_CHECK_RESULT` (`RESULT.data` de `kind: active_check`)

Uma verificação do Scan Ativo, como na v0.8.5. Nenhuma envia senha nem exploit:

| `check` | O que faz | Prazo padrão |
| :--- | :--- | :--- |
| `tcp_connect` | Abre e fecha uma conexão TCP, sem enviar nada | 2,5 s |
| `banner_grab` | Conecta e lê o que o serviço manda sozinho, até 1 KB, sem enviar nada | 3,5 s |
| `http_get` | `GET` sem login nem cookie, sem seguir redirecionamento, num caminho da lista fixa (`/`, `/robots.txt`, `/index.html`, `/login.html`, `/login.htm`, `/admin`, `/cgi-bin/luci`, `/description.xml`, `/rootDesc.xml`, `/setup.xml`, `/server-status`, `/.well-known/security.txt`). Com `https: true` aceita certificado autoassinado. **Nunca na porta 9100** (impressão crua: a impressora imprimiria o pedido) | 8 s |

`timeout_ms` troca o prazo (no máximo 10 s, teto local). O guard recusa com `REJECTED` o que estiver fora da política (kill-switch `active_scan_enabled`, `allowed_cidrs`, `denied_cidrs`, `allowed_ports`), caminho fora da lista, `http_get` na 9100 e `path`/`https` em outra verificação. A lista de caminhos e a trava da 9100 ficam no agente: o servidor não consegue ampliá-las.

Campos: `check`, `port`, `path?`, `https?`, `state` (`open`, `closed`, `no_response`, `banner`, `http` ou `error`), `status?` (HTTP), `headers?` (só `Server`, `WWW-Authenticate`, `X-Powered-By`, `Content-Type`, `Location`, até 200 caracteres cada), `title?` (até 200), `body?` (começo da página, até 1500), `banner?` (até 1 KB), `truncated?`, `error?` e `elapsed_ms`. **Todo texto vindo do aparelho sai limpo do agente**, antes de deixar a rede local: só ASCII imprimível (CR vira espaço, o resto vira ponto), o IP do alvo e qualquer IPv4 viram `[IP]`, e MAC vira `[MAC]`. O servidor ainda trata esse texto como não confiável ao mandá-lo para a IA.

### `SCAN_RESULT` (`RESULT.data` de `kind: scan`)

Tipos em [`messages.go`](messages.go) (`ScanResult`, `ScanScope`, `ScanDevice`). Exemplo
completo em [`testdata/v1/scan_result.json`](testdata/v1/scan_result.json).

| Campo | Descrição |
| :--- | :--- |
| `scan_id`, `cidrs` | Os do `RUN_SCAN` |
| `started_at`, `finished_at` | ms Unix, relógio do agente |
| `scopes[]` | Um por interface do host que cruza os alvos: `interface`, `subnet`, `agent_ip`, `agent_mac`, `gateway_ip`, `gateway_mac`, `swept` (o ARP ativo rodou), `devices[]` e, opcional, `stats` (diagnóstico para o log da sessão: `packets_mdns`, `packets_ssdp`, `packets_netbios`, `packets_wsd`, `socket_errors`, `last_socket_error`, `arp_table`, `arp_sweep`). Interfaces de container e virtualização do host (`docker0`, `br-<id>`, `veth*`… ver `IsVirtualInterface`) nunca viram escopo |
| `devices[]` | `ip`, `mac`, `vendor` (OUI), `private_mac` (bit LAA), `is_gateway`, `sources` (`self`, `arp_table`, `arp_sweep`, `mdns`, `ssdp`, `netbios`, `wsd`) e, quando houver, `mdns`, `ssdp`, `netbios`, `wsd` com os sinais de identidade. Em `ssdp`, `friendly_name`, `manufacturer`, `model_name`, `model_number` e `device_type` vêm do XML de descrição UPnP (só buscado no próprio IP que respondeu). `rtt_ms` é o tempo de resposta medido na descoberta (primeira resposta a NBSTAT ou mDNS direto, em ms com 1 casa); ausente se o aparelho não respondeu a nenhuma das duas |
| `session_seq` | Opcional: ordem da varredura desde que o processo do agente começou (o "Varredura N desta sessão" do log) |
| `warnings[]` | Falhas parciais. Uma varredura com avisos vale para o que foi coletado; se falhou inteira, `scopes` vem vazio e o motivo fica aqui |

Só aparecem aparelhos dentro dos `cidrs` pedidos. O servidor não deve tratar como
"ausente" um aparelho de um escopo com `swept: false`, porque nesse caso só as fontes
passivas rodaram.

### `PROBE_RESULT` (`RESULT.data` de `kind: probe`)

Tipos em [`messages.go`](messages.go) (`ProbeResult`, `ProbeTarget`, `ProbeUDP`). Exemplo
completo em [`testdata/v1/probe_result.json`](testdata/v1/probe_result.json).

| Campo | Descrição |
| :--- | :--- |
| `probe_id` | O do `PROBE_PORTS` |
| `started_at`, `finished_at` | ms Unix, relógio do agente |
| `catalog` | Versão do catálogo de portas do agente (`agent/internal/prober/catalog.yaml`) |
| `mode` | Modo da sondagem (`quick`, `standard` ou `deep`); ausente em agentes antigos = `quick` |
| `tcp_ports`, `udp_ports` | Portas de fato sondadas, já filtradas pelo catálogo e por `allowed_ports`. Porta fora daqui **não foi testada** e não deve virar "fechada" |
| `targets[]` | `ip`, `responsive` (deu sinal de vida na rodada), `tcp_open` (handshake completo), `tcp_closed` (RST), `tcp_filtered` (sem resposta) e `udp[]` |
| `udp[]` | Só serviços que respondem ou já responderam: `port`, `service`, `state` (`open` ou `stopped_responding`), `misses` (rodadas seguidas sem resposta com o aparelho vivo) e `last_response_at` |
| `skipped[]` | Portas pedidas e não sondadas, com o motivo (fora do catálogo, fora de `allowed_ports`) |
| `warnings[]` | Falhas parciais (ex.: sondagem interrompida pelo teto de tempo) |

Regra das 2 falhas (como no original): o agente guarda localmente, por aparelho (MAC), quais
serviços UDP já responderam. Falha só conta quando o aparelho deu sinal de vida na rodada
(alguma TCP aberta ou recusada, ou outro UDP respondeu). Uma falha isolada mantém
`state: open` com `misses: 1`; a 2ª seguida gera `stopped_responding` (uma vez só). O
servidor pode tratar `stopped_responding` como evento sem contar falhas por conta própria.
Aparelho com `responsive: false` estava dormindo ou fora: o servidor não deve gerar "porta
fechou" a partir dessa rodada.

## Assinatura de comandos

A chave de comando é **Ed25519** e é separada da chave TLS (ECDSA, da CA interna): roubar o
certificado do servidor não permite comandar agentes. O servidor a guarda em
`ASM_COMMAND_KEY_FILE` (padrão `/var/lib/asm-server/keys/command.key`); o agente confia nas
chaves públicas de `ASM_COMMAND_PUBKEY_FILE`, que pode ter mais de uma para rotação.

Bytes assinados: cada campo abaixo, nesta ordem, prefixado pelo tamanho em `uint32`
big-endian:

```
"asm-discovery/command/v1" | type | proto | id | ts | exp | nonce | to | kid | payload
```

`proto`, `ts` e `exp` vão como inteiros decimais em texto. `payload` vai com os bytes exatos
do fio. O vetor de referência está em
[`testdata/v1/signed_run_scan.json`](testdata/v1/signed_run_scan.json) (chave com semente
`0x42` repetida 32 vezes).

## O que o agente confere antes de executar

Na ordem, cada falha gera `CMD_ACK` com `status: rejected`, um `code` e um registro no
log local do agente:

| Verificação | `code` |
| :--- | :--- |
| Tipo é um comando conhecido | `unknown_type` |
| Tem assinatura | `unsigned` |
| `kid` é de uma chave confiável | `unknown_key` |
| Assinatura confere | `bad_signature` |
| `proto` igual ao da sessão | `proto_mismatch` |
| `to` é este agente | `wrong_agent` |
| Tem `nonce` e `exp` | `bad_payload` |
| `exp - ts` entre 0 e 5 min | `ttl_too_long` |
| Não expirou (tolerância de 60 s de relógio) | `expired` |
| Não foi emitido no futuro | `not_yet_valid` |
| Não foi emitido antes do início do processo | `expired` |
| `nonce` inédito | `replay` |
| Payload válido | `bad_payload` |
| Alvos dentro de `allowed_cidrs`, fora de `denied_cidrs`, dentro dos limites | `policy_denied` |
| Scan Ativo ligado na política local (só `EXEC_ACTIVE_CHECK`) | `kill_switch` |

Em `PROBE_PORTS`, portas fora de `allowed_ports` não recusam o comando: são puladas e
aparecem em `skipped`. O limite por aparelho é o `max_concurrent_conns` efetivo.

A política efetiva é a **interseção** da política local
([`deploy/agent/policy.yaml`](../deploy/agent/policy.yaml)) com o `POLICY` do servidor: o
servidor só restringe sub-redes, limites e portas, e não consegue ligar o kill-switch.

## Buffer e idempotência

Todo `RESULT` é gravado no buffer local (`$ASM_DATA_DIR/buffer.db`, SQLite em WAL com
`synchronous=FULL`) antes de sair, e só é apagado depois do `ACK`. Ao reconectar, o agente
reenvia o buffer em ordem, em páginas de 64, antes de liberar os envios ao vivo. A entrega
é *at-least-once*: o servidor deduplica por `result_id` e confirma inclusive os
duplicados. Limites: 7 dias ou 200 MB, descartando os mais antigos na mesma transação da
gravação e contando a perda em `HEARTBEAT.dropped` (persistido no banco).

### `ROUTER_RESULT` (`RESULT.data` de `kind: router`)

Tipos em [`messages.go`](messages.go) (`RouterResult`, `UPnPMapping`, `RouterDNS`, `PublicIPInfo`). Exemplo
completo em [`testdata/v1/router_result.json`](testdata/v1/router_result.json). Regras do RouterChecker da
v0.8.5. O agente só lê: nunca manda `AddPortMapping` nem `DeletePortMapping`.

| Campo | Descrição |
| :--- | :--- |
| `check_id`, `gateway_ip` | Os do `ROUTER_CHECK` |
| `gateway_is_default` | `gateway_ip` é a rota padrão de alguma interface do host. Com `false` o agente não fala com ele |
| `upnp` | `yes` (o gateway respondeu ao M-SEARCH IGD unicast em `:1900`), `no` (sem resposta em 3 s) ou `skipped` (não testado: 1900 fora de `allowed_ports` ou gateway que não é a rota padrão) |
| `server`, `location` | Da resposta SSDP, aceita só do IP do gateway |
| `friendly_name`, `manufacturer`, `model_name`, `model_number` | Do XML de descrição, buscado só se o `LOCATION` aponta para o gateway |
| `service_type`, `wan_ip` | Serviço WAN usado (`WANIPConnection` preferido, ou `WANPPPConnection`) e o `GetExternalIPAddress` dele (pode ser IP de CGNAT) |
| `maps_done`, `maps[]` | Regras lidas com `GetGenericPortMappingEntry` de 0 a 63: `external_port`, `protocol`, `internal_port`, `internal_client`, `enabled`, `description`, `remote_host`, `lease_seconds`. `maps_done: true` só quando a lista foi até o fim (HTTP 500, erro 713, ou o teto de 64); com `false` o servidor não resolve achados de regras que não vieram |
| `dns` | `source` (`resolv_conf`), `file` lido, `servers[]` (`ip` IPv4 e `ptr`) e `loopback_only` quando o arquivo só tinha resolvedor local (ex.: `127.0.0.53`). O agente tenta `/run/systemd/resolve/resolv.conf` (se montado) e depois `/etc/resolv.conf`. A classificação (roteador, rede local, conhecido, provedor, desconhecido) é do servidor |
| `public_ip` | `status` `ok` (com `ip`), `error` (com `error`), `disabled` (política local) ou `not_requested` |
| `notes[]` | Observações para o técnico (ex.: "descrição UPnP não abriu (HTTP 404)") |

### `RISK_RESULT` (`RESULT.data` de `kind: risk`)

Tipos em [`messages.go`](messages.go) (`RiskCheck`, `RiskTask`, `RiskResult`, `RiskTaskResult`). Exemplo
completo em [`testdata/v1/risk_result.json`](testdata/v1/risk_result.json). Regras do RiskChecker da
v0.8.5: sem senha, sem exploit, só nas portas que o servidor mandou. O guard recusa checagem
desconhecida, IP fora de `allowed_cidrs` (ou em `denied_cidrs`) e porta inválida; porta fora de
`allowed_ports` não roda e volta em `skipped`. O kill-switch do Scan Ativo não se aplica.

| `check` | O que o agente faz | Prazo |
| :--- | :--- | :--- |
| `telnet`, `ftp` | Conecta e lê até 512 B do anúncio (só ASCII imprimível, 160 caracteres) | 4 s |
| `adb` | Só conecta | 3 s |
| `smb1` | Manda um Negotiate SMB1 só com o dialeto "NT LM 0.12" e diz se foi aceito | 5 s |
| `http_admin` | `GET / HTTP/1.0` sem seguir redirecionamento; status, `Location`, `WWW-Authenticate`, `<title>` e se há campo de senha | 6 s |
| `tls` | Validade e emissor do certificado (sem validar a cadeia) e se o serviço aceita um aperto de mão só com TLS 1.0 | 20 s |
| `snmp_public` | GetRequest de `sysDescr` com a comunidade `public` (v2c e v1), 1 reenvio após 1 s | 3 s |
| `upnp_igd` | M-SEARCH unicast pelo `InternetGatewayDevice` | 3 s |

| Campo | Descrição |
| :--- | :--- |
| `check_id`, `started_at`, `finished_at` | Do `RISK_CHECK` e do relógio do agente (ms Unix) |
| `tasks[]` | Por checagem: `ip`, `check`, `port`, `reached` (TCP: conectou ou recusou; timeout = `false`. UDP: sempre `true` quando a consulta saiu), `connected`, `banner`, `smb1`, `http`, `tls`, `snmp_reply`, `snmp_descr`, `upnp`, `error` |
| `public_ip` | Como no `ROUTER_RESULT`: `ok` (com `ip`), `error`, `disabled` (política local) ou `not_requested` |
| `skipped[]` | Checagens que a política local barrou (porta fora de `allowed_ports`) |

O servidor decide gravidade e confiança, resolve achados abertos cuja checagem chegou ao fim
e não os achou de novo, e consulta o Shodan InternetDB com o `public_ip` se a rede consentiu.

### `ISOLATION_RESULT` (`RESULT.data` de `kind: isolation`)

Tipos em [`messages.go`](messages.go) (`IsolationTest`, `IsolationTarget`, `IsolationResult`,
`IsolationTargetResult`); exemplo no [`messages.jsonl`](testdata/v1/messages.jsonl). Regras do teste de
isolamento da v0.8.5 (ping + até 3 portas TCP por aparelho da rede principal). O agente usa a interface
listada em `guest_interfaces` na política local e monta os quadros à mão (AF_PACKET, só `NET_RAW`):
ICMP echo e SYN vão para o MAC do roteador de visitantes (ou direto, por ARP, se o alvo estiver na faixa
da interface), sem depender da tabela de rotas do host. Na mesma faixa, quem não responde ao ARP (3 passadas)
é tentado também pelo roteador. Antes do teste, o agente confere por ARP, pela interface da rede principal,
quais alvos estão no ar. Nada é enviado com `detect_only`. O guard
recusa alvo fora de `allowed_cidrs` (ou em `denied_cidrs`) e porta inválida.

| Campo | Descrição |
| :--- | :--- |
| `test_id`, `detect_only`, `started_at`, `finished_at` | Do `ISOLATION_TEST` e do relógio do agente (ms Unix) |
| `error`, `detail` | `no_guest_interface` (nada em `guest_interfaces`, ou interface fora do ar), `no_address` (sem IPv4), `no_gateway` (sem rota padrão ou o roteador não respondeu ao ARP), `socket` |
| `interface`, `guest_ip`, `guest_subnet`, `guest_gateway_ip`, `guest_gateway_mac` | Onde a interface de visitantes está. O servidor compara faixa e MAC com o roteador principal para dizer se ela está mesmo em outra rede |
| `ssid` | Nome do Wi-Fi em que a interface está (nl80211). Ausente em cabo, VLAN ou se não deu para ler |
| `targets[]` | Por alvo: `ip`, `ping` (respondeu ao echo), `open[]` (portas que devolveram SYN-ACK), `seen_mac` (alvo na mesma faixa: o MAC que respondeu ao ARP), `seen_macs[]` (todos, se mais de um respondeu), `via_gateway` (mesma faixa, sem resposta ao ARP: a tentativa foi pelo roteador), `online` (respondeu ao ARP pela interface principal na hora do teste; ausente = não verificado), `skipped[]` (portas barradas por `allowed_ports`) |
