# Checklist manual — descoberta e sondagem de portas em LAN real (Marco 1)

O CI cobre a descoberta com pcaps gerados pelo Scapy e fixtures de `/proc`
(`agent/internal/discovery/testdata/`), e a sondagem de portas com servidores TCP/UDP falsos
(`agent/internal/prober/`). Este checklist cobre o que só uma LAN de verdade prova: acesso
L2 dentro do Docker, `NET_RAW` bastando, aparelhos reais respondendo e IoT frágil
aguentando a sondagem. Rode a cada mudança relevante em `agent/internal/discovery/` ou
`agent/internal/prober/` e antes de fechar o Marco 1.

## Ambiente

- Host **Linux com acesso L2** à LAN: bare metal, VM em *bridge* ou Raspberry Pi.
  Docker Desktop (macOS/Windows) e VM em NAT **não servem**.
- Rodar em pelo menos: Debian 12 ou Ubuntu 24.04 (amd64) e Raspberry Pi OS 64-bit (arm64).
  Isso também valida a premissa "`NET_RAW` basta" (ARCHITECTURE §9).
- Na LAN, idealmente: roteador com UPnP, um celular com MAC privado ligado, um Chromecast
  ou TV, uma impressora de rede, um Mac e um PC Windows (ou Samba com `wsdd`).
- Para a sondagem de portas, idealmente também: uma lâmpada ou tomada Wi-Fi barata (o caso
  frágil que o rate-limit protege), uma câmera IP ou DVR, um NAS e um roteador com SNMP
  ligado (ou `snmpd` num Linux).
- Ferramentas de referência no host (fora do container): `nmap`, `avahi-utils`,
  `gupnp-tools` (`gssdp-discover`), `samba-common-bin` (`nmblookup`), `tcpdump`.

## Como rodar

Varredura única, com as mesmas capabilities do serviço (`cap_drop: ALL`, `cap_add: NET_RAW`,
`network_mode: host`) e passando pela política local de `deploy/agent/policy.yaml`:

```bash
docker compose build asm-agent
docker compose run --rm --no-deps asm-agent scan 192.168.1.0/24 > scan.json
# sem argumentos, varre as sub-redes permitidas pela política local
```

Alternativa sem Docker (para depurar), a partir de `agent/`:

```bash
sudo ASM_DISCOVERY_LIVE=192.168.1.0/24 go test -count=1 -run TestLiveSystemNet -v ./internal/discovery/
```

## Itens

Anote o resultado de cada item (ok / falhou / n.a.) e o host usado no PR ou na issue do marco.

### Base e privilégios

- [ ] `scan.json` sai sem `warnings` e com `"swept": true` no escopo da LAN.
- [ ] `docker inspect` do container mostra `CapAdd: [NET_RAW]` e `CapDrop: [ALL]`; nenhuma
      capability extra foi necessária.
- [ ] Removendo `cap_add: [NET_RAW]` (teste pontual), a varredura **não falha**: devolve
      `"swept": false`, um aviso `socket AF_PACKET negado`, e ainda traz aparelhos da tabela
      ARP e de mDNS/SSDP/WSD.
- [ ] Alvo fora da política (ex.: `scan 10.0.0.0/8` com `allowed_cidrs` da LAN) é recusado
      com "alvos recusados pela política local" e nenhum pacote sai (`tcpdump -ni <if> arp`).
- [ ] Com o avahi do host rodando, a varredura funciona e o avahi continua respondendo
      (o agente não faz bind na 5353).

### ARP, gateway e sub-rede

- [ ] Lista de IPs vivos confere com `sudo nmap -sn -PR 192.168.1.0/24` (diferença aceitável:
      aparelhos dormindo que não respondem a nenhum dos dois).
- [ ] `gateway_ip` e `gateway_mac` conferem com `ip route` e `ip neigh` do host; o aparelho do
      gateway tem `is_gateway: true`.
- [ ] `subnet`, `agent_ip` e `agent_mac` conferem com `ip -4 addr` da interface.
- [ ] Com uma VLAN 802.1Q configurada no host (ex.: `eth0.20`), `scan <cidr da VLAN>` gera um
      escopo com `interface: "eth0.20"` e o gateway dessa VLAN.
- [ ] Com o Docker no host (`docker0`, `br-<id>` do compose), nenhum escopo nem aparelho em
      172.17.0.0/16 ou 172.18.0.0/16 aparece; o host do agente aparece uma vez só, com o IP da LAN.
- [ ] Carga: `tcpdump -ni <if> arp -w sweep.pcap` durante a varredura de um /24 mostra no
      máximo ~500 ARP/s e no máximo 2 requests por IP.

### Fabricante e MAC aleatório

- [ ] Aparelhos com MAC de fábrica têm `vendor` coerente (ex.: Raspberry Pi, Google, Brother).
- [ ] Celular com "endereço privado" ligado aparece com `private_mac: true` e sem `vendor`.
- [ ] Desligando o endereço privado no celular e varrendo de novo, o MAC muda,
      `private_mac` vira `false` e o `vendor` aparece.

### mDNS / DNS-SD

- [ ] Hostnames `.local` conferem com `avahi-browse -art` / `avahi-resolve -a <ip>` para Mac,
      Linux com avahi e impressoras.
- [ ] Chromecast/TV traz `services` com `_googlecast._tcp` e `txt.md`/`txt.fn`.
- [ ] Um tipo de serviço fora da lista fixa (ex.: `_adisk._tcp` de um Mac com Time Machine)
      aparece em `services` (2ª rodada pela enumeração).

### SSDP / UPnP

- [ ] Roteador com UPnP ligado traz `ssdp.uuid`, `ssdp.location` e
      `urn:schemas-upnp-org:device:InternetGatewayDevice:1` em `ssdp.types`. Conferir com
      `gssdp-discover -i <if> --timeout=5`.
- [ ] Smart TV / Chromecast trazem `ssdp.uuid` estável entre duas varreduras.

### NetBIOS

- [ ] PC Windows ou Samba traz `netbios.name` e `netbios.workgroup` iguais a
      `nmblookup -A <ip>`.
- [ ] Aparelhos sem NetBIOS não têm o campo `netbios` (sem falso positivo).

### WS-Discovery

- [ ] Impressora de rede traz `wsd.types` com `PrintDeviceType` (ou equivalente) e `xaddrs`.
- [ ] PC Windows (ou Linux com `wsdd`) traz `pub:Computer` em `wsd.types`.
- [ ] Câmera ONVIF, se houver, traz `NetworkVideoTransmitter` em `wsd.types`.

### Sondagem de portas

Sondagem única com as mesmas capabilities do serviço. Use os IPs vivos do `scan.json`:

```bash
docker compose run --rm --no-deps asm-agent probe 192.168.1.1 192.168.1.30 > probe.json
docker compose run --rm --no-deps asm-agent probe -tcp 22,80 -udp 161,1900 192.168.1.1
docker compose run --rm --no-deps asm-agent probe -list   # catálogo em uso
```

O estado UDP da regra das 2 falhas fica em `$ASM_DATA_DIR/probe_state.db` (volume do
agente), então rodar o comando várias vezes reproduz rodadas seguidas. Fora do Docker,
`-state /tmp/probe_state.db` faz o mesmo.

- [ ] `probe.json` sai sem `warnings`, com `catalog` preenchido, 94 portas em `tcp_ports` e
      10 em `udp_ports` (com `allowed_ports: []`).
- [ ] Portas TCP abertas conferem com `nmap -sT -Pn -p <lista do catálogo> <ip>` para o
      roteador, um PC e o NAS (diferença aceitável: portas que oscilam).
- [ ] UDP abertos conferem com o esperado: roteador com UPnP traz `ssdp`; PC Windows traz
      `netbios-ns` e `ws-discovery`; Mac/Chromecast trazem `mdns`; o host com `snmpd` e
      community `public` traz `snmp`.
- [ ] **Rate-limit:** com `tcpdump -ni <if> 'host <ip-da-lampada> and tcp[tcpflags] & tcp-syn != 0'`
      durante a sondagem de um /24, nunca há mais de 6 conexões em aberto com o mesmo
      aparelho, e as portas chegam intercaladas entre os aparelhos (não 94 SYN seguidos).
- [ ] **IoT frágil:** a lâmpada/tomada Wi-Fi, a câmera e a TV continuam funcionando (app
      responde, vídeo não cai) durante e depois de 3 sondagens seguidas.
- [ ] **Regra das 2 falhas:** com o `snmpd` respondendo, rode `probe -tcp 22 -udp 161 <ip>`
      (estado `open`, `misses: 0`); pare o `snmpd` e rode de novo (`open`, `misses: 1`); rode
      mais uma vez (`stopped_responding`, `misses: 2`); na 4ª rodada o serviço some do
      resultado. Reinicie o container entre a 2ª e a 3ª rodada para confirmar que o estado
      persiste. A tcp/22 (aberta ou recusada) é o sinal de vida do aparelho.
- [ ] **Aparelho dormindo:** com um serviço UDP já visto aberto, desligue o aparelho da rede
      (ou bloqueie tudo com firewall) e rode 3 vezes: sai `responsive: false`, sem `udp`, e
      ao religar o serviço volta com `misses: 0` (nenhuma falha contou enquanto ele estava fora).
- [ ] **Política:** alvo fora de `allowed_cidrs` é recusado com "alvos recusados pela política
      local" e nada sai (`tcpdump`). Com `allowed_ports: [22, 80]`, só essas portas são
      sondadas e as demais aparecem em `skipped`. Com `active_scan_enabled: false`, a
      sondagem roda normalmente (o kill-switch é só do Scan Ativo).
- [ ] **Privilégios:** removendo `cap_add: [NET_RAW]` (teste pontual), a sondagem de portas
      funciona igual (ela não usa raw sockets).
- [ ] Um /24 com ~30 aparelhos vivos termina em poucos minutos (anote o tempo no registro).

### Roteador (verificação do roteador, Marco 3)

Rode `docker compose run --rm asm-agent router` (gateway da rota padrão) ou
`asm-agent router 192.168.0.1`. Compare com a janela Roteador da v0.8.5 na mesma rede.

- [ ] `gateway_is_default: true` e `upnp` igual ao da v0.8.5 (`yes` com UPnP ligado no
      roteador, `no` com ele desligado). Com `yes`: `server`, `manufacturer` e `model_name`
      iguais aos da v0.8.5, e `wan_ip` igual ao "IP externo" do painel do roteador.
- [ ] `maps[]` traz as mesmas regras da lista do UPnP da v0.8.5 (porta externa, protocolo,
      aparelho, descrição) e `maps_done: true`. Abra um jogo/console que peça porta, rode de
      novo e confira a regra nova.
- [ ] Nada de escrita no roteador: `tcpdump -A -i <if> host <gw> and tcp` só mostra
      `GetExternalIPAddress` e `GetGenericPortMappingEntry`.
- [ ] `dns.servers` traz o mesmo DNS que o DHCP entrega (compare com a v0.8.5 ou com
      `nmcli dev show <if> | grep DNS`). Em host com systemd-resolved (Ubuntu), o `make up`
      monta `/run/systemd/resolve` no agente e o DNS vem real; se ainda vier
      `loopback_only: true`, confira `ASM_RESOLVED_DIR` (`.env.example`) e rode de novo.
- [ ] `-public-ip` com `internet_lookup_enabled: false` responde `public_ip.status:
      disabled` e não sai nada para a internet; com `true`, o IP bate com o do painel do
      roteador (ou difere por CGNAT, que também aparece como `wan_ip` 100.64.x.x).
- [ ] Pela API: `POST /api/networks/net_default/router/check` com `{}` e, depois de alguns
      segundos, `GET /api/networks/net_default/router` mostra a verificação; regras UPnP
      habilitadas viram achados `upnp_map`.
- [ ] Tela Roteador: *Verificar agora* e compare as seis caixas (valor e cor) com a janela
      Roteador da v0.8.5. *Abrir painel do roteador* abre a página do gateway. Com um DNS
      desconhecido, *Marcar como esperado* deixa a caixa verde e some o achado em Riscos da rede.

### Riscos da rede (Centro de Riscos, Marco 3)

Depois de uma varredura com sondagem, abra *Riscos da rede* e clique em *Verificar agora*.
Compare com a janela Riscos da rede da v0.8.5 na mesma rede, logo em seguida.

- [ ] Os mesmos achados da v0.8.5 (título, aparelho, gravidade e confiança). Se houver
      diferença, anote a checagem e o aparelho: `tcpdump -i <if> host <ip>` mostra o que o
      agente mandou.
- [ ] Nenhuma tentativa de senha: o `tcpdump` só mostra conexão, anúncio, `GET /`, o
      Negotiate SMB1, o aperto de mão TLS, o GetRequest SNMP `public` e o M-SEARCH.
- [ ] Desligue um serviço (ex.: Telnet de um aparelho de teste), verifique de novo: o achado
      some. Tire o aparelho da tomada e verifique: o achado fica (timeout não resolve).
- [ ] 1ª verificação como admin pergunta sobre a internet. Com *Agora não*, nada sai para
      `internetdb.shodan.io`. Com *Consultar* e `internet_lookup_enabled: false` no agente,
      o cartão INTERNET mostra "desligada no agente"; com `true`, mostra as mesmas portas
      que a v0.8.5 (o servidor precisa alcançar `internetdb.shodan.io`).
- [ ] Usuário `technician` verifica, mas não muda a caixa da internet.

### Indicadores (Marco 3)

Depois de varrer, sondar e rodar *Riscos da rede*, abra *Indicadores* e compare com a janela
Indicadores da v0.8.5 na mesma rede, no mesmo dia.

- [ ] Pontos de risco, altos abertos e serviços de risco iguais aos da v0.8.5 (com os mesmos
      achados abertos). Cobertura pode diferir se a v0.8.5 sondou aparelhos diferentes.
- [ ] Subtítulo "visita de hoje" com o agente conectado; com o agente parado, "última visita
      dd/mm (só leitura)" e nenhum dia novo aparece.
- [ ] No dia seguinte (ou mudando a data do host), resolva um achado (ex.: desligue o Telnet),
      verifique os riscos e abra Indicadores: veredito "melhorou", *Resolvidos × novos* conta 1.
- [ ] Perto da meia-noite, o dia da visita segue o fuso do `TZ` do compose, não o UTC.

### Rede de visitantes (Marco 3)

Precisa de uma 2ª interface no host do agente (Wi-Fi USB, cabo numa porta da rede de visitantes ou
VLAN) conectada no Wi-Fi de visitantes, e dela em `guest_interfaces` no `deploy/agent/policy.yaml`.
Compare com o teste de rede de visitantes da v0.8.5 na mesma rede.

- [ ] `asm-agent isolation` (sem argumentos) mostra a interface, o IP, a faixa e o MAC do roteador de
      visitantes. Sem `guest_interfaces`, responde `no_guest_interface`.
- [ ] `asm-agent scan` não varre a faixa da interface de visitantes.
- [ ] Na tela, *Verificar interface* fica verde ("pronto para testar"). Ligando a interface no Wi-Fi
      principal e digitando o nome do de visitantes, aparece "não está no Wi-Fi de visitantes" e
      *Testar* fica desligado.
- [ ] Visitantes na mesma faixa (Deco): a tela mostra o nome do Wi-Fi da placa e *Testar mesmo
      assim* só libera com esse nome digitado.
- [ ] Com o isolamento do roteador ligado: resultado "Isolada" e nenhum achado `guest_leak`.
- [ ] Desligando o isolamento (ou com um roteador sem isolamento): "Vaza", a matriz mostra os
      aparelhos que responderam e *Riscos da rede* ganha "Rede de visitantes não está isolada".
      Religando e testando de novo, o achado é resolvido.
- [ ] Mesmo veredito e mesmos aparelhos alcançáveis que a v0.8.5.

### Scan Ativo: verificações do agente (Marco 5)

Rode `docker compose run --rm asm-agent active [-https] <ip> <check> <porta> [caminho]` contra
aparelhos **seus** (ou do cliente, com autorização). Compare com o Scan ativo da v0.8.5 no mesmo
aparelho. Nenhuma verificação manda senha.

- [ ] Com `active_scan_enabled: false` (padrão), qualquer verificação é recusada com "Scan Ativo
      desligado na política local" e nada sai (`tcpdump`).
- [ ] Ligando `active_scan_enabled: true`: `active <roteador> tcp_connect 80` dá `open`; numa porta
      fechada dá `closed`; num IP sem aparelho dá `no_response` em cerca de 2,5 s.
- [ ] `active <ip> banner_grab 22` num aparelho com SSH traz o anúncio (`SSH-2.0-…`) sem IP nem MAC
      (aparecem como `[IP]` e `[MAC]`). Numa porta HTTP, `banner` vem vazio.
- [ ] `active <roteador> http_get 80 /` traz `status`, `Server`, título e o começo da página, sem
      seguir redirecionamento (o `Location` aparece). `active -https <roteador> http_get 443 /`
      funciona com o certificado autoassinado do roteador.
- [ ] `active <ip> http_get 80 /etc/passwd` é recusado (caminho fora da lista) e
      `active <impressora> http_get 9100 /` é recusado sem imprimir nada.
- [ ] Com `allowed_ports: [80]`, `active <ip> tcp_connect 22` é recusado.

### Ponta a ponta

- [ ] Com o compose completo de pé (`docker compose up -d`), o log do `asm-agent` mostra
      `base OUI carregada` com mais de 40 mil prefixos e nenhuma regressão no pareamento.
      O disparo de `RUN_SCAN`/`PROBE_PORTS` pela UI/API e a ingestão no servidor entram nos
      PRs seguintes; até lá, os caminhos `RUN_SCAN → SCAN_RESULT → buffer` e
      `PROBE_PORTS → PROBE_PROGRESS + PROBE_RESULT → buffer` são cobertos pelos testes Go.
- [ ] O log do `asm-agent` mostra `catálogo de portas carregado` com `tcp: 94` e `udp: 10`.

## Registro

| Data | Host / SO / arquitetura | Itens falhos | Observações |
| :--- | :--- | :--- | :--- |
| | | | |
