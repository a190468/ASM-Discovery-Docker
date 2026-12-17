# Checklist manual — descoberta em LAN real (Marco 1)

O CI cobre a descoberta com pcaps gerados pelo Scapy e fixtures de `/proc`
(`agent/internal/discovery/testdata/`). Este checklist cobre o que só uma LAN de verdade
prova: acesso L2 dentro do Docker, `NET_RAW` bastando, e aparelhos reais respondendo.
Rode a cada mudança relevante em `agent/internal/discovery/` e antes de fechar o Marco 1.

## Ambiente

- Host **Linux com acesso L2** à LAN: bare metal, VM em *bridge* ou Raspberry Pi.
  Docker Desktop (macOS/Windows) e VM em NAT **não servem**.
- Rodar em pelo menos: Debian 12 ou Ubuntu 24.04 (amd64) e Raspberry Pi OS 64-bit (arm64).
  Isso também valida a premissa "`NET_RAW` basta" (ARCHITECTURE §9).
- Na LAN, idealmente: roteador com UPnP, um celular com MAC privado ligado, um Chromecast
  ou TV, uma impressora de rede, um Mac e um PC Windows (ou Samba com `wsdd`).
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

### Ponta a ponta

- [ ] Com o compose completo de pé (`docker compose up -d`), o log do `asm-agent` mostra
      `base OUI carregada` com mais de 40 mil prefixos e nenhuma regressão no pareamento.
      O disparo de `RUN_SCAN` pela UI/API e a ingestão no servidor entram nos PRs seguintes;
      até lá, o caminho `RUN_SCAN → SCAN_RESULT → buffer` é coberto pelos testes Go.

## Registro

| Data | Host / SO / arquitetura | Itens falhos | Observações |
| :--- | :--- | :--- | :--- |
| | | | |
