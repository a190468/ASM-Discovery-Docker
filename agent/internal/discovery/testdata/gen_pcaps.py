#!/usr/bin/env python3
"""Gera os pcaps de teste do Discovery Collector com o Scapy.

Os pacotes são montados pelo Scapy (implementação independente dos protocolos),
não pelo código do agente: assim os testes não validam o parser contra ele mesmo.
Não são capturas de uma LAN real; a validação em LAN real é o checklist manual em
docs/discovery-lan-checklist.md.

    pip install scapy==2.6.1   # ou mais novo
    python3 -I gen_pcaps.py    # a partir deste diretório

Cenário: LAN 192.168.1.0/24, agente em 192.168.1.10 (porta efêmera 40000).
"""
from scapy.all import (ARP, DNS, DNSQR, DNSRR, DNSRRSRV, IP, UDP, Ether, Raw, wrpcap)
from scapy.layers.netbios import (NBNSHeader, NBNSNodeStatusResponse,
                                  NBNSNodeStatusResponseService)

AGENT_IP, AGENT_MAC, AGENT_PORT = "192.168.1.10", "02:42:c0:a8:01:0a", 40000
TS = 1797508800  # 2026-12-17T12:00:00Z

# ip, mac
GATEWAY = ("192.168.1.1", "f0:9f:c2:11:22:33")      # Ubiquiti
MACBOOK = ("192.168.1.20", "3a:1f:9e:44:55:66")     # MAC privado (bit LAA)
CHROMECAST = ("192.168.1.30", "f4:f5:d8:aa:bb:cc")  # Google
WINPC = ("192.168.1.40", "b8:27:eb:12:34:56")       # Raspberry Pi Foundation (Samba)
PRINTER = ("192.168.1.50", "00:1b:a9:0a:0b:0c")     # Brother
OUTSIDE = ("10.9.9.9", "00:11:22:33:44:55")          # fora do alvo


def stamp(pkts):
    for i, p in enumerate(pkts):
        p.time = TS + i * 0.01
    return pkts


def udp(src, mac, sport, payload):
    return (Ether(src=mac, dst=AGENT_MAC) / IP(src=src, dst=AGENT_IP) /
            UDP(sport=sport, dport=AGENT_PORT) / payload)


def arp():
    pkts = []
    for ip, mac in [GATEWAY, MACBOOK, CHROMECAST, WINPC, PRINTER]:
        pkts.append(Ether(src=mac, dst=AGENT_MAC) /
                    ARP(op=2, hwsrc=mac, psrc=ip, hwdst=AGENT_MAC, pdst=AGENT_IP))
    # ARP gratuito de um aparelho que também conta como vivo.
    pkts.append(Ether(src="00:1b:a9:0a:0b:0d", dst="ff:ff:ff:ff:ff:ff") /
                ARP(op=1, hwsrc="00:1b:a9:0a:0b:0d", psrc="192.168.1.51",
                    hwdst="00:00:00:00:00:00", pdst="192.168.1.51"))
    # Resposta de IP fora do alvo: tem de ser descartada.
    pkts.append(Ether(src=OUTSIDE[1], dst=AGENT_MAC) /
                ARP(op=2, hwsrc=OUTSIDE[1], psrc=OUTSIDE[0], hwdst=AGENT_MAC, pdst=AGENT_IP))
    # Ruído não-ARP.
    pkts.append(Ether(src=GATEWAY[1], dst=AGENT_MAC) / IP(src=GATEWAY[0], dst=AGENT_IP) / UDP() / Raw(b"x"))
    wrpcap("arp_replies.pcap", stamp(pkts))


def mdns():
    pkts = []
    # Chromecast: PTR + SRV + TXT + A (resposta típica de legacy unicast).
    cc = DNS(id=0, qr=1, aa=1, qd=DNSQR(qname="_googlecast._tcp.local", qtype="PTR"),
             an=DNSRR(rrname="_googlecast._tcp.local", type="PTR", ttl=10,
                      rdata="Chromecast-8a1b._googlecast._tcp.local"),
             ar=[DNSRRSRV(rrname="Chromecast-8a1b._googlecast._tcp.local", ttl=10, port=8009,
                          target="8a1b2c3d.local"),
                 DNSRR(rrname="Chromecast-8a1b._googlecast._tcp.local", type="TXT", ttl=10,
                       rdata=[b"id=8a1b", b"md=Chromecast", b"fn=Sala de Estar", b"rs="]),
                 DNSRR(rrname="8a1b2c3d.local", type="A", ttl=10, rdata=CHROMECAST[0])])
    pkts.append(udp(CHROMECAST[0], CHROMECAST[1], 5353, cc))
    # MacBook: enumeração de tipos, incluindo um fora da lista comum (_adisk).
    enum = DNS(id=0, qr=1, aa=1, qd=None, an=[
        DNSRR(rrname="_services._dns-sd._udp.local", type="PTR", ttl=10, rdata="_companion-link._tcp.local"),
        DNSRR(rrname="_services._dns-sd._udp.local", type="PTR", ttl=10, rdata="_adisk._tcp.local")])
    pkts.append(udp(MACBOOK[0], MACBOOK[1], 5353, enum))
    # MacBook: PTR reverso → hostname.
    rev = DNS(id=0, qr=1, aa=1, qd=None, an=DNSRR(rrname="20.1.168.192.in-addr.arpa", type="PTR", ttl=10,
                                         rdata="MacBook-Ana.local"))
    pkts.append(udp(MACBOOK[0], MACBOOK[1], 5353, rev))
    # MacBook: resposta da 2ª rodada (_adisk), com SRV para o próprio host.
    adisk = DNS(id=0, qr=1, aa=1, qd=None,
                an=DNSRR(rrname="_adisk._tcp.local", type="PTR", ttl=10, rdata="MacBook da Ana._adisk._tcp.local"),
                ar=[DNSRRSRV(rrname="MacBook da Ana._adisk._tcp.local", ttl=10, port=9, target="MacBook-Ana.local"),
                    DNSRR(rrname="MacBook-Ana.local", type="A", ttl=10, rdata=MACBOOK[0])]).compress()
    # compress() usa ponteiros de nome (RFC 1035 §4.1.4), como os respondedores reais.
    pkts.append(udp(MACBOOK[0], MACBOOK[1], 5353, adisk))
    # Aparelho fora do alvo respondendo (multicast atravessa sub-redes no mesmo L2).
    out = DNS(id=0, qr=1, aa=1, qd=None, an=DNSRR(rrname="9.9.9.10.in-addr.arpa", type="PTR", ttl=10, rdata="fora.local"))
    pkts.append(Ether(src=OUTSIDE[1], dst=AGENT_MAC) / IP(src=OUTSIDE[0], dst=AGENT_IP) /
                UDP(sport=5353, dport=AGENT_PORT) / out)
    # Lixo: DNS truncado e uma consulta (não resposta).
    pkts.append(udp(PRINTER[0], PRINTER[1], 5353, Raw(bytes(cc)[:20])))
    pkts.append(udp(PRINTER[0], PRINTER[1], 5353, DNS(id=0, qr=0, qd=DNSQR(qname="x.local", qtype="A"))))
    wrpcap("mdns_responses.pcap", stamp(pkts))


def ssdp():
    def resp(st, usn, server, location):
        return Raw(("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
                    f"LOCATION: {location}\r\nSERVER: {server}\r\nST: {st}\r\nUSN: {usn}\r\n\r\n").encode())
    uid = "uuid:3c7e2f10-1dd2-11b2-a5c4-f09fc2112233"
    srv = "Linux/4.9 UPnP/1.0 MiniUPnPd/2.1"
    loc = "http://192.168.1.1:5000/rootDesc.xml"
    pkts = [
        udp(GATEWAY[0], GATEWAY[1], 1900, resp("upnp:rootdevice", uid + "::upnp:rootdevice", srv, loc)),
        udp(GATEWAY[0], GATEWAY[1], 1900, resp("urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                                               uid + "::urn:schemas-upnp-org:device:InternetGatewayDevice:1", srv, loc)),
        udp(CHROMECAST[0], CHROMECAST[1], 1900, resp("urn:dial-multiscreen-org:service:dial:1",
                                                     "uuid:8A1B2C3D-0000-1111-2222-333344445555::urn:dial-multiscreen-org:service:dial:1",
                                                     "Linux/3.8.13+, UPnP/1.0, Portable SDK for UPnP devices/1.6.18",
                                                     "http://192.168.1.30:8008/ssdp/device-desc.xml")),
        # Sem USN: descartado.
        udp(PRINTER[0], PRINTER[1], 1900, Raw(b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")),
    ]
    wrpcap("ssdp_responses.pcap", stamp(pkts))


def netbios():
    names = [NBNSNodeStatusResponseService(NETBIOS_NAME=b"RPI-ESCRITORIO ", SUFFIX=0x00, NAME_FLAGS=0x04),
             NBNSNodeStatusResponseService(NETBIOS_NAME=b"RPI-ESCRITORIO ", SUFFIX=0x03, NAME_FLAGS=0x04),
             NBNSNodeStatusResponseService(NETBIOS_NAME=b"RPI-ESCRITORIO ", SUFFIX=0x20, NAME_FLAGS=0x04),
             NBNSNodeStatusResponseService(NETBIOS_NAME=b"\x01\x02__MSBROWSE__\x02", SUFFIX=0x01, NAME_FLAGS=0x84),
             NBNSNodeStatusResponseService(NETBIOS_NAME=b"WORKGROUP      ", SUFFIX=0x00, NAME_FLAGS=0x84)]
    stats = b"\x00" * 40
    body = NBNSNodeStatusResponse(RR_NAME=b"*", SUFFIX=0x4141, NODE_NAME=names, MAC_ADDRESS=WINPC[1],
                                  STATISTICS=stats, RDLENGTH=1 + 18 * len(names) + 6 + len(stats))
    resp = NBNSHeader(NAME_TRN_ID=3, RESPONSE=1, OPCODE=0, NM_FLAGS=0x10, ANCOUNT=1, QDCOUNT=0) / body
    pkts = [udp(WINPC[0], WINPC[1], 137, resp),
            udp(PRINTER[0], PRINTER[1], 137, Raw(bytes(resp)[:30]))]  # truncado
    wrpcap("netbios_nbstat.pcap", stamp(pkts))


def wsd():
    def match(uuid, types, xaddrs):
        return Raw(('<?xml version="1.0" encoding="UTF-8"?>'
                    '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
                    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
                    'xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
                    'xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" '
                    'xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07" '
                    'xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">'
                    '<soap:Header><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>'
                    '<wsa:RelatesTo>urn:uuid:00000000-0000-0000-0000-000000000000</wsa:RelatesTo></soap:Header>'
                    '<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>'
                    f'<wsa:EndpointReference><wsa:Address>urn:uuid:{uuid}</wsa:Address></wsa:EndpointReference>'
                    f'<wsd:Types>{types}</wsd:Types><wsd:XAddrs>{xaddrs}</wsd:XAddrs>'
                    '<wsd:MetadataVersion>1</wsd:MetadataVersion>'
                    '</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>').encode())
    pkts = [udp(PRINTER[0], PRINTER[1], 3702, match("e3248000-80ce-11db-8000-001ba90a0b0c", "wsdp:Device wprt:PrintDeviceType",
                                                    "http://192.168.1.50:80/WebServices/Device")),
            udp(WINPC[0], WINPC[1], 3702, match("B5C6D7E8-1234-5678-9ABC-B827EB123456", "wsdp:Device pub:Computer",
                                                "http://192.168.1.40:5357/b5c6d7e8")),
            # XML com entidade externa: não pode ser resolvida nem derrubar o parser.
            udp(PRINTER[0], PRINTER[1], 3702, Raw(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
                                                  b'<x>&e;</x>'))]
    wrpcap("wsd_probematches.pcap", stamp(pkts))


if __name__ == "__main__":
    arp(); mdns(); ssdp(); netbios(); wsd()
