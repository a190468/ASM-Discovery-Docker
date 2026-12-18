import { describe, expect, it } from 'vitest';
import type { SessionLog } from './api';
import { sessionLogLines } from './sessionLog';

const log: SessionLog = {
  scan: {
    observed_at: '2026-12-18T10:00:00.000Z',
    total: 34,
    session_seq: 3,
    duration_ms: 14500,
    responded: 27,
    source_arp: 27,
    source_mdns: 10,
    source_ssdp: 4,
    source_netbios: 5,
    source_wsd: 0,
    named: 14,
    with_vendor: 20,
    private_mac: 7,
    unknown: 3,
    new: 0,
    returned: 0,
    absent: 0,
    changed: 3,
    stats: { packets_mdns: 38, packets_ssdp: 94, packets_netbios: 8, packets_wsd: 0, socket_errors: 227, last_socket_error: 'sweep 65', arp_table: 27, arp_sweep: 25 },
  },
  probe: {
    observed_at: '2026-12-18T10:01:00.000Z',
    kind: 'new',
    checked: 0,
    duration_ms: 29600,
    open: 0,
    udp_open: 0,
    opened: 0,
    closed: 0,
    silent: 0,
    skipped: 2,
  },
};

describe('Log da sessão (textos do v0.8.5)', () => {
  it('em inglês, como na captura da v0.8.5', () => {
    expect(sessionLogLines(log, null, 'en')).toEqual([
      'Scan 3 of this session (14.5 s): 27 devices responded. By source: ARP 27, mDNS 10, SSDP 4, NetBIOS 5. With name: 14. With vendor: 20. Private MAC: 7. Unknown type: 3.',
      'Database: 0 new, 0 came back, 0 went absent, 3 with changes. Total in the inventory: 34.',
      'Packets: mDNS 38, SSDP 94, NetBIOS 8. Socket errors: 227 (last: sweep 65). Kernel ARP table: 27, active ARP: 25.',
      'Ports (new): 0 devices probed in 29.6 s, 0 open ports (0 UDP that responded); 0 opened, 0 closed since last time; 2 did not respond (ignored).',
    ]);
  });

  it('em português, com vírgula decimal e o andamento da sondagem', () => {
    const lines = sessionLogLines(log, { done: 0, total: 208 }, 'pt');
    expect(lines[0]).toMatch(/^Varredura 3 desta sessão \(14,5 s\): 27 aparelhos responderam\. Por fonte: ARP 27/);
    expect(lines[1]).toBe('Banco: 0 novo(s), 0 voltaram, 0 ficaram ausentes, 3 com mudança. Total no inventário: 34.');
    expect(lines.at(-1)).toBe('Sondando portas: 0 de 208 tentativas...');
  });

  it('sem varredura mostra "Pronto." e avisos do agente viram linhas', () => {
    expect(sessionLogLines({ scan: null, probe: null }, null, 'en')).toEqual(['Ready.']);
    const withWarn = { ...log, probe: null, scan: { ...log.scan!, stats: undefined, warnings: ['eth0: SSDP: timeout'] } };
    expect(sessionLogLines(withWarn, null, 'pt').at(-1)).toBe('Aviso do agente: eth0: SSDP: timeout');
  });
});
