import type { Device } from './api';
import { BOM, csvCell, csvDate, csvText, deviceHeaders, deviceRows, fileSafe, historyRows } from './csv';

const base: Device = {
  id: 'd1',
  router_id: 'r1',
  ip: '192.168.0.10',
  mac: 'aa:bb:cc:dd:ee:ff',
  private_mac: false,
  name: 'Impressora "sala"',
  detected_name: 'EPSON ET-2850',
  custom_name: 'Impressora "sala"',
  hostname: 'epson.local',
  type: 'Impressora',
  detected_type: 'Impressora',
  model: 'ET-2850',
  vendor: 'Seiko Epson Corporation',
  room: 'Sala',
  owner: 'Ana',
  criticality: 'high',
  impact: 'as vendas',
  leak: 'medium',
  leak_data: 'pedidos',
  favorite: false,
  is_gateway: false,
  is_agent: false,
  state: 'online',
  rtt_ms: 3,
  first_seen_at: '2026-12-01T10:00:00Z',
  last_seen_at: '2026-12-19T16:23:00Z',
  ports_checked_at: '2026-12-19T16:00:00Z',
  ports: [
    { port: 80, proto: 'tcp' },
    { port: 631, proto: 'tcp' },
    { port: 5353, proto: 'udp' },
  ],
  sources: ['arp_sweep', 'mdns'],
  services: ['ipp', 'printer'],
};

describe('csv', () => {
  it('põe toda célula entre aspas e neutraliza fórmulas', () => {
    expect(csvCell('a"b')).toBe('"a""b"');
    expect(csvCell('=HYPERLINK("x")')).toBe('"\'=HYPERLINK(""x"")"');
    expect(csvCell('+1')).toBe('"\'+1"');
    expect(csvCell('@SUM')).toBe('"\'@SUM"');
    expect(csvCell('—')).toBe('"—"');
  });

  it('usa BOM, CRLF e o separador do formato', () => {
    expect(
      csvText(
        [
          ['a', 'b'],
          ['c', 'd'],
        ],
        'excel',
      ),
    ).toBe(`${BOM}"a";"b"\r\n"c";"d"\r\n`);
    expect(csvText([['a', 'b']], 'standard')).toBe(`${BOM}"a","b"\r\n`);
  });

  it('data com ano no formato do idioma', () => {
    const d = new Date(2026, 11, 19, 13, 5);
    expect(csvDate(d.toISOString(), 'pt')).toBe('19/12/2026 13:05');
    expect(csvDate(d.toISOString(), 'en')).toBe('2026-12-19 13:05');
    expect(csvDate('', 'pt')).toBe('');
  });

  it('monta as 15 colunas do original, na mesma ordem, e a criticidade no fim', () => {
    const dhcp = {
      at: '',
      total: 1,
      matched: 1,
      never: 0,
      absent: 0,
      app_only: 0,
      percent: 100,
      ok: true,
      rows: [{ status: 'ok' as const, device_id: 'd1' }],
    };
    const rows = deviceRows(
      [
        base,
        {
          ...base,
          id: 'd2',
          mac: '02:00:00:00:00:01',
          private_mac: true,
          vendor: '',
          state: 'absent',
          ports_checked_at: '',
          ports: [],
          sources: [],
          services: [],
          custom_name: '',
          criticality: '',
          impact: '',
          leak: '',
          leak_data: '',
          name: '',
        },
      ],
      dhcp,
      'pt',
    );
    expect(rows[0]).toEqual(deviceHeaders);
    expect(rows[0]).toHaveLength(19);
    const r = rows[1]!;
    expect(r[0]).toBe('Online');
    expect(r[1]).toBe('Impressora "sala"');
    expect(r[5]).toBe('80, 631; UDP: 5353');
    expect(r[6]).toBe('Seiko Epson Corporation');
    expect(r[12]).toBe('arp_sweep+mdns');
    expect(r[13]).toBe('ok');
    expect(r[14]).toContain('nome detectado: EPSON ET-2850');
    expect(r[14]).toContain('serviços: ipp, printer');
    expect(r[14]).toContain('host: epson.local');
    expect(r.slice(15)).toEqual(['Alta', 'as vendas', 'Média', 'pedidos']);
    const p = rows[2]!;
    expect(p.slice(15)).toEqual(['Não informada', '', 'Não informada', '']);
    expect(p[0]).toBe('Ausente');
    expect(p[4]).toBe('02:00:00:00:00:01 (privado)');
    expect(p[5]).toBe('—');
    expect(p[6]).toBe('(MAC privado)');
    expect(p[13]).toBe('');
  });

  it('traduz cabeçalho e textos para inglês', () => {
    const rows = deviceRows([base], null, 'en');
    expect(rows[0]![6]).toBe('Vendor (OUI)');
    expect(rows[1]![0]).toBe('Online');
    expect(rows[1]![2]).toBe('Printer');
    expect(historyRows([{ at: '2026-12-19T16:23:00Z', kind: 'new', text: 'IP mudou: 1 → 2' }], 'en')[1]![1]).toBe('IP changed: 1 → 2');
  });

  it('nome de arquivo sem acento nem espaço', () => {
    expect(fileSafe('Casa do João / 2º andar')).toBe('Casa-do-Joao-2-andar');
    expect(fileSafe('///')).toBe('rede');
    expect(fileSafe('Matriz - Curitiba')).toBe('Matriz-Curitiba');
    expect(fileSafe('--rede_1.casa--')).toBe('rede_1.casa');
  });
  it('nome muito longo com hífens não trava', () => {
    const start = performance.now();
    expect(fileSafe('a' + '-'.repeat(100_000) + 'b')).toBe('a-b');
    expect(performance.now() - start).toBeLessThan(500);
  });
});
