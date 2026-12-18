import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type RouterInfo, type Risks } from '../api';
import { LangProvider } from '../i18n/i18n';
import { buildTiles, RouterView } from './RouterView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const at = '2026-12-18T10:00:00Z';

const router: RouterInfo = {
  router_id: 'rtr_1',
  gateway_ip: '192.168.0.1',
  gateway_device_id: 'gw',
  gateway_name: 'Roteador Sala',
  expected_dns: [],
  checked_at: at,
  result: {
    check_id: 'r1',
    gateway_ip: '192.168.0.1',
    gateway_is_default: true,
    upnp: 'yes',
    wan_ip: '100.70.1.2',
    maps_done: true,
    maps: [
      { external_port: 37777, protocol: 'TCP', internal_port: 37777, internal_client: '192.168.0.50', enabled: true, description: 'DVR' },
    ],
    dns: { source: 'resolv_conf', servers: [{ ip: '45.10.20.30' }] },
  },
  dns: [{ ip: '45.10.20.30', status: 'unknown', reason: 'unknown' }],
  client_names: { '192.168.0.50': 'DVR da garagem' },
  manual: { wps: '', wpa: '' },
};

const risks: Risks = {
  last_run: { at, devices: 1, checks: 1, new: 0, resolved: 0 },
  counts: { high: 0, medium: 1, low: 0, inet_ports: 1 },
  internet_consent: '1',
  internet: { status: 'ok', ip: '189.1.2.3', at },
  findings: [
    {
      id: 1,
      rule_key: 'inet_port',
      target: '7547',
      severity: 'medium',
      confidence: 'medium',
      source: 'internet',
      status: 'open',
      detail: {},
      first_seen_at: at,
      last_seen_at: at,
    },
    {
      id: 2,
      rule_key: 'http_admin',
      target: '80',
      severity: 'medium',
      confidence: 'high',
      source: 'config',
      status: 'open',
      detail: {},
      first_seen_at: at,
      last_seen_at: at,
      device_id: 'gw',
    },
  ],
};

const id = (s: string) => s;

describe('buildTiles', () => {
  it('segue as cores e textos da v0.8.5', () => {
    const tiles = buildTiles(router, risks, id);
    expect(tiles.map((x) => [x.key, x.color, x.value])).toEqual([
      ['upnp_map', 'r', '1 para a internet'],
      ['upnp_igd', 'o', 'Ligado'],
      ['router_remote', 'r', 'Aberta para a internet'],
      ['dns_unknown', 'r', 'Desconhecido'],
      ['router_firmware', 'n', 'Não informado'],
      ['http_admin', 'o', 'HTTP sem cadeado'],
    ]);
    expect(tiles[0]!.lines[0]).toBe('37777/TCP → 192.168.0.50:37777  DVR da garagem · "DVR"');
    expect(tiles[2]!.sub).toBe('7547 (TR-069)');
    expect(tiles[2]!.lines.join(' ')).toContain('CGNAT');
  });

  it('sem verificação nem consentimento fica cinza', () => {
    const tiles = buildTiles(
      { ...router, result: undefined, dns: [], checked_at: undefined },
      { ...risks, internet_consent: '', last_run: undefined, findings: [] },
      id,
    );
    expect(tiles.every((x) => x.color === 'n')).toBe(true);
  });

  it('gerência remota explica o motivo de não ter resposta do Shodan', () => {
    const remote = (internet: Risks['internet']) => buildTiles(router, { ...risks, internet }, id).find((x) => x.key === 'router_remote')!;
    const off = remote({ status: 'disabled', at });
    expect(off.value).toBe('Desligada no agente');
    expect(off.lines.join(' ')).toContain('internet_lookup_enabled');
    expect(remote(undefined).value).toBe('Ainda não consultada');
    const err = remote({ status: 'error', detail: 'timeout', at });
    expect(err.value).toBe('?');
    expect(err.lines[0]).toBe('Erro: timeout');
  });

  it('DNS só com 127.0.0.53 manda subir com make up', () => {
    const tiles = buildTiles(
      { ...router, dns: [], result: { ...router.result!, dns: { source: 'resolv_conf', servers: [], loopback_only: true } } },
      risks,
      id,
    );
    expect(tiles.find((x) => x.key === 'dns_unknown')!.sub).toContain('make up');
  });
});

describe('RouterView', () => {
  it('detalhe da caixa, marcar DNS como esperado e conferência manual', async () => {
    const calls: { url: string; method: string; body?: string }[] = [];
    const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      calls.push({ url, method, body: init?.body as string | undefined });
      if (url.endsWith('/router') && method === 'GET') return json({ routers: [router] });
      if (url.endsWith('/risks')) return json(risks);
      if (url.endsWith('/expected-dns')) return json({ expected_dns: ['45.10.20.30'] });
      if (url.endsWith('/manual')) return json({ checked_at: at });
      return json({ checks: [{}] }, 202);
    });
    render(
      <LangProvider initial="pt">
        <RouterView
          api={makeApi(fetchFn as unknown as typeof fetch)}
          networkId="net_default"
          canCheck
          refreshKey={0}
          checking={false}
          onChecking={vi.fn()}
        />
      </LangProvider>,
    );
    fireEvent.click(await screen.findByTestId('tile-dns_unknown'));
    const det = screen.getByTestId('tile-detail');
    expect(within(det).getByText(/DNSChanger/)).toBeInTheDocument();
    fireEvent.click(within(det).getByRole('button', { name: 'Marcar como esperado' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/expected-dns'))).toBe(true));
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/expected-dns'))!.body!)).toEqual({ router_id: 'rtr_1', ips: ['45.10.20.30'] });

    fireEvent.click(screen.getByRole('checkbox', { name: /WPS desligado/ }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/manual'))).toBe(true));

    fireEvent.click(screen.getByTestId('router-help-button'));
    expect(screen.getByTestId('router-help')).toHaveTextContent('Portas abertas pelo UPnP');

    fireEvent.click(screen.getByRole('button', { name: 'Verificar agora' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/router/check'))).toBe(true));
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/router/check'))!.body!)).toEqual({ router_id: 'rtr_1', public_ip: true });
  });
});
