import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type FirmwareVulns, type RouterInfo } from './api';
import { FirmwarePanel } from './components/FirmwarePanel';
import { cveStatusText, firmwareTile } from './firmware';
import { LangProvider } from './i18n/i18n';

const id = (s: string) => s;
const at = '2026-12-20T10:00:00Z';

const base: RouterInfo = {
  router_id: 'rtr_1',
  gateway_ip: '192.168.0.1',
  expected_dns: [],
  checked_at: at,
  result: {
    check_id: 'r1',
    gateway_ip: '192.168.0.1',
    gateway_is_default: true,
    upnp: 'yes',
    maps_done: true,
    maps: [],
    manufacturer: 'TP-Link',
    model_name: 'Archer C6',
  },
  dns: [],
  manual: { wps: '', wpa: '' },
};

const vulns: FirmwareVulns = {
  checked_at: at,
  vendor: 'TP-Link',
  models: ['Archer C6'],
  version: '1.0.2',
  version_ok: true,
  state: 'affected_kev',
  products: ['cpe:2.3:o:tp-link:archer_c6_firmware'],
  cves: [
    {
      id: 'CVE-2023-1389',
      cvss: 8.8,
      severity: 'HIGH',
      status: 'affected',
      why: '< 1.3.6',
      fixed: '1.3.6',
      kev_added: '2023-05-01',
      ransomware: true,
    },
    {
      id: 'CVE-2020-0003',
      cvss: 7.5,
      severity: 'HIGH',
      status: 'not_affected',
      why: '> 1.0.0',
    },
  ],
  counts: {
    total: 2,
    affected: 1,
    not_affected: 1,
    unknown: 0,
    kev: 1,
    kev_affected: 1,
    kev_unknown: 0,
  },
  notes: [],
  kev: { version: '2026.12.19', count: 1500, fresh: true },
};

describe('firmwareTile', () => {
  it('escolhe cor e texto pelo estado', () => {
    expect(firmwareTile(base, true, id)).toMatchObject({
      value: 'TP-Link Archer C6',
      color: 'n',
    });
    expect(firmwareTile({ ...base, result: undefined }, true, id).value).toBe('Não informado');
    const withV = { ...base, firmware: { version: '1.0.2' }, vulns };
    expect(firmwareTile(withV, true, id)).toMatchObject({
      value: 'Falha usada por atacantes',
      color: 'r',
    });
    expect(firmwareTile({ ...withV, vulns: { ...vulns, state: 'affected' } }, true, id).color).toBe('o');
    expect(firmwareTile({ ...withV, vulns: { ...vulns, state: 'clean' } }, true, id).color).toBe('g');
    expect(firmwareTile({ ...withV, vulns: { ...vulns, state: 'not_in_nvd' } }, true, id).value).toBe('Não deu para cruzar');
    // Versão digitada mudou depois da busca.
    expect(firmwareTile({ ...withV, firmware: { version: '1.3.6' } }, true, id).value).toBe('Versão mudou');
    expect(firmwareTile({ ...withV, vulns_running: true }, true, id).value).toBe('Procurando falhas…');
  });
  it('explica a situação de cada CVE', () => {
    expect(cveStatusText(vulns.cves[0]!, id).text).toBe('Afeta a sua versão (< 1.3.6)');
    expect(cveStatusText(vulns.cves[1]!, id).text).toBe('Não afeta a sua versão (> 1.0.0)');
    expect(cveStatusText({ id: 'x', cvss: -1, status: 'unknown', from_kev: true }, id).text).toContain('KEV');
  });
});

describe('FirmwarePanel', () => {
  it('salva a versão, mostra o que sai e só consulta depois de confirmar', async () => {
    const calls: { method: string; url: string; body?: string }[] = [];
    const fetchFn = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({
        method: init?.method ?? 'GET',
        url,
        body: init?.body as string | undefined,
      });
      const ok = (b: unknown, s = 200) =>
        new Response(JSON.stringify(b), {
          status: s,
          headers: { 'Content-Type': 'application/json' },
        });
      if (url.includes('/router/vulns/preview'))
        return ok({
          models: ['Archer C6'],
          queries: ['archer c6'],
          nvd_host: 'services.nvd.nist.gov',
          kev_hosts: ['www.cisa.gov'],
          kev: { count: 0, fresh: false },
        });
      if (url.endsWith('/router/vulns'))
        return ok(
          {
            models: [],
            queries: [],
            nvd_host: '',
            kev_hosts: [],
            kev: { count: 0, fresh: false },
          },
          202,
        );
      return ok({ firmware: { version: '1.0.2' } });
    });
    const onChanged = vi.fn();
    render(
      <LangProvider initial="pt">
        <FirmwarePanel
          api={makeApi(fetchFn as unknown as typeof fetch)}
          networkId="net_default"
          ri={{ ...base, vulns, firmware: { version: '1.0.2' } }}
          canCheck
          onChanged={onChanged}
        />
      </LangProvider>,
    );
    expect(screen.getByTestId('firmware-summary')).toHaveTextContent('atacantes já usam');
    expect(screen.getAllByTestId('firmware-cve')).toHaveLength(2);

    fireEvent.change(screen.getByTestId('firmware-version'), {
      target: { value: '1.3.6' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Procurar falhas conhecidas' }));
    const dlg = await screen.findByTestId('firmware-confirm');
    // Salvou a versão nova antes de perguntar; nada saiu ainda.
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/router/firmware'))!.body!)).toMatchObject({
      router_id: 'rtr_1',
      version: '1.3.6',
    });
    expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/router/vulns'))).toBe(false);
    expect(within(dlg).getByTestId('firmware-confirm-query')).toHaveTextContent('"archer c6"');
    expect(dlg).toHaveTextContent('www.cisa.gov');
    expect(dlg).toHaveTextContent('A versão do firmware, o IP');

    fireEvent.click(within(dlg).getByTestId('firmware-confirm-go'));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/router/vulns'))).toBe(true));
    expect(screen.queryByTestId('firmware-confirm')).toBeNull();
  });
});
