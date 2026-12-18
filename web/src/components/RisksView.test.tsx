import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type RiskFinding, type Risks } from '../api';
import { LangProvider } from '../i18n/i18n';
import { maskIP, riskText } from '../risks';
import { RisksView } from './RisksView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const at = '2026-12-18T10:00:00Z';

function finding(p: Partial<RiskFinding>): RiskFinding {
  return {
    id: 1,
    rule_key: 'telnet',
    target: '23',
    severity: 'high',
    confidence: 'certain',
    source: 'config',
    status: 'open',
    detail: { port: 23, banner: 'login:' },
    first_seen_at: at,
    last_seen_at: at,
    device_id: 'd1',
    device_name: 'Câmera',
    device_ip: '192.168.0.10',
    ...p,
  };
}

const risks: Risks = {
  last_run: { at, devices: 2, checks: 5, new: 2, resolved: 0 },
  counts: { high: 1, medium: 1, low: 0, inet_ports: 1 },
  internet_consent: '1',
  internet: { status: 'ok', ip: '189.45.120.12', ports: [7547], at },
  findings: [
    finding({}),
    finding({
      id: 2,
      rule_key: 'inet_port',
      target: '7547',
      severity: 'medium',
      confidence: 'medium',
      source: 'internet',
      device_id: undefined,
      device_name: undefined,
      device_ip: undefined,
      detail: { port: 7547, ip: '189.45.120.12' },
    }),
  ],
};

function setup(data: Risks, opts: { canConsent?: boolean; checkError?: string } = {}) {
  const calls: { url: string; method: string; body?: string }[] = [];
  const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    calls.push({ url, method, body: init?.body as string | undefined });
    if (url.endsWith('/risks') && method === 'GET') return json(data);
    if (url.endsWith('/risks/check')) return opts.checkError ? json({ error: opts.checkError }, 409) : json({ checks: [{}] }, 202);
    return new Response(null, { status: 204 });
  });
  const onChecking = vi.fn();
  render(
    <LangProvider initial="pt">
      <RisksView
        api={makeApi(fetchFn as unknown as typeof fetch)}
        networkId="net_default"
        canCheck
        canConsent={opts.canConsent ?? true}
        refreshKey={0}
        checking={false}
        onChecking={onChecking}
      />
    </LangProvider>,
  );
  return { calls, onChecking };
}

describe('risks texts', () => {
  it('monta título, evidência e resumo como a v0.8.5', () => {
    const x = riskText(finding({}), (s) => s);
    expect(x.title).toBe('Telnet aberto (porta 23)');
    expect(x.evidence).toBe('A porta 23 aceitou conexão agora. Anúncio: "login:"');
    expect(x.what).toMatch(/^Telnet é acesso remoto/);
    const i = riskText(risks.findings[1]!, (s) => s);
    expect(i.title).toBe('Porta 7547 (gerência remota da operadora (TR-069)) aberta para a internet');
    expect(i.evidence).toContain('189.•.•.12');
    expect(maskIP('10.0.0.1')).toBe('10.•.•.1');
  });
});

describe('RisksView', () => {
  it('mostra cartões, lista por gravidade e o detalhe', async () => {
    setup(risks);
    expect(await screen.findByText('Telnet aberto (porta 23)')).toBeInTheDocument();
    expect(within(screen.getByLabelText('ALTOS')).getByText('1')).toBeInTheDocument();
    expect(screen.getByTestId('inet-state')).toHaveTextContent('porta aberta');
    expect(screen.getByText(/IP público 189\.•\.•\.12 · Shodan InternetDB/)).toBeInTheDocument();
    fireEvent.click(screen.getByText('Telnet aberto (porta 23)'));
    const det = screen.getByTestId('finding-detail');
    expect(within(det).getByText('O que é')).toBeInTheDocument();
    expect(within(det).getByText(/Mirai/)).toBeInTheDocument();
  });

  it('pergunta o consentimento na 1ª verificação e grava a escolha', async () => {
    const { calls, onChecking } = setup({ ...risks, internet_consent: '', internet: undefined, findings: [], last_run: undefined });
    fireEvent.click(await screen.findByRole('button', { name: 'Verificar agora' }));
    const dlg = screen.getByRole('dialog');
    fireEvent.click(within(dlg).getByRole('button', { name: 'Consultar' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/risks/check'))).toBe(true));
    const put = calls.find((c) => c.url.endsWith('/internet-consent'));
    expect(put?.method).toBe('PUT');
    expect(JSON.parse(put!.body!)).toEqual({ allow: true });
    expect(onChecking).toHaveBeenCalledWith(true);
  });

  it('technician verifica sem ser perguntado e não muda a caixa', async () => {
    const { calls } = setup({ ...risks, internet_consent: '' }, { canConsent: false });
    fireEvent.click(await screen.findByRole('button', { name: 'Verificar agora' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/risks/check'))).toBe(true));
    expect(screen.getByRole('checkbox')).toBeDisabled();
  });

  it('avisa quando não há portas sondadas', async () => {
    setup({ ...risks, findings: [] }, { checkError: 'nothing_to_check' });
    fireEvent.click(await screen.findByRole('button', { name: 'Verificar agora' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Nenhum aparelho teve as portas sondadas ainda');
    expect(screen.getByText('Nenhum achado aberto')).toBeInTheDocument();
  });
});
