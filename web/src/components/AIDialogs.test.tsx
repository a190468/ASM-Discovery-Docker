import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type AISettings, type AIUsage, type NetworkRole } from '../api';
import { LangProvider } from '../i18n/i18n';
import { AISettingsDialog } from './AISettingsDialog';
import { UsageDialog } from './UsageDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const base: AISettings = {
  enabled: false,
  key_source: 'none',
  can_store: true,
  vault_source: 'generated',
  can_manage: true,
  levels: [
    {
      id: 'rapida',
      model: 'claude-haiku-5-5',
      max_cves: 10,
      desc_len: 300,
      effort: 'low',
      max_tokens: 8000,
      out_guess: 3000,
      fallback: false,
      title: { pt: 'Rápida', en: 'Quick' },
      summary: { pt: 'Haiku, barata', en: 'Haiku, cheap' },
    },
  ],
  scan_model: 'claude-opus-5-5',
  prices_date: '2026-12-19',
  prices: [{ model: 'claude-haiku-5-5', in: 0.1, out: 0.5 }],
};

type Call = { url: string; method: string; body?: string };

function fetcher(routes: (c: Call) => Response | undefined) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const c = { url: String(input), method: init?.method ?? 'GET', body: init?.body as string | undefined };
    calls.push(c);
    return routes(c) ?? new Response(null, { status: 404 });
  });
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

describe('AISettingsDialog', () => {
  it('liga a análise e guarda a chave, pedindo confirmação sem o prefixo sk-ant-', async () => {
    let st: AISettings = { ...base };
    const { calls, api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings') && c.method === 'GET') return json(st);
      if (c.url.endsWith('/api/ai/settings') && c.method === 'PUT') {
        st = { ...st, enabled: JSON.parse(c.body ?? '{}').enabled };
        return json(st);
      }
      if (c.url.endsWith('/api/ai/key') && c.method === 'PUT') {
        st = { ...st, key_source: 'db', key_masked: 'abc1234…9999' };
        return json(st);
      }
    });
    render(
      <LangProvider initial="pt">
        <AISettingsDialog api={api} onClose={() => undefined} onChanged={() => undefined} />
      </LangProvider>,
    );
    const sw = await screen.findByRole('switch');
    expect(sw).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByText('Desligada: nenhum dado da rede vai para a Anthropic.')).toBeInTheDocument();
    fireEvent.click(sw);
    await waitFor(() => expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true'));

    fireEvent.change(screen.getByLabelText('Chave da API'), { target: { value: 'outra-chave' } });
    fireEvent.click(screen.getByRole('button', { name: 'Guardar chave' }));
    expect(screen.getByText('Essa chave não começa com sk-ant-. Guardar assim mesmo?')).toBeInTheDocument();
    expect(calls.some((c) => c.url.endsWith('/api/ai/key'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Guardar assim mesmo' }));
    await waitFor(() => expect(screen.getByTestId('ai-key-status')).toHaveTextContent('Guardada no servidor, cifrada: abc1234…9999'));
    const put = calls.find((c) => c.url.endsWith('/api/ai/key') && c.method === 'PUT');
    expect(JSON.parse(put?.body ?? '{}')).toEqual({ key: 'outra-chave' });
    expect(screen.getByLabelText('Chave da API')).toHaveValue('');
    expect(screen.getByTestId('ai-levels')).toHaveTextContent('US$ 0,10 / US$ 0,50');
    expect(screen.getByTestId('ai-levels')).toHaveTextContent('19/12/2026');
  });

  it('para quem não é dono, só mostra e deixa testar', async () => {
    const { api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json({ ...base, can_manage: false, key_source: 'env', enabled: true });
      if (c.url.endsWith('/api/ai/key/test')) return json({ state: 'invalid', status: 401 });
    });
    render(
      <LangProvider initial="pt">
        <AISettingsDialog api={api} onClose={() => undefined} onChanged={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByRole('switch')).toBeDisabled();
    expect(screen.queryByLabelText('Chave da API')).not.toBeInTheDocument();
    expect(screen.getByText('Só o dono do servidor muda estes ajustes.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Testar chave' }));
    expect(await screen.findByTestId('ai-key-test')).toHaveTextContent('Recusada pela API (HTTP 401)');
  });

  it('avisa quando o servidor não tem chave mestra', async () => {
    const { api } = fetcher((c) => {
      if (c.url.endsWith('/api/ai/settings')) return json({ ...base, can_store: false, vault_source: undefined });
    });
    render(
      <LangProvider initial="en">
        <AISettingsDialog api={api} onClose={() => undefined} onChanged={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByTestId('ai-no-vault')).toHaveTextContent('The server has no master key');
    expect(screen.queryByRole('button', { name: 'Store key' })).not.toBeInTheDocument();
  });
});

describe('UsageDialog', () => {
  const nets: NetworkRole[] = [
    { id: 'net_default', name: 'Casa', role: 'admin', can: [] },
    { id: 'net_2', name: 'Loja', role: 'technician', can: [] },
  ];
  const usage: AIUsage = {
    month: '2026-12',
    all: { count: 3, cost_usd: 1.2 },
    analysis: { count: 2, cost_usd: 0.4 },
    scan: { count: 1, cost_usd: 0.8 },
    recent: [{ at: '2026-12-19T13:05:00Z', kind: 'scan', network_id: 'net_2', device_name: 'Câmera', model: 'claude-opus-5-5', cost_usd: 0.8 }],
  };

  it('mostra os totais, filtra por rede e testa a chave ao abrir', async () => {
    const { calls, api } = fetcher((c) => {
      if (c.url.includes('/api/ai/usage')) return json(c.url.includes('network=') ? { ...usage, recent: [] } : usage);
      if (c.url.endsWith('/api/ai/key/test')) return json({ state: 'ok' });
    });
    render(
      <LangProvider initial="pt">
        <UsageDialog api={api} networks={nets} networkId="net_default" onClose={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByText('US$ 1,20')).toBeInTheDocument();
    expect(screen.getByText('Válida (testada agora)')).toBeInTheDocument();
    expect(screen.getByText(/Câmera/)).toHaveTextContent(/Scan ativo · Câmera · Loja/);
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'net_2' } });
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/api/ai/usage?network=net_2'))).toBe(true));
  });
});
