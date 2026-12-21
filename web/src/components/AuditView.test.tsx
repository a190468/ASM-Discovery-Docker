import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type AuditEntry } from '../api';
import { LangProvider } from '../i18n/i18n';
import { AuditView, dayBound } from './AuditView';

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

const e = (id: number, over: Partial<AuditEntry> = {}): AuditEntry => ({
  id,
  created_at: '2026-12-21T12:00:00Z',
  action: 'auth.login',
  username: 'ana',
  source_ip: '10.0.0.5',
  ...over,
});

function fetcher() {
  const urls: string[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    const u = String(input);
    urls.push(u);
    const q = new URL(u, 'http://x').searchParams;
    if (q.get('before_id') === '3') return json({ entries: [e(2, { action: 'novo.codigo', username: undefined })], next_before_id: 0 });
    if (q.get('action') === 'router.moved') {
      return json({ entries: [e(3, { action: 'router.moved', network_id: 'n2', network_name: 'Filial', detail: { to: 'n3' } })], next_before_id: 0 });
    }
    return json({
      entries: [
        e(4, { action: 'auth.login_failed', username: undefined }),
        e(3, { action: 'router.moved', network_id: 'n2', network_name: 'Filial', target_type: 'router', target_id: 'r1' }),
      ],
      next_before_id: 3,
      facets: {
        actions: ['auth.login_failed', 'router.moved'],
        users: [{ id: 'u1', username: 'ana' }],
        networks: [{ id: 'n2', name: 'Filial' }],
      },
    });
  });
  return { urls, api: makeApi(fn as unknown as typeof fetch) };
}

describe('AuditView', () => {
  it('lista em linguagem simples, filtra, pagina e monta o CSV com os filtros', async () => {
    const { urls, api } = fetcher();
    render(
      <LangProvider>
        <AuditView api={api} />
      </LangProvider>,
    );
    expect((await screen.findByTestId('audit-3')).textContent).toContain('Moveu um roteador para outro local');
    expect(screen.getByTestId('audit-4').textContent).toContain('Tentativa de entrar com senha errada');
    expect(screen.getByTestId('audit-4').textContent).toContain('Sistema');
    expect(screen.getByTestId('audit-3').textContent).toContain('Filial');
    expect(screen.getByTestId('audit-3').textContent).toContain('router r1');
    expect(urls[0]).toBe('/api/audit?facets=1');

    fireEvent.click(screen.getByRole('button', { name: 'Carregar mais' }));
    // Código sem nome conhecido aparece como está.
    expect(await screen.findByText('novo.codigo')).toBeTruthy();
    expect(urls.at(-1)).toBe('/api/audit?before_id=3');
    expect(screen.queryByRole('button', { name: 'Carregar mais' })).toBeNull();

    fireEvent.change(screen.getByLabelText('O que aconteceu'), { target: { value: 'router.moved' } });
    await waitFor(() => expect(screen.queryByTestId('audit-4')).toBeNull());
    expect(urls.at(-1)).toBe('/api/audit?action=router.moved&facets=1');
    expect(screen.getByRole('link', { name: 'Exportar CSV' }).getAttribute('href')).toBe('/api/audit.csv?action=router.moved');
  });

  it('dayBound cobre o dia inteiro', () => {
    expect(dayBound('', false)).toBe('');
    const from = new Date(dayBound('2026-12-01', false));
    const to = new Date(dayBound('2026-12-01', true));
    expect(to.getTime() - from.getTime()).toBe((24 * 3600 - 1) * 1000);
    expect(from.getDate()).toBe(1);
  });
});
