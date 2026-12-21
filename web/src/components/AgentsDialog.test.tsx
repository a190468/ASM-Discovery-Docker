import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi } from '../api';
import { LangProvider } from '../i18n/i18n';
import { AgentsDialog, AgentUpdateBanner } from './AgentsDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const ENV = 'ASM_SERVER_URL=wss://asm.exemplo:8443\nASM_SERVER_PIN=sha256/x\nASM_PAIRING_TOKEN=segredo\n';

function setup(serverURL = 'wss://asm.exemplo:8443') {
  const calls: { method: string; url: string; body: string }[] = [];
  let agents = [
    {
      id: 'agt_1',
      hostname: 'pi-recepcao',
      version: '0.9.0',
      status: 'online',
      connected: true,
      buffered: 0,
    },
  ];
  const fn = async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    calls.push({ method, url, body: String(init?.body ?? '') });
    if (url.endsWith('/agents')) return json({ agents });
    if (url.endsWith('/agent-tokens') && method === 'GET')
      return json({
        server_url: serverURL,
        server_pin: 'sha256/x',
        tokens: [],
      });
    if (url.endsWith('/agent-tokens') && method === 'POST')
      return json(
        {
          id: 'ptk_1',
          network_id: 'net_b',
          label: 'Pi novo',
          created_at: '2026-12-20T12:00:00Z',
          expires_at: '2026-12-21T12:00:00Z',
          token: 'segredo',
          server_url: serverURL,
          server_pin: 'sha256/x',
          env_file: ENV,
        },
        201,
      );
    if (url.endsWith('/revoke')) {
      agents = [];
      return json({ id: 'agt_1' });
    }
    return json({ error: 'not_found' }, 404);
  };
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

const view = (api: ReturnType<typeof makeApi>) =>
  render(
    <LangProvider>
      <AgentsDialog api={api} networkId="net_b" networkName="Padaria" onClose={() => undefined} />
    </LangProvider>,
  );

describe('AgentsDialog', () => {
  it('lista os agentes e gera o convite com o .env e os passos', async () => {
    const { calls, api } = setup();
    view(api);
    expect(await screen.findByText('pi-recepcao')).toBeTruthy();
    expect(screen.getByText(/Conectado/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Adicionar agente' }));
    fireEvent.change(screen.getByPlaceholderText('ex.: Raspberry da recepção'), { target: { value: 'Pi novo' } });
    fireEvent.click(screen.getByRole('button', { name: 'Gerar convite' }));

    expect(await screen.findByText(/Convite pronto/)).toBeTruthy();
    expect(screen.getByText((_, el) => el?.tagName === 'PRE' && el.textContent === ENV)).toBeTruthy();
    expect(screen.getByText(/docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build/)).toBeTruthy();
    const post = calls.find((c) => c.method === 'POST' && c.url.endsWith('/agent-tokens'));
    expect(JSON.parse(post!.body)).toEqual({ label: 'Pi novo', ttl_hours: 24 });
  });

  it('remove o agente só depois de confirmar', async () => {
    const { calls, api } = setup();
    view(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Remover…' }));
    expect(screen.getByText(/Os aparelhos e o histórico do local ficam/)).toBeTruthy();
    expect(calls.some((c) => c.url.endsWith('/revoke'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Remover' }));
    await waitFor(() => expect(screen.getByText(/Nenhum agente neste local ainda/)).toBeTruthy());
    expect(calls.filter((c) => c.url.endsWith('/agents/agt_1/revoke'))).toHaveLength(1);
  });

  it('sem endereço do servidor, explica o que configurar e não deixa gerar', async () => {
    const { api } = setup('');
    view(api);
    expect(await screen.findByText('Falta dizer aos agentes onde este servidor está.')).toBeTruthy();
    expect(
      (
        screen.getByRole('button', {
          name: 'Adicionar agente',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });
});

describe('AgentUpdateBanner', () => {
  const base = { status: 'online' as const, connected: true, buffered: 0, server_version: 'v0.3.0' };
  it('só aparece com agente desatualizado e abre a lista para quem gerencia', () => {
    let opened = false;
    const { rerender } = render(
      <LangProvider>
        <AgentUpdateBanner agents={[{ ...base, id: 'a1', version: 'v0.3.0', version_status: 'current' }]} canManage onOpen={() => (opened = true)} />
      </LangProvider>,
    );
    expect(screen.queryByText('Agente desatualizado')).toBeNull();
    rerender(
      <LangProvider>
        <AgentUpdateBanner
          agents={[
            { ...base, id: 'a1', hostname: 'pi-filial', version: 'v0.2.0', version_status: 'outdated' },
            { ...base, id: 'a2', version: 'dev', version_status: 'unknown' },
          ]}
          canManage
          onOpen={() => (opened = true)}
        />
      </LangProvider>,
    );
    expect(screen.getByRole('status').textContent).toContain('pi-filial está na versão v0.2.0, o servidor na v0.3.0');
    fireEvent.click(screen.getByRole('button', { name: 'Ver agentes…' }));
    expect(opened).toBe(true);
  });
});
