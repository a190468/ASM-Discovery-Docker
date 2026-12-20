import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { api as makeApi, type Device } from '../api';
import { LangProvider } from '../i18n/i18n';
import { ProbeDialog } from './ProbeDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const dev = (id: string, ip: string, state: Device['state'], extra: Partial<Device> = {}): Device =>
  ({
    id,
    ip,
    state,
    name: id,
    ports: [],
    vendor: '',
    type: '',
    detected_type: '',
    model: '',
    room: '',
    owner: '',
    ...extra,
  }) as Device;

const devices = [
  dev('d1', '192.168.50.1', 'online'),
  dev('d2', '192.168.50.12', 'online', {
    ports_checked_at: '2026-12-20T12:40:00Z',
    ports: [{ port: 22, proto: 'tcp' }] as Device['ports'],
  }),
  dev('d3', '192.168.50.40', 'absent'),
];

function setup(status = 202, body: unknown = { probes: [{ agent_id: 'a', probe_id: 'p1', targets: 2 }] }) {
  const calls: { url: string; body: string }[] = [];
  const fn = async (url: string, init?: RequestInit) => {
    calls.push({ url, body: String(init?.body ?? '') });
    return json(body, status);
  };
  return { calls, api: makeApi(fn as unknown as typeof fetch) };
}

describe('ProbeDialog', () => {
  it('explica, sonda todos os online e mostra o andamento até o fim', async () => {
    const { calls, api } = setup();
    const props = {
      api,
      networkId: 'net_default',
      devices,
      selected: null,
      selectedName: '',
      canRun: true,
      progress: null,
      onClose: () => undefined,
    };
    const { rerender } = render(
      <LangProvider initial="pt">
        <ProbeDialog {...props} running={false} />
      </LangProvider>,
    );
    expect(screen.getByText(/não manda senha nem muda nada/)).toBeTruthy();
    expect(screen.getByText('Todos os aparelhos online (2)')).toBeTruthy();
    expect(screen.getByText('Selecione um aparelho online na lista para sondar só ele.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Sondar agora' }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]!.url).toContain('/api/networks/net_default/probe');
    expect(calls[0]!.body).toBe('{}');
    await screen.findByText(/Sondando\.\.\. 2 aparelhos/);
    rerender(
      <LangProvider initial="pt">
        <ProbeDialog {...props} running progress={{ done: 50, total: 200, open: 3 }} />
      </LangProvider>,
    );
    expect(screen.getByText(/25% · 3 portas abertas até agora/)).toBeTruthy();
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('25');
    rerender(
      <LangProvider initial="pt">
        <ProbeDialog {...props} running={false} />
      </LangProvider>,
    );
    expect(screen.getByText(/Sondagem concluída/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Sondar de novo' })).toBeTruthy();
  });

  it('sonda só o selecionado e mostra a última sondagem dele', async () => {
    const { calls, api } = setup(202, {
      probes: [{ agent_id: 'a', probe_id: 'p1', targets: 1 }],
    });
    render(
      <LangProvider initial="pt">
        <ProbeDialog
          api={api}
          networkId="n"
          devices={devices}
          selected="d2"
          selectedName="MacBook-Pro"
          canRun
          running={false}
          progress={null}
          onClose={() => undefined}
        />
      </LangProvider>,
    );
    expect(screen.getByText(/Última sondagem: .* · 1 porta aberta/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/Só o selecionado: MacBook-Pro/));
    fireEvent.click(screen.getByRole('button', { name: 'Sondar agora' }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: 'd2' });
  });

  it('aparelho offline não pode ser escolhido e erros viram texto simples', async () => {
    const { api } = setup(409, { error: 'probe_running' });
    render(
      <LangProvider initial="pt">
        <ProbeDialog
          api={api}
          networkId="n"
          devices={devices}
          selected="d3"
          selectedName="Velho"
          canRun
          running={false}
          progress={null}
          onClose={() => undefined}
        />
      </LangProvider>,
    );
    expect(screen.getByText('Esse aparelho está offline agora.')).toBeTruthy();
    expect((screen.getByLabelText(/Só o selecionado: Velho/) as HTMLInputElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Sondar agora' }));
    await screen.findByText('Sondagem de portas já em andamento.');
  });

  it('sem permissão o botão fica desligado e diz por quê', () => {
    const { api } = setup();
    render(
      <LangProvider initial="pt">
        <ProbeDialog
          api={api}
          networkId="n"
          devices={devices}
          selected={null}
          selectedName=""
          canRun={false}
          running={false}
          progress={null}
          onClose={() => undefined}
        />
      </LangProvider>,
    );
    expect(
      (
        screen.getByRole('button', {
          name: 'Sondar agora',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(screen.getByText('Seu papel nesta rede não permite sondar portas.')).toBeTruthy();
  });

  it('escolhe o modo, explica cada um e avisa do Profundo em todos os aparelhos', async () => {
    const { calls, api } = setup();
    render(
      <LangProvider initial="pt">
        <ProbeDialog
          api={api}
          networkId="net_default"
          devices={devices}
          selected="d2"
          selectedName="d2"
          canRun
          running={false}
          progress={null}
          onClose={() => undefined}
        />
      </LangProvider>,
    );
    expect(screen.getByLabelText(/^Rápido/)).toHaveProperty('checked', true);
    expect(screen.getByTestId('probe-mode-sub').textContent).toMatch(/roda sozinho depois de cada varredura/);
    fireEvent.click(screen.getByLabelText(/^Padrão/));
    expect(screen.getByText('247 portas TCP e 14 UDP')).toBeTruthy();
    expect(screen.getByTestId('probe-mode-sub').textContent).toMatch(/câmeras e DVRs/);
    expect(screen.queryByRole('note')).toBeNull();
    fireEvent.click(screen.getByLabelText(/^Profundo/));
    expect(screen.getByRole('note').textContent).toMatch(/até 15 minutos/);
    // Só o selecionado: o aviso some.
    fireEvent.click(screen.getByText('Só o selecionado: d2'));
    expect(screen.queryByRole('note')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Sondar agora' }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(JSON.parse(calls[0]!.body)).toEqual({ device_id: 'd2', mode: 'deep' });
  });
});
