import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi } from '../api';
import { LangProvider } from '../i18n/i18n';
import { device } from '../test/fixtures';
import { HistoryView } from './HistoryView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const phone = device({
  id: 'd1',
  ip: '192.168.68.106',
  mac: '2e:22:27:28:ec:af',
  private_mac: true,
  name: 'Celular da Nina',
  custom_name: 'Celular da Nina',
  type: 'Celular ou computador (MAC privado)',
  detected_type: 'Celular ou computador (MAC privado)',
  room: 'Quarto',
  owner: 'Nina',
  notes: 'trocou em dez/2026',
  first_seen_at: '2026-12-18T19:12:00Z',
  last_seen_at: '2026-12-19T08:41:00Z',
  ports: [{ port: 62078, proto: 'tcp' }],
});

function setup(canEdit: boolean, editStatus = 200) {
  const calls: { method: string; url: string; body?: unknown }[] = [];
  const fetchFn = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    calls.push({ method: init?.method ?? 'GET', url: u, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (u.includes('/history')) return json({ lines: [] });
    if (init?.method === 'PUT') return editStatus === 200 ? json({ changed: 1 }) : json({ error: 'bad_purchase' }, editStatus);
    return json({}, 404);
  });
  const onEdited = vi.fn();
  render(
    <LangProvider>
      <HistoryView api={makeApi(fetchFn)} devices={[phone]} deviceId="d1" onDevice={() => {}} refreshKey={0} canEdit={canEdit} onEdited={onEdited} />
    </LangProvider>,
  );
  return { calls, onEdited };
}

describe('HistoryView: ficha e edição do aparelho', () => {
  it('mostra a ficha no topo, antes do histórico', async () => {
    setup(false);
    const card = await screen.findByTestId('device-summary');
    expect(card.textContent).toContain('Celular da Nina');
    expect(card.textContent).toContain('192.168.68.106');
    expect(card.textContent).toContain('Quarto');
    expect(card.textContent).toContain('62078');
    expect(card.textContent).toContain('trocou em dez/2026');
    // Sem scan.run não aparece o botão de editar.
    expect(screen.queryByRole('button', { name: 'Editar informações' })).toBeNull();
  });

  it('explica quando outro aparelho tem o mesmo MAC', async () => {
    const fetchFn = vi.fn(async () => json({ lines: [] }));
    const vm = { ...phone, id: 'd2', name: 'asm-discovery', ip: '192.168.68.190', same_mac: ['d1'] };
    render(
      <LangProvider>
        <HistoryView api={makeApi(fetchFn)} devices={[{ ...phone, same_mac: ['d2'] }, vm]} deviceId="d1" onDevice={() => {}} refreshKey={0} />
      </LangProvider>,
    );
    const box = await screen.findByTestId('same-mac');
    expect(box.textContent).toContain('Mesmo MAC que: asm-discovery (192.168.68.190)');
    expect(box.textContent).toContain('O que fazer: ');
  });

  it('mostra as outras placas da mesma máquina', async () => {
    const fetchFn = vi.fn(async () => json({ lines: [] }));
    const cards = [{ ip: '192.168.68.119', mac: '70:68:71:5e:fb:f4', private_mac: false, present: false }];
    render(
      <LangProvider>
        <HistoryView api={makeApi(fetchFn)} devices={[{ ...phone, cards }]} deviceId="d1" onDevice={() => {}} refreshKey={0} />
      </LangProvider>,
    );
    expect((await screen.findByTestId('cards')).textContent).toContain('Outras placas de rede: 192.168.68.119 (70:68:71:5e:fb:f4), sem resposta agora');
  });

  it('edita e manda só o que o usuário digitou; vazio volta ao detectado', async () => {
    const { calls, onEdited } = setup(true);
    fireEvent.click(await screen.findByRole('button', { name: 'Editar informações' }));
    const dlg = screen.getByRole('dialog', { name: 'Editar aparelho' });
    expect(dlg).toBeTruthy();
    const typeField = screen.getByLabelText('Tipo') as HTMLInputElement;
    expect(typeField.value).toBe('');
    expect(typeField.placeholder).toContain('detectado: ');
    fireEvent.change(screen.getByLabelText('Nome'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Compra'), { target: { value: '05/2024' } });
    // "O que para?" só aparece depois de escolher a criticidade.
    expect(screen.queryByLabelText('O que para?')).toBeNull();
    const leak = within(screen.getByRole('group', { name: /vazarem/ }));
    fireEvent.click(within(screen.getByRole('group', { name: /parar/ })).getByRole('radio', { name: /^Alta/ }));
    fireEvent.change(screen.getByLabelText('O que para?'), { target: { value: 'as vendas' } });
    expect(screen.queryByLabelText('Que dados?')).toBeNull();
    fireEvent.click(leak.getByRole('radio', { name: /^Média/ }));
    fireEvent.change(screen.getByLabelText('Que dados?'), { target: { value: 'pedidos' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(onEdited).toHaveBeenCalled());
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.url).toBe('/api/devices/d1');
    expect(put?.body).toEqual({
      name: '',
      type: '',
      room: 'Quarto',
      owner: 'Nina',
      purchase: '05/2024',
      notes: 'trocou em dez/2026',
      criticality: 'high',
      impact: 'as vendas',
      leak: 'medium',
      leak_data: 'pedidos',
    });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('erro do servidor aparece em linguagem simples e a janela fica aberta', async () => {
    setup(true, 400);
    fireEvent.click(await screen.findByRole('button', { name: 'Editar informações' }));
    fireEvent.change(screen.getByLabelText('Compra'), { target: { value: 'maio' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    expect((await screen.findByRole('alert')).textContent).toContain('use mês e ano');
    expect(screen.getByRole('dialog')).toBeTruthy();
  });
});
