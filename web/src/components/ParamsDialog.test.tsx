import { act, fireEvent, render, renderHook, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api as makeApi, type ServerParams } from '../api';
import { LangProvider } from '../i18n/i18n';
import { activityKey, useIdleLogout } from '../idle';
import { minutesText, ParamsDialog } from './ParamsDialog';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const base: ServerParams = {
  idle_minutes: 30,
  scan_interval_minutes: 10,
  defaults: { idle_minutes: 30, scan_interval_minutes: 10 },
  limits: { min_idle_minutes: 5, max_idle_minutes: 720, min_scan_interval_minutes: 5, max_scan_interval_minutes: 1440 },
  can_manage: true,
};

function fetcher(st: ServerParams) {
  const puts: string[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) === '/api/params' && init?.method === 'PUT') {
      puts.push(String(init.body));
      st = { ...st, ...JSON.parse(String(init.body)) };
      return json(st);
    }
    if (String(input) === '/api/params') return json(st);
    return new Response(null, { status: 404 });
  });
  return { puts, api: makeApi(fn as unknown as typeof fetch) };
}

describe('minutesText', () => {
  it('formata minutos e horas', () => {
    expect(minutesText(10)).toBe('10 min');
    expect(minutesText(60)).toBe('1 h');
    expect(minutesText(90)).toBe('1 h 30 min');
  });
});

describe('ParamsDialog', () => {
  it('o dono muda os dois parâmetros; valor fora do limite não vai ao servidor', async () => {
    const { puts, api } = fetcher(base);
    const changed = vi.fn();
    render(
      <LangProvider initial="pt">
        <ParamsDialog api={api} onClose={() => undefined} onChanged={changed} onTab={() => undefined} />
      </LangProvider>,
    );
    const idle = await screen.findByLabelText('Tempo de inatividade da página');
    const scan = screen.getByLabelText('Intervalo da próxima varredura');
    expect(idle).toHaveValue(30);
    expect(scan).toHaveValue(10);

    fireEvent.change(scan, { target: { value: '2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('fora dos limites');
    expect(puts).toHaveLength(0);

    fireEvent.change(idle, { target: { value: '15' } });
    fireEvent.change(scan, { target: { value: '60' } });
    fireEvent.click(screen.getByRole('button', { name: 'Salvar' }));
    expect(await screen.findByText('Parâmetros salvos.')).toBeInTheDocument();
    expect(JSON.parse(puts[0]!)).toEqual({ idle_minutes: 15, scan_interval_minutes: 60 });
    expect(changed).toHaveBeenCalledWith(expect.objectContaining({ idle_minutes: 15, scan_interval_minutes: 60 }));
  });

  it('quem não é o dono só vê', async () => {
    const { api } = fetcher({ ...base, can_manage: false });
    render(
      <LangProvider initial="pt">
        <ParamsDialog api={api} onClose={() => undefined} onChanged={() => undefined} onTab={() => undefined} />
      </LangProvider>,
    );
    expect(await screen.findByLabelText('Tempo de inatividade da página')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Salvar' })).toBeNull();
    expect(screen.getByText('Só o dono do servidor muda estes parâmetros, porque valem para todas as redes.')).toBeInTheDocument();
  });
});

describe('useIdleLogout', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    localStorage.removeItem(activityKey);
  });
  afterEach(() => vi.useRealTimers());

  it('avisa um minuto antes, "Continuar conectado" zera, e encerra no fim', () => {
    const onIdle = vi.fn();
    const keepAlive = vi.fn();
    const { result } = renderHook(() => useIdleLogout({ idleMinutes: 5, onIdle, keepAlive }));
    act(() => vi.advanceTimersByTime(3 * 60_000));
    expect(result.current.warning).toBeNull();
    act(() => vi.advanceTimersByTime(61_000));
    expect(result.current.warning).toBeGreaterThan(0);
    expect(result.current.warning).toBeLessThanOrEqual(60);
    act(() => result.current.stay());
    expect(result.current.warning).toBeNull();
    // Usou a tela: o servidor fica sabendo (keepAlive) na próxima conta.
    act(() => vi.advanceTimersByTime(2_000));
    expect(keepAlive).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(4 * 60_000));
    expect(onIdle).not.toHaveBeenCalled();
    act(() => vi.advanceTimersByTime(61_000));
    expect(onIdle).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(60_000));
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it('uso em outra aba (localStorage) conta', () => {
    const onIdle = vi.fn();
    renderHook(() => useIdleLogout({ idleMinutes: 5, onIdle, keepAlive: () => undefined }));
    act(() => vi.advanceTimersByTime(4 * 60_000));
    localStorage.setItem(activityKey, String(Date.now()));
    act(() => vi.advanceTimersByTime(4 * 60_000));
    expect(onIdle).not.toHaveBeenCalled();
    act(() => vi.advanceTimersByTime(61_000 + 1_000));
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it('desligado enquanto os parâmetros não chegam', () => {
    const onIdle = vi.fn();
    renderHook(() => useIdleLogout({ idleMinutes: null, onIdle, keepAlive: () => undefined }));
    act(() => vi.advanceTimersByTime(24 * 60 * 60_000));
    expect(onIdle).not.toHaveBeenCalled();
  });

  it('mexer o mouse conta como uso', () => {
    const onIdle = vi.fn();
    renderHook(() => useIdleLogout({ idleMinutes: 5, onIdle, keepAlive: () => undefined }));
    act(() => vi.advanceTimersByTime(4 * 60_000 + 30_000));
    act(() => {
      window.dispatchEvent(new MouseEvent('mousemove'));
    });
    act(() => vi.advanceTimersByTime(4 * 60_000));
    expect(onIdle).not.toHaveBeenCalled();
  });
});
