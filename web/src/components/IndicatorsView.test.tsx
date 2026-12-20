import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { api as makeApi, type Indicators } from '../api';
import { LangProvider } from '../i18n/i18n';
import { IndicatorsView } from './IndicatorsView';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const base = { version: '0.1.0', version_changed: false, new_check: 0 };
const data: Indicators = {
  network_id: 'net_default',
  live: true,
  max: 8,
  visits: [
    { ...base, day: '2026-12-13', week_start: '2026-12-07', week_end: '2026-12-13', days: 7, at: '', current: false, points: 9, high: 2, services: 3, resolved: -1, new: -1, cov_num: 6, cov_den: 6 },
    { ...base, day: '2026-12-17', week_start: '2026-12-14', week_end: '2026-12-20', days: 4, at: '', current: true, points: 5, high: 1, services: 2, resolved: 2, new: 1, cov_num: 4, cov_den: 6 },
  ],
};

describe('IndicatorsView', () => {
  it('mostra veredito, cartões, o que fazer e a ajuda', async () => {
    const fetchFn = vi.fn(async () => json(data));
    const onRisks = vi.fn();
    const onScan = vi.fn();
    const onHelp = vi.fn();
    render(
      <LangProvider initial="pt">
        <IndicatorsView
          api={makeApi(fetchFn as unknown as typeof fetch)}
          networkId="net_default"
          networkName="Casa"
          refreshKey={0}
          canScan
          scanning={false}
          onScan={onScan}
          onOpenRisks={onRisks}
          onHelpOpen={onHelp}
        />
      </LangProvider>,
    );
    await waitFor(() => expect(screen.getByTestId('verdict')).toHaveTextContent('A segurança melhorou desde a semana passada'));
    expect(screen.getByTestId('indicators-sub')).toHaveTextContent('Casa · semana de 14/12–20/12 (em andamento)');
    expect(screen.getByTestId('kpi-points')).toHaveAttribute('data-status', '1');
    expect(screen.getByTestId('kpi-high')).toHaveAttribute('data-status', '3');
    expect(screen.getByTestId('kpi-coverage')).toHaveTextContent('67%');
    fireEvent.click(screen.getByTestId('kpi-high'));
    expect(onRisks).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Sondar portas agora' }));
    expect(onScan).toHaveBeenCalled();
    expect(screen.queryByTestId('indicators-help')).toBeNull();
    fireEvent.click(screen.getByTestId('indicators-help-button'));
    expect(screen.getByTestId('indicators-help')).toHaveTextContent('alto vale 3, médio 2 e baixo 1');
    expect(screen.getByTestId('indicators-help')).toHaveTextContent('junta tudo por semana, de segunda a domingo');
    expect(onHelp).toHaveBeenCalledWith(true);
  });
});
