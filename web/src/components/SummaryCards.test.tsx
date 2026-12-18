import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Summary } from '../api';
import { LangProvider } from '../i18n/i18n';
import { cardDelta, SummaryCards, typeCategories } from './SummaryCards';

const point = (online: number, ports: number | null, rtt: number | null) => ({
  observed_at: '2026-12-18T10:00:00.000Z',
  online,
  total: 34,
  types: 13,
  open_ports: ports,
  avg_rtt_ms: rtt,
  rtt_count: 9,
});

describe('cartões de resumo (SummaryCard do v0.8.5)', () => {
  it('variação: texto e cor como CardDeltaLine/CardDeltaKind', () => {
    expect(cardDelta(25, 25, false, '', true, 'en')).toEqual({ text: 'same as the previous one', kind: 0 });
    expect(cardDelta(97, 92, false, '', false, 'en')).toEqual({ text: '▲ 5 vs. previous', kind: 2 });
    expect(cardDelta(38, 65.4, true, ' ms', false, 'en')).toEqual({ text: '▼ 27 ms vs. previous', kind: 1 });
    expect(cardDelta(20, 25, false, '', true, 'pt')).toEqual({ text: '▼ 5 vs. anterior', kind: 2 });
  });

  it('categorias: 3 maiores traduzidas e o resto em Outros', () => {
    const s: Summary = {
      scans: [],
      types: [
        { type: 'Celular ou computador (MAC privado)', count: 3 },
        { type: 'Casa inteligente', count: 3 },
        { type: 'Computador', count: 2 },
        { type: 'Desconhecido', count: 4 },
        { type: 'Impressora', count: 1 },
      ],
    };
    expect(typeCategories(s, 'en').map((c) => `${c.name.split(' ')[0]} ${c.count}`)).toEqual([
      'Phone 3',
      'Smart 3',
      'Computer 2',
      'Others 5',
    ]);
  });

  it('desenha sparkline, variação, legenda das varreduras e a barra de tipos', () => {
    const summary: Summary = {
      scans: [point(24, 92, 21), point(25, 97, 37)],
      types: [
        { type: 'Casa inteligente', count: 3 },
        { type: 'Computador', count: 2 },
      ],
    };
    render(
      <LangProvider initial="en">
        <SummaryCards summary={summary} />
      </LangProvider>,
    );
    const online = screen.getByRole('article', { name: 'Devices online' });
    expect(online).toHaveTextContent('25 / 34');
    expect(online).toHaveTextContent('▲ 1 vs. previous');
    expect(online).toHaveTextContent('2 scans');
    expect(online).toHaveTextContent('9 absent');
    expect(screen.getByRole('article', { name: 'Average response time' })).toHaveTextContent('▲ 16 ms vs. previous');
    const types = screen.getByRole('article', { name: 'Device types' });
    expect(types).toHaveTextContent('Smart 3');
    expect(types).toHaveTextContent('Computer 2');
    expect(types).not.toHaveTextContent('most common');
    expect(screen.getAllByTestId('sparkline')).toHaveLength(3);
  });

  it('1ª rodada no cartão de online, sem variação nos outros', () => {
    render(
      <LangProvider initial="pt">
        <SummaryCards summary={{ scans: [point(20, null, null)], types: [] }} />
      </LangProvider>,
    );
    expect(screen.getByRole('article', { name: 'Aparelhos online' })).toHaveTextContent('1ª rodada');
    expect(screen.getByRole('article', { name: 'Portas abertas' })).toHaveTextContent('sondagem ainda não terminou');
    expect(screen.queryByTestId('sparkline')).toBeNull();
  });
});
