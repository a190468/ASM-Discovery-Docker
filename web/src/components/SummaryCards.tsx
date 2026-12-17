import type { ReactNode } from 'react';
import type { Summary } from '../api';
import { useLang } from '../i18n/i18n';
import { delta } from '../model';

/** Os 4 cartões de resumo (UpdateCards + SummaryCard do v0.8.5). */
export function SummaryCards({ summary }: { summary: Summary | null }) {
  const { t } = useLang();
  const scans = summary?.scans ?? [];
  const c = scans[scans.length - 1];
  const p = scans[scans.length - 2];

  const absent = c ? c.total - c.online : 0;
  const typesTop = typeBar(summary);

  return (
    <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label={t('Resumo')}>
      <Card
        title={t('Aparelhos online')}
        accent="#30D158"
        value={c ? `${c.online}` : '—'}
        valueSuffix={c ? ` / ${c.total}` : ''}
        sub={c ? (absent === 0 ? t('todos online') : `${absent}${t(absent === 1 ? ' ausente' : ' ausentes')}`) : t('aguardando a primeira varredura')}
        d={delta(c?.online, p?.online)}
        better="up"
        series={scans.map((s) => s.online)}
      />
      <Card
        title={t('Tipos de aparelho')}
        accent="#1E7BFF"
        value={c?.types != null ? `${c.types}` : '—'}
        sub={summary && summary.types[0] ? t('mais comum: ') + t(summary.types[0].type) : ''}
      >
        {typesTop.length > 0 && (
          <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-[#F2F2F7]" aria-hidden>
            {typesTop.map((s) => (
              <span key={s.label} style={{ width: `${s.pct}%`, background: s.color }} title={`${t(s.label)}: ${s.count}`} />
            ))}
          </div>
        )}
      </Card>
      <Card
        title={t('Portas abertas')}
        accent="#FF9F0A"
        value={c?.open_ports != null ? `${c.open_ports}` : '—'}
        sub={c && c.open_ports == null ? t('sondagem ainda não terminou') : c ? t('em aparelhos online') : ''}
        d={delta(c?.open_ports, p?.open_ports)}
        better="down"
        series={scans.filter((s) => s.open_ports != null).map((s) => s.open_ports as number)}
      />
      <Card
        title={t('Tempo médio de resposta')}
        accent="#AF52DE"
        value={c?.avg_rtt_ms != null ? `${Math.round(c.avg_rtt_ms)}` : '—'}
        valueSuffix={c?.avg_rtt_ms != null ? ' ms' : ''}
        sub={
          c?.avg_rtt_ms != null
            ? `${c.rtt_count} ${t(c.rtt_count === 1 ? 'aparelho medido' : 'aparelhos medidos')}`
            : c
              ? t('sem medição nesta rodada')
              : ''
        }
        d={delta(c?.avg_rtt_ms, p?.avg_rtt_ms)}
        better="down"
        series={scans.filter((s) => s.avg_rtt_ms != null).map((s) => s.avg_rtt_ms as number)}
      />
    </section>
  );
}

const typeColors = ['#1E7BFF', '#5AC8FA', '#64D2FF'];

/** Barra empilhada: as 3 categorias mais comuns + Outros ("Desconhecido" entra em Outros). */
function typeBar(summary: Summary | null) {
  if (!summary) return [];
  const known = summary.types.filter((x) => x.type !== 'Desconhecido');
  const total = summary.types.reduce((n, x) => n + x.count, 0);
  if (total === 0) return [];
  const top = known.slice(0, 3);
  const others = total - top.reduce((n, x) => n + x.count, 0);
  const out = top.map((x, i) => ({ label: x.type, count: x.count, pct: (100 * x.count) / total, color: typeColors[i] ?? '#C7C7CC' }));
  if (others > 0) out.push({ label: 'Outros', count: others, pct: (100 * others) / total, color: '#C7C7CC' });
  return out;
}

interface CardProps {
  title: string;
  accent: string;
  value: string;
  valueSuffix?: string;
  sub: string;
  d?: number | null;
  better?: 'up' | 'down';
  series?: number[];
  children?: ReactNode;
}

function Card({ title, accent, value, valueSuffix, sub, d, better, series, children }: CardProps) {
  const { t } = useLang();
  let deltaText = '';
  let deltaColor = '#86868B';
  if (d != null && better) {
    if (Math.abs(d) < 0.5) {
      deltaText = t('igual à anterior');
    } else {
      deltaText = `${d > 0 ? '▲' : '▼'} ${Math.round(Math.abs(d))}${t(' vs. anterior')}`;
      const good = better === 'up' ? d > 0 : d < 0;
      deltaColor = good ? '#1F8A3B' : '#C46A00';
    }
  }
  return (
    <article className="rounded-xl border border-[#E5E5EA] bg-white p-4" aria-label={title}>
      <div className="flex items-center gap-2 text-[12px] font-medium text-[#6E6E73]">
        <span className="h-2 w-2 rounded-full" style={{ background: accent }} />
        {title}
      </div>
      <div className="mt-1.5 flex items-end justify-between gap-2">
        <div className="text-[26px] leading-none font-semibold text-[#1D1D1F]" data-testid="card-value">
          {value}
          {valueSuffix && <span className="text-[15px] font-medium text-[#86868B]">{valueSuffix}</span>}
        </div>
        {series && series.length >= 2 && <Sparkline values={series} color={accent} />}
      </div>
      <div className="mt-1.5 truncate text-[12px] text-[#6E6E73]">{sub || '\u00a0'}</div>
      {deltaText && (
        <div className="mt-0.5 text-[11.5px] font-medium" style={{ color: deltaColor }}>
          {deltaText}
        </div>
      )}
      {series && series.length >= 2 && (
        <div className="mt-0.5 text-[10.5px] text-[#86868B]">
          {series.length} {t('varreduras')}
        </div>
      )}
      {children}
    </article>
  );
}

/** Sparkline do mínimo ao máximo da própria série, da rodada mais antiga para a mais recente. */
export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const w = 84;
  const h = 26;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values.map((v, i) => {
    const x = (i / (values.length - 1)) * (w - 4) + 2;
    const y = h - 2 - ((v - min) / span) * (h - 4);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-hidden data-testid="sparkline">
      <polyline points={pts.join(' ')} fill="none" stroke={color} strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}
