import type { Summary } from '../api';
import iconOnline from '../assets/cards/online.png';
import iconPortas from '../assets/cards/portas.png';
import iconRTT from '../assets/cards/rtt.png';
import iconTipos from '../assets/cards/tipos.png';
import { translate, useLang, type Lang } from '../i18n/i18n';

/**
 * Os 4 cartões de resumo, desenhados como o SummaryCard da v0.8.5 (modelo 3):
 * ícone e rótulo; valor com unidade; micrográfico das últimas 12 rodadas à
 * direita (área clara, linha e ponto na última); variação contra a rodada
 * anterior em negrito colorido; legenda "N varreduras"; linha de apoio. O
 * cartão de tipos troca o micrográfico pela barra de categorias com legenda.
 * Regras de MainWindow.UpdateCards, CardDeltaLine e DeltaText.
 */
export function SummaryCards({ summary }: { summary: Summary | null }) {
  const { t, lang } = useLang();
  const scans = summary?.scans ?? [];
  const c = scans[scans.length - 1];
  const p = scans[scans.length - 2];

  if (!c) {
    return (
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label={t('Resumo')}>
        <Card icon={iconOnline} title={t('Aparelhos online')} accent="#30D158" value="—" sub={t('aguardando a primeira varredura')} />
        <Card icon={iconTipos} title={t('Tipos de aparelho')} accent="#1E7BFF" value="—" />
        <Card icon={iconPortas} title={t('Portas abertas')} accent="#FF9F0A" value="—" />
        <Card icon={iconRTT} title={t('Tempo médio de resposta')} accent="#AF52DE" value="—" />
      </section>
    );
  }

  const absent = c.total - c.online;
  const portsKnown = c.open_ports != null;
  const rttKnown = c.avg_rtt_ms != null;
  return (
    <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label={t('Resumo')}>
      <Card
        icon={iconOnline}
        title={t('Aparelhos online')}
        accent="#30D158"
        value={`${c.online}`}
        unit={`/ ${c.total}`}
        sub={absent <= 0 ? t('todos online') : `${absent}${t(absent === 1 ? ' ausente' : ' ausentes')}`}
        delta={p ? cardDelta(c.online, p.online, false, '', true, lang) : { text: t('1ª rodada'), kind: 0 }}
        series={scans.map((s) => s.online)}
      />
      <Card
        icon={iconTipos}
        title={t('Tipos de aparelho')}
        accent="#1E7BFF"
        value={c.types != null ? `${c.types}` : '—'}
        categories={typeCategories(summary, lang)}
      />
      <Card
        icon={iconPortas}
        title={t('Portas abertas')}
        accent="#FF9F0A"
        value={portsKnown ? `${c.open_ports}` : '—'}
        sub={portsKnown ? t('em aparelhos online') : t('sondagem ainda não terminou')}
        delta={portsKnown && p?.open_ports != null ? cardDelta(c.open_ports!, p.open_ports, false, '', false, lang) : undefined}
        series={scans.filter((s) => s.open_ports != null).map((s) => s.open_ports as number)}
      />
      <Card
        icon={iconRTT}
        title={t('Tempo médio de resposta')}
        accent="#AF52DE"
        value={rttKnown ? `${Math.round(c.avg_rtt_ms!)}` : '—'}
        unit={rttKnown ? 'ms' : ''}
        sub={
          rttKnown ? `${c.rtt_count}${t(c.rtt_count === 1 ? ' aparelho medido' : ' aparelhos medidos')}` : t('sem medição nesta rodada')
        }
        delta={rttKnown && p?.avg_rtt_ms != null ? cardDelta(c.avg_rtt_ms!, p.avg_rtt_ms, true, ' ms', false, lang) : undefined}
        series={scans.filter((s) => s.avg_rtt_ms != null).map((s) => s.avg_rtt_ms as number)}
      />
    </section>
  );
}

/** 0 = igual (cinza), 1 = melhorou (verde), 2 = pede atenção (laranja). */
export type DeltaKind = 0 | 1 | 2;

/** CardDeltaLine + CardDeltaKind + DeltaText do original. */
export function cardDelta(cur: number, prev: number, decimals: boolean, unit: string, upIsGood: boolean, lang: Lang) {
  const d = cur - prev;
  if (Math.abs(d) < 0.5) return { text: translate(lang, 'igual à anterior'), kind: 0 as DeltaKind };
  const n = decimals ? Math.round(Math.abs(d)).toString() : `${Math.abs(d)}`;
  const kind: DeltaKind = d > 0 === upIsGood ? 1 : 2;
  return { text: `${d > 0 ? '▲' : '▼'} ${n}${unit}${translate(lang, ' vs. anterior')}`, kind };
}

const catColors = ['#1E7BFF', '#5AC8FA', '#64D2FF'];
const othersColor = '#C7C7CC';

export interface Category {
  name: string;
  count: number;
  color: string;
}

/**
 * Categorias do cartão de tipos: aparelhos online por tipo já traduzido; vazio
 * e "Desconhecido" viram "Outros"; as 3 maiores (sem "Outros") e o resto
 * somado em "Outros", no fim.
 */
export function typeCategories(summary: Summary | null, lang: Lang): Category[] {
  if (!summary) return [];
  const others = translate(lang, 'Outros');
  const by = new Map<string, number>();
  for (const x of summary.types) {
    const name = !x.type || x.type === 'Desconhecido' ? others : translate(lang, x.type);
    by.set(name, (by.get(name) ?? 0) + x.count);
  }
  const sorted = [...by.entries()].sort((a, b) => b[1] - a[1]);
  const out: Category[] = [];
  let rest = 0;
  for (const [name, count] of sorted) {
    if (out.length < 3 && name !== others) out.push({ name, count, color: catColors[out.length]! });
    else rest += count;
  }
  if (rest > 0) out.push({ name: others, count: rest, color: othersColor });
  return out;
}

const deltaColors: Record<DeltaKind, string> = { 0: '#8E8E93', 1: '#1F8A3B', 2: '#C46A00' };

interface CardProps {
  icon: string;
  title: string;
  accent: string;
  value: string;
  unit?: string;
  sub?: string;
  delta?: { text: string; kind: DeltaKind };
  series?: number[];
  categories?: Category[];
}

function Card({ icon, title, accent, value, unit, sub, delta, series, categories }: CardProps) {
  const { t } = useLang();
  const spark = !categories && series && series.length >= 2;
  return (
    <article className="relative h-[122px] rounded-xl border border-[#E5E5EA] bg-white px-4 pt-3.5" aria-label={title}>
      <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[#86868B]">
        <img src={icon} alt="" width={16} height={16} className="h-4 w-4" />
        <span className="truncate">{title}</span>
      </div>
      <div className="mt-1 flex h-[38px] items-start justify-between gap-3">
        <div className="h-[34px] overflow-hidden text-[26px] leading-[34px] font-bold whitespace-nowrap text-[#1D1D1F]" data-testid="card-value">
          {value}
          {unit && (
            <>
              {' '}
              <span className="text-[14px] font-bold text-[#86868B]">{unit}</span>
            </>
          )}
        </div>
        {spark && <Sparkline values={series} color={accent} />}
      </div>
      {categories ? (
        <TypeBar categories={categories} />
      ) : (
        <>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="truncate text-[11px] font-bold" style={{ color: deltaColors[delta?.kind ?? 0] }} data-testid="card-delta">
              {delta?.text ?? '\u00a0'}
            </span>
            {spark && (
              <span className="shrink-0 text-[10px] text-[#A1A1A6]">
                {series.length}
                {t(' varreduras')}
              </span>
            )}
          </div>
          <div className="truncate text-[10.5px] text-[#86868B]">{sub || '\u00a0'}</div>
        </>
      )}
    </article>
  );
}

/** Barra empilhada por categoria e legenda "{1ª palavra} {N}" das 3 primeiras. */
function TypeBar({ categories }: { categories: Category[] }) {
  const total = categories.reduce((n, c) => n + c.count, 0);
  if (total <= 0) return null;
  return (
    <div className="mt-0.5" data-testid="type-bar">
      <div className="flex h-2 gap-[2px]" aria-hidden>
        {categories.map((c) => (
          <span key={c.name} className="h-2 rounded-[3px]" style={{ width: `${(100 * c.count) / total}%`, background: c.color }} />
        ))}
      </div>
      <ul className="mt-2.5 flex h-4 flex-wrap gap-x-3.5 overflow-hidden text-[10.5px] text-[#86868B]">
        {categories.slice(0, 3).map((c) => (
          <li key={c.name} className="flex items-center gap-1 whitespace-nowrap" title={`${c.name}: ${c.count}`}>
            <span className="h-[7px] w-[7px] rounded-full" style={{ background: c.color }} />
            {c.name.split(' ')[0]} {c.count}
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Micrográfico do original (DrawSpark): escala do mínimo ao máximo da série
 * (linha no meio quando é constante), área clara embaixo, linha de 1,8 px e o
 * ponto da última rodada com aro branco.
 */
export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const w = 112;
  const h = 30;
  const pad = 5;
  const lo = Math.min(...values);
  const hi = Math.max(...values);
  const n = values.length;
  const pts = values.map((v, i) => {
    const x = pad + (i * (w - 2 * pad)) / (n - 1);
    const y = hi === lo ? h / 2 : pad + (h - 2 * pad) - ((v - lo) / (hi - lo)) * (h - 2 * pad);
    return [x, y] as const;
  });
  const line = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const first = pts[0]!;
  const last = pts[n - 1]!;
  const area = `M${first[0].toFixed(1)},${h} L${line.replaceAll(' ', ' L')} L${last[0].toFixed(1)},${h} Z`;
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} className="mt-1 shrink-0" aria-hidden data-testid="sparkline">
      <path d={area} fill={color} fillOpacity={0.12} />
      <polyline points={line} fill="none" stroke={color} strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={last[0]} cy={last[1]} r={4.5} fill="#FFFFFF" />
      <circle cx={last[0]} cy={last[1]} r={3} fill={color} />
    </svg>
  );
}
