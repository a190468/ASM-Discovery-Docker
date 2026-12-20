import { useCallback, useEffect, useState } from 'react';
import { ApiError, type Api, type Indicators, type KPIVisit } from '../api';
import { useLang } from '../i18n/i18n';
import { INDICATOR_HELP, INDICATOR_INTRO } from '../indicatorHelp';
import { KPI_KEYS, barValue, cardText, status, statusHex, todo, verdict, verdictTint, weekLabel, type KPIKey } from '../indicators';
import { Pill } from './AuthorizedView';

/**
 * Indicadores da rede (IndicatorsWindow do v0.8.5, modelo "resposta
 * primeiro"): veredito no topo (melhorou, igual ou piorou), cinco cartões com
 * meta e barras das últimas visitas, e "O que fazer para ficar tudo verde",
 * com botão para a tela onde se resolve. O "?" abre a faixa de ajuda.
 */

interface Props {
  api: Api;
  networkId: string;
  networkName: string;
  refreshKey: number;
  canScan: boolean;
  scanning: boolean;
  onScan: () => void;
  onOpenRisks: () => void;
  /** Faixa de ajuda aberta (preferência ui.indicators_help). */
  helpOpen?: boolean;
  onHelpOpen?: (open: boolean) => void;
}

const BLUE = '#007AFF';
const PURPLE = '#D9C2EC';

export function IndicatorsView({
  api,
  networkId,
  networkName,
  refreshKey,
  canScan,
  scanning,
  onScan,
  onOpenRisks,
  helpOpen = false,
  onHelpOpen,
}: Props) {
  const { t } = useLang();
  const [data, setData] = useState<Indicators | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [help, setHelpState] = useState(helpOpen);

  useEffect(() => setHelpState(helpOpen), [helpOpen]);

  function setHelp(on: boolean) {
    setHelpState(on);
    onHelpOpen?.(on);
  }

  const load = useCallback(async () => {
    try {
      setData(await api.indicators(networkId));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError && err.status === 403 ? t('Sem permissão nesta rede.') : t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  if (error) return <p className="text-[13px] text-[#C46A00]">{error}</p>;
  if (!data) return <p className="text-[13px] text-[#6E6E73]">{t('Carregando…')}</p>;

  const visits = data.visits;
  const last = visits[visits.length - 1];
  let subLine = networkName;
  if (last) {
    subLine +=
      data.live && last.current
        ? t(' · semana de ') + weekLabel(last) + t(' (em andamento)')
        : t(' · última semana com dados: ') + weekLabel(last) + t(' (só leitura)');
  }
  const v = verdict(visits, t);
  const rows = todo(visits, t);
  const sym = v.kind === 1 ? '↑' : v.kind === 3 ? '↓' : v.kind === 2 ? '=' : '·';

  return (
    <div className="flex flex-col gap-4" data-testid="indicators">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex h-11 w-11 shrink-0 items-end justify-center gap-[3px] rounded-[14px] bg-[#E8F1FF] pb-[10px]" aria-hidden>
            <span className="h-[10px] w-[6px] rounded-[3px] bg-[#007AFF]" />
            <span className="h-[17px] w-[6px] rounded-[3px] bg-[#007AFF]" />
            <span className="h-[24px] w-[6px] rounded-[3px] bg-[#007AFF]" />
          </span>
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Indicadores da rede')}</h2>
            <p className="truncate text-[12px] text-[#6E6E73]" data-testid="indicators-sub">
              {subLine}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setHelp(!help)}
            aria-pressed={help}
            aria-label={t('Ajuda: o que significa cada indicador')}
            title={t('Ajuda: o que significa cada indicador')}
            data-testid="indicators-help-button"
            className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
              help ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
            }`}
          >
            ?
          </button>
          <Pill onClick={onOpenRisks}>{t('Riscos da rede')}</Pill>
        </div>
      </header>

      {help && <IndicatorsHelpBand />}

      <section
        className="flex items-center gap-3.5 rounded-[20px] px-3.5 py-3"
        style={{ background: verdictTint[v.kind] }}
        data-testid="verdict"
        data-kind={v.kind}
      >
        <span
          className="flex h-[38px] w-[38px] shrink-0 items-center justify-center rounded-full text-[19px] font-bold text-white"
          style={{ background: statusHex[v.kind] }}
          aria-hidden
        >
          {sym}
        </span>
        <div className="min-w-0">
          <p className="text-[14px] font-bold text-[#1D1D1F]">{v.title}</p>
          <p className="text-[12px] text-[#6E6E73]">{v.detail}</p>
        </div>
      </section>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
        {KPI_KEYS.map((k) => (
          <Card key={k} k={k} visits={visits} onClick={k === 'coverage' ? undefined : onOpenRisks} />
        ))}
      </div>

      <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-[#6E6E73]">
        <span>
          {t('Barras = últimas ')}
          {visits.length}
          {t(' semanas, de segunda a domingo (a azul é a mais recente)')}
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-[3px]" style={{ background: PURPLE }} />
          {t('versão nova do app')}
        </span>
      </p>

      <section>
        <h3 className="mb-2 text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('O QUE FAZER PARA FICAR TUDO VERDE')}</h3>
        <ul className="flex flex-col gap-2" data-testid="todo">
          {rows.map((r) => (
            <li key={r.title} className="flex items-center gap-3 rounded-2xl border border-[#E5E5EA] bg-white px-3 py-2.5">
              <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: statusHex[r.status] }} aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="text-[13px] font-semibold text-[#1D1D1F]">{r.title}</p>
                <p className="text-[12px] text-[#6E6E73]">{r.text}</p>
              </div>
              {r.action === 'riscos' && <Pill onClick={onOpenRisks}>{t('Abrir Riscos da rede')}</Pill>}
              {r.action === 'probe' && canScan && (
                <Pill primary disabled={scanning} onClick={onScan}>
                  {scanning ? t('Varrendo…') : t('Sondar portas agora')}
                </Pill>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

function Card({ k, visits, onClick }: { k: KPIKey; visits: KPIVisit[]; onClick?: () => void }) {
  const { t, lang } = useLang();
  const st = status(visits, k);
  const c = cardText(visits, k, t, lang);
  let maxV = k === 'coverage' ? 100 : 0;
  if (k !== 'coverage') for (const vv of visits) maxV = Math.max(maxV, barValue(vv, k));
  const deltaColor = c.deltaGood === 1 ? statusHex[1] : c.deltaGood === -1 ? statusHex[3] : '#6E6E73';
  const body = (
    <>
      <span className="absolute top-0 right-0 left-0 h-[5px]" style={{ background: statusHex[st] }} />
      <span className="block text-[10px] font-bold tracking-wide text-[#6E6E73]">{c.label}</span>
      <span className="mt-1.5 flex flex-wrap items-baseline gap-x-2">
        <span className="text-[22px] font-bold" style={{ color: st === 3 ? statusHex[3] : '#1D1D1F' }}>
          {c.big}
        </span>
        {c.delta && (
          <span className="text-[11px] font-bold" style={{ color: deltaColor }}>
            {c.delta}
          </span>
        )}
      </span>
      <span className="block text-[10.5px] text-[#6E6E73]">{c.goal}</span>
      <span className="mt-2 flex h-[30px] items-end gap-1" aria-hidden>
        {visits.map((vv, i) => {
          const bv = barValue(vv, k);
          const h = bv > 0 && maxV > 0 ? Math.max(3, (30 * bv) / maxV) : 3;
          const bg = bv < 0 ? '#EDEDF0' : i === visits.length - 1 ? BLUE : vv.version_changed ? PURPLE : '#D5D8DE';
          const tip = weekLabel(vv) + ' · ' + vv.days + (vv.days === 1 ? t(' dia com foto') : t(' dias com foto'));
          return <span key={vv.week_start} className="flex-1 rounded-[3px]" style={{ height: h, background: bg }} title={tip} />;
        })}
      </span>
    </>
  );
  const cls = 'relative overflow-hidden rounded-[18px] border border-[#E5E5EA] bg-white px-2.5 pt-3 pb-2.5 text-left';
  return onClick ? (
    <button type="button" onClick={onClick} className={cls + ' hover:bg-[#FAFAFC]'} data-testid={`kpi-${k}`} data-status={st}>
      {body}
    </button>
  ) : (
    <div className={cls} data-testid={`kpi-${k}`} data-status={st}>
      {body}
    </div>
  );
}

function IndicatorsHelpBand() {
  const { t, lang } = useLang();
  return (
    <div className="rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[11.5px] leading-[1.45] text-[#1D1D1F]" data-testid="indicators-help">
      <p className="text-[#3A3A3C]">{INDICATOR_INTRO[lang]}</p>
      <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[#3A3A3C]">
        {(
          [
            [1, t('na meta')],
            [2, t('quase lá ou igual à semana passada')],
            [3, t('fora da meta, precisa agir')],
            [0, t('sem dado ainda (primeira semana)')],
          ] as const
        ).map(([c, text]) => (
          <span key={c} className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full" style={{ background: statusHex[c] }} />
            {text}
          </span>
        ))}
      </p>
      <dl className="mt-2 space-y-1.5 border-t border-[#DCE6F5] pt-2">
        {INDICATOR_HELP.map((h) => (
          <div key={h.key}>
            <dt className="font-bold">{h.title[lang]}</dt>
            <dd className="text-[#3A3A3C]">
              {h.what[lang]} <span className="font-semibold text-[#1D1D1F]">{t('O que fazer: ')}</span>
              {h.ok[lang]} {h.bad[lang]}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
