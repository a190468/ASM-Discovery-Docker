import { useEffect, useState } from 'react';
import type { Api, Device, EventsResponse } from '../api';
import { EVENT_HELP, eventHint } from '../eventHelp';
import { eventTime, eventTone, toneColor } from '../events';
import { translateLine, useLang } from '../i18n/i18n';
import { displayName } from '../model';

interface Props {
  api: Api;
  networkId: string;
  /** Muda a cada varredura ou sondagem; o painel relê os eventos. */
  refreshKey: number;
  onClose: () => void;
  /** Clique num aparelho: mostrar o histórico dele. */
  onDevice: (id: string) => void;
  /** Avisa a barra superior do número de não lidos. */
  onUnread: (n: number) => void;
  /** Aparelhos da rede, para usar o mesmo nome da lista. */
  devices?: Device[];
  /** Faixa de ajuda aberta (preferência ui.events_help do usuário). */
  helpOpen?: boolean;
  onHelpOpen?: (open: boolean) => void;
}

/**
 * Painel do sino (EventTimelineView da v0.8.5): eventos agrupados por
 * aparelho, o mais recente primeiro, com os não lidos em negrito, "Marcar
 * tudo como lido" e a troca entre 24 h e 7 dias.
 */
export function EventsPanel({
  api,
  networkId,
  refreshKey,
  onClose,
  onDevice,
  onUnread,
  devices = [],
  helpOpen = false,
  onHelpOpen,
}: Props) {
  const { t, lang } = useLang();
  const [period, setPeriod] = useState<'24h' | '7d'>('24h');
  const [data, setData] = useState<EventsResponse | null>(null);
  const [failed, setFailed] = useState(false);
  const [help, setHelpState] = useState(helpOpen);
  const setHelp = (open: boolean) => {
    setHelpState(open);
    onHelpOpen?.(open);
  };

  const byId = new Map(devices.map((d) => [d.id, d]));
  // Mesmo nome da lista (NameFor da v0.8.5). Sem nome, a lista mostra o tipo
  // ("Celular · MAC privado"); só sem o aparelho na lista cai no do servidor.
  const nameOf = (g: { device_id: string; name: string; ip: string }) => {
    const d = byId.get(g.device_id);
    if (!d) return { text: g.name, placeholder: g.name === g.ip };
    const dn = displayName(d, lang);
    if (dn.placeholder && g.name && g.name !== g.ip) return { text: g.name, placeholder: false };
    return dn;
  };

  useEffect(() => {
    let alive = true;
    api
      .events(networkId, period)
      .then((r) => {
        if (!alive) return;
        setData(r);
        setFailed(false);
      })
      .catch(() => alive && setFailed(true));
    return () => {
      alive = false;
    };
  }, [api, networkId, period, refreshKey]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  async function markRead() {
    if (!data?.newest || data.unread === 0) return;
    await api.markEventsRead(networkId, data.newest);
    const r = await api.events(networkId, period);
    setData(r);
    onUnread(r.unread);
  }

  const range = period === '24h' ? t('nas últimas 24 h') : t('nos últimos 7 dias');
  const now = new Date();
  return (
    <section
      role="dialog"
      aria-label={t('Eventos')}
      data-testid="events-panel"
      className="absolute top-[calc(100%-6px)] right-4 z-30 flex max-h-[min(640px,calc(100vh-90px))] w-[420px] flex-col overflow-hidden rounded-xl border border-[#DCDCE1] bg-white shadow-[0_10px_30px_rgba(0,0,0,0.16)]"
    >
      <header className="flex h-12 shrink-0 items-center gap-2 border-b border-[#E5E5EA] px-[18px]">
        <h2 className="text-[14px] font-bold text-[#1D1D1F]">{t('Eventos')}</h2>
        <span className="text-[11.5px] text-[#6E6E73]">{range}</span>
        <button
          type="button"
          onClick={() => setHelp(!help)}
          aria-pressed={help}
          aria-label={t('Ajuda: o que significa cada evento')}
          title={t('Ajuda: o que significa cada evento')}
          data-testid="events-help-button"
          className={`ml-auto flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
            help ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
          }`}
        >
          ?
        </button>
        <button
          type="button"
          onClick={onClose}
          aria-label={t('Fechar')}
          className="flex h-6 w-6 items-center justify-center rounded-full bg-[#F0F0F3] text-[13px] text-[#6E6E73] hover:bg-[#E5E5EA]"
        >
          ×
        </button>
      </header>
      <div className="min-h-[70px] flex-1 overflow-y-auto py-2">
        {help && <EventsHelp kinds={new Set(data?.groups.flatMap((g) => g.lines.map((l) => l.kind)) ?? [])} />}
        {failed && <p className="px-[18px] py-4 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}
        {data && data.groups.length === 0 && (
          <p className="px-[18px] py-4 text-[12px] text-[#6E6E73]">{`${t('Nenhum evento ')}${range}.`}</p>
        )}
        {data?.groups.map((g, gi) => {
          const alert = g.lines.some((l) => l.unread && [1, 3].includes(eventTone(l)));
          const name = nameOf(g);
          return (
            <div key={g.device_id} className={gi > 0 ? 'mx-[18px] mt-1.5 border-t border-[#E5E5EA] pt-2' : 'mx-[18px]'}>
              <button
                type="button"
                title={t('Mostrar este aparelho na lista')}
                onClick={() => onDevice(g.device_id)}
                className="-mx-2.5 flex w-[calc(100%+20px)] items-center gap-2 rounded-xl px-2.5 py-1 text-left hover:bg-[#F2F2F5]"
              >
                <span
                  className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[11.5px] font-bold ${
                    alert ? 'bg-[#FFE5E3] text-[#D70015]' : 'bg-[#EDEDF0] text-[#6E6E73]'
                  }`}
                >
                  {name.text.slice(0, 1).toUpperCase()}
                </span>
                <span className="min-w-0 flex-1">
                  <span className={`block truncate text-[13px] font-bold ${name.placeholder ? 'text-[#6E6E73] italic' : 'text-[#1D1D1F]'}`}>
                    {name.text}
                  </span>
                  <span className="block truncate text-[10.5px] text-[#A1A1A6]">
                    {[g.ip, g.mac].filter(Boolean).join(' · ')}
                    {g.absent && t(' · ausente')}
                  </span>
                </span>
                {g.unread > 0 && (
                  <span
                    className={`h-[18px] shrink-0 rounded-full px-[7px] text-[10.5px] leading-[18px] font-bold ${
                      alert ? 'bg-[#FFE5E3] text-[#D70015]' : 'bg-[#E8F1FF] text-[#1E7BFF]'
                    }`}
                  >
                    {g.unread}
                    {t(g.unread === 1 ? ' novo' : ' novos')}
                  </span>
                )}
              </button>
              <ul>
                {g.lines.map((l, i) => {
                  const tone = eventTone(l);
                  return (
                    <li
                      key={i}
                      title={eventHint(l.kind, lang)}
                      className={`ml-[26px] rounded-[10px] py-[3px] pr-2 pl-2 ${tone === 3 ? 'bg-[#FFF4E0]' : ''}`}
                    >
                      <div className={`flex items-start gap-1.5 text-[11.5px] ${l.unread ? 'font-bold text-[#1D1D1F]' : 'text-[#6E6E73]'}`}>
                        <span className="mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: toneColor[tone] }} />
                        <span>
                          {eventTime(l.at, now, lang)} · {translateLine(lang, l.text)}
                        </span>
                      </div>
                      {l.hint && <div className="pl-3 text-[10.5px] text-[#6E6E73] italic">{translateLine(lang, l.hint)}</div>}
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </div>
      <footer className="flex h-[42px] shrink-0 items-center justify-between border-t border-[#E5E5EA] px-[18px] text-[12px] font-bold">
        <button
          type="button"
          onClick={() => void markRead()}
          disabled={!data || data.unread === 0}
          className="text-[#1D1D1F] hover:text-[#1E7BFF] disabled:cursor-default disabled:text-[#A1A1A6]"
        >
          {t('Marcar tudo como lido')}
        </button>
        <button type="button" onClick={() => setPeriod(period === '24h' ? '7d' : '24h')} className="text-[#1D1D1F] hover:text-[#1E7BFF]">
          {period === '24h' ? t('Últimos 7 dias →') : t('← Só as últimas 24 h')}
        </button>
      </footer>
    </section>
  );
}

/**
 * Faixa de ajuda no topo do painel (botão "?"): o que é a letra, o que as
 * cores querem dizer e, para os tipos de evento que aparecem na lista agora,
 * o que aconteceu e o que fazer. Para técnico de campo, sem jargão.
 */
function EventsHelp({ kinds }: { kinds: Set<string> }) {
  const { t, lang } = useLang();
  const present = EVENT_HELP.filter((h) => h.kinds.some((k) => kinds.has(k)));
  return (
    <div
      className="mx-3 mb-2 rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[11.5px] leading-[1.45] text-[#1D1D1F]"
      data-testid="events-help"
    >
      <ul className="space-y-1">
        <li className="flex gap-2">
          <span className="flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full bg-[#EDEDF0] text-[10px] font-bold text-[#6E6E73]">
            A
          </span>
          <span>{t('A letra é a inicial do nome do aparelho; sem nome, vem do tipo. Clique no aparelho para ver o histórico.')}</span>
        </li>
        <li className="flex gap-2">
          <span className="flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full bg-[#FFE5E3] text-[10px] font-bold text-[#D70015]">
            A
          </span>
          <span>{t('Vermelho: algo novo que pede atenção. Cinza: aviso do dia a dia. Negrito: ainda não visto.')}</span>
        </li>
        <li className="flex flex-wrap items-center gap-x-3 gap-y-0.5 pl-[26px] text-[#3A3A3C]">
          {(
            [
              [1, t('atenção')],
              [3, t('vaivém, quase sempre ruído')],
              [2, t('boa notícia')],
              [0, t('informação')],
            ] as const
          ).map(([tone, text]) => (
            <span key={tone} className="flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: toneColor[tone] }} />
              {text}
            </span>
          ))}
        </li>
      </ul>
      {present.length > 0 && (
        <dl className="mt-2 space-y-1.5 border-t border-[#DCE6F5] pt-2">
          {present.map((h) => (
            <div key={h.kinds[0]}>
              <dt className="flex items-center gap-1.5 font-bold">
                <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: toneColor[h.tone] }} />
                {h.title[lang]}
              </dt>
              <dd className="pl-3 text-[#3A3A3C]">
                {h.what[lang]} <span className="font-semibold text-[#1D1D1F]">{t('O que fazer: ')}</span>
                {h.todo[lang]}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}
