import { useEffect, useState } from 'react';
import type { AgentView } from '../api';
import { sidebarLabel, useLang } from '../i18n/i18n';
import { monitorState } from '../monitor';

export type View = 'aparelhos' | 'historico' | 'autorizados';

/** Itens do SidebarView.Layout do v0.8.5. Os demais chegam nos próximos PRs. */
const layout: string[] = [
  'S|VISÃO GERAL|',
  'I|aparelhos|Aparelhos',
  'I|indicadores|Indicadores',
  'I|historico|Histórico',
  'I|probe|Sondar portas',
  'S|ANÁLISE COM IA|ia',
  'I|analisar|Analisar aparelho',
  'I|scan|Scan ativo',
  'S|FERRAMENTAS|',
  'I|comparar|Comparar com DHCP',
  'I|exportar|Exportar CSV',
  'I|oui|Atualizar fabricantes',
  'S|SEGURANÇA|',
  'I|riscos|Riscos da rede',
  'I|autorizados|Aparelhos autorizados',
  'I|roteador|Roteador',
  'I|isolamento|Rede de visitantes',
  'I|guia|Guia do técnico',
  'S|CONSUMO|',
  'I|consumo|Consumo API',
];
const enabled = new Set<string>(['aparelhos', 'historico', 'autorizados']);

interface Props {
  view: View;
  onView: (v: View) => void;
  total: number;
  newCount: number;
  agents: AgentView[];
  syncing: boolean;
  /** Selo laranja de Aparelhos autorizados: pendentes + não reconhecidos (0 = sem selo). */
  approvalBadge?: number;
  /** Hora da última varredura aplicada (nota embaixo do cartão). */
  lastScanAt?: string;
}

export function Sidebar({ view, onView, total, newCount, agents, syncing, approvalBadge = 0, lastScanAt }: Props) {
  const { t, lang } = useLang();
  return (
    <nav aria-label="Menu" className="flex w-60 shrink-0 flex-col border-r border-[#DCDCE1] bg-[#F5F5F7]">
      <div className="flex items-center gap-2 px-4 pt-5 pb-3 text-[12px] text-[#6E6E73]">
        <span className={`h-2 w-2 rounded-full ${total > 0 ? 'bg-[#30D158]' : 'bg-[#C7C7CC]'}`} />
        {total > 0 ? `${total}${t(' aparelhos na rede')}` : t('Rede local')}
      </div>
      <ul className="flex-1 overflow-y-auto px-2 pb-3">
        {layout.map((entry) => {
          const [kind, key] = entry.split('|');
          if (kind === 'S') {
            return (
              <li key={entry} className="px-2 pt-4 pb-1 text-[10.5px] font-semibold tracking-wide text-[#86868B]">
                {sidebarLabel(lang, entry)}
              </li>
            );
          }
          const on = enabled.has(key ?? '');
          const selected = on && view === key;
          return (
            <li key={entry}>
              <button
                type="button"
                disabled={!on}
                aria-current={selected ? 'page' : undefined}
                title={on ? undefined : t('Chega num próximo marco')}
                onClick={() => on && onView(key as View)}
                className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-[13px] ${
                  selected
                    ? 'bg-[rgba(30,123,255,0.86)] font-medium text-white'
                    : on
                      ? 'text-[#1D1D1F] hover:bg-[#E8E8ED]'
                      : 'cursor-default text-[#C7C7CC]'
                }`}
              >
                <span>{sidebarLabel(lang, entry)}</span>
                {key === 'aparelhos' &&
                  (newCount > 0 ? (
                    <span className="rounded-full bg-[#E3F7E8] px-1.5 text-[10.5px] font-semibold text-[#1F8A3B]">
                      {newCount}
                      {t(newCount === 1 ? ' novo' : ' novos')}
                    </span>
                  ) : (
                    <span className={`text-[11px] ${selected ? 'text-white/80' : 'text-[#86868B]'}`}>{total}</span>
                  ))}
                {key === 'autorizados' && approvalBadge > 0 && (
                  <span
                    aria-label={t('Aparelhos a decidir')}
                    className="rounded-full bg-[#FFF2DF] px-1.5 text-[10.5px] font-semibold text-[#C46A00]"
                  >
                    {approvalBadge}
                  </span>
                )}
                {key === 'scan' && (
                  <span className="rounded-full bg-[#FFF2DF] px-1.5 text-[10px] font-semibold text-[#C46A00]">{t('intrusivo')}</span>
                )}
              </button>
            </li>
          );
        })}
      </ul>
      <AgentCard agents={agents} syncing={syncing} lastScanAt={lastScanAt} />
    </nav>
  );
}

/**
 * Cartão inferior de Monitoramento (rodapé do SidebarView da v0.8.5): a etapa
 * atual do agente e a barra até a próxima varredura automática, com a nota
 * "agente · última: HH:MM" embaixo.
 */
function AgentCard({ agents, syncing, lastScanAt }: { agents: AgentView[]; syncing: boolean; lastScanAt?: string }) {
  const { t, lang } = useLang();
  const now = useNow(15_000);
  const st = monitorState(agents, syncing, now, lang);
  const host = agents.find((a) => a.connected)?.hostname;
  const last = lastScanAt
    ? new Date(lastScanAt).toLocaleTimeString(lang === 'pt' ? 'pt-BR' : 'en', { hour: '2-digit', minute: '2-digit' })
    : '';
  const dot = st.dot === 'green' ? 'bg-[#30D158]' : st.dot === 'orange' ? 'bg-[#FF9F0A]' : 'bg-[#8E8E93]';
  const halo = st.dot === 'green' ? 'bg-[#30D158]/30' : st.dot === 'orange' ? 'bg-[#FF9F0A]/30' : 'bg-[#8E8E93]/30';
  return (
    <div className="px-3 pb-2">
      <div className="rounded-[10px] border border-[#E0E0E5] bg-white px-3 py-2.5" data-testid="agent-card">
        <div className="flex items-start gap-2.5">
          <span className={`relative mt-0.5 flex h-[15px] w-[15px] shrink-0 items-center justify-center rounded-full ${halo}`}>
            <span className={`h-2 w-2 rounded-full ${dot} ${st.busy ? 'animate-pulse' : ''}`} />
          </span>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[12.5px] font-semibold text-[#1D1D1F]" data-testid="agent-card-title">
              {st.title}
            </div>
            {st.detail && (
              <div className="truncate text-[11px] text-[#6E6E73]" data-testid="agent-card-detail">
                {st.detail}
              </div>
            )}
            {st.progress != null && (
              <div
                className="mt-1.5 h-1 overflow-hidden rounded-full bg-[#E5E5EA]"
                role="progressbar"
                aria-label={t('Próxima varredura')}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(st.progress * 100)}
              >
                <div className="h-1 rounded-full bg-[#1E7BFF]" style={{ width: `${Math.max(4, st.progress * 100)}%` }} />
              </div>
            )}
          </div>
        </div>
      </div>
      {(host || last) && (
        <div className="mt-1.5 truncate px-1 text-[10.5px] text-[#A1A1A6]">
          {host}
          {last && `${t(' · última: ')}${last}`}
        </div>
      )}
    </div>
  );
}

/** Relógio que avança a cada `every` ms, para a contagem até a próxima varredura. */
function useNow(every: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), every);
    return () => clearInterval(id);
  }, [every]);
  return now;
}
