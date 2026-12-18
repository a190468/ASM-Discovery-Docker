import type { AgentView } from '../api';
import { sidebarLabel, useLang } from '../i18n/i18n';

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
}

export function Sidebar({ view, onView, total, newCount, agents, syncing, approvalBadge = 0 }: Props) {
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
      <AgentCard agents={agents} syncing={syncing} />
    </nav>
  );
}

/** Card inferior de Monitoramento: estado do agente da rede (ARCHITECTURE.md §3.3). */
function AgentCard({ agents, syncing }: { agents: AgentView[]; syncing: boolean }) {
  const { t, lang } = useLang();
  const online = agents.find((a) => a.connected);
  const buffered = agents.reduce((n, a) => n + (a.buffered || 0), 0);
  let dot = 'bg-[#C7C7CC]';
  let text = t('Sem agente nesta rede');
  if (online) {
    dot = 'bg-[#30D158]';
    text = buffered > 0 ? `${t('sincronizando ')}${buffered}${t(' varreduras')}` : t('Agente online');
  } else if (agents.length > 0) {
    dot = 'bg-[#FF9F0A]';
    const since = agents[0]?.offline_since || agents[0]?.last_seen_at;
    const hhmm = since ? new Date(since).toLocaleTimeString(lang === 'pt' ? 'pt-BR' : 'en', { hour: '2-digit', minute: '2-digit' }) : '—';
    text = t('Agente offline desde ') + hhmm;
  }
  return (
    <div className="m-3 rounded-xl border border-[#E5E5EA] bg-white p-3" data-testid="agent-card">
      <div className="flex items-center gap-2 text-[12px] font-medium text-[#1D1D1F]">
        <span className={`h-2 w-2 rounded-full ${dot} ${syncing ? 'animate-pulse' : ''}`} />
        {text}
      </div>
      {online?.hostname && <div className="mt-1 truncate text-[11px] text-[#86868B]">{online.hostname}</div>}
    </div>
  );
}
