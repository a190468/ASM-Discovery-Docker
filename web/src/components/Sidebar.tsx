import { useEffect, useState, type ReactNode } from 'react';
import type { AgentView } from '../api';
import { sidebarLabel, useLang } from '../i18n/i18n';
import { monitorState } from '../monitor';
import ic_aparelhos from '../assets/sidebar/aparelhos.png';
import ic_indicadores from '../assets/sidebar/indicadores.png';
import ic_historico from '../assets/sidebar/historico.png';
import ic_probe from '../assets/sidebar/probe.png';
import ic_analisar from '../assets/sidebar/analisar.png';
import ic_scan from '../assets/sidebar/scan.png';
import ic_comparar from '../assets/sidebar/comparar.png';
import ic_exportar from '../assets/sidebar/exportar.png';
import ic_oui from '../assets/sidebar/oui.png';
import ic_riscos from '../assets/sidebar/riscos.png';
import ic_prioridades from '../assets/sidebar/prioridades.png';
import ic_autorizados from '../assets/sidebar/autorizados.png';
import ic_roteador from '../assets/sidebar/roteador.png';
import ic_isolamento from '../assets/sidebar/isolamento.png';
import ic_guia from '../assets/sidebar/guia.png';
import ic_consumo from '../assets/sidebar/consumo.png';
import ic_usuarios from '../assets/sidebar/usuarios.png';
import appIcon from '../assets/sidebar/app.png';
import sparkle from '../assets/sidebar/sparkle.png';

export type View = 'aparelhos' | 'indicadores' | 'historico' | 'autorizados' | 'prioridades' | 'riscos' | 'roteador' | 'isolamento' | 'comparar' | 'guia' | 'usuarios' | 'auditoria';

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
  'I|prioridades|Prioridades',
  'I|riscos|Riscos da rede',
  'I|autorizados|Aparelhos autorizados',
  'I|roteador|Roteador',
  'I|isolamento|Rede de visitantes',
  'I|guia|Guia do técnico',
  'I|autorizacao|Autorizar varredura',
  'S|CONSUMO|',
  'I|consumo|Consumo API',
];
/**
 * Seção Administração (não existia na v0.8.5, que era monousuário): Usuários
 * só para o dono do servidor; Auditoria também para quem administra um local.
 */
function adminLayout(isOwner: boolean, canAudit: boolean): string[] {
  if (!isOwner && !canAudit) return [];
  return ['S|ADMINISTRAÇÃO|', ...(isOwner ? ['I|usuarios|Usuários e acesso'] : []), 'I|auditoria|Auditoria'];
}
const enabled = new Set<string>([
  'aparelhos',
  'indicadores',
  'probe',
  'historico',
  'autorizados',
  'prioridades',
  'riscos',
  'roteador',
  'isolamento',
  'comparar',
  'guia',
  'scan',
  'usuarios',
  'auditoria',
]);
/** Itens que abrem uma janela em vez de trocar a tela. */
export type SidebarAction = 'exportar' | 'oui' | 'consumo' | 'analisar' | 'probe' | 'scan' | 'autorizacao';
const actions = new Set<string>(['exportar', 'oui', 'consumo', 'analisar', 'probe', 'scan', 'autorizacao']);

/** Ícones da SidebarView.IconData do original (PNG 2x, desenhados a 18 px). */
const icons: Record<string, string> = {
  aparelhos: ic_aparelhos,
  indicadores: ic_indicadores,
  historico: ic_historico,
  probe: ic_probe,
  analisar: ic_analisar,
  scan: ic_scan,
  comparar: ic_comparar,
  exportar: ic_exportar,
  oui: ic_oui,
  prioridades: ic_prioridades,
  riscos: ic_riscos,
  autorizados: ic_autorizados,
  roteador: ic_roteador,
  isolamento: ic_isolamento,
  guia: ic_guia,
  autorizacao: ic_autorizados,
  consumo: ic_consumo,
  usuarios: ic_usuarios,
  auditoria: ic_historico,
};

interface Props {
  view: View;
  onView: (v: View) => void;
  /** Itens de janela (Exportar CSV). Sem ele, ficam desativados. */
  onAction?: (a: SidebarAction) => void;
  total: number;
  newCount: number;
  agents: AgentView[];
  syncing: boolean;
  /** Selo laranja de Aparelhos autorizados: pendentes + não reconhecidos (0 = sem selo). */
  approvalBadge?: number;
  /** Itens "Corrigir agora" na fila de prioridades (0 = sem selo). */
  urgentCount?: number;
  /** Selo do Guia do técnico: "ok/total" verde só com tudo atendido, laranja com pendência; laranja "vencida". */
  guideBadge?: { kind: 'ok' | 'pending' | 'expired'; text: string } | null;
  /** A última atualização automática de fabricantes falhou: selo laranja. */
  vendorsFailed?: boolean;
  /** Hora da última varredura aplicada (nota embaixo do cartão). */
  lastScanAt?: string;
  /** Interruptor de repetição da rede; false mostra "Pausado". */
  autoScan?: boolean;
  /** Dono do servidor: mostra a seção Administração (Usuários e acesso). */
  isOwner?: boolean;
  /** Administrador de algum local (ou dono): mostra Auditoria. */
  canAudit?: boolean;
}

/**
 * Barra lateral no desenho da SidebarView da v0.8.5: cabeçalho com o ícone do
 * app, seções em cinza, itens com ícone azul e o selecionado num azul claro
 * (RGB 30,123,255 a 14%; o Xojo guarda o alfa como transparência, 219 = 86%
 * transparente).
 */
export function Sidebar({
  view,
  onView,
  onAction,
  total,
  newCount,
  agents,
  syncing,
  approvalBadge = 0,
  urgentCount = 0,
  guideBadge = null,
  vendorsFailed = false,
  lastScanAt,
  autoScan = true,
  isOwner = false,
  canAudit = false,
}: Props) {
  const { t, lang } = useLang();
  const monitoring = agents.some((a) => a.connected);
  return (
    <nav aria-label="Menu" className="flex w-[228px] shrink-0 flex-col border-r border-[#D2D2D7] bg-[#EDEDF0]">
      <div className="flex items-center gap-2.5 px-4 pt-3.5 pb-2">
        <img src={appIcon} alt="" width={40} height={40} className="h-10 w-10 shrink-0" />
        <div className="min-w-0">
          <div className="truncate text-[15px] leading-5 font-bold text-[#1D1D1F]">ASM - Discovery</div>
          <div className="flex items-center gap-1.5 text-[11.5px] text-[#86868B]">
            <span className={`h-[6.5px] w-[6.5px] shrink-0 rounded-full ${monitoring ? 'bg-[#30D158]' : 'bg-[#8E8E93]'}`} />
            <span className="truncate">{total > 0 ? `${total}${t(' aparelhos na rede')}` : t('Rede local')}</span>
          </div>
        </div>
      </div>
      <ul className="flex-1 overflow-y-auto pb-3">
        {[...layout, ...adminLayout(isOwner, canAudit || isOwner)].map((entry, i) => {
          const [kind, key, mark] = entry.split('|');
          if (kind === 'S') {
            return (
              <li
                key={entry}
                className={`flex items-center gap-1.5 px-5 pb-1.5 text-[10.5px] font-bold tracking-wide text-[#8A8A8E] ${i === 0 ? 'pt-2' : 'pt-4'}`}
              >
                {sidebarLabel(lang, entry)}
                {mark === 'ia' && <img src={sparkle} alt="" width={12} height={12} className="h-3 w-3" />}
              </li>
            );
          }
          const isAction = actions.has(key ?? '');
          const on = enabled.has(key ?? '') || (isAction && !!onAction);
          const selected = on && view === key;
          return (
            <li key={entry} className="px-2.5 pb-0.5">
              <button
                type="button"
                disabled={!on}
                aria-current={selected ? 'page' : undefined}
                title={on ? undefined : t('Chega num próximo marco')}
                onClick={() => {
                  if (!on) return;
                  if (isAction) onAction?.(key as SidebarAction);
                  else onView(key as View);
                }}
                className={`flex h-8 w-full items-center gap-2.5 rounded-lg px-3 text-left text-[13px] ${
                  selected
                    ? 'bg-[rgba(30,123,255,0.14)] font-semibold text-[#1E7BFF]'
                    : on
                      ? 'text-[#1D1D1F] hover:bg-black/5 active:bg-[rgba(30,123,255,0.22)]'
                      : 'cursor-default text-[#1D1D1F] opacity-60'
                }`}
              >
                {icons[key ?? ''] && <img src={icons[key ?? '']} alt="" width={18} height={18} className="h-[18px] w-[18px] shrink-0" />}
                <span className="min-w-0 flex-1 truncate">{sidebarLabel(lang, entry)}</span>
                {key === 'aparelhos' &&
                  (newCount > 0 ? (
                    <Chip tone="green">
                      {newCount}
                      {t(newCount === 1 ? ' novo' : ' novos')}
                    </Chip>
                  ) : (
                    <span className="text-[12px] font-normal text-[#86868B]">{total}</span>
                  ))}
                {key === 'prioridades' && urgentCount > 0 && (
                  <Chip tone="orange" label={t('Falhas para corrigir agora')}>
                    {urgentCount}
                  </Chip>
                )}
                {key === 'autorizados' && approvalBadge > 0 && (
                  <Chip tone="orange" label={t('Aparelhos a decidir')}>
                    {approvalBadge}
                  </Chip>
                )}
                {key === 'guia' && guideBadge && (
                  <Chip tone={guideBadge.kind === 'ok' ? 'green' : 'orange'} label={t('Verificação do Guia do técnico')}>
                    {guideBadge.kind === 'expired' ? t('vencida') : guideBadge.text}
                  </Chip>
                )}
                {key === 'oui' && vendorsFailed && (
                  <Chip tone="orange" label={t('A atualização automática de fabricantes falhou')}>
                    {t('falhou')}
                  </Chip>
                )}
                {key === 'scan' && <Chip tone="orange">{t('intrusivo')}</Chip>}
              </button>
            </li>
          );
        })}
      </ul>
      <AgentCard agents={agents} syncing={syncing} lastScanAt={lastScanAt} autoScan={autoScan} />
    </nav>
  );
}

/** Selo arredondado (DrawChip do original): 10 px em negrito, 18 px de altura. */
function Chip({ tone, label, children }: { tone: 'green' | 'orange'; label?: string; children: ReactNode }) {
  const c = tone === 'green' ? 'bg-[#E3F7E8] text-[#1F8A3B]' : 'bg-[#FFF2DF] text-[#C46A00]';
  return (
    <span aria-label={label} className={`inline-flex h-[18px] shrink-0 items-center rounded-full px-[7px] text-[10px] font-bold ${c}`}>
      {children}
    </span>
  );
}

/**
 * Cartão inferior de Monitoramento (rodapé do SidebarView da v0.8.5): a etapa
 * atual do agente e a barra até a próxima varredura automática, com a nota
 * "agente · última: HH:MM" embaixo.
 */
function AgentCard({
  agents,
  syncing,
  lastScanAt,
  autoScan,
}: {
  agents: AgentView[];
  syncing: boolean;
  lastScanAt?: string;
  autoScan: boolean;
}) {
  const { t, lang } = useLang();
  const now = useNow(15_000);
  const st = monitorState(agents, syncing, now, lang, autoScan);
  const host = agents.find((a) => a.connected)?.hostname;
  const last = lastScanAt
    ? new Date(lastScanAt).toLocaleTimeString(lang === 'pt' ? 'pt-BR' : 'en', {
        hour: '2-digit',
        minute: '2-digit',
      })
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
          {last && `${host ? t(' · última: ') : t(' · última: ').replace(/^ · /, '')}${last}`}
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
