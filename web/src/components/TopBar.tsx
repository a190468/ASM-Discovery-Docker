import { useEffect, useRef, useState } from 'react';
import type { NetworkRole, Site } from '../api';
import icAjustes from '../assets/topbar/ajustes.png';
import icBug from '../assets/topbar/bug.png';
import icEventos from '../assets/topbar/eventos.png';
import icFonte from '../assets/topbar/fonte.png';
import icNovidades from '../assets/topbar/novidades.svg';
import icSair from '../assets/topbar/sair.png';
import icSobre from '../assets/topbar/sobre.png';
import icVarrer from '../assets/topbar/varrer.png';
import { useLang } from '../i18n/i18n';
import { networkLabel, type Filter } from '../model';
import { AGENT_DOT, siteAgentState, siteColor } from '../sites';
import { minutesText } from './ParamsDialog';

export type TopBarItem = 'eventos' | 'fonte' | 'ajustes' | 'novidades' | 'sobre' | 'bug';

interface Props {
  /** Título da tela aberta ("Aparelhos", "Histórico"…). */
  title: string;
  networks: NetworkRole[];
  networkId: string;
  onNetwork: (id: string) => void;
  /** Abre "Renomear rede" (só quem tem network.manage vê a opção). */
  onRenameNetwork: () => void;
  /** Abre "Agentes desta rede" (só quem tem network.manage vê a opção). */
  onAgents: () => void;
  /** Locais (cor e agente de cada um); vazio enquanto carrega. */
  sites?: Site[];
  /** O menu do seletor abriu: o App relê os locais (estado dos agentes). */
  onSitesMenu?: () => void;
  /** Abre "Gerenciar locais". */
  onManageSites: () => void;
  canScan: boolean;
  /** Nenhum agente atende a rede: a barra mostra "Só consulta". */
  noAgent?: boolean;
  scanning: boolean;
  onScan: () => void;
  /** Interruptor "Repetir a cada N min"; null enquanto carrega. */
  autoScan: boolean | null;
  /** Intervalo da varredura automática (Ajustes > Parâmetros); padrão 10. */
  scanIntervalMinutes?: number;
  onAutoScan: (on: boolean) => void;
  query: string;
  onQuery: (q: string) => void;
  filter: Filter;
  onFilter: (f: Filter) => void;
  counts: Record<Filter, number>;
  username: string;
  onLogout: () => void;
  /** Eventos não lidos (número vermelho sobre o sino). */
  eventCount: number;
  eventsOpen: boolean;
  onItem: (item: TopBarItem) => void;
}

/**
 * Barra superior no desenho da TopBarView da v0.8.5: título, rede, Varrer
 * agora, busca, filtro e, à direita, o grupo Eventos / Fonte / Ajustes /
 * Novidades / Sobre / Relatar problema, o idioma e o Encerrar.
 */
export function TopBar(p: Props) {
  const { t, lang, setLang } = useLang();
  const filters: { key: Filter; label: string; tip: string }[] = [
    { key: 'all', label: t('Todos'), tip: t('Mostrar todos os aparelhos') },
    // "Online" e "Offline" não passam pelo Tr no original.
    {
      key: 'online',
      label: 'Online',
      tip: t('Mostrar só os aparelhos online'),
    },
    {
      key: 'offline',
      label: 'Offline',
      tip: t('Mostrar só os ausentes e os que estão só no roteador'),
    },
  ];
  const current = p.networks.find((n) => n.id === p.networkId) ?? p.networks[0];
  const every = minutesText(p.scanIntervalMinutes ?? 10);
  const netName = networkLabel(current, lang);
  const group: {
    key: TopBarItem;
    icon: string;
    tip: string;
    disabled?: boolean;
  }[] = [
    {
      key: 'eventos',
      icon: icEventos,
      tip: p.eventCount > 0 ? `${p.eventCount}${t(' evento(s) não lido(s). Linha do tempo de eventos')}` : t('Linha do tempo de eventos'),
    },
    { key: 'fonte', icon: icFonte, tip: t('Fonte e tamanho do texto') },
    {
      key: 'ajustes',
      icon: icAjustes,
      tip: t('Ajustes: parâmetros e análise com Claude'),
    },
    { key: 'novidades', icon: icNovidades, tip: t('Novidades') },
    { key: 'sobre', icon: icSobre, tip: t('Sobre o ASM - Discovery') },
    { key: 'bug', icon: icBug, tip: t('Relatar um problema') },
  ];
  const denied = p.noAgent ? t('Nenhum agente está ligado a esta rede.') : t('Seu papel nesta rede não permite varrer.');
  return (
    <header className="flex min-h-14 items-center gap-4 *:shrink-0 border-b border-[#DCDCE1] bg-[#FBFBFD] px-[22px] py-[13px]">
      <h1 className="text-[17px] font-bold text-[#1D1D1F]">{p.title}</h1>

      <NetworkMenu networks={p.networks} current={current} netName={netName} onNetwork={p.onNetwork} onRename={p.onRenameNetwork} onAgents={p.onAgents} sites={p.sites ?? []} onOpenMenu={p.onSitesMenu} onManage={p.onManageSites} />

      <button
        type="button"
        onClick={p.onScan}
        disabled={!p.canScan || p.scanning}
        title={
          p.scanning
            ? t('Varredura em andamento')
            : p.canScan
              ? t('Procurar aparelhos na rede agora')
              : denied
        }
        className={`flex h-[30px] min-w-[132px] items-center gap-2 rounded-lg px-[11px] text-[12.5px] font-bold ${
          p.scanning
            ? 'cursor-default bg-[#E8F1FF] text-[#1E7BFF]'
            : p.canScan
              ? 'bg-[#1E7BFF] text-white hover:bg-[#1468E8] active:bg-[#0F5BCC]'
              : 'cursor-default justify-center bg-[#EEEEF1] text-[#86868B]'
        }`}
      >
        {p.scanning ? (
          <span aria-hidden className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#1E7BFF]/25 border-t-[#1E7BFF]" />
        ) : (
          p.canScan && <img src={icVarrer} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        )}
        {p.scanning ? t('Varrendo…') : p.canScan ? t('Varrer agora') : p.noAgent ? t('Só consulta') : t('Modo leitura')}
      </button>

      <button
        type="button"
        role="switch"
        aria-checked={p.autoScan === true}
        data-testid="auto-scan"
        aria-label={p.autoScan === false ? t('Repetição desligada') : `${t('Repetir a cada ')}${every}`}
        disabled={!p.canScan || p.autoScan === null}
        onClick={() => p.autoScan !== null && p.onAutoScan(!p.autoScan)}
        title={
          p.canScan
            ? `${t('Liga ou desliga a varredura automática a cada ')}${every}${t('. O intervalo muda em Ajustes > Parâmetros.')}`
            : denied
        }
        className="group flex h-[30px] items-center gap-2 rounded-lg pr-1 text-[12.5px] disabled:cursor-default"
      >
        <span
          aria-hidden
          className={`relative h-5 w-[34px] rounded-full transition-colors ${p.autoScan ? 'bg-[#30D158]' : 'bg-[#D1D1D6]'} ${
            p.canScan ? '' : 'opacity-60'
          }`}
        >
          <span
            className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-[0_0.5px_1.5px_rgba(0,0,0,0.25)] transition-[left] ${
              p.autoScan ? 'left-4' : 'left-0.5'
            }`}
          />
        </span>
        {/* Como a TopBarView: em janela estreita o rótulo encurta antes da busca. */}
        <span className={p.autoScan ? 'text-[#1D1D1F]' : 'text-[#86868B]'}>
          <span className="hidden min-[1600px]:inline">{p.autoScan === false ? t('Repetição desligada') : `${t('Repetir a cada ')}${every}`}</span>
          <span className="min-[1600px]:hidden">{p.autoScan === false ? t('Desligada') : every}</span>
        </span>
      </button>

      <input
        type="search"
        value={p.query}
        onChange={(e) => p.onQuery(e.target.value)}
        placeholder={t('Buscar nome, tipo, IP…')}
        title={t('Busca no nome, tipo, IP, MAC, fabricante, cômodo e responsável')}
        aria-label={t('Buscar nome, tipo, IP…')}
        className="h-[30px] w-[280px] min-w-[100px] shrink! rounded-lg border border-[#D2D2D7] bg-white px-3 text-[13px] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
      />

      <div className="flex h-[30px] items-center rounded-[10px] bg-[#EEEEF1] p-0.5 text-[12px]" role="group" aria-label={t('Filtro')}>
        {filters.map((f) => (
          <button
            key={f.key}
            type="button"
            title={f.tip}
            aria-pressed={p.filter === f.key}
            onClick={() => p.onFilter(f.key)}
            className={`h-[26px] rounded-lg px-[11px] ${
              p.filter === f.key
                ? 'bg-white font-bold text-[#1D1D1F] shadow-[0_1px_1px_rgba(0,0,0,0.12)]'
                : 'font-bold text-[#3A3A3C] hover:bg-black/5'
            }`}
          >
            {f.label} <span className="font-normal text-[#86868B]">{p.counts[f.key]}</span>
          </button>
        ))}
      </div>

      <div className="ml-auto flex items-center gap-3">
        <div className="flex h-9 items-center gap-1 rounded-[10px] bg-[#F0F0F3] px-1" role="toolbar" aria-label={t('Ferramentas')}>
          {group.map((g) => (
            <button
              key={g.key}
              type="button"
              title={g.tip}
              aria-label={g.tip}
              disabled={g.disabled}
              aria-expanded={g.key === 'eventos' ? p.eventsOpen : undefined}
              onClick={() => p.onItem(g.key)}
              data-testid={`topbar-${g.key}`}
              className={`relative flex h-8 w-8 items-center justify-center rounded-lg ${
                g.disabled
                  ? 'cursor-default opacity-40'
                  : g.key === 'eventos' && p.eventsOpen
                    ? 'bg-[#E8F1FF]'
                    : 'hover:bg-black/[0.07] active:bg-black/10'
              }`}
            >
              <img src={g.icon} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
              {g.key === 'eventos' && p.eventCount > 0 && (
                <span
                  data-testid="event-count"
                  className="absolute -top-[1px] left-4 flex h-4 min-w-4 items-center justify-center rounded-full bg-[#FF3B30] px-1 text-[9.5px] font-bold text-white ring-2 ring-[#F0F0F3]"
                >
                  {p.eventCount > 99 ? '99+' : p.eventCount}
                </span>
              )}
            </button>
          ))}
        </div>
        <span aria-hidden className="h-5 w-px bg-[#D8D8DD]" />
        <button
          type="button"
          onClick={() => setLang(lang === 'pt' ? 'en' : 'pt')}
          title={lang === 'en' ? 'Language: English. Click for Português (Brasil)' : 'Idioma: Português (Brasil). Clique para English'}
          aria-label={lang === 'en' ? 'Language: English' : 'Idioma: Português'}
          className="flex h-[26px] w-[38px] items-center justify-center rounded-full border-[1.5px] border-[#5059D6] text-[11px] font-bold text-[#5059D6] hover:bg-[#EEF0FF]"
        >
          {lang === 'en' ? 'EN' : 'PT'}
        </button>
        <button
          type="button"
          onClick={p.onLogout}
          title={`${t('Encerrar a sessão')} (${p.username})`}
          aria-label={t('Encerrar a sessão')}
          className="flex h-8 w-8 items-center justify-center rounded-full hover:bg-[rgba(215,0,21,0.12)]"
        >
          <img src={icSair} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </button>
      </div>
    </header>
  );
}

/**
 * Seletor de local ("local" da TopBarView): o botão abre um menu com os locais
 * (cor, agente online/offline), "Gerenciar redes…" e, para o admin do local
 * aberto, "Renomear esta rede…" e "Agentes desta rede…". Diferente da v0.8.5,
 * não há "Aqui agora" nem "só leitura": todos os locais estão ao vivo.
 */
function NetworkMenu({
  networks,
  current,
  netName,
  onNetwork,
  onRename,
  onAgents,
  sites,
  onOpenMenu,
  onManage,
}: {
  networks: NetworkRole[];
  current: NetworkRole | undefined;
  netName: string;
  onNetwork: (id: string) => void;
  onRename: () => void;
  onAgents: () => void;
  sites: Site[];
  onOpenMenu?: () => void;
  onManage: () => void;
}) {
  const { t, lang } = useLang();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);
  const canRename = !!current?.can.includes('network.manage');
  const item =
    'flex h-7 w-full items-center gap-2 rounded-md px-2 text-left text-[12.5px] text-[#1D1D1F] hover:bg-[#1E7BFF] hover:text-white';
  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`${t('Rede')}: ${netName}`}
        title={t('Rede aberta')}
        onClick={() => {
          if (!open) onOpenMenu?.();
          setOpen((o) => !o);
        }}
        className="relative flex h-[30px] items-center gap-2 rounded-[5px] border border-[#D0D0D6] bg-white pr-7 pl-[6px] text-[12.5px] text-[#1D1D1F] hover:bg-[#F0F0F3]"
      >
        <span
          className="flex h-5 w-5 items-center justify-center rounded-[3px] text-[11px] font-bold text-white"
          style={{ background: siteColor(sites.find((x) => x.id === current?.id)) }}
        >
          {netName.slice(0, 1).toUpperCase()}
        </span>
        <span className="max-w-48 truncate">{netName}</span>
        <svg aria-hidden viewBox="0 0 10 6" className="pointer-events-none absolute right-2.5 h-[6px] w-[10px] text-[#86868B]">
          <path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.2" />
        </svg>
      </button>
      {open && (
        <div
          role="menu"
          aria-label={t('Rede')}
          className="absolute top-[34px] left-0 z-30 min-w-56 rounded-[10px] border border-[#D2D2D7] bg-white/95 p-1 shadow-xl backdrop-blur"
        >
          <div className="px-2 pt-1 pb-0.5 text-[10.5px] font-semibold tracking-wide text-[#8E8E93]">{t('REDES')}</div>
          {networks.map((n) => {
            const s = sites.find((x) => x.id === n.id);
            const st = s ? siteAgentState(s) : null;
            const stText = st === 'online' ? t('Agente online') : st === 'offline' ? t('Agente offline') : st === 'none' ? t('Sem agente nesta rede') : '';
            return (
              <button
                key={n.id}
                type="button"
                role="menuitemradio"
                aria-checked={n.id === current?.id}
                title={stText}
                className={item}
                onClick={() => {
                  setOpen(false);
                  onNetwork(n.id);
                }}
              >
                <span className="w-3 text-center">{n.id === current?.id ? '✓' : ''}</span>
                <span aria-hidden className="h-3.5 w-3.5 shrink-0 rounded-[3px]" style={{ background: siteColor(s) }} />
                <span className="flex-1 truncate">{networkLabel(n, lang)}</span>
                {st && <span aria-hidden className="ml-3 h-2 w-2 shrink-0 rounded-full" style={{ background: AGENT_DOT[st] }} />}
              </button>
            );
          })}
          <div className="mx-2 my-1 h-px bg-[#E5E5EA]" />
          <button
            type="button"
            role="menuitem"
            className={item}
            onClick={() => {
              setOpen(false);
              onManage();
            }}
          >
            <span className="w-3" />
            {t('Gerenciar redes…')}
          </button>
          {canRename && (
            <>
              <div className="mx-2 my-1 h-px bg-[#E5E5EA]" />
              <button
                type="button"
                role="menuitem"
                className={item}
                onClick={() => {
                  setOpen(false);
                  onRename();
                }}
              >
                <span className="w-3" />
                {t('Renomear esta rede…')}
              </button>
              <button
                type="button"
                role="menuitem"
                className={item}
                onClick={() => {
                  setOpen(false);
                  onAgents();
                }}
              >
                <span className="w-3" />
                {t('Agentes desta rede…')}
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}
