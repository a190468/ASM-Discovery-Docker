import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  api as makeApi,
  ApiError,
  type About,
  type AgentView,
  type Api,
  type Device,
  type LiveEvent,
  type Me,
  type NetworkRole,
  type Priorities,
  type ScanAuth,
  type SessionLog as SessionLogData,
  type ServerParams,
  type Site,
  type SiteRouter,
  type Summary,
} from './api';
import { AuthorizedView } from './components/AuthorizedView';
import { PrioritiesView } from './components/PrioritiesView';
import { RisksView } from './components/RisksView';
import { GuestView } from './components/GuestView';
import { DHCPView } from './components/DHCPView';
import { GuideView } from './components/GuideView';
import { IndicatorsView } from './components/IndicatorsView';
import { RouterView } from './components/RouterView';
import { ExportDialog } from './components/ExportDialog';
import { VendorsDialog } from './components/VendorsDialog';
import { AISettingsDialog } from './components/AISettingsDialog';
import { IdleWarning, minutesText, ParamsDialog, type SettingsTab } from './components/ParamsDialog';
import { hereAnswered, hereNetwork, setHereAnswered } from './here';
import { useIdleLogout } from './idle';
import { UsageDialog } from './components/UsageDialog';
import { ActiveScanDialog } from './components/ActiveScanDialog';
import { AnalysisDialog } from './components/AnalysisDialog';
import { ProbeDialog } from './components/ProbeDialog';
import { AgentsDialog, AgentUpdateBanner } from './components/AgentsDialog';
import { HereDialog, ReadOnlyBanner } from './components/HereDialog';
import { SitesDialog } from './components/SitesDialog';
import { NewRouterBanner, NewRouterDialog } from './components/NewRouterDialog';
import { AboutDialog, BugDialog, RenameNetworkDialog } from './components/Dialogs';
import { FontDialog } from './components/FontDialog';
import { applyFont } from './fonts';
import { DeviceList } from './components/DeviceList';
import { EventsPanel } from './components/EventsPanel';
import { HistoryView } from './components/HistoryView';
import { SessionLog } from './components/SessionLog';
import { Login, SetupNeeded } from './components/Login';
import { ChangePassword } from './components/ChangePassword';
import { UsersView } from './components/UsersView';
import { ElsewhereBanner, ScanAuthBanner, ScanAuthDialog, waitingNetworks } from './components/ScanAuthDialog';
import { AuditView } from './components/AuditView';
import { Sidebar, type View } from './components/Sidebar';
import { SummaryCards } from './components/SummaryCards';
import { WhatsNewDialog } from './components/WhatsNewDialog';
import { TopBar, type TopBarItem } from './components/TopBar';
import { LangProvider, useLang } from './i18n/i18n';
import { useLiveEvents } from './live';
import { deviceRows, csvText, downloadText, fileSafe, today, type CsvFormat } from './csv';
import { topByDevice } from './priorities';
import { displayName, matchesFilter, matchesSearch, networkLabel, type Filter } from './model';
import type { ProbeProgress } from './sessionLog';

type Auth = { kind: 'loading' } | { kind: 'setup' } | { kind: 'login'; notice?: string } | { kind: 'in'; me: Me } | { kind: 'error' };

export function App({ fetchFn }: { fetchFn?: typeof fetch }) {
  return (
    <LangProvider>
      <Root fetchFn={fetchFn} />
    </LangProvider>
  );
}

function Root({ fetchFn }: { fetchFn?: typeof fetch }) {
  const api = useMemo(() => makeApi(fetchFn), [fetchFn]);
  const { t } = useLang();
  const [auth, setAuth] = useState<Auth>({ kind: 'loading' });

  useEffect(() => {
    let alive = true;
    api
      .me()
      .then((me) => alive && setAuth({ kind: 'in', me }))
      .catch(async (err: unknown) => {
        if (!alive) return;
        if (err instanceof ApiError && err.status === 401) {
          try {
            const s = await api.setup();
            if (alive) setAuth(s.needs_admin ? { kind: 'setup' } : { kind: 'login' });
          } catch {
            if (alive) setAuth({ kind: 'error' });
          }
        } else {
          setAuth({ kind: 'error' });
        }
      });
    return () => {
      alive = false;
    };
  }, [api]);

  switch (auth.kind) {
    case 'loading':
      return null;
    case 'setup':
      return <SetupNeeded />;
    case 'login':
      return (
        <Login
          api={api}
          notice={auth.notice}
          onLogin={(me) => {
            setHereAnswered('');
            setAuth({ kind: 'in', me });
          }}
        />
      );
    case 'error':
      return (
        <p role="alert" className="p-8 text-[14px] text-[#D70015]">
          {t('Não consegui falar com o servidor.')}
        </p>
      );
    case 'in':
      if (auth.me.user.must_change_password) {
        return (
          <ChangePassword
            api={api}
            me={auth.me}
            onDone={(me) => setAuth({ kind: 'in', me })}
            onLogout={() => {
              void api
                .logout()
                .catch(() => undefined)
                .finally(() => setAuth({ kind: 'login' }));
            }}
          />
        );
      }
      return <Main api={api} me={auth.me} onLogout={(notice?: string) => setAuth({ kind: 'login', notice })} />;
  }
}

function Main({ api, me, onLogout }: { api: Api; me: Me; onLogout: (notice?: string) => void }) {
  const { t, lang } = useLang();
  const [networks, setNetworks] = useState(me.networks);
  // Abre na última rede que o usuário escolheu; sem escolha, na primeira da lista.
  const [networkId, setNetworkId] = useState(
    () => (me.networks.find((n) => n.id === me.last_network) ?? me.networks[0])?.id ?? '',
  );
  const network = networks.find((n) => n.id === networkId);
  // Rede na tela agora: resposta de outra rede que chega depois da troca é ignorada.
  const shown = useRef(networkId);
  shown.current = networkId;
  // Troca pedida pelo usuário: fica gravada no servidor para a próxima vez.
  const openNetwork = (id: string) => {
    if (id !== networkId) {
      setDevices([]);
      setSummary(null);
      setAgents([]);
      setRouters([]);
      setScanAuth([]);
      setElsewhere(false);
      setAuthOpen(null);
    }
    // Quem escolhe a rede já decidiu: recarregar não pergunta de novo.
    setHereAnswered(sites.find((s) => s.agent_here)?.id ?? '');
    setNetworkId(id);
    setProbeRunning(false);
    setSelected(null);
    api.setPref('ui.network', id).catch(() => undefined);
  };
  const [renaming, setRenaming] = useState(false);
  const [agentsOpen, setAgentsOpen] = useState(false);
  const [sitesOpen, setSitesOpen] = useState(false);
  const [sites, setSites] = useState<Site[]>([]);
  const loadSites = useCallback(() => {
    api
      .sites()
      .then((r) => setSites(r.sites))
      .catch(() => undefined);
  }, [api]);
  useEffect(loadSites, [loadSites]);
  // Ao entrar com outra rede aberta, pergunta uma vez se quer ir para a rede em
  // que o agente está.
  const [here, setHere] = useState<NetworkRole | null>(null);
  const hereChecked = useRef(false);
  useEffect(() => {
    if (hereChecked.current || sites.length === 0) return;
    hereChecked.current = true;
    const n = hereNetwork(sites, networks, networkId);
    if (n && hereAnswered() !== n.id) setHere(n);
  }, [sites, networks, networkId]);
  // Gerenciar locais mudou algo: relê as redes da sessão (nome, local novo,
  // arquivado) e, se o local aberto foi arquivado, abre o primeiro que sobrou.
  const sitesChanged = useCallback(() => {
    loadSites();
    api
      .me()
      .then((m) => {
        setNetworks(m.networks);
        setNetworkId((cur) => (m.networks.some((n) => n.id === cur) ? cur : (m.networks[0]?.id ?? '')));
      })
      .catch(() => undefined);
  }, [api, loadSites]);
  // O roteador novo ficou em outra rede: relê as redes da sessão e abre aquela.
  const openPlaced = async (id: string) => {
    try {
      setNetworks((await api.me()).networks);
      loadSites();
      openNetwork(id);
    } catch {
      sitesChanged();
    }
  };
  // Roteadores do local aberto: os sem resposta viram a faixa "Roteador novo".
  const [routers, setRouters] = useState<SiteRouter[]>([]);
  const [newRouterOpen, setNewRouterOpen] = useState(false);
  const loadRouters = useCallback(() => {
    if (!networkId) return;
    api
      .siteRouters(networkId)
      .then((r) => shown.current === networkId && setRouters(r))
      .catch(() => shown.current === networkId && setRouters([]));
  }, [api, networkId]);
  useEffect(loadRouters, [loadRouters]);
  // Autorização da varredura: a rede nova em que o agente está não é varrida
  // até alguém dizer quem autorizou. A pergunta abre sozinha uma vez por rede;
  // "Responder depois" deixa a faixa no topo.
  const [scanAuth, setScanAuth] = useState<ScanAuth[]>([]);
  const [elsewhere, setElsewhere] = useState(false);
  const [authOpen, setAuthOpen] = useState<'ask' | 'records' | null>(null);
  const asked = useRef(new Set<string>());
  const loadScanAuth = useCallback(() => {
    if (!networkId) return;
    api
      .scanAuth(networkId)
      .then((r) => {
        if (shown.current !== networkId) return;
        setScanAuth(r.networks);
        setElsewhere(!!r.elsewhere);
      })
      .catch(() => shown.current === networkId && setScanAuth([]));
  }, [api, networkId]);
  const waiting = waitingNetworks(scanAuth);
  // Quem responde é quem tem papel na rede do agente, que pode não ser a da tela.
  const authHome = (waiting[0] ?? scanAuth[0])?.network_id ?? networkId;
  const canAuthorize = !!networks.find((n) => n.id === authHome)?.can.includes('scan.authorize');
  const fresh = waiting.filter((n) => !asked.current.has(`${n.network_id ?? networkId} ${n.key}`)).length;
  useEffect(() => {
    // Uma janela por vez: a pergunta "Mudar de rede?" vem antes.
    if (fresh === 0 || !canAuthorize || here || authOpen) return;
    for (const n of waitingNetworks(scanAuth)) asked.current.add(`${n.network_id ?? networkId} ${n.key}`);
    setAuthOpen('ask');
  }, [fresh, canAuthorize, here, authOpen, scanAuth, networkId]);
  const pendingRouters = routers.filter((r) => r.pending);
  const [view, setView] = useState<View>('aparelhos');
  const [devices, setDevices] = useState<Device[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [agents, setAgents] = useState<AgentView[]>([]);
  // Rede visitada ou importada: sem agente, só consulta.
  const noAgent = summary !== null && agents.length === 0;
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [selected, setSelected] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [approvalBadge, setApprovalBadge] = useState(0);
  const [guideBadge, setGuideBadge] = useState<{ kind: 'ok' | 'pending' | 'expired'; text: string } | null>(null);
  const [guideHelp, setGuideHelp] = useState(false);
  const [guideStep, setGuideStep] = useState(1);
  const [sessionLog, setSessionLog] = useState<SessionLogData | null>(null);
  const [probeProgress, setProbeProgress] = useState<ProbeProgress | null>(null);
  const [probeRunning, setProbeRunning] = useState(false);
  const [probeOpen, setProbeOpen] = useState(false);
  const [open, setOpen] = useState<TopBarItem | null>(null);
  const [eventCount, setEventCount] = useState(0);
  const [about, setAbout] = useState<About | null>(null);
  const [font, setFont] = useState({ family: '', size: '' });
  const [eventsHelp, setEventsHelp] = useState(false);
  const [routerHelp, setRouterHelp] = useState(false);
  const [indicatorsHelp, setIndicatorsHelp] = useState(false);
  const [guestHelp, setGuestHelp] = useState(false);
  const [guestBusy, setGuestBusy] = useState(false);
  const [routerChecking, setRouterChecking] = useState(false);
  const [autoScan, setAutoScanState] = useState<boolean | null>(null);
  const [riskKey, setRiskKey] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [vendorsOpen, setVendorsOpen] = useState(false);
  const [usageOpen, setUsageOpen] = useState(false);
  const [analyzing, setAnalyzing] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<string | null>(null);
  const [activeKey, setActiveKey] = useState(0);
  const [vendorsFailed, setVendorsFailed] = useState(false);
  const [csvFormat, setCsvFormat] = useState<CsvFormat>('excel');
  const [riskChecking, setRiskChecking] = useState(false);
  const [params, setParams] = useState<ServerParams | null>(null);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('params');

  // Parâmetros do servidor: tempo de inatividade e intervalo da varredura.
  useEffect(() => {
    api
      .params()
      .then(setParams)
      .catch(() => undefined);
  }, [api]);

  // Tempo de inatividade: sai sozinho depois de N minutos sem uso da página.
  const idle = useIdleLogout({
    idleMinutes: params?.idle_minutes ?? null,
    keepAlive: () => void api.me().catch(() => undefined),
    onIdle: () => {
      const notice = `${t('Você saiu automaticamente depois de ')}${minutesText(params?.idle_minutes ?? 0)}${t(' sem uso da página. Entre de novo para continuar.')}`;
      void api
        .logout()
        .catch(() => undefined)
        .finally(() => onLogout(notice));
    },
  });

  // Ajustes aberto pelos avisos da IA (Analisar, Scan ativo, Guia) vai direto à aba da IA.
  const openAISettings = () => {
    setSettingsTab('ai');
    setOpen('ajustes');
  };

  // Fonte e tamanho do texto: preferência do usuário, gravada no servidor.
  useEffect(() => {
    api
      .prefs()
      .then((p) => {
        const f = { family: p['ui.font'] ?? '', size: p['ui.zoom'] ?? '' };
        setEventsHelp(p['ui.events_help'] === '1');
        setRouterHelp(p['ui.router_help'] === '1');
        setIndicatorsHelp(p['ui.indicators_help'] === '1');
        setGuestHelp(p['ui.guest_help'] === '1');
        setGuideHelp(p['ui.guide_help'] === '1');
        setGuideStep(Number(p['ui.guide_step'] ?? '1') || 1);
        setCsvFormat(p['ui.csv_format'] === 'standard' ? 'standard' : 'excel');
        setFont(f);
        applyFont(f.family, f.size);
      })
      .catch(() => undefined);
    return () => applyFont('', '');
  }, [api]);

  // Interruptor "Repetir a cada N min": escolha gravada no servidor, por rede.
  useEffect(() => {
    if (!networkId) return;
    let alive = true;
    setAutoScanState(null);
    api
      .autoScan(networkId)
      .then((on) => alive && setAutoScanState(on))
      .catch(() => alive && setAutoScanState(true));
    return () => {
      alive = false;
    };
  }, [api, networkId]);

  const toggleAutoScan = async (on: boolean) => {
    const before = autoScan;
    setAutoScanState(on);
    try {
      setAutoScanState(await api.setAutoScan(networkId, on));
    } catch (err) {
      setAutoScanState(before);
      if (err instanceof ApiError && err.status === 401) onLogout();
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite varrer.'));
      else setNotice(t('Não foi possível mudar a repetição.'));
    }
  };

  const loadGuideBadge = useCallback(() => {
    if (!networkId) return;
    api
      .guide(networkId)
      .then((g) =>
        shown.current === networkId && setGuideBadge(
          g.badge === 'ok' && g.last
            ? { kind: g.last.ok_count >= g.last.total ? 'ok' : 'pending', text: `${g.last.ok_count}/${g.last.total}` }
            : g.badge === 'expired'
              ? { kind: 'expired', text: '' }
              : null,
        ),
      )
      .catch(() => shown.current === networkId && setGuideBadge(null));
  }, [api, networkId]);

  // Fila de prioridades: etiqueta da lista, selo da barra lateral e a tela.
  const [priorities, setPriorities] = useState<Priorities | null>(null);
  const [prioritiesFailed, setPrioritiesFailed] = useState(false);
  const loadPriorities = useCallback(() => {
    if (!networkId) return;
    api
      .priorities(networkId)
      .then((p) => {
        if (shown.current !== networkId) return;
        setPriorities(p);
        setPrioritiesFailed(false);
      })
      .catch(() => shown.current === networkId && setPrioritiesFailed(true));
  }, [api, networkId]);
  useEffect(() => setPriorities(null), [networkId]);
  useEffect(loadPriorities, [loadPriorities, refreshKey, riskKey, view]);
  const urgent = useMemo(() => topByDevice(priorities), [priorities]);

  const load = useCallback(async () => {
    if (!networkId) return;
    try {
      const [d, s, a] = await Promise.all([api.devices(networkId), api.summary(networkId), api.agents(networkId)]);
      if (shown.current !== networkId) return;
      setDevices(d);
      setSummary(s);
      setAgents(a);
      setRefreshKey((k) => k + 1);
      loadRouters();
      loadScanAuth();
      // Selo de Aparelhos autorizados; falha aqui não derruba a lista.
      api
        .approvals(networkId)
        .then((ap) => shown.current === networkId && setApprovalBadge(ap.counts.pending + ap.counts.unrecognized))
        .catch(() => shown.current === networkId && setApprovalBadge(0));
      // Selo do Guia do técnico; idem.
      loadGuideBadge();
      // Número de eventos não lidos sobre o sino; idem.
      api
        .events(networkId, '24h')
        .then((ev) => shown.current === networkId && setEventCount(ev.unread))
        .catch(() => shown.current === networkId && setEventCount(0));
      // Log da sessão no rodapé; idem.
      api
        .sessionLog(networkId)
        .then((l) => shown.current === networkId && setSessionLog(l))
        .catch(() => shown.current === networkId && setSessionLog(null));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onLogout();
    }
  }, [api, networkId, onLogout, loadGuideBadge, loadRouters, loadScanAuth]);

  useEffect(() => {
    void load();
  }, [load]);

  // Sem resposta do agente em 2 min, o botão volta ao normal.
  useEffect(() => {
    if (!scanning) return;
    const id = setTimeout(() => setScanning(false), 120_000);
    return () => clearTimeout(id);
  }, [scanning]);

  // Sem aviso do agente em 3 min, "Verificando…" volta ao normal.
  useEffect(() => {
    if (!riskChecking && !routerChecking && !guestBusy) return;
    const id = setTimeout(() => {
      setRiskChecking(false);
      setRouterChecking(false);
      setGuestBusy(false);
    }, 180_000);
    return () => clearTimeout(id);
  }, [riskChecking, routerChecking, guestBusy]);

  useLiveEvents(
    true,
    (e: LiveEvent) => {
      if (e.network_id !== networkId) return;
      if (e.type === 'active_scan') {
        setActiveKey((k) => k + 1);
        return;
      }
      if (e.type === 'isolation_finished') {
        setGuestBusy(false);
        setRiskKey((k) => k + 1);
        return;
      }
      if (e.type === 'risk_check_finished' || e.type === 'internet_check_finished' || e.type === 'router_check_finished') {
        if (e.type === 'risk_check_finished') setRiskChecking(false);
        if (e.type === 'router_check_finished') setRouterChecking(false);
        setRiskKey((k) => k + 1);
        return;
      }
      if (e.type === 'probe_started') {
        setProbeRunning(true);
        setProbeProgress(null);
        return;
      }
      if (e.type === 'probe_progress' && e.total) {
        setProbeRunning(true);
        setProbeProgress({ done: e.done ?? 0, total: e.total, open: e.open ?? 0 });
        return;
      }
      if (e.type === 'probe_finished') setProbeRunning(false);
      if (e.type === 'probe_finished' || e.type === 'scan_started') setProbeProgress(null);
      if (e.type === 'scan_finished') setScanning(false);
      if (e.type === 'scan_finished' || e.type === 'probe_finished' || e.type === 'agent_status') void load();
    },
    () => void load(),
  );

  async function scan() {
    setNotice(null);
    setScanning(true);
    try {
      await api.scan(networkId);
    } catch (err) {
      setScanning(false);
      if (err instanceof ApiError && err.code === 'no_agent') setNotice(t('Nenhum agente conectado nesta rede.'));
      else if (err instanceof ApiError && err.code === 'not_authorized') {
        setNotice(t('Ninguém autorizou ainda a varredura da rede em que o agente está. Responda em Autorizar varredura, no menu.'));
        loadScanAuth();
        if (canAuthorize) setAuthOpen(waiting.length > 0 ? 'ask' : 'records');
      }
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite varrer.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  /** Analisar aparelho com Claude: precisa de um aparelho selecionado e do papel certo. */
  function analyze(id: string | null) {
    setNotice(null);
    if (!network?.can.includes('ai.analyze')) {
      setNotice(t('O seu papel nesta rede não permite analisar aparelhos.'));
      return;
    }
    if (!id || !devices.some((d) => d.id === id)) {
      setNotice(t('Selecione um aparelho na lista e clique em Analisar aparelho de novo.'));
      return;
    }
    setAnalyzing(id);
  }

  /** Scan ativo com Claude: mesmo caminho do Analisar (aparelho selecionado e papel certo). */
  function activeScanOpen(id: string | null) {
    setNotice(null);
    if (!network?.can.includes('active_scan.run')) {
      setNotice(t('O seu papel nesta rede não permite o Scan ativo.'));
      return;
    }
    if (!id || !devices.some((d) => d.id === id)) {
      setNotice(t('Selecione um aparelho na lista e clique em Scan ativo de novo.'));
      return;
    }
    setActiveScan(id);
  }

  function openItem(item: TopBarItem) {
    if (item === open) {
      setOpen(null);
      return;
    }
    if (item === 'ajustes') setSettingsTab('params');
    setOpen(item);
    if ((item === 'sobre' || item === 'bug') && !about) {
      api
        .about()
        .then(setAbout)
        .catch(() => undefined);
    }
  }

  // Selo "falhou" em Atualizar fabricantes quando a última automática deu errado.
  const loadVendorsStatus = useCallback(() => {
    api
      .vendors()
      .then((v) => setVendorsFailed(!!v.auto.last_at && !v.auto.last_ok))
      .catch(() => undefined);
  }, [api]);
  useEffect(loadVendorsStatus, [loadVendorsStatus]);

  function rememberCsvFormat(f: CsvFormat) {
    if (f === csvFormat) return;
    setCsvFormat(f);
    api.setPref('ui.csv_format', f === 'standard' ? 'standard' : '').catch(() => undefined);
  }

  // Exportar CSV (MainWindow.ExportCSV): todos os aparelhos da rede, ignorando busca e filtro.
  async function exportDevices(f: CsvFormat) {
    if (!network) return;
    const dhcp = await api
      .dhcp(network.id)
      .then((r) => r.last)
      .catch(() => null);
    await api.recordExport(network.id, {
      kind: 'devices',
      format: f,
      count: devices.length,
    });
    downloadText(`asm-inventario-${fileSafe(networkLabel(network, lang))}-${today()}.csv`, csvText(deviceRows(devices, dhcp, lang), f));
    rememberCsvFormat(f);
    setExporting(false);
  }

  async function saveFont(family: string, size: string): Promise<boolean> {
    applyFont(family, size);
    try {
      await api.setPref('ui.font', family);
      await api.setPref('ui.zoom', size === 'm' ? '' : size);
      setFont({ family, size });
      return true;
    } catch {
      // Não gravou: a tela volta ao que está salvo.
      applyFont(font.family, font.size);
      return false;
    }
  }

  // A estrela muda na hora e volta atrás se o servidor recusar.
  async function setFavorite(id: string, favorite: boolean) {
    const show = (v: boolean) => setDevices((ds) => ds.map((d) => (d.id === id ? { ...d, favorite: v } : d)));
    setNotice(null);
    show(favorite);
    try {
      await api.setFavorite(id, favorite);
      await load();
    } catch (err) {
      show(!favorite);
      if (err instanceof ApiError && err.status === 401) onLogout();
      else setNotice(t('Não consegui mudar o favorito. Tente de novo.'));
    }
  }

  const canAudit = me.user.is_owner || me.networks.some((n) => n.role === 'admin');
  const titles: Record<View, string> = {
    aparelhos: t('Aparelhos'),
    indicadores: t('Indicadores'),
    historico: t('Histórico'),
    autorizados: t('Aparelhos autorizados'),
    prioridades: t('Prioridades'),
    riscos: t('Riscos da rede'),
    roteador: t('Roteador'),
    isolamento: t('Rede de visitantes'),
    comparar: t('Comparar com DHCP'),
    guia: t('Guia do técnico'),
    usuarios: t('Usuários e acesso'),
    auditoria: t('Auditoria'),
  };

  async function logout() {
    try {
      await api.logout();
    } finally {
      onLogout();
    }
  }

  const searched = devices.filter((d) => matchesSearch(d, query, lang));
  const counts = {
    all: searched.length,
    online: searched.filter((d) => matchesFilter(d, 'online')).length,
    offline: searched.filter((d) => matchesFilter(d, 'offline')).length,
  };
  const visible = searched.filter((d) => matchesFilter(d, filter));
  const total = devices.filter((d) => d.state !== 'absent').length;
  const newCount = devices.filter((d) => d.state === 'new').length;

  if (!network) {
    return (
      <main className="p-8 text-[14px]">
        <p>{t('Você não tem acesso a nenhuma rede.')}</p>
        <button type="button" className="mt-4 underline" onClick={() => void logout()}>
          {t('Sair')}
        </button>
      </main>
    );
  }

  return (
    <div className="flex h-screen bg-[#F5F5F7] text-[#1D1D1F]">
      <Sidebar
        view={view}
        onView={setView}
        onAction={(a) => {
          if (a === 'exportar') setExporting(true);
          else if (a === 'consumo') setUsageOpen(true);
          else if (a === 'analisar') analyze(selected);
          else if (a === 'probe') setProbeOpen(true);
          else if (a === 'scan') activeScanOpen(selected);
          else if (a === 'autorizacao') setAuthOpen('records');
          else setVendorsOpen(true);
        }}
        total={total}
        newCount={newCount}
        agents={agents}
        syncing={scanning}
        approvalBadge={approvalBadge}
        urgentCount={priorities?.items.filter((i) => i.class === 'act').length ?? 0}
        guideBadge={guideBadge}
        vendorsFailed={vendorsFailed}
        lastScanAt={summary?.scans[summary.scans.length - 1]?.observed_at}
        autoScan={autoScan !== false}
        isOwner={me.user.is_owner}
        canAudit={canAudit}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="relative">
          <TopBar
            title={titles[view]}
            eventCount={eventCount}
            eventsOpen={open === 'eventos'}
            onItem={openItem}
            networks={networks}
            onRenameNetwork={() => setRenaming(true)}
            onAgents={() => setAgentsOpen(true)}
            sites={sites}
            onSitesMenu={loadSites}
            onManageSites={() => setSitesOpen(true)}
            networkId={networkId}
            onNetwork={openNetwork}
            canScan={network.can.includes('scan.run') && !noAgent}
            noAgent={noAgent}
            scanning={scanning}
            onScan={() => void scan()}
            autoScan={noAgent ? false : autoScan}
            scanIntervalMinutes={params?.scan_interval_minutes}
            onAutoScan={(on) => void toggleAutoScan(on)}
            query={query}
            onQuery={setQuery}
            filter={filter}
            onFilter={setFilter}
            counts={counts}
            username={me.user.username}
            onLogout={() => void logout()}
          />
          {open === 'eventos' && (
            <EventsPanel
              api={api}
              networkId={networkId}
              refreshKey={refreshKey}
              devices={devices}
              helpOpen={eventsHelp}
              onHelpOpen={(on) => {
                setEventsHelp(on);
                api.setPref('ui.events_help', on ? '1' : '').catch(() => undefined);
              }}
              onClose={() => setOpen(null)}
              onUnread={setEventCount}
              onDevice={(id) => {
                setSelected(id);
                setView('historico');
                setOpen(null);
              }}
            />
          )}
        </div>
        {network && (
          <AgentUpdateBanner agents={agents} canManage={network.can.includes('network.manage')} onOpen={() => setAgentsOpen(true)} />
        )}
        {noAgent && <ReadOnlyBanner lastScanAt={summary?.scans[summary.scans.length - 1]?.observed_at} />}
        {elsewhere && !noAgent && waiting.length === 0 && <ElsewhereBanner lastScanAt={summary?.scans[summary.scans.length - 1]?.observed_at} />}
        <ScanAuthBanner networks={waiting} stopped={elsewhere} canAnswer={canAuthorize} onAnswer={() => setAuthOpen('ask')} />
        {authOpen && (
          <ScanAuthDialog
            key={authOpen}
            api={api}
            networkId={networkId}
            ask={authOpen === 'ask' ? waiting.filter((n) => n.network_id === waiting[0]?.network_id) : []}
            sites={sites}
            canAnswer={canAuthorize}
            onChanged={(r, placedIn) => {
              setScanAuth(r.networks);
              setElsewhere(!!r.elsewhere);
              setNotice(null);
              if (placedIn && placedIn !== networkId) void openPlaced(placedIn);
              else void load();
            }}
            onClose={() => setAuthOpen(null)}
          />
        )}
        {pendingRouters[0] && network && (
          <NewRouterBanner
            router={pendingRouters[0]}
            more={pendingRouters.length - 1}
            canAnswer={network.role === 'admin'}
            onAnswer={() => setNewRouterOpen(true)}
          />
        )}
        {newRouterOpen && pendingRouters[0] && (
          <NewRouterDialog
            api={api}
            networkId={networkId}
            router={pendingRouters[0]}
            routers={routers}
            sites={sites.filter((s) => !s.archived && s.role === 'admin' && s.id !== networkId)}
            onClose={() => setNewRouterOpen(false)}
            onDone={(msg) => {
              setNewRouterOpen(false);
              setNotice(msg);
              loadSites();
              void load();
            }}
          />
        )}
        {renaming && network && (
          <RenameNetworkDialog
            name={networkLabel(network, lang)}
            onClose={() => setRenaming(false)}
            onSave={async (name) => {
              const r = await api.renameNetwork(network.id, name);
              setNetworks((list) => list.map((n) => (n.id === r.id ? { ...n, name: r.name } : n)));
              setRenaming(false);
            }}
          />
        )}
        {here && network && (
          <HereDialog
            here={networkLabel(here, lang)}
            current={networkLabel(network, lang)}
            onSwitch={() => {
              setHere(null);
              openNetwork(here.id);
            }}
            onStay={() => {
              setHere(null);
              openNetwork(networkId);
            }}
          />
        )}
        {sitesOpen && (
          <SitesDialog
            api={api}
            currentId={networkId}
            onChanged={sitesChanged}
            onOpen={(id) => {
              openNetwork(id);
              setSitesOpen(false);
            }}
            onClose={() => setSitesOpen(false)}
          />
        )}
        {agentsOpen && network && (
          <AgentsDialog api={api} networkId={network.id} networkName={networkLabel(network, lang)} onClose={() => setAgentsOpen(false)} />
        )}
        {open === 'ajustes' &&
          (settingsTab === 'params' ? (
            <ParamsDialog api={api} onClose={() => setOpen(null)} onChanged={setParams} onTab={setSettingsTab} />
          ) : settingsTab === 'font' ? (
            <FontDialog font={font.family} size={font.size} onSave={saveFont} onClose={() => setOpen(null)} onTab={setSettingsTab} />
          ) : (
            <AISettingsDialog api={api} onClose={() => setOpen(null)} onChanged={() => undefined} onTab={setSettingsTab} />
          ))}
        {idle.warning !== null && <IdleWarning seconds={idle.warning} onStay={idle.stay} />}
        {probeOpen && (
          <ProbeDialog
            api={api}
            networkId={networkId}
            devices={devices}
            selected={selected}
            selectedName={(() => {
              const d = devices.find((x) => x.id === selected);
              return d ? displayName(d, lang).text : '';
            })()}
            canRun={network.can.includes('scan.run')}
            running={probeRunning}
            progress={probeProgress}
            onClose={() => setProbeOpen(false)}
          />
        )}
        {analyzing && (
          <AnalysisDialog
            api={api}
            deviceId={analyzing}
            deviceName={(() => {
              const d = devices.find((x) => x.id === analyzing);
              return d ? displayName(d, lang).text : '';
            })()}
            onClose={() => setAnalyzing(null)}
            onOpenSettings={() => {
              setAnalyzing(null);
              openAISettings();
            }}
            onSaved={() => setRefreshKey((k) => k + 1)}
          />
        )}
        {activeScan && (
          <ActiveScanDialog
            api={api}
            deviceId={activeScan}
            deviceName={(() => {
              const d = devices.find((x) => x.id === activeScan);
              return d ? displayName(d, lang).text : '';
            })()}
            liveKey={activeKey}
            onClose={() => {
              setActiveScan(null);
              setRefreshKey((k) => k + 1);
            }}
            onOpenSettings={() => {
              setActiveScan(null);
              openAISettings();
            }}
          />
        )}
        {usageOpen && <UsageDialog api={api} networks={networks} networkId={networkId} onClose={() => setUsageOpen(false)} />}
        {exporting && (
          <ExportDialog
            title={t('Exportar CSV')}
            intro={
              t('Gera uma planilha com todos os aparelhos desta rede (') +
              devices.length +
              t(' no total), inclusive os que a busca ou o filtro estão escondendo agora.')
            }
            contents={t(
              'Colunas: estado, nome, tipo, IP, MAC, portas abertas, fabricante, cômodo, responsável, compra, notas, última vez visto, fontes, resultado da última comparação com o DHCP, detalhes e criticidade (se parar e se os dados vazarem). Serve para guardar o inventário da visita, mandar para o cliente ou conferir com outra lista.',
            )}
            count={devices.length}
            format={csvFormat}
            onExport={exportDevices}
            onClose={() => setExporting(false)}
          />
        )}
        {vendorsOpen && (
          <VendorsDialog
            api={api}
            onClose={() => setVendorsOpen(false)}
            onUpdated={() => {
              void load();
              loadVendorsStatus();
            }}
          />
        )}
        {open === 'novidades' && <WhatsNewDialog onClose={() => setOpen(null)} />}
        {open === 'sobre' && <AboutDialog about={about} onClose={() => setOpen(null)} />}
        {open === 'bug' && <BugDialog about={about} onClose={() => setOpen(null)} />}
        <main className="flex-1 overflow-y-auto p-5">
          {notice && (
            <p role="status" className="mb-4 rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
              {notice}
            </p>
          )}
          {view === 'aparelhos' ? (
            <div className="flex flex-col gap-5">
              <SummaryCards summary={summary} />
              <DeviceList
                devices={visible}
                priorities={urgent}
                selected={selected}
                onSelect={setSelected}
                onOpen={(id) => {
                  setSelected(id);
                  setView('historico');
                }}
                onFavorite={network.can.includes('scan.run') ? (id, on) => void setFavorite(id, on) : undefined}
                emptyText={
                  devices.length === 0 ? t('Nenhum aparelho ainda. Clique em Varrer agora.') : t('Nenhum aparelho bate com a busca.')
                }
              />
            </div>
          ) : view === 'autorizados' ? (
            <AuthorizedView
              api={api}
              networkId={networkId}
              networkName={networkLabel(network, lang)}
              devices={devices}
              canApprove={network.can.includes('devices.approve')}
              refreshKey={refreshKey}
              onChanged={() => void load()}
            />
          ) : view === 'indicadores' ? (
            <IndicatorsView
              api={api}
              networkId={networkId}
              networkName={networkLabel(network, lang)}
              refreshKey={riskKey + refreshKey}
              canScan={network.can.includes('scan.run')}
              scanning={scanning}
              onScan={() => void scan()}
              onOpenRisks={() => setView('riscos')}
              helpOpen={indicatorsHelp}
              onHelpOpen={(on) => {
                setIndicatorsHelp(on);
                api.setPref('ui.indicators_help', on ? '1' : '').catch(() => undefined);
              }}
            />
          ) : view === 'roteador' ? (
            <RouterView
              api={api}
              networkId={networkId}
              canCheck={network.can.includes('scan.run')}
              refreshKey={riskKey + refreshKey}
              checking={routerChecking}
              onChecking={setRouterChecking}
              helpOpen={routerHelp}
              onHelpOpen={(on) => {
                setRouterHelp(on);
                api.setPref('ui.router_help', on ? '1' : '').catch(() => undefined);
              }}
            />
          ) : view === 'isolamento' ? (
            <GuestView
              api={api}
              networkId={networkId}
              networkName={networkLabel(network, lang)}
              devices={devices}
              canRun={network.can.includes('scan.run')}
              refreshKey={riskKey + refreshKey}
              busy={guestBusy}
              onBusy={setGuestBusy}
              helpOpen={guestHelp}
              onHelpOpen={(on) => {
                setGuestHelp(on);
                api.setPref('ui.guest_help', on ? '1' : '').catch(() => undefined);
              }}
            />
          ) : view === 'comparar' ? (
            <DHCPView
              api={api}
              networkId={networkId}
              networkName={networkLabel(network, lang)}
              canRun={network.can.includes('scan.run')}
              refreshKey={refreshKey}
              onDevice={(id) => {
                setSelected(id);
                setView('historico');
              }}
            />
          ) : view === 'guia' ? (
            <GuideView
              api={api}
              networkId={networkId}
              networkName={networkLabel(network, lang)}
              canRun={network.can.includes('guide.run')}
              username={me.user.username}
              refreshKey={riskKey + refreshKey}
              onAction={(a, id) => {
                if (a === 'varrer') void scan();
                else if (a === 'ajustes') openAISettings();
                else if (a === 'analisar') analyze(selected);
                else if (a === 'mostrar') {
                  if (id) setSelected(id);
                  setView('historico');
                } else if (a !== 'marcar') setView(a);
              }}
              onChanged={loadGuideBadge}
              initialStep={guideStep}
              onStep={(n) => {
                setGuideStep(n);
                api.setPref('ui.guide_step', n === 1 ? '' : String(n)).catch(() => undefined);
              }}
              helpOpen={guideHelp}
              onHelpOpen={(on) => {
                setGuideHelp(on);
                api.setPref('ui.guide_help', on ? '1' : '').catch(() => undefined);
              }}
            />
          ) : view === 'usuarios' && me.user.is_owner ? (
            <UsersView api={api} myId={me.user.id} />
          ) : view === 'auditoria' && canAudit ? (
            <AuditView api={api} />
          ) : view === 'prioridades' ? (
            <PrioritiesView
              api={api}
              networkId={networkId}
              data={priorities}
              failed={prioritiesFailed}
              canRefresh={network.can.includes('scan.run')}
              onReload={loadPriorities}
              onDevice={(id) => {
                setSelected(id);
                setView('historico');
              }}
              onOpenRisks={() => setView('riscos')}
            />
          ) : view === 'riscos' ? (
            <RisksView
              api={api}
              networkId={networkId}
              canCheck={network.can.includes('scan.run')}
              canConsent={network.can.includes('internet.consent')}
              refreshKey={riskKey + refreshKey}
              checking={riskChecking}
              onChecking={setRiskChecking}
            />
          ) : (
            <HistoryView
              api={api}
              devices={devices}
              deviceId={selected}
              onDevice={setSelected}
              refreshKey={refreshKey}
              canEdit={network.can.includes('scan.run')}
              onEdited={load}
              networkId={network.id}
              csvFormat={csvFormat}
              onCsvFormat={rememberCsvFormat}
              onAnalyze={network.can.includes('ai.analyze') ? () => analyze(selected) : undefined}
              onActiveScan={network.can.includes('active_scan.run') ? () => activeScanOpen(selected) : undefined}
            />
          )}
        </main>
        <SessionLog
          log={sessionLog}
          progress={probeProgress}
          error={!!sessionLog?.scan && sessionLog.scan.responded === 0 && (sessionLog.scan.warnings?.length ?? 0) > 0}
        />
      </div>
    </div>
  );
}
