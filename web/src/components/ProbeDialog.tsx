import { useState } from 'react';
import { ApiError, type Api, type Device, type ProbeMode } from '../api';
import icProbe from '../assets/sidebar/probe.png';
import { useLang, type Lang } from '../i18n/i18n';
import type { ProbeProgress } from '../sessionLog';
import { btn, btnPrimary, Modal } from './Dialogs';
import { helpBtn, ModePanel, ModePopover, PortsWindow } from './ProbePortsHelp';

function fmtDateTime(iso: string, lang: Lang): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', {
    dateStyle: 'short',
    timeStyle: 'short',
  }).format(d);
}

/** Os três modos (ARCHITECTURE.md §3.2.1). Os números vêm do catálogo do agente. */
const MODES: { value: ProbeMode; title: string; ports: string; time: string; sub: string }[] = [
  {
    value: 'quick',
    title: 'Rápido',
    ports: '94 portas TCP e 10 UDP',
    time: '1 a 2 minutos',
    sub: 'As mais comuns em casa. É o mesmo que roda sozinho depois de cada varredura.',
  },
  {
    value: 'standard',
    title: 'Padrão',
    ports: '247 portas TCP e 14 UDP',
    time: '2 a 5 minutos',
    sub: 'Rápido mais câmeras e DVRs, alarmes, NAS, casa inteligente, fibra da operadora e serviços de empresa. Bom na primeira visita.',
  },
  {
    value: 'deep',
    title: 'Profundo',
    ports: 'cerca de 1.240 portas TCP e 14 UDP',
    time: '5 a 15 minutos',
    sub: 'Padrão mais todas as portas TCP de 1 a 1024. Para investigar um aparelho suspeito.',
  },
];

const isOnline = (d: Device) => (d.state === 'online' || d.state === 'new') && !!d.ip;

/**
 * Sondar portas (SidebarProbe da v0.8.5, opção B escolhida pelo André): o
 * original sondava todos os online num clique, sem janela. Aqui a janela
 * explica antes o que acontece e deixa escolher entre todos os online e só o
 * aparelho selecionado. O andamento chega pelos eventos ao vivo (App).
 */
export function ProbeDialog({
  api,
  networkId,
  devices,
  selected,
  selectedName,
  canRun,
  running,
  progress,
  onClose,
}: {
  api: Api;
  networkId: string;
  devices: Device[];
  selected: string | null;
  selectedName: string;
  canRun: boolean;
  /** Há sondagem em andamento nesta rede (evento probe_started sem probe_finished). */
  running: boolean;
  progress: ProbeProgress | null;
  onClose: () => void;
}) {
  const { t, lang } = useLang();
  const online = devices.filter(isOnline);
  const sel = devices.find((d) => d.id === selected);
  const selOnline = !!sel && isOnline(sel);
  const [scope, setScope] = useState<'all' | 'one'>('all');
  const [mode, setMode] = useState<ProbeMode>('quick');
  const variant = localStorage.getItem('mockHelp') ?? 'a';
  const [pop, setPop] = useState<ProbeMode | null>(null);
  const [panel, setPanel] = useState(false);
  const [win, setWin] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [started, setStarted] = useState(0);
  // pending: pedido aceito, esperando o evento probe_started chegar.
  const [pending, setPending] = useState(false);
  const [sawRunning, setSawRunning] = useState(false);
  if (running && !sawRunning) setSawRunning(true);
  if (running && pending) setPending(false);
  const active = running || pending;
  const finished = sawRunning && !active;

  async function start() {
    setBusy(true);
    setErr('');
    setSawRunning(false);
    try {
      const r = await api.probe(networkId, scope === 'one' && selOnline ? sel.id : '', mode);
      setStarted(r.probes.reduce((n, p) => n + p.targets, 0));
      setPending(true);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'no_agent') setErr(t('Nenhum agente conectado nesta rede.'));
      else if (e instanceof ApiError && e.code === 'no_targets')
        setErr(
          scope === 'one'
            ? t('Esse aparelho não está online agora. Faça uma varredura e tente de novo.')
            : t('Faça uma varredura primeiro: a sondagem usa os aparelhos online da última rodada.'),
        );
      else if (e instanceof ApiError && e.code === 'probe_running') {
        setErr(t('Sondagem de portas já em andamento.'));
      } else if (e instanceof ApiError && e.status === 403) setErr(t('Seu papel nesta rede não permite sondar portas.'));
      else setErr(t('Não consegui falar com o servidor.'));
    } finally {
      setBusy(false);
    }
  }

  const pct = progress && progress.total > 0 ? Math.min(100, Math.round((progress.done / progress.total) * 100)) : 0;
  const option = (value: 'all' | 'one', title: string, sub: string, disabled: boolean) => (
    <label
      className={`mt-1.5 flex gap-2.5 rounded-[10px] border px-3 py-2.5 text-[13px] ${
        scope === value && !disabled ? 'border-[#1E7BFF] bg-[#EEF5FF]' : 'border-[#E5E5EA] bg-white'
      } ${disabled ? 'opacity-60' : 'cursor-pointer'}`}
    >
      <input
        type="radio"
        name="probe-scope"
        className="mt-0.5"
        checked={scope === value && !disabled}
        disabled={disabled || active || busy}
        onChange={() => setScope(value)}
      />
      <span>
        <b className="text-[#1D1D1F]">{title}</b>
        <br />
        <span className="text-[12px] text-[#6E6E73]">{sub}</span>
      </span>
    </label>
  );

  let selSub = t('Selecione um aparelho online na lista para sondar só ele.');
  if (sel && !selOnline) selSub = t('Esse aparelho está offline agora.');
  else if (sel) {
    const open = sel.ports.length;
    selSub = sel.ports_checked_at
      ? `${t('Última sondagem: ')}${fmtDateTime(sel.ports_checked_at, lang)} · ${open} ${open === 1 ? t('porta aberta') : t('portas abertas')}`
      : t('Ainda não foi sondado.');
  }

  return (
    <Modal label={t('Sondar portas')} onClose={() => !busy && onClose()} width={520}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icProbe} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Sondar portas')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('Descobre quais serviços cada aparelho deixa abertos na rede.')}</p>
        </div>
      </div>

      <div className="mt-4 rounded-xl border border-[#E5E5EA] bg-white px-3 py-2.5 text-[12.5px] leading-5 text-[#3A3A3C]">
        <p>
          <b className="text-[#1D1D1F]">{t('O que acontece: ')}</b>
          {t(
            'o agente tenta conectar nas portas do modo escolhido abaixo. Só testa se a porta responde: não manda senha nem muda nada no aparelho.',
          )}
        </p>
        <p className="mt-1.5">
          <b className="text-[#1D1D1F]">{t('Quanto demora: ')}</b>
          {t('depende do modo. Pode fechar esta janela: a sondagem continua e as portas aparecem na lista de aparelhos.')}
        </p>
        <p className="mt-1.5">
          <b className="text-[#1D1D1F]">{t('Porta aberta é problema? ')}</b>
          {t('Não por si só. Veja em Riscos da rede quais merecem atenção e o que fazer.')}
        </p>
      </div>

      <div className="mt-4 text-[10.5px] font-bold tracking-[0.04em] text-[#6E6E73]">{t('O QUE SONDAR')}</div>
      {option(
        'all',
        `${t('Todos os aparelhos online')} (${online.length})`,
        t('Recomendado na primeira visita ao cliente.'),
        online.length === 0,
      )}
      {option('one', sel ? `${t('Só o selecionado: ')}${selectedName}` : t('Só o aparelho selecionado'), selSub, !selOnline)}

      <div className="mt-4 flex items-center gap-1.5 text-[10.5px] font-bold tracking-[0.04em] text-[#6E6E73]">
        {t('QUANTAS PORTAS')}
        {variant === 'b' && (
          <button type="button" className={`${helpBtn} ml-1`} aria-expanded={panel} onClick={() => setPanel(!panel)}>
            ?
          </button>
        )}
        {variant === 'b' && (
          <button type="button" className="text-[11.5px] font-semibold tracking-normal text-[#1E7BFF]" onClick={() => setPanel(!panel)}>
            {panel ? t('Esconder as portas') : t('Quais portas?')}
          </button>
        )}
        {variant === 'c' && (
          <button type="button" className={`${helpBtn} ml-1`} onClick={() => setWin(true)}>
            ?
          </button>
        )}
        {variant === 'c' && (
          <button type="button" className="text-[11.5px] font-semibold tracking-normal text-[#1E7BFF]" onClick={() => setWin(true)}>
            {t('Ver todas as portas')}
          </button>
        )}
      </div>
      <div role="radiogroup" aria-label={t('Quantas portas')} className="relative mt-1.5 grid grid-cols-3 gap-1.5">
        {MODES.map((m) => (
          <label
            key={m.value}
            className={`flex cursor-pointer flex-col rounded-[10px] border px-2.5 py-2 text-[12px] ${
              mode === m.value ? 'border-[#1E7BFF] bg-[#EEF5FF]' : 'border-[#E5E5EA] bg-white'
            }`}
          >
            <span className="flex items-center gap-1.5">
              <input
                type="radio"
                name="probe-mode"
                value={m.value}
                checked={mode === m.value}
                disabled={active || busy}
                onChange={() => setMode(m.value)}
              />
              <b className="text-[13px] text-[#1D1D1F]">{t(m.title)}</b>
              {variant === 'a' && (
                <button
                  type="button"
                  className={`${helpBtn} ml-auto`}
                  aria-label={`${t('Quais portas o modo')} ${t(m.title)} ${t('sonda')}`}
                  onClick={(e) => {
                    e.preventDefault();
                    setPop(pop === m.value ? null : m.value);
                  }}
                >
                  ?
                </button>
              )}
            </span>
            <span className="mt-0.5 text-[#3A3A3C]">{t(m.ports)}</span>
            <span className="text-[#6E6E73]">{t(m.time)}</span>
          </label>
        ))}
        {variant === 'a' && pop && <ModePopover mode={pop} onClose={() => setPop(null)} />}
      </div>
      <p className="mt-1.5 text-[12px] leading-5 text-[#6E6E73]" data-testid="probe-mode-sub">
        {t(MODES.find((m) => m.value === mode)!.sub)}
      </p>
      {variant === 'b' && panel && <ModePanel mode={mode} />}
      {variant === 'c' && win && <PortsWindow initial={mode} onClose={() => setWin(false)} />}
      {mode === 'deep' && scope === 'all' && (
        <p className="mt-1.5 rounded-[10px] bg-[#FFF4E5] px-3 py-2 text-[12px] leading-5 text-[#8A4B00]" role="note">
          {t(
            'Em todos os aparelhos, o Profundo pode levar até 15 minutos e deixar aparelhos simples (câmeras baratas, tomadas inteligentes) mais lentos enquanto isso. Prefira sondar só o aparelho selecionado.',
          )}
        </p>
      )}

      {(active || finished) && (
        <div className="mt-4" data-testid="probe-status">
          {active ? (
            <>
              <div className="text-[12px] text-[#6E6E73]">
                {t('Sondando...')}
                {started > 0 && ` ${started} ${started === 1 ? t('aparelho') : t('aparelhos')}`}
                {progress && progress.total > 0 && ` · ${pct}%`}
                {progress?.open !== undefined && ` · ${progress.open} ${t('portas abertas até agora')}`}
              </div>
              <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-[#E5E5EA]">
                <div
                  role="progressbar"
                  aria-valuenow={pct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  className="h-full rounded-full bg-[#1E7BFF] transition-[width]"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </>
          ) : finished ? (
            <div className="text-[12.5px] font-semibold text-[#248A3D]">
              {t('Sondagem concluída. As portas abertas já aparecem na lista de aparelhos.')}
            </div>
          ) : null}
        </div>
      )}

      {!canRun && <p className="mt-3 text-[12px] text-[#6E6E73]">{t('Seu papel nesta rede não permite sondar portas.')}</p>}
      {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}

      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose} disabled={busy}>
          {t('Fechar')}
        </button>
        <button
          type="button"
          className={btnPrimary}
          onClick={() => void start()}
          disabled={!canRun || busy || active || (scope === 'all' ? online.length === 0 : !selOnline)}
        >
          {finished ? t('Sondar de novo') : t('Sondar agora')}
        </button>
      </div>
    </Modal>
  );
}
