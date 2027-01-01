import { useEffect, useState } from 'react';
import { ApiError, type Api, type ServerParams } from '../api';
import icAjustes from '../assets/topbar/ajustes.png';
import { useFocusTrap } from '../focusTrap';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

export type SettingsTab = 'params' | 'font' | 'ai';

/** Abas da janela Ajustes: Parâmetros, Fonte e tamanho e Análise com Claude. */
export function SettingsTabs({ tab, onTab }: { tab: SettingsTab; onTab: (t: SettingsTab) => void }) {
  const { t } = useLang();
  const tabs: [SettingsTab, string][] = [
    ['params', t('Parâmetros')],
    ['font', t('Fonte e tamanho')],
    ['ai', t('Análise com Claude')],
  ];
  return (
    <div role="tablist" aria-label={t('Ajustes')} className="mb-4 flex h-[30px] w-fit items-center rounded-[10px] bg-[#E5E5EA] p-0.5 text-[12.5px]">
      {tabs.map(([k, label]) => (
        <button
          key={k}
          type="button"
          role="tab"
          aria-selected={tab === k}
          onClick={() => onTab(k)}
          className={`h-full rounded-lg px-3 ${tab === k ? 'bg-white font-semibold text-[#1D1D1F] shadow-[0_0.5px_1.5px_rgba(0,0,0,0.15)]' : 'text-[#424245]'}`}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

/** Texto curto de um tempo em minutos ("10 min", "1 h", "1 h 30 min"). */
export function minutesText(m: number): string {
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const r = m % 60;
  return r ? `${h} h ${r} min` : `${h} h`;
}

function Field(p: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  min: number;
  max: number;
  def: number;
  disabled: boolean;
  what: string;
  todo: string;
}) {
  const { t } = useLang();
  return (
    <div className="rounded-lg border border-[#E5E5EA] bg-white px-3 py-3">
      <div className="flex items-center gap-3">
        <label htmlFor={p.id} className="flex-1 text-[13px] font-semibold text-[#1D1D1F]">
          {p.label}
        </label>
        <input
          id={p.id}
          type="number"
          inputMode="numeric"
          min={p.min}
          max={p.max}
          step={1}
          value={p.value}
          disabled={p.disabled}
          onChange={(e) => p.onChange(e.target.value)}
          className="h-7 w-[84px] rounded-md border border-[#D2D2D7] bg-white px-2 text-right text-[13px] outline-none focus:border-[#1E7BFF] disabled:bg-[#F5F5F7] disabled:text-[#86868B]"
        />
        <span className="w-[52px] text-[12.5px] text-[#424245]">{t('minutos')}</span>
      </div>
      <p className="mt-1.5 text-[12px] leading-[18px] text-[#424245]">{p.what}</p>
      <p className="mt-1 text-[12px] leading-[18px] text-[#6E6E73]">{p.todo}</p>
      <p className="mt-1 text-[11.5px] text-[#86868B]">
        {t('Padrão: ')}
        {minutesText(p.def)}
        {t('. Aceita de ')}
        {minutesText(p.min)}
        {t(' a ')}
        {minutesText(p.max)}.
      </p>
    </div>
  );
}

/**
 * Parâmetros do servidor: tempo de inatividade da interface web e intervalo da
 * varredura automática. Valem para todos os usuários e todas as redes; só o
 * dono do servidor muda.
 */
export function ParamsDialog({
  api,
  onClose,
  onChanged,
  onTab,
}: {
  api: Api;
  onClose: () => void;
  onChanged: (p: ServerParams) => void;
  onTab: (t: SettingsTab) => void;
}) {
  const { t } = useLang();
  const [st, setSt] = useState<ServerParams | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [idle, setIdle] = useState('');
  const [scan, setScan] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [saved, setSaved] = useState(false);

  function show(p: ServerParams) {
    setSt(p);
    setIdle(String(p.idle_minutes));
    setScan(String(p.scan_interval_minutes));
  }

  useEffect(() => {
    api
      .params()
      .then(show)
      .catch(() => setLoadErr(true));
  }, [api]);

  const can = !!st?.can_manage;
  const idleN = Number(idle);
  const scanN = Number(scan);
  const idleOk = !!st && Number.isInteger(idleN) && idleN >= st.limits.min_idle_minutes && idleN <= st.limits.max_idle_minutes;
  const scanOk =
    !!st && Number.isInteger(scanN) && scanN >= st.limits.min_scan_interval_minutes && scanN <= st.limits.max_scan_interval_minutes;
  const dirty = !!st && (idleN !== st.idle_minutes || scanN !== st.scan_interval_minutes);

  async function save() {
    if (!st) return;
    if (!idleOk || !scanOk) {
      setErr(t('Algum valor está fora dos limites. Confira os números abaixo de cada campo.'));
      return;
    }
    setBusy(true);
    setErr('');
    setSaved(false);
    try {
      const p = await api.setParams({ idle_minutes: idleN, scan_interval_minutes: scanN });
      show(p);
      onChanged(p);
      setSaved(true);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setErr(t('Só o dono do servidor muda estes parâmetros, porque valem para todas as redes.'));
      else if (e instanceof ApiError && e.code === 'out_of_range') setErr(t('Algum valor está fora dos limites. Confira os números abaixo de cada campo.'));
      else setErr(t('Não consegui falar com o servidor.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal label={t('Parâmetros')} onClose={() => !busy && onClose()} width={600}>
      <SettingsTabs tab="params" onTab={onTab} />
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF]">
          <img src={icAjustes} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Parâmetros')}</h2>
          <p className="text-[12px] text-[#6E6E73]">{t('Valem para todos os usuários e todas as redes deste servidor.')}</p>
        </div>
      </div>

      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}

      {st && (
        <div className="mt-4 flex flex-col gap-2" data-testid="params-card">
          <Field
            id="param-idle"
            label={t('Tempo de inatividade da página')}
            value={idle}
            onChange={(v) => {
              setIdle(v);
              setSaved(false);
            }}
            min={st.limits.min_idle_minutes}
            max={st.limits.max_idle_minutes}
            def={st.defaults.idle_minutes}
            disabled={!can || busy}
            what={t(
              'Se ninguém mexer na página (mouse, teclado ou toque) por esse tempo, o ASM sai sozinho e pede a senha de novo. Um minuto antes aparece um aviso para continuar conectado.',
            )}
            todo={t(
              'Para que serve: se o técnico esquecer o computador aberto no cliente, ninguém mais usa o ASM com o acesso dele. Num computador só seu, dá para aumentar; num computador compartilhado, use pouco tempo.',
            )}
          />
          <Field
            id="param-scan"
            label={t('Intervalo da próxima varredura')}
            value={scan}
            onChange={(v) => {
              setScan(v);
              setSaved(false);
            }}
            min={st.limits.min_scan_interval_minutes}
            max={st.limits.max_scan_interval_minutes}
            def={st.defaults.scan_interval_minutes}
            disabled={!can || busy}
            what={t(
              'De quanto em quanto tempo o agente procura sozinho os aparelhos da rede, quando a repetição (na barra de cima) está ligada. A mudança chega na hora aos agentes conectados e conta a partir da última varredura.',
            )}
            todo={t(
              'Para que serve: menos tempo mostra mais rápido quem entrou ou saiu da rede, mas gera mais tráfego e mais registros. Mais tempo deixa a rede mais quieta, e aparelhos que ficam pouco tempo conectados podem passar sem ser vistos.',
            )}
          />
          {!can && <p className="text-[12px] text-[#6E6E73]">{t('Só o dono do servidor muda estes parâmetros, porque valem para todas as redes.')}</p>}
        </div>
      )}

      {err && (
        <p role="alert" className="mt-3 text-[12.5px] text-[#D70015]">
          {err}
        </p>
      )}
      {saved && !err && (
        <p role="status" className="mt-3 text-[12.5px] text-[#1F8A3B]">
          {t('Parâmetros salvos.')}
        </p>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} disabled={busy} onClick={onClose}>
          {t('Fechar')}
        </button>
        {can && (
          <button type="button" className={btnPrimary} disabled={busy || !dirty} onClick={() => void save()}>
            {t('Salvar')}
          </button>
        )}
      </div>
    </Modal>
  );
}

/** Aviso de um minuto antes de encerrar a sessão por inatividade. */
export function IdleWarning({ seconds, onStay }: { seconds: number; onStay: () => void }) {
  const { t } = useLang();
  const box = useFocusTrap<HTMLDivElement>();
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/25">
      <div ref={box} tabIndex={-1} role="alertdialog" aria-modal="true" aria-label={t('Você ainda está aí?')} className="w-[400px] max-w-[calc(100vw-32px)] rounded-2xl bg-[#F5F5F7] p-6 shadow-2xl outline-none">
        <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Você ainda está aí?')}</h2>
        <p className="mt-2 text-[13px] leading-[19px] text-[#424245]" data-testid="idle-warning">
          {t('Por segurança, o ASM vai sair sozinho em ')}
          <b>{seconds} s</b>
          {t(' porque a página está sem uso. Para continuar trabalhando, clique no botão.')}
        </p>
        <div className="mt-5 flex justify-end">
          <button type="button" className={btnPrimary} onClick={onStay} autoFocus>
            {t('Continuar conectado')}
          </button>
        </div>
      </div>
    </div>
  );
}
