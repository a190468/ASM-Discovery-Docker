import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, type ActiveFinding, type ActiveRun, type ActiveScanState, type Api } from '../api';
import icScan from '../assets/sidebar/scan.png';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/** Máximo de verificações por scan (ActiveScan.MaxTools da v0.8.5). */
const maxChecks = 15;

const sevStyle: Record<ActiveFinding['severity'], { dot: string; label: string }> = {
  alta: { dot: '#FF3B30', label: 'Alta' },
  media: { dot: '#FF9500', label: 'Média' },
  baixa: { dot: '#FFCC00', label: 'Baixa' },
  info: { dot: '#C7C7CC', label: 'Info' },
};

/** Os 6 cartões da confirmação (ActiveScanConfirmWindow da v0.8.5). */
const cards: { title: string; text: string }[] = [
  {
    title: 'Só em aparelhos seus',
    text: 'Só faça em aparelhos seus ou com autorização do dono. Testar aparelhos de outras pessoas pode ser crime.',
  },
  {
    title: 'O app vai se conectar ao aparelho',
    text: 'O app vai testar portas, ler o que os serviços anunciam e abrir páginas web sem login. Nada é feito para derrubar o aparelho, mas aparelhos antigos ou frágeis podem ficar lentos ou reiniciar. Evite durante uma chamada de vídeo ou com câmera gravando algo importante.',
  },
  {
    title: 'Sem senha e sem exploit',
    text: 'O app não tenta entrar no aparelho nem explorar falhas. Fica numa lista fixa de verificações, no máximo ',
  },
  {
    title: 'O que vai para a Anthropic',
    text: 'O Claude escolhe quais verificações fazer. As respostas do aparelho (trechos de banners, cabeçalhos e páginas) vão para a API da Anthropic. IPs e MACs são apagados antes de enviar, mas a página pode conter o nome do aparelho ou número de série. Tudo o que é enviado aparece na janela.',
  },
  { title: 'Custo', text: 'Sai da sua chave Anthropic, em geral de US$ 0,20 a 1,50 por scan.' },
  { title: 'Você no controle', text: 'Você pode parar a qualquer momento.' },
];

/**
 * Scan ativo com Claude (ActiveScanConfirmWindow + ActiveScanWindow da
 * v0.8.5). O scan roda no servidor; o agente da rede do cliente executa as
 * verificações. A janela pode ser fechada: quem abrir de novo vê o andamento.
 */
export function ActiveScanDialog({
  api,
  deviceId,
  deviceName,
  liveKey,
  onClose,
  onOpenSettings,
}: {
  api: Api;
  deviceId: string;
  deviceName: string;
  /** Muda a cada evento active_scan deste aparelho: a janela relê o estado. */
  liveKey: number;
  onClose: () => void;
  onOpenSettings: () => void;
}) {
  const { t, lang } = useLang();
  const [st, setSt] = useState<ActiveScanState | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [agree, setAgree] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [fresh, setFresh] = useState(false); // "Novo scan": volta à confirmação
  const [open, setOpen] = useState<number | null>(null);
  const logRef = useRef<HTMLDivElement>(null);

  const load = useCallback(() => {
    api
      .activeScan(deviceId)
      .then((s) => {
        setSt(s);
        setLoadErr(false);
      })
      .catch(() => setLoadErr(true));
  }, [api, deviceId]);

  useEffect(() => load(), [load, liveKey]);

  const run = st?.run && !fresh ? st.run : null;
  const running = run?.state === 'running';
  // Rede de segurança caso um evento ao vivo se perca.
  useEffect(() => {
    if (!running) return;
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, [running, load]);

  const logLen = run?.log.length ?? 0;
  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logLen]);

  async function start() {
    setBusy(true);
    setErr('');
    try {
      await api.startActiveScan(deviceId, lang);
      setFresh(false);
      setAgree(false);
      load();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'busy') setErr(t('Já há um scan ativo neste aparelho.'));
      else if (e instanceof ApiError && e.status === 409) load();
      else if (e instanceof ApiError && e.status === 403) setErr(t('O seu papel nesta rede não permite o Scan ativo.'));
      else setErr(t('Não consegui falar com o servidor.'));
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    try {
      await api.stopActiveScan(deviceId);
    } catch {
      /* já tinha terminado */
    } finally {
      setBusy(false);
      load();
    }
  }

  const agentName = st?.agent?.hostname || st?.agent?.agent_id || '';
  let blockerText = '';
  switch (st?.blocker) {
    case 'not_private':
      blockerText = t('O scan ativo só roda em aparelhos da rede local (IP privado). Este aparelho está sem IP local conhecido.');
      break;
    case 'is_agent':
      blockerText = t('Este é o computador do agente. O scan ativo é para os outros aparelhos da rede.');
      break;
    case 'no_agent':
      blockerText = t(
        'Nenhum agente conectado cobre este aparelho. O Scan ativo é feito pelo agente, de dentro da rede do cliente. Confira se o agente está ligado e já varreu esta rede.',
      );
      break;
    case 'kill_switch':
      blockerText =
        t('O Scan ativo está desligado no agente ') + agentName + t('. É uma trava do cliente, e o servidor não consegue ligá-la.');
      break;
    case 'ai_not_authorized':
      blockerText = t('Quem autorizou a varredura desta rede não autorizou enviar dados à Anthropic. Para mudar, abra Autorizar varredura no menu.');
      break;
    case 'ai_off':
      blockerText = t(
        'O scan ativo usa o Claude para escolher as verificações. Ligue a análise com Claude e informe sua chave da API Anthropic.',
      );
      break;
  }

  const header = (
    <div className="flex items-center gap-4">
      <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#F3E8FF]">
        <img src={icScan} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
      </span>
      <div className="min-w-0">
        <h2 className="text-[15px] font-bold text-[#1D1D1F]">
          {run ? t('Scan ativo: ') + deviceName : t('Scan de vulnerabilidade ativo em ') + deviceName + '?'}
          {!run && (
            <span className="ml-2 rounded bg-[#FFE5D0] px-1.5 py-0.5 align-middle text-[10.5px] font-bold tracking-wide text-[#C46A00]">
              {t('INTRUSIVO')}
            </span>
          )}
        </h2>
        <p className="text-[12px] text-[#6E6E73]">
          {run ? t('O agente da rede faz as verificações que o Claude escolhe.') : t('Leia antes de continuar.')}
        </p>
      </div>
    </div>
  );

  return (
    <Modal label={t('Scan ativo')} onClose={() => !busy && onClose()} width={720}>
      {header}
      {loadErr && <p className="mt-3 text-[12px] text-[#D70015]">{t('Não consegui falar com o servidor.')}</p>}

      {st && !run && (
        <>
          <div className="mt-4 grid grid-cols-3 gap-2 text-center">
            {[
              [t('até ') + maxChecks, t('verificações, lista fixa')],
              ['US$ 0,20 a 1,50', t('por scan, na sua chave')],
              [t('Parar'), t('a qualquer momento')],
            ].map(([a, b]) => (
              <div key={a} className="rounded-xl border border-[#E5E5EA] bg-white px-2 py-2">
                <div className="text-[14px] font-bold text-[#1D1D1F]">{a}</div>
                <div className="text-[11.5px] text-[#6E6E73]">{b}</div>
              </div>
            ))}
          </div>
          <div className="mt-4 text-[10.5px] font-bold tracking-[0.04em] text-[#6E6E73]">{t('O QUE ACONTECE')}</div>
          <div className="mt-1.5 grid grid-cols-2 gap-2">
            {cards.map((c, i) => (
              <div key={c.title} className="rounded-xl border border-[#E5E5EA] bg-white px-3 py-2.5">
                <div className="text-[13px] font-semibold text-[#1D1D1F]">{t(c.title)}</div>
                <div className="mt-0.5 text-[12px] leading-[17px] text-[#3A3A3C]">
                  {t(c.text)}
                  {i === 2 ? `${maxChecks}.` : ''}
                </div>
              </div>
            ))}
          </div>

          <div
            className={`mt-4 rounded-xl border px-3 py-2.5 text-[12.5px] leading-5 ${
              st.blocker ? 'border-[#FFD8A8] bg-[#FFF7ED] text-[#3A3A3C]' : 'border-[#C7EBD1] bg-[#F0FAF3] text-[#1D5E2E]'
            }`}
            data-testid="active-status"
          >
            {st.blocker ? (
              <>
                <div className="font-semibold text-[#C46A00]">{t('Ainda não dá para rodar')}</div>
                <div>{blockerText}</div>
                {st.blocker === 'kill_switch' && (
                  <div className="mt-1.5">
                    {t('Para ligar: no computador do cliente onde o agente roda, abra o arquivo ')}
                    <code className="rounded bg-white px-1">deploy/agent/policy.yaml</code>
                    {t(', troque ')}
                    <code className="rounded bg-white px-1">active_scan_enabled: false</code>
                    {t(' por ')}
                    <code className="rounded bg-white px-1">true</code>
                    {t(' e reinicie o agente (')}
                    <code className="rounded bg-white px-1">docker compose restart asm-agent</code>
                    {t('). Desligue de novo depois, se o cliente preferir.')}
                  </div>
                )}
                {st.blocker === 'ai_off' && (
                  <button type="button" className={`${btn} mt-2`} onClick={onOpenSettings}>
                    {t('Abrir Ajustes')}
                  </button>
                )}
              </>
            ) : (
              <>
                {t('Agente ')}
                <b>{agentName}</b>
                {t(' conectado e com o Scan ativo ligado. As verificações saem dele, de dentro da rede do cliente.')}
              </>
            )}
          </div>

          <label className="mt-4 flex items-center gap-2 text-[13px] font-semibold text-[#1D1D1F]">
            <input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} disabled={!!st.blocker || !st.can_run} />
            {t('Este aparelho é meu, ou o dono autorizou este scan')}
          </label>
          {!st.can_run && <p className="mt-2 text-[12px] text-[#6E6E73]">{t('O seu papel nesta rede não permite o Scan ativo.')}</p>}
          {err && <p className="mt-2 text-[12px] text-[#D70015]">{err}</p>}
          <div className="mt-5 flex justify-end gap-2">
            <button type="button" className={btn} onClick={onClose}>
              {t('Cancelar')}
            </button>
            <button
              type="button"
              className={btnPrimary}
              disabled={!agree || busy || !!st.blocker || !st.can_run}
              onClick={() => void start()}
            >
              {t('Entendi, executar')}
            </button>
          </div>
        </>
      )}

      {run && (
        <>
          <div className="mt-4 flex items-center gap-3 text-[12.5px]" data-testid="active-step">
            {running && <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-[#AF52DE]" aria-hidden />}
            <span className={`min-w-0 flex-1 ${run.state === 'stopped' ? 'text-[#C46A00]' : 'text-[#3A3A3C]'}`}>{run.step}</span>
            <span className="shrink-0 text-[#6E6E73]">
              {run.checks} {t('de')} {run.max_checks} {t('verificações')} · US$ {run.cost_usd.toFixed(2)}
            </span>
          </div>

          {run.report && <Report r={run.report} open={open} onOpen={setOpen} />}

          <div className="mt-4 text-[10.5px] font-bold tracking-[0.04em] text-[#6E6E73]">{t('O QUE FOI ENVIADO E RECEBIDO')}</div>
          <div
            ref={logRef}
            className="mt-1.5 max-h-64 overflow-y-auto rounded-xl border border-[#E5E5EA] bg-white px-3 py-2 font-mono text-[11.5px] leading-[17px]"
            data-testid="active-log"
          >
            {run.log.map((l, i) => (
              <div
                key={i}
                className={`whitespace-pre-wrap break-words py-1 ${
                  l.kind === 'claude'
                    ? 'text-[#6B21A8]'
                    : l.kind === 'error'
                      ? 'text-[#C46A00]'
                      : l.kind === 'info'
                        ? 'font-semibold text-[#1D1D1F]'
                        : 'text-[#3A3A3C]'
                }`}
              >
                {l.text}
              </div>
            ))}
          </div>
          {running && (
            <p className="mt-2 text-[12px] text-[#6E6E73]">
              {t('Pode fechar esta janela: o scan continua no servidor e aparece aqui de novo quando você abrir.')}
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2">
            {!running && st?.can_run && (
              <button type="button" className={btn} onClick={() => setFresh(true)}>
                {t('Novo scan')}
              </button>
            )}
            {running && (
              <button type="button" className={btn} disabled={busy} onClick={() => void stop()}>
                {t('Parar')}
              </button>
            )}
            <button type="button" className={btnPrimary} onClick={onClose}>
              {t('Fechar')}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}

function Report({ r, open, onOpen }: { r: NonNullable<ActiveRun['report']>; open: number | null; onOpen: (i: number | null) => void }) {
  const { t } = useLang();
  return (
    <div className="mt-4" data-testid="active-report">
      <div className="rounded-xl border border-[#E5E5EA] bg-white px-3 py-2.5 text-[13px] leading-5 text-[#1D1D1F]">
        <b>{t('Resultado: ')}</b>
        {r.summary}
        <div className="mt-1 text-[12px] text-[#6E6E73]">
          {r.high}
          {t(' alta, ')}
          {r.medium}
          {t(' média, ')}
          {r.findings.length}
          {t(' no total. Clique numa linha para ver a evidência.')}
        </div>
      </div>
      <table className="mt-2 w-full border-separate border-spacing-0 overflow-hidden rounded-xl border border-[#E5E5EA] bg-white text-left text-[12.5px]">
        <thead className="text-[11.5px] text-[#6E6E73]">
          <tr>
            <th className="w-24 px-3 py-1.5 font-semibold">{t('Gravidade')}</th>
            <th className="px-3 py-1.5 font-semibold">{t('Achado')}</th>
            <th className="px-3 py-1.5 font-semibold">{t('Risco real')}</th>
            <th className="px-3 py-1.5 font-semibold">{t('O que fazer')}</th>
          </tr>
        </thead>
        <tbody>
          {r.findings.length === 0 && (
            <tr>
              <td className="border-t border-[#F2F2F7] px-3 py-2">
                <span className="mr-1.5 inline-block h-2 w-2 rounded-full bg-[#34C759]" aria-hidden />
                {t('Nenhum')}
              </td>
              <td className="border-t border-[#F2F2F7] px-3 py-2" colSpan={3}>
                {t('Nada preocupante encontrado')}
              </td>
            </tr>
          )}
          {r.findings.map((f, i) => (
            <FindingRow key={i} f={f} open={open === i} onToggle={() => onOpen(open === i ? null : i)} />
          ))}
        </tbody>
      </table>
      {r.not_verified.length > 0 && (
        <div className="mt-2 text-[12px] text-[#3A3A3C]">
          <b>{t('O que não deu para confirmar (vale você conferir):')}</b>
          <ul className="ml-4 list-disc">
            {r.not_verified.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        </div>
      )}
      {!r.saved && <p className="mt-2 text-[12px] text-[#D70015]">{t('Scan concluído, mas não consegui gravar no banco.')}</p>}
    </div>
  );
}

function FindingRow({ f, open, onToggle }: { f: ActiveFinding; open: boolean; onToggle: () => void }) {
  const { t } = useLang();
  const sev = sevStyle[f.severity] ?? sevStyle.info;
  return (
    <>
      <tr className="cursor-pointer align-top hover:bg-[#F5F5F7]" onClick={onToggle} aria-expanded={open}>
        <td className="border-t border-[#F2F2F7] px-3 py-2 whitespace-nowrap">
          <span className="mr-1.5 inline-block h-2 w-2 rounded-full" style={{ background: sev.dot }} aria-hidden />
          {t(sev.label)}
        </td>
        <td className="border-t border-[#F2F2F7] px-3 py-2 font-semibold">{f.title}</td>
        <td className="border-t border-[#F2F2F7] px-3 py-2">{f.plain_explanation}</td>
        <td className="border-t border-[#F2F2F7] px-3 py-2">{f.recommendation}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4} className="bg-[#F9F9FB] px-3 py-2 text-[12px] text-[#3A3A3C]">
            <b>{t('Evidência')}: </b>
            <span className="whitespace-pre-wrap font-mono">{f.evidence}</span>
          </td>
        </tr>
      )}
    </>
  );
}
