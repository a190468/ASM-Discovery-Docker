import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, type Api, type Guide, type GuideAction, type GuideCriterion, type GuideLineColor } from '../api';
import { useLang } from '../i18n/i18n';
import { CRIT_BUTTON, GUIDE_HELP, INSTRUCTIONS, NEXT_HELP, STEP_TEXTS, type StepAction } from '../guideTexts';
import { Pill } from './AuthorizedView';
import { Modal, btn, btnPrimary } from './Dialogs';
import { GuideReportDialog } from './GuideReportDialog';

/**
 * Guia do técnico (GuideWindow da v0.8.5): seis etapas com instruções e o
 * quadro "Agora nesta rede", pular e retomar com motivo, e na etapa 6 os 10
 * critérios com o botão que corrige cada um. Concluir guarda a foto que o
 * relatório imprime. Tudo é recalculado pelo servidor a cada abertura,
 * varredura e verificação.
 */

interface Props {
  api: Api;
  networkId: string;
  networkName: string;
  /** Pode pular, marcar as senhas e concluir (ação guide.run). */
  canRun: boolean;
  /** Usuário logado: técnico padrão do relatório. */
  username: string;
  refreshKey: number;
  /** Botões das instruções e dos critérios (navegar, varrer...). */
  onAction: (action: Exclude<StepAction, 'none'>, deviceId?: string) => void;
  /** Depois de pular, marcar ou concluir (o selo da barra lateral muda). */
  onChanged?: () => void;
  /** Etapa aberta da última vez (sem verificação concluída). */
  initialStep?: number;
  onStep?: (n: number) => void;
  helpOpen?: boolean;
  onHelpOpen?: (open: boolean) => void;
}

const GREEN = '#34C759';
const ORANGE = '#FF9500';
const RED = '#FF3B30';
const GREY = '#C7C7CC';
const BLUE = '#007AFF';

const lineColor: Record<GuideLineColor, string> = { green: GREEN, orange: ORANGE, red: RED, grey: GREY };

type Dialog = { kind: 'skip'; step: number } | { kind: 'mark' } | { kind: 'conclude' } | null;

function fmtDate(iso: string, lang: string): string {
  const d = new Date(iso);
  return lang === 'en' ? d.toLocaleDateString('en-US') : d.toLocaleDateString('pt-BR');
}

export function GuideView({
  api,
  networkId,
  networkName,
  canRun,
  username,
  refreshKey,
  onAction,
  onChanged,
  initialStep = 1,
  onStep,
  helpOpen = false,
  onHelpOpen,
}: Props) {
  const { t, lang } = useLang();
  const [g, setG] = useState<Guide | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [step, setStepState] = useState(0);
  const [banner, setBanner] = useState(true);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [help, setHelpState] = useState(helpOpen);
  const [report, setReport] = useState(false);
  const [nextHelp, setNextHelp] = useState(false);
  const opened = useRef<string | null>(null);

  useEffect(() => setHelpState(helpOpen), [helpOpen]);
  function setHelp(on: boolean) {
    setHelpState(on);
    onHelpOpen?.(on);
  }

  function setStep(n: number) {
    const v = Math.max(1, Math.min(6, n));
    setStepState(v);
    onStep?.(v);
  }

  const load = useCallback(async () => {
    try {
      const d = await api.guide(networkId);
      setG(d);
      setError(null);
      // Primeira abertura nesta rede: concluída há menos de 30 dias abre no
      // Rede OK; vencida recomeça do passo 1; nunca concluída, onde parou.
      if (opened.current !== networkId) {
        opened.current = networkId;
        setBanner(true);
        if (d.last && !d.last.expired) setStepState(6);
        else if (d.last) setStepState(1);
        else setStepState(Math.max(1, Math.min(6, initialStep)));
      }
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, initialStep, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  function failed(err: unknown) {
    if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite alterar o Guia.'));
    else setNotice(t('Não consegui falar com o servidor.'));
  }

  async function skip(n: number, reason: string) {
    setNotice(null);
    try {
      await api.setGuideSkip(networkId, n, reason);
      setDialog(null);
      await load();
      onChanged?.();
    } catch (err) {
      failed(err);
    }
  }

  async function mark(text: string) {
    setNotice(null);
    try {
      await api.setGuideMark(networkId, text);
      setDialog(null);
      await load();
    } catch (err) {
      failed(err);
    }
  }

  async function conclude(technician: string, client: string, reason: string) {
    setNotice(null);
    try {
      const res = await api.concludeGuide(networkId, { technician, client, reason });
      setDialog(null);
      setDone(
        t('Verificação concluída. A próxima vence em ') +
          fmtDate(res.run.valid_until, lang) +
          t('. O relatório desta visita imprime a foto de agora.') +
          ' ' +
          t('Use Exportar relatório para guardar o registro da visita.'),
      );
      setBanner(false);
      await load();
      onChanged?.();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'reason_required') setNotice(t('Escreva o motivo antes de continuar.'));
      else failed(err);
    }
  }

  function act(a: StepAction) {
    if (!g || a === 'none') return;
    if (a === 'marcar') {
      setDialog({ kind: 'mark' });
      return;
    }
    if (a === 'mostrar') {
      if (!g.first_pending_device_id) {
        setNotice(t('Todos os aparelhos online já têm nome e responsável.'));
        return;
      }
      onAction('mostrar', g.first_pending_device_id);
      return;
    }
    onAction(a);
  }

  if (error) return <p className="text-[13px] text-[#C46A00]">{error}</p>;
  if (!g || step === 0) return <p className="text-[13px] text-[#6E6E73]">{t('Carregando…')}</p>;

  const cur = g.steps[step - 1]!;
  const txt = STEP_TEXTS[step - 1]!;
  const pending = g.criteria.filter((c) => c.state !== 'ok');
  const pct = Math.round((g.done_steps * 100) / 6);
  const canNext = cur.ok || !!cur.skip;
  // O que falta para a etapa ficar ok: as linhas laranja/vermelhas do quadro
  // "Agora nesta rede"; sem elas, a regra da etapa (linha cinza).
  const missing = cur.live.filter((l) => l.color === 'orange' || l.color === 'red').map((l) => l.text[lang]);
  const rule = cur.live.filter((l) => l.color === 'grey').map((l) => l.text[lang]);
  const blocked = step < 6 && !canNext;

  return (
    <div className="flex flex-col gap-4" data-testid="guide" data-step={step}>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <span
            className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#E8F1FF] text-[20px] font-bold"
            style={{ color: BLUE }}
          >
            {step}
          </span>
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Guia do técnico')}</h2>
            <p className="text-[12px] text-[#6E6E73]">
              {t('Etapa ')}
              {step}
              {t(' de 6')}
              {networkName ? ' · ' + networkName : ''}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setHelp(!help)}
          aria-pressed={help}
          aria-label={t('Ajuda: como funciona o Guia do técnico')}
          title={t('Ajuda: como funciona o Guia do técnico')}
          data-testid="guide-help-button"
          className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
            help ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
          }`}
        >
          ?
        </button>
      </header>

      {help && <GuideHelpBand />}

      <div>
        <div className="flex justify-between text-[12.5px] font-bold text-[#1D1D1F]">
          <span>
            {g.done_steps}
            {t(' de 6 etapas concluídas')}
          </span>
          <span className="text-[#6E6E73]">{pct}%</span>
        </div>
        <div className="mt-1 h-[7px] rounded-full bg-[#E5E5EA]">
          {g.done_steps > 0 && <div className="h-[7px] rounded-full" style={{ width: `${pct}%`, background: GREEN }} />}
        </div>
      </div>

      {done && (
        <p role="status" className="rounded-lg bg-[#E3F7E8] px-3 py-2 text-[13px] text-[#1F8A3B]" data-testid="guide-done">
          {done}
        </p>
      )}
      {banner && g.last && <ReturnBanner g={g} step={step} onRedo={() => setStep(1)} />}
      {notice && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
          {notice}
        </p>
      )}

      <div className="flex flex-wrap items-start gap-4">
        <ol className="flex w-[172px] shrink-0 flex-col gap-1" aria-label={t('Etapas')}>
          {g.steps.map((s) => {
            const on = s.n === step;
            const skipped = !s.ok && !!s.skip;
            const mark = s.ok ? '✓' : skipped ? '–' : String(s.n);
            const color = on ? '#FFFFFF' : s.ok ? GREEN : skipped ? ORANGE : '#8E8E93';
            return (
              <li key={s.n}>
                <button
                  type="button"
                  onClick={() => setStep(s.n)}
                  aria-current={on ? 'step' : undefined}
                  data-testid={`guide-step-${s.n}`}
                  data-state={s.ok ? 'ok' : skipped ? 'skipped' : 'pending'}
                  className={`flex h-8 w-full items-center gap-2.5 rounded-[10px] px-3 text-left text-[13px] ${
                    on ? 'bg-[#007AFF] font-semibold text-white' : 'text-[#1D1D1F] hover:bg-black/5'
                  }`}
                >
                  <span className="w-4 text-center font-bold" style={{ color }}>
                    {mark}
                  </span>
                  <span className="truncate">{STEP_TEXTS[s.n - 1]!.short[lang]}</span>
                </button>
              </li>
            );
          })}
        </ol>

        <section className="min-w-[320px] flex-1 rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="guide-panel">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-[15px] font-bold text-[#1D1D1F]">{txt.title[lang]}</h3>
            {step === 6 && (
              <span className="text-[13px] font-bold text-[#1D1D1F]" data-testid="guide-count">
                {g.ok_count}
                {t(' de ')}
                {g.criteria.length}
                {t(' critérios')}
              </span>
            )}
          </div>
          <p className="text-[12px] text-[#6E6E73]">{txt.subtitle[lang]}</p>

          {step < 6 ? (
            <>
              <ol className="mt-3 flex flex-col">
                {INSTRUCTIONS[step - 1]!.map((ins, i) => (
                  <li key={i} className="flex items-start gap-3 border-t border-[#F0F0F3] py-2 first:border-t-0">
                    <span className="w-4 shrink-0 text-[13px] text-[#6E6E73]">{i + 1}.</span>
                    <span className="flex-1 text-[13px] text-[#1D1D1F]">{ins.text[lang]}</span>
                    {ins.label && <Pill onClick={() => act(ins.action)}>{ins.label[lang]}</Pill>}
                  </li>
                ))}
              </ol>
              {cur.skip && (
                <p className="mt-2 rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#C46A00]" data-testid="guide-skip">
                  {t('Etapa pulada: ')}
                  {cur.skip.reason}
                </p>
              )}
              <div className="mt-3 rounded-[12px] bg-[#F7F7FA] px-4 py-3" data-testid="guide-live">
                <h4 className="text-[10.5px] font-bold tracking-wide text-[#6E6E73]">{t('AGORA NESTA REDE')}</h4>
                <ul className="mt-1 flex flex-col gap-1">
                  {cur.live.map((l, i) => (
                    <li key={i} className="flex items-start gap-2 text-[12.5px]">
                      <span className="mt-[5px] h-2 w-2 shrink-0 rounded-full" style={{ background: lineColor[l.color] }} aria-hidden />
                      <span className={l.color === 'grey' ? 'text-[#6E6E73]' : 'text-[#1D1D1F]'}>{l.text[lang]}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </>
          ) : (
            <>
              <ul className="mt-3 flex flex-col gap-2" data-testid="guide-criteria">
                {g.criteria.map((c) => (
                  <Criterion key={c.key} c={c} canRun={canRun} onAct={act} />
                ))}
              </ul>
              <p className="mt-3 text-[11.5px] text-[#6E6E73]">
                {t(
                  'Recalculado com os dados do app. Cada pendência tem o botão para corrigir. Concluir com pendência pede um motivo, que vai para o relatório. O agente vê só as sub-redes em que está ligado.',
                )}
              </p>
            </>
          )}
        </section>
      </div>

      {blocked && (
        <div className="rounded-[10px] bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#1D1D1F]" data-testid="guide-next-hint">
          <p>
            <b className="text-[#C46A00]">{t('Para liberar o Próximo, falta: ')}</b>
            {(missing.length > 0 ? missing : rule).join('; ')}.
          </p>
          <p className="mt-0.5 text-[#3A3A3C]">
            {canRun
              ? t(
                  'Corrija pelos botões acima, ou clique em Pular… e escreva o motivo. Também dá para ir a qualquer etapa pela lista à esquerda.',
                )
              : t('Corrija pelos botões acima, ou vá a qualquer etapa pela lista à esquerda.')}
          </p>
        </div>
      )}
      {nextHelp && step < 6 && (
        <div className="rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[12px] leading-[1.45] text-[#1D1D1F]" data-testid="guide-next-help">
          <p className="font-bold">{t('Como avançar de etapa')}</p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-[#3A3A3C]">
            {NEXT_HELP.map((h, i) => (
              <li key={i}>{h[lang]}</li>
            ))}
          </ul>
        </div>
      )}
      <footer className="flex flex-wrap items-center justify-end gap-2">
        <button
          type="button"
          className={btn + ' mr-auto'}
          disabled={!g.last}
          title={g.last ? undefined : t('Conclua a verificação para gerar o relatório.')}
          onClick={() => setReport(true)}
          data-testid="guide-report-button"
        >
          {t('Exportar relatório…')}
        </button>
        <button type="button" className={btn} disabled={step === 1} onClick={() => setStep(step - 1)}>
          {t('Voltar')}
        </button>
        {step < 6 && canRun && (
          <button
            type="button"
            className={btn}
            disabled={!cur.skip && cur.ok}
            onClick={() => (cur.skip ? void skip(step, '') : setDialog({ kind: 'skip', step }))}
          >
            {cur.skip ? t('Retomar') : t('Pular…')}
          </button>
        )}
        {step < 6 ? (
          <>
            <button type="button" className={btnPrimary} disabled={!canNext} onClick={() => setStep(step + 1)}>
              {t('Próximo')}
            </button>
            <button
              type="button"
              onClick={() => setNextHelp(!nextHelp)}
              aria-pressed={nextHelp}
              aria-label={t('Ajuda: como avançar de etapa')}
              title={t('Ajuda: como avançar de etapa')}
              data-testid="guide-next-help-button"
              className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-bold ${
                nextHelp ? 'bg-[#1E7BFF] text-white' : 'bg-[#F0F0F3] text-[#6E6E73] hover:bg-[#E5E5EA]'
              }`}
            >
              ?
            </button>
          </>
        ) : (
          canRun && (
            <button type="button" className={btnPrimary} onClick={() => setDialog({ kind: 'conclude' })}>
              {t('Concluir verificação')}
            </button>
          )
        )}
      </footer>

      {report && <GuideReportDialog api={api} networkId={networkId} onClose={() => setReport(false)} />}
      {dialog?.kind === 'skip' && (
        <ReasonDialog
          title={t('Pular a etapa ') + dialog.step + '?'}
          text={
            t('Explique por que ') +
            STEP_TEXTS[dialog.step - 1]!.title[lang].toLowerCase() +
            t(' não se aplica ou não dá para fazer agora. O motivo vai para o relatório.')
          }
          ok={t('Pular')}
          onCancel={() => setDialog(null)}
          onOK={(r) => void skip(dialog.step, r)}
        />
      )}
      {dialog?.kind === 'mark' && (
        <ReasonDialog
          title={t('Senhas de fábrica trocadas?')}
          text={t(
            'O app não testa senhas. Confirme à mão que roteador, câmeras, NAS e impressoras não usam a senha de fábrica, e escreva o que conferiu. Vale por 30 dias.',
          )}
          ok={t('Confirmar')}
          initial={g.mark?.text ?? ''}
          onCancel={() => setDialog(null)}
          onOK={(r) => void mark(r)}
        />
      )}
      {dialog?.kind === 'conclude' && (
        <ConcludeDialog
          pending={pending}
          technician={username}
          client={g.client_hint ?? ''}
          onCancel={() => setDialog(null)}
          onOK={(tech, client, reason) => void conclude(tech, client, reason)}
        />
      )}
    </div>
  );
}

function ReturnBanner({ g, step, onRedo }: { g: Guide; step: number; onRedo: () => void }) {
  const { t, lang } = useLang();
  const last = g.last!;
  const days = last.days_since === 0 ? t('hoje') : last.days_since === 1 ? t('há 1 dia') : t('há ') + last.days_since + t(' dias');
  const recent = !last.expired;
  // Verde só com todos os critérios atendidos; com pendência, laranja.
  const pend = last.total - last.ok_count;
  const green = recent && pend <= 0;
  const date = new Date(last.done_at).toLocaleDateString(lang === 'en' ? 'en-US' : 'pt-BR', { day: '2-digit', month: '2-digit' });
  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-2 rounded-[12px] px-3 py-2 text-[12.5px] text-[#1D1D1F] ${
        green ? 'bg-[#E3F7E8]' : 'bg-[#FFF2DF]'
      }`}
      data-testid="guide-banner"
      data-recent={recent}
      data-green={green}
    >
      <span>
        {recent
          ? t('Última verificação completa ') +
            days +
            ' (' +
            date +
            ')' +
            (pend > 0 ? t(', concluída com ') + pend + (pend === 1 ? t(' pendência') : t(' pendências')) : '') +
            '.' +
            (step === 6 ? t(' Abri direto no Rede OK.') : '')
          : t('Última verificação ') + days + t(': passou de 30 dias, refaça o passo a passo.')}
      </span>
      <Pill onClick={onRedo}>{t('Refazer passo a passo')}</Pill>
    </div>
  );
}

function Criterion({ c, canRun, onAct }: { c: GuideCriterion; canRun: boolean; onAct: (a: GuideAction) => void }) {
  const { t, lang } = useLang();
  const [color, mark, label] =
    c.state === 'ok' ? [GREEN, '✓', 'OK'] : c.state === 'pending' ? [ORANGE, '!', t('PENDENTE')] : [GREY, '?', t('CONFIRMAR')];
  // Botão: no ok só aparece o "Alterar…" das senhas; "Marcar…" pede guide.run.
  const showBtn = (c.state !== 'ok' || c.action === 'marcar') && (c.action !== 'marcar' || canRun);
  const btnText = c.action === 'marcar' && c.state === 'ok' ? t('Alterar…') : CRIT_BUTTON[c.action][lang];
  return (
    <li
      className="flex items-center gap-3 rounded-[12px] border border-[#E5E5EA] px-3 py-2"
      style={{ borderLeft: `5px solid ${color}` }}
      data-testid={`guide-crit-${c.key}`}
      data-state={c.state}
    >
      <span
        className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[13px] font-bold text-white"
        style={{ background: color }}
        aria-hidden="true"
      >
        {mark}
      </span>
      <span
        className="w-[86px] shrink-0 text-[11px] font-bold tracking-[0.3px]"
        style={{ color: c.state === 'ok' ? '#1F8A3B' : c.state === 'pending' ? '#C46A00' : '#6E6E73' }}
        data-testid="guide-crit-state"
      >
        {label}
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-[13px] font-semibold text-[#1D1D1F]">{c.title[lang]}</p>
        <p className="text-[12px] text-[#6E6E73]">{c.detail[lang]}</p>
      </div>
      {showBtn && <Pill onClick={() => onAct(c.action)}>{btnText}</Pill>}
    </li>
  );
}

function ReasonDialog({
  title,
  text,
  ok,
  initial = '',
  onCancel,
  onOK,
}: {
  title: string;
  text: string;
  ok: string;
  initial?: string;
  onCancel: () => void;
  onOK: (reason: string) => void;
}) {
  const { t } = useLang();
  const [v, setV] = useState(initial);
  return (
    <Modal label={title} onClose={onCancel}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{title}</h2>
      <p className="mt-1 text-[12.5px] text-[#3A3A3C]">{text}</p>
      <textarea
        autoFocus
        value={v}
        onChange={(e) => setV(e.target.value)}
        maxLength={300}
        rows={3}
        aria-label={t('Motivo')}
        className="mt-3 block w-full rounded-lg border border-[#D0D0D6] bg-white px-2 py-1 text-[13px] text-[#1D1D1F]"
      />
      <div className="mt-4 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onCancel}>
          {t('Cancelar')}
        </button>
        <button type="button" className={btnPrimary} disabled={!v.trim()} onClick={() => onOK(v.trim())}>
          {ok}
        </button>
      </div>
    </Modal>
  );
}

function ConcludeDialog({
  pending,
  technician,
  client,
  onCancel,
  onOK,
}: {
  pending: GuideCriterion[];
  technician: string;
  client: string;
  onCancel: () => void;
  onOK: (technician: string, client: string, reason: string) => void;
}) {
  const { t, lang } = useLang();
  const [tech, setTech] = useState(technician);
  const [cli, setCli] = useState(client);
  const [reason, setReason] = useState('');
  const n = pending.length;
  const title = n === 0 ? t('Concluir verificação') : t('Concluir com ') + n + (n === 1 ? t(' pendência?') : t(' pendências?'));
  const input = 'mt-1 block w-full rounded-lg border border-[#D0D0D6] bg-white px-2 py-1 text-[13px] text-[#1D1D1F]';
  return (
    <Modal label={title} onClose={onCancel} width={500}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{title}</h2>
      <p className="mt-1 text-[12.5px] text-[#3A3A3C]">
        {t('O relatório imprime uma foto de tudo como está agora, com estes nomes no cabeçalho. Vale por 30 dias.')}
      </p>
      <label className="mt-3 block text-[12px] text-[#6E6E73]">
        {t('Técnico')}
        <input value={tech} onChange={(e) => setTech(e.target.value)} maxLength={200} className={input} />
      </label>
      <label className="mt-2 block text-[12px] text-[#6E6E73]">
        {t('Cliente / local')}
        <input value={cli} onChange={(e) => setCli(e.target.value)} maxLength={200} className={input} />
      </label>
      {n > 0 && (
        <>
          <p className="mt-3 text-[12.5px] text-[#C46A00]">
            {t('Pendente: ')}
            {pending.map((c) => c.title[lang]).join('; ')}.
          </p>
          <label className="mt-1 block text-[12px] text-[#6E6E73]">
            {t('Explique por que a rede pode ser dada como verificada assim. O motivo vai para o relatório.')}
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} rows={3} className={input} />
          </label>
        </>
      )}
      <div className="mt-4 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onCancel}>
          {t('Cancelar')}
        </button>
        <button
          type="button"
          className={btnPrimary}
          disabled={n > 0 && !reason.trim()}
          onClick={() => onOK(tech.trim(), cli.trim(), n > 0 ? reason.trim() : '')}
        >
          {n > 0 ? t('Concluir assim') : t('Concluir verificação')}
        </button>
      </div>
    </Modal>
  );
}

function GuideHelpBand() {
  const { lang } = useLang();
  return (
    <div className="rounded-[10px] bg-[#F2F7FF] px-3 py-2.5 text-[11.5px] leading-[1.45] text-[#1D1D1F]" data-testid="guide-help">
      <dl className="space-y-1.5">
        {GUIDE_HELP.map((h) => (
          <div key={h.key}>
            <dt className="font-bold">{h.title[lang]}</dt>
            <dd className="text-[#3A3A3C]">{h.text[lang]}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
