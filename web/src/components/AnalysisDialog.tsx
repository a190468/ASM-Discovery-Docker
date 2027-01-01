import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, type AIFinding, type AILevel, type AILevelID, type AISettings, type AnalysisSession, type Api } from '../api';
import icAnalisar from '../assets/sidebar/analisar.png';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

const levelIDs: AILevelID[] = ['rapida', 'padrao', 'profunda'];
const reCVE = /CVE-\d{4}-\d{4,}/g;
const reMAC = /\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\b/;
const rePrivateIP = /\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254)\.\d{1,3}\.\d{1,3}\b/;

/** CVEs distintas citadas no texto (o servidor descarta resposta sobre CVE fora dele). */
export function cvesIn(text: string): number {
  return new Set(text.toUpperCase().match(reCVE) ?? []).size;
}

/** Custo estimado do envio (ClaudeAnalysis.EstimateUSD): ~3,5 bytes por token de entrada + saída estimada do nível. */
export function estimateUSD(level: AILevel, settings: AISettings, promptBytes: number): number {
  const p = settings.prices.find((x) => x.model === level.model) ?? { in: 0, out: 0 };
  return ((promptBytes / 3.5) * p.in) / 1e6 + (level.out_guess * p.out) / 1e6;
}

/** "menos de US$ 0,01" ou "US$ 0,12" (ClaudeAnalysis.CostText). */
export function costText(v: number, pt: boolean): string {
  if (v < 0.01) return pt ? 'menos de US$ 0,01' : 'less than US$ 0.01';
  return 'US$ ' + v.toLocaleString(pt ? 'pt-BR' : 'en', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

/**
 * Aviso de dado privado (SendReviewWindow): o que identifica o aparelho na rede
 * e qualquer coisa com cara de MAC ou de IP privado. Não bloqueia o envio.
 */
export function privateWarning(text: string, known: string[], pt: boolean): string {
  const low = text.toLowerCase();
  for (const k of known) {
    const v = k.trim();
    if ([...v].length >= 4 && low.includes(v.toLowerCase())) {
      return pt ? `Encontrei "${v}" no texto, que identifica o aparelho na sua rede.` : `I found "${v}" in the text, which identifies the device on your network.`;
    }
  }
  let m = reMAC.exec(text);
  if (m) return pt ? `Encontrei algo que parece um MAC (${m[0]}) no texto.` : `I found something that looks like a MAC (${m[0]}) in the text.`;
  m = rePrivateIP.exec(text);
  if (m) return pt ? `Encontrei algo que parece um IP da rede local (${m[0]}) no texto.` : `I found something that looks like a local network IP (${m[0]}) in the text.`;
  return '';
}

/** O servidor em Go manda lista vazia como null; a tela sempre recebe listas. */
export function normalize(v: AnalysisSession): AnalysisSession {
  const r = v.result;
  return {
    ...v,
    queries: v.queries ?? [],
    notes: v.notes ?? [],
    dossier: v.dossier ?? [],
    known: v.known ?? [],
    result: r && {
      ...r,
      findings: r.findings ?? [],
      general_recommendations: r.general_recommendations ?? [],
      not_verified: r.not_verified ?? [],
      dropped: r.dropped ?? [],
    },
  };
}

function bytesOf(s: string): number {
  return new TextEncoder().encode(s).length;
}

const sevPT: Record<string, string> = { CRITICAL: 'crítica', HIGH: 'alta', MEDIUM: 'média', LOW: 'baixa' };
const sevEN: Record<string, string> = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' };

function sevText(f: AIFinding, pt: boolean): string {
  const s = (pt ? sevPT : sevEN)[f.severity.toUpperCase()] ?? f.severity.toLowerCase();
  return (f.cvss >= 0 && f.severity ? f.cvss.toFixed(1) + ' ' : '') + s;
}

function sevColor(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL':
      return '#D70015';
    case 'HIGH':
      return '#C93400';
    case 'MEDIUM':
      return '#B25000';
  }
  return '#6E6E73';
}

const appliesColor: Record<string, string> = { sim: '#FF3B30', provavel: '#FF9500', improvavel: '#8E8E93' };

type Confirm = { kind: 'level'; to: AILevelID } | { kind: 'restore' } | null;

/**
 * Analisar aparelho com Claude (AnalysisWindow e SendReviewWindow da v0.8.5).
 * 1. O servidor busca no NVD só com fabricante e modelo.
 * 2. O técnico revisa e pode editar o texto; nada sai antes do clique em Enviar ao Claude.
 * 3. O resultado fica gravado no histórico do aparelho.
 */
export function AnalysisDialog({
  api,
  deviceId,
  deviceName,
  onClose,
  onOpenSettings,
  onSaved,
}: {
  api: Api;
  deviceId: string;
  deviceName: string;
  onClose: () => void;
  onOpenSettings?: () => void;
  onSaved?: () => void;
}) {
  const { t, lang } = useLang();
  const pt = lang === 'pt';
  const [s, setS] = useState<AnalysisSession | null>(null);
  const [settings, setSettings] = useState<AISettings | null>(null);
  const [off, setOff] = useState(false);
  const [err, setErr] = useState('');
  const [review, setReview] = useState(false);
  const [level, setLevel] = useState<AILevelID>('profunda');
  const [text, setText] = useState('');
  const [original, setOriginal] = useState('');
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [showInstr, setShowInstr] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const sid = useRef('');
  const savedOnce = useRef(false);

  // Abre a análise (busca no NVD) e os ajustes (níveis e preços).
  useEffect(() => {
    let alive = true;
    api
      .aiSettings()
      .then((x) => alive && setSettings(x))
      .catch(() => undefined);
    api
      .startAnalysis(deviceId, lang)
      .then((v) => {
        if (!alive) {
          void api.cancelAnalysis(v.id).catch(() => undefined);
          return;
        }
        sid.current = v.id;
        setS(normalize(v));
        setLevel(v.level);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        if (e instanceof ApiError && e.code === 'ai_off') setOff(true);
        else if (e instanceof ApiError && e.code === 'ai_not_authorized') setErr(t('Quem autorizou a varredura desta rede não autorizou enviar dados à Anthropic. Para mudar, abra Autorizar varredura no menu.'));
        else if (e instanceof ApiError && e.code === 'too_many') setErr(t('Há análises demais abertas no servidor. Feche alguma e tente de novo.'));
        else if (e instanceof ApiError && e.status === 403) setErr(t('O seu papel nesta rede não permite analisar aparelhos.'));
        else setErr(t('Não consegui falar com o servidor.'));
      });
    return () => {
      alive = false;
      if (sid.current) void api.cancelAnalysis(sid.current).catch(() => undefined);
    };
    // lang de propósito fora: trocar o idioma não reabre a análise.
  }, [api, deviceId]);

  // Acompanha a busca no NVD e o envio.
  const busy = s?.state === 'nvd' || s?.state === 'sending';
  useEffect(() => {
    if (!busy || !s) return;
    const id = window.setTimeout(() => {
      api
        .analysisSession(s.id)
        .then((v) => setS(normalize(v)))
        .catch(() => setErr(t('Não consegui falar com o servidor.')));
    }, 1000);
    return () => window.clearTimeout(id);
  }, [api, busy, s, t]);

  useEffect(() => {
    if (s?.state === 'done' && s.result?.saved && !savedOnce.current) {
      savedOnce.current = true;
      onSaved?.();
    }
  }, [s, onSaved]);

  const levelOf = useCallback((id: AILevelID) => settings?.levels.find((l) => l.id === id), [settings]);
  const title = (id: AILevelID | undefined) => {
    const l = id ? levelOf(id) : undefined;
    return l ? (pt ? l.title.pt : l.title.en) : (id ?? '');
  };

  const openReview = () => {
    if (!s) return;
    const lv = s.last_text ? (s.sent_level ?? level) : level;
    const base = s.texts?.[lv] ?? '';
    setLevel(lv);
    setOriginal(s.last_text ? s.last_text : base);
    setText(s.last_text ? s.last_text : base);
    setConfirm(null);
    setReview(true);
  };

  const pickLevel = (to: AILevelID) => {
    if (to === level) return;
    if (text !== original) {
      setConfirm({ kind: 'level', to });
      return;
    }
    setLevel(to);
    const base = s?.texts?.[to] ?? '';
    setOriginal(base);
    setText(base);
  };

  const send = () => {
    if (!s || sending) return;
    setSending(true);
    setErr('');
    api
      .sendAnalysis(s.id, level, text)
      .then((v) => {
        setS(normalize(v));
        setReview(false);
      })
      .catch((e: unknown) => {
        if (e instanceof ApiError && e.code === 'bad_text') setErr(t('O texto está vazio ou grande demais.'));
        else if (e instanceof ApiError && e.code === 'ai_off') setErr(t('A análise com Claude foi desligada nos Ajustes.'));
        else if (e instanceof ApiError && e.code === 'ai_not_authorized') setErr(t('Quem autorizou a varredura desta rede não autorizou enviar dados à Anthropic. Para mudar, abra Autorizar varredura no menu.'));
        else if (e instanceof ApiError && e.code === 'not_ready') setErr(t('Esta análise já foi enviada.'));
        else if (e instanceof ApiError && e.status === 404) setErr(t('Esta análise expirou. Feche a janela e comece de novo.'));
        else setErr(t('Não consegui falar com o servidor.'));
      })
      .finally(() => setSending(false));
  };

  const edited = review && text !== original;
  const known = useMemo(() => s?.known ?? [], [s]);
  const warn = review ? privateWarning(text, known, pt) : '';
  const lv = levelOf(level);
  const cost = lv && settings ? estimateUSD(lv, settings, bytesOf(text) + (s?.fixed_bytes ?? 0)) : null;

  // Passo atual do topo: Buscar no NVD, Revisar e enviar, Resultado.
  const step = !s || s.state === 'nvd' ? 0 : s.state === 'done' ? 2 : 1;
  const steps = [t('Buscar no NVD'), t('Revisar e enviar'), t('Resultado')];

  const header = (
    <div className="flex items-start gap-4">
      <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#F3E8FF]">
        <img src={icAnalisar} alt="" width={18} height={18} className="h-[18px] w-[18px]" />
      </span>
      <div className="min-w-0 flex-1">
        <h2 className="text-[15px] font-bold text-[#1D1D1F]">{review ? t('Revisar o que vai para a Anthropic') : t('Análise de vulnerabilidade')}</h2>
        <p className="truncate text-[12px] text-[#6E6E73]">
          {review ? t('Edite à vontade. Só o texto desta janela é enviado, e só quando você clicar em Enviar ao Claude.') : `${t('Analisar com Claude: ')}${deviceName}`}
        </p>
      </div>
    </div>
  );

  if (off) {
    return (
      <Modal label={t('Analisar com Claude')} onClose={onClose} width={480}>
        {header}
        <p className="mt-4 text-[13px] text-[#1D1D1F]">{t('A análise com Claude está desligada. Ligue o recurso e informe sua chave da API Anthropic.')}</p>
        <p className="mt-2 text-[12px] text-[#6E6E73]">
          {t('É opcional e sai na sua conta Anthropic, em geral de US$ 0,05 a 0,30 por análise. Só o dono do servidor liga o recurso e guarda a chave.')}
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className={btn} onClick={onClose}>
            {t('Agora não')}
          </button>
          {onOpenSettings && (
            <button type="button" className={btnPrimary} onClick={onOpenSettings}>
              {t('Abrir Ajustes')}
            </button>
          )}
        </div>
      </Modal>
    );
  }

  return (
    <Modal label={`${t('Analisar com Claude: ')}${deviceName}`} onClose={onClose} width={880}>
      {header}

      <ol className="mt-4 flex items-center gap-2 text-[12px]" aria-label={t('Etapas')}>
        {steps.map((name, i) => {
          const done = i < step || s?.state === 'done';
          const active = i === step && s?.state !== 'done';
          return (
            <Fragment key={name}>
              {i > 0 && <span className={`h-px w-8 ${i <= step ? 'bg-[#1E7BFF]' : 'bg-[#D2D2D7]'}`} />}
              <li className="flex items-center gap-1.5" aria-current={active ? 'step' : undefined}>
                <span
                  className={`flex h-5 w-5 items-center justify-center rounded-full text-[11px] font-bold ${
                    done ? 'bg-[#1E7BFF] text-white' : active ? 'border-2 border-[#1E7BFF] text-[#1E7BFF]' : 'border border-[#C7C7CC] text-[#8E8E93]'
                  }`}
                >
                  {done ? '✓' : i + 1}
                </span>
                <span className={active ? 'font-semibold text-[#1D1D1F]' : 'text-[#6E6E73]'}>{name}</span>
              </li>
            </Fragment>
          );
        })}
      </ol>

      {err && (
        <p className="mt-3 text-[12.5px] text-[#D70015]" role="alert">
          {err}
        </p>
      )}

      {!review && s && <Main s={s} title={title} pt={pt} open={open} onOpen={setOpen} />}

      {review && s && settings && (
        <div className="mt-4" data-testid="review">
          <div className="text-[10.5px] font-bold tracking-wide text-[#6E6E73]">{t('PROFUNDIDADE DA ANÁLISE')}</div>
          <div className="mt-1.5 grid grid-cols-3 gap-2" role="radiogroup" aria-label={t('Profundidade da análise')}>
            {levelIDs.map((id) => {
              const l = levelOf(id);
              const on = id === level;
              const c = l ? estimateUSD(l, settings, bytesOf(id === level ? text : (s.texts?.[id] ?? '')) + s.fixed_bytes) : 0;
              return (
                <button
                  key={id}
                  type="button"
                  role="radio"
                  aria-checked={on}
                  onClick={() => pickLevel(id)}
                  className={`rounded-[12px] border px-3 py-2 text-left ${on ? 'border-[#1E7BFF] bg-[#EEF5FF] ring-1 ring-[#1E7BFF]' : 'border-[#E5E5EA] bg-white hover:bg-[#FAFAFC]'}`}
                >
                  <div className="text-[13px] font-semibold text-[#1D1D1F]">{title(id)}</div>
                  <div className="text-[11.5px] text-[#6E6E73]">{l ? (pt ? l.summary.pt : l.summary.en) : ''}</div>
                  <div className="mt-1 text-[11.5px] font-medium text-[#1D1D1F]">
                    {t('custo estimado ')}
                    {costText(c, pt)}
                  </div>
                </button>
              );
            })}
          </div>

          {confirm && (
            <div className="mt-3 rounded-lg border border-[#FFD60A] bg-[#FFF9DB] px-3 py-2.5 text-[12.5px]" role="alertdialog" aria-label={t('Confirmar')}>
              {confirm.kind === 'level' ? (
                <>
                  <div className="font-semibold text-[#1D1D1F]">
                    {t('Refazer o texto para o nível ')}
                    {title(confirm.to)}?
                  </div>
                  <div className="mt-0.5 text-[#3A3A3C]">
                    {t('O nível ')}
                    {title(confirm.to)}
                    {t(' envia até ')}
                    {levelOf(confirm.to)?.max_cves ?? ''}
                    {t(' CVEs. Refazer o texto descarta as suas edições. Se preferir, mantenha o seu texto e troque só o modelo.')}
                  </div>
                  <div className="mt-2 flex justify-end gap-2">
                    <button type="button" className={btn} onClick={() => setConfirm(null)}>
                      {t('Cancelar')}
                    </button>
                    <button
                      type="button"
                      className={btn}
                      onClick={() => {
                        setLevel(confirm.to);
                        setConfirm(null);
                      }}
                    >
                      {t('Manter meu texto')}
                    </button>
                    <button
                      type="button"
                      className={btnPrimary}
                      onClick={() => {
                        const base = s.texts?.[confirm.to] ?? '';
                        setLevel(confirm.to);
                        setOriginal(base);
                        setText(base);
                        setConfirm(null);
                      }}
                    >
                      {t('Refazer o texto')}
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <div className="font-semibold text-[#1D1D1F]">{t('Voltar ao texto montado pelo app?')}</div>
                  <div className="mt-0.5 text-[#3A3A3C]">{t('As suas edições nesta janela serão descartadas.')}</div>
                  <div className="mt-2 flex justify-end gap-2">
                    <button type="button" className={btn} onClick={() => setConfirm(null)}>
                      {t('Cancelar')}
                    </button>
                    <button
                      type="button"
                      className={btnPrimary}
                      onClick={() => {
                        const base = s.texts?.[level] ?? '';
                        setOriginal(base);
                        setText(base);
                        setConfirm(null);
                      }}
                    >
                      {t('Restaurar')}
                    </button>
                  </div>
                </>
              )}
            </div>
          )}

          <label className="mt-4 block text-[10.5px] font-bold tracking-wide text-[#6E6E73]" htmlFor="analysis-text">
            {t('MENSAGEM PARA O CLAUDE (EDITÁVEL)')}
            {edited && <span className="text-[#C93400]">{t('  ·  EDITADA')}</span>}
          </label>
          <textarea
            id="analysis-text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            spellCheck={false}
            className="mt-1.5 h-[240px] w-full resize-y rounded-lg border border-[#D2D2D7] bg-white p-2.5 font-mono text-[12px] leading-[1.45] text-[#1D1D1F]"
          />
          <p className={`mt-1.5 text-[12.5px] ${warn ? 'text-[#C93400]' : 'text-[#1F8A3B]'}`} data-testid="private-warning">
            {warn
              ? `⚠  ${warn}${t(' Se não quiser que isso saia do computador, apague antes de enviar.')}`
              : `✓  ${t('Não encontrei IP, MAC nem nomes da sua rede no texto.')}`}
          </p>

          <div className="mt-3 rounded-lg border border-[#E5E5EA] bg-white">
            <button type="button" className="flex w-full items-baseline gap-1.5 px-3 py-2 text-left" aria-expanded={showInstr} onClick={() => setShowInstr(!showInstr)}>
              <span className="text-[11px] text-[#6E6E73]">{showInstr ? '▾' : '▸'}</span>
              <span className="text-[13px] font-semibold text-[#1D1D1F]">{t('Instruções fixas do app')}</span>
              <span className="text-[11.5px] text-[#6E6E73]">{t('(modelo, system prompt e formato da resposta; não editáveis)')}</span>
            </button>
            {showInstr && lv && (
              <pre className="max-h-[220px] overflow-auto whitespace-pre-wrap border-t border-[#EDEDF0] px-3 py-2 font-mono text-[11.5px] leading-[1.45] text-[#3A3A3C]">
                {`${t('Modelo: ')}${lv.model}${t('  ·  esforço: ')}${lv.effort}  ·  max_tokens: ${lv.max_tokens}${lv.fallback ? t('  ·  modelo reserva: automático') : t('  ·  sem modelo reserva')}\n` +
                  `${t('Destino: a API da Anthropic (/v1/messages), enviado pelo servidor do ASM. Cabeçalhos: x-api-key (sua chave, não mostrada), anthropic-version 2026-10-21')}${lv.fallback ? ', anthropic-beta server-side-fallback-2026-07-01.' : '.'}\n\n` +
                  `${t('Instruções (system prompt):')}\n${s.system_prompt}\n\n${t('Formato obrigatório da resposta (JSON Schema):')}\n${s.schema}`}
              </pre>
            )}
          </div>
          <p className="mt-2 text-[12px] text-[#6E6E73]" data-testid="review-meta">
            {text.length.toLocaleString(pt ? 'pt-BR' : 'en')}
            {t(' caracteres  ·  ')}
            {cvesIn(text)}
            {t(' CVE(s)  ·  custo estimado ')}
            {cost === null ? '—' : costText(cost, pt)}
          </p>
        </div>
      )}

      <div className="mt-5 flex items-center gap-2">
        {review ? (
          <>
            <button type="button" className={btn} disabled={!edited} onClick={() => setConfirm({ kind: 'restore' })}>
              {t('Restaurar original')}
            </button>
            <span className="flex-1" />
            <button
              type="button"
              className={btn}
              onClick={() => {
                setReview(false);
                setConfirm(null);
              }}
            >
              {t('Cancelar')}
            </button>
            <button type="button" className={btnPrimary} disabled={sending || text.trim() === '' || !!confirm} onClick={send}>
              {t('Enviar ao Claude')}
            </button>
          </>
        ) : (
          <>
            <span className="flex-1" />
            <button type="button" className={btn} onClick={onClose}>
              {t('Fechar')}
            </button>
            {s?.state !== 'done' && (
              <button type="button" className={btnPrimary} disabled={s?.state !== 'ready' || !settings} onClick={openReview}>
                {t('Revisar e enviar...')}
              </button>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}

/** Corpo da janela fora da revisão: dossiê, texto pronto, envio ou resultado. */
function Main({
  s,
  title,
  pt,
  open,
  onOpen,
}: {
  s: AnalysisSession;
  title: (id: AILevelID | undefined) => string;
  pt: boolean;
  open: string | null;
  onOpen: (id: string | null) => void;
}) {
  const { t } = useLang();
  let section = '';
  let body = '';
  let stepLine = '';
  let stepColor = '#3A3A3C';
  switch (s.state) {
    case 'nvd': {
      section = t('O que o app sabe do aparelho (sem MAC, IP nem nomes):');
      body = s.dossier.join('\n');
      const q = s.queries[Math.min(s.query_index, s.queries.length - 1)] ?? '';
      stepLine = s.waiting
        ? t('Aguardando o intervalo do NVD (limite público de 5 buscas a cada 30 s)...')
        : `${t('Buscando CVEs candidatas no NVD (')}${s.query_index + 1}${t(' de ')}${s.queries.length}): "${q}". ${t('A busca leva só o fabricante e o modelo.')}`;
      break;
    }
    case 'ready': {
      section = `${t('O que vai para a API da Anthropic (nível ')}${title(s.level)}${t('). Você revisa e edita antes de enviar:')}`;
      body = s.texts?.[s.level] ?? '';
      const head =
        s.candidates === 0
          ? `${t('Nenhuma CVE candidata no NVD (')}${s.notes.join(' ')}${t('). Você ainda pode enviar para receber recomendações gerais com base nas portas e serviços. ')}`
          : `${s.candidates}${t(' CVE(s) candidata(s) encontrada(s). ')}`;
      stepLine = head + t('Nada sai do computador até você clicar em Revisar e enviar: lá você escolhe Rápida, Padrão ou Profunda e pode editar o texto.');
      if (s.error) {
        stepLine = `${t('A análise não foi concluída: ')}${s.error}`;
        stepColor = '#D70015';
      }
      break;
    }
    case 'sending':
      section = `${t('Enviado ao Claude (nível ')}${title(s.sent_level)}):`;
      body = s.last_text ?? '';
      stepLine = `${t('Enviado (nível ')}${title(s.sent_level)}${t('). Aguardando o Claude (costuma levar de 30 segundos a 3 minutos)...')}`;
      break;
    case 'done': {
      section = t('Resultado');
      const r = s.result;
      if (r) {
        const lines = [r.summary];
        if (r.general_recommendations.length) lines.push('', t('O que fazer de modo geral:'), ...r.general_recommendations.map((x) => '• ' + x));
        if (r.not_verified.length) lines.push('', t('O que não deu para confirmar (vale você conferir):'), ...r.not_verified.map((x) => '• ' + x));
        if (r.dropped?.length) lines.push('', `${t('Descartadas por não estarem na lista enviada: ')}${r.dropped.join(', ')}`);
        lines.push('', `${t('Buscas no NVD: ')}${s.notes.length ? s.notes.join(' ') : t('nenhuma')}`);
        lines.push(
          `${t('Nível: ')}${title(r.level)}${t('.  Modelo que respondeu: ')}${r.served_model}${t('.  Custo desta análise: US$ ')}${r.cost_usd.toLocaleString(pt ? 'pt-BR' : 'en', { minimumFractionDigits: 3, maximumFractionDigits: 3 })}${t(' (estimado pelos tokens).')}`,
        );
        lines.push(t('Limite: sem a versão do firmware, "provável" quer dizer que o produto bate, não que o seu aparelho esteja vulnerável.'));
        body = lines.join('\n');
        stepLine = r.saved
          ? t('Análise concluída e gravada no histórico do aparelho (origem Análise).')
          : t('Análise concluída, mas não consegui gravar no banco.');
        if (!r.saved) stepColor = '#D70015';
      }
      break;
    }
  }
  const r = s.state === 'done' ? s.result : undefined;
  const titles: Record<string, string> = { sim: t('Sim'), provavel: t('Provável'), improvavel: t('Improvável') };

  return (
    <div className="mt-4">
      <div className="text-[12.5px] font-semibold text-[#1D1D1F]">{section}</div>
      <pre
        className={`mt-1.5 max-h-[200px] min-h-[120px] overflow-auto whitespace-pre-wrap rounded-lg border border-[#D2D2D7] bg-white p-2.5 text-[12px] leading-[1.45] text-[#1D1D1F] ${s.state === 'done' ? 'font-sans text-[13px]' : 'font-mono'}`}
        data-testid="analysis-body"
      >
        {body}
      </pre>
      <p className="mt-2 flex items-start gap-2 text-[12.5px]" style={{ color: stepColor }} data-testid="analysis-step" aria-live="polite">
        {(s.state === 'nvd' || s.state === 'sending') && (
          <span className="mt-[3px] inline-block h-3 w-3 shrink-0 animate-spin rounded-full border-2 border-[#1E7BFF] border-t-transparent" aria-hidden />
        )}
        <span>{stepLine}</span>
      </p>

      <h3 className="mt-4 text-[13px] font-semibold text-[#1D1D1F]">{t('Avaliação das CVEs')}</h3>
      <div className="mt-1.5 overflow-hidden rounded-lg border border-[#E5E5EA] bg-white">
        <table className="w-full table-fixed text-left text-[12.5px]">
          <thead className="bg-[#FAFAFC] text-[11.5px] text-[#6E6E73]">
            <tr>
              <th className="w-[130px] px-3 py-1.5 font-semibold">CVE</th>
              <th className="w-[100px] px-2 py-1.5 font-semibold">{t('Aplica?')}</th>
              <th className="w-[110px] px-2 py-1.5 font-semibold">{t('Gravidade (NVD)')}</th>
              <th className="px-2 py-1.5 font-semibold">{t('Risco real')}</th>
              <th className="px-2 py-1.5 font-semibold">{t('O que fazer')}</th>
            </tr>
          </thead>
          <tbody>
            {!r && (
              <tr>
                <td colSpan={5} className="px-3 py-3 text-[#86868B]">
                  {t('Aparece depois do envio.')}
                </td>
              </tr>
            )}
            {r && r.findings.length === 0 && (
              <tr>
                <td className="px-3 py-2">—</td>
                <td className="px-2 py-2">
                  <span className="mr-1.5 inline-block h-2 w-2 rounded-full bg-[#30D158]" />
                  {t('Nenhuma')}
                </td>
                <td />
                <td colSpan={2} className="px-2 py-2">
                  {t('Nenhuma CVE candidata se aplica a este aparelho, pelo que foi observado.')}
                </td>
              </tr>
            )}
            {r?.findings.map((f) => {
              const isOpen = open === f.cve_id;
              return (
                <Fragment key={f.cve_id}>
                  <tr
                    className={`cursor-pointer border-t border-[#EDEDF0] align-top hover:bg-[#F7F9FF] ${isOpen ? 'bg-[#F7F9FF]' : ''}`}
                    onClick={() => onOpen(isOpen ? null : f.cve_id)}
                    aria-expanded={isOpen}
                  >
                    <td className="px-3 py-2 font-mono text-[12px]">
                      {f.cve_id}
                      {f.kev_added && (
                        <span
                          className="ml-1.5 rounded-full bg-[#FFE5E3] px-1.5 font-sans text-[10px] font-bold text-[#D70015]"
                          title={t('Na lista KEV da CISA desde ') + f.kev_added + t(': atacantes já usam esta falha de verdade.')}
                          data-testid="kev-badge"
                        >
                          KEV
                        </span>
                      )}
                    </td>
                    <td className="px-2 py-2">
                      <span className="mr-1.5 inline-block h-2 w-2 rounded-full" style={{ background: appliesColor[f.applies] }} />
                      {titles[f.applies] ?? f.applies}
                    </td>
                    <td className="px-2 py-2" style={{ color: sevColor(f.severity) }}>
                      {sevText(f, pt)}
                    </td>
                    <td className="truncate px-2 py-2">{f.plain_explanation}</td>
                    <td className="truncate px-2 py-2">{f.recommendation}</td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-[#F7F9FF]">
                      <td colSpan={5} className="px-3 pb-3 pt-0 text-[12.5px] text-[#1D1D1F]">
                        {(
                          [
                            [t('Por quê'), f.reason],
                            [t('Risco real'), f.plain_explanation],
                            [t('O que fazer'), f.recommendation],
                          ] as const
                        ).map(([lab, v]) => (
                          <p key={lab} className="mt-1.5">
                            <span className="font-semibold">{lab}: </span>
                            {v || '—'}
                          </p>
                        ))}
                        <a
                          className="mt-2 inline-block text-[#1E7BFF] hover:underline"
                          href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve_id)}`}
                          target="_blank"
                          rel="noreferrer noopener"
                        >
                          {t('Ver CVE no site do NVD')} ↗
                        </a>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {r && (
        <p className="mt-1.5 text-[12px] text-[#6E6E73]">
          {r.yes}
          {t(' se aplica(m), ')}
          {r.likely}
          {t(' provável(is), de ')}
          {r.sent}
          {t(' candidata(s). Clique numa linha para ver o motivo.')}
        </p>
      )}
    </div>
  );
}
