import { useCallback, useEffect, useState } from 'react';
import { ApiError, type AgentView, type Api, type IssuedToken, type PairingInfo } from '../api';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/** Endereço do projeto, para o técnico baixar o docker-compose.agent.yml. */
export const REPO_URL = 'https://github.com/a190468/ASM-Discovery-Docker.git';
const UP_CMD = 'docker compose -f docker-compose.agent.yml --env-file .env.agent up -d --build';
/** Atualizar um agente remoto: baixa o código novo e reconstrói a imagem. */
export const UPDATE_CMD = 'git pull && ' + UP_CMD;

/**
 * Faixa de agente desatualizado (§6.5): o agente reporta a versão e o servidor
 * compara com a dele. O agente não se atualiza sozinho (precisaria do socket
 * Docker do host); quem atualiza é o técnico, no computador do agente.
 */
export function AgentUpdateBanner({ agents, canManage, onOpen }: { agents: AgentView[]; canManage: boolean; onOpen: () => void }) {
  const { t } = useLang();
  const old = agents.filter((a) => a.version_status === 'outdated');
  if (old.length === 0) return null;
  const a = old[0]!;
  return (
    <div role="status" className="flex items-center gap-3 border-b border-[#F5D48A] bg-[#FFF6E0] px-5 py-2 text-[12.5px] text-[#5C4400]">
      <span aria-hidden className="text-[15px]">
        ⚠︎
      </span>
      <div className="min-w-0 flex-1">
        <span className="font-semibold">{t('Agente desatualizado')}</span>
        {': '}
        {a.hostname || a.id}
        {old.length > 1 ? ` (+${old.length - 1})` : ''}
        {` ${t('está na versão')} ${a.version}, ${t('o servidor na')} ${a.server_version}. `}
        {t('Pode faltar recurso novo ou correção. Atualize o agente no computador onde ele roda.')}
      </div>
      {canManage && (
        <button type="button" className={btn} onClick={onOpen}>
          {t('Ver agentes…')}
        </button>
      )}
    </div>
  );
}

/** dd/mm hh:mm na hora local (ou mm-dd em inglês). */
function when(iso: string | undefined, pt: boolean): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  const day = pt ? `${p(d.getDate())}/${p(d.getMonth() + 1)}` : `${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return `${day} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const TTLS: { hours: number; pt: string; en: string }[] = [
  { hours: 1, pt: '1 hora', en: '1 hour' },
  { hours: 24, pt: '24 horas', en: '24 hours' },
  { hours: 168, pt: '7 dias', en: '7 days' },
];

function Code({ text }: { text: string }) {
  return (
    <pre className="mt-1.5 overflow-x-auto rounded-md border border-[#D2D2D7] bg-white px-3 py-2 font-mono text-[11.5px] leading-[1.5] whitespace-pre text-[#1D1D1F] select-all">
      {text}
    </pre>
  );
}

/**
 * Agentes deste local (Marco 2): lista os agentes da rede, gera o convite de
 * uso único para ligar um agente remoto e remove agentes. Só o admin da rede
 * abre esta janela (network.manage).
 */
export function AgentsDialog({
  api,
  networkId,
  networkName,
  onClose,
}: {
  api: Api;
  networkId: string;
  networkName: string;
  onClose: () => void;
}) {
  const { t, lang } = useLang();
  const pt = lang === 'pt';
  const [agents, setAgents] = useState<AgentView[] | null>(null);
  const [info, setInfo] = useState<PairingInfo | null>(null);
  const [loadErr, setLoadErr] = useState(false);
  const [adding, setAdding] = useState(false);
  const [label, setLabel] = useState('');
  const [ttl, setTTL] = useState(24);
  const [issued, setIssued] = useState<IssuedToken | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [removing, setRemoving] = useState<AgentView | null>(null);
  const [copied, setCopied] = useState(false);

  const load = useCallback(() => {
    setLoadErr(false);
    Promise.all([api.agents(networkId), api.pairingInfo(networkId)])
      .then(([a, p]) => {
        setAgents(a);
        setInfo(p);
      })
      .catch(() => setLoadErr(true));
  }, [api, networkId]);
  useEffect(load, [load]);

  // Com convite aberto, a lista se atualiza sozinha para mostrar o agente
  // novo assim que ele parear.
  useEffect(() => {
    if (!issued) return;
    const id = window.setInterval(load, 5000);
    return () => window.clearInterval(id);
  }, [issued, load]);

  const noURL = info !== null && !info.server_url;

  const issue = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      const r = await api.issuePairingToken(networkId, label.trim(), ttl);
      setIssued(r);
      setAdding(false);
      setLabel('');
      load();
    } catch (e) {
      setErr(
        e instanceof ApiError && e.code === 'no_server_url'
          ? t('Falta configurar o endereço deste servidor (veja abaixo).')
          : t('Não foi possível gerar o convite.'),
      );
    } finally {
      setBusy(false);
    }
  };

  const cancelToken = async (id: string) => {
    try {
      await api.cancelPairingToken(networkId, id);
      if (issued?.id === id) setIssued(null);
      load();
    } catch {
      setErr(t('Não foi possível cancelar o convite.'));
    }
  };

  const revoke = async (a: AgentView) => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      await api.revokeAgent(networkId, a.id);
      setRemoving(null);
      load();
    } catch {
      setErr(t('Não foi possível remover o agente.'));
    } finally {
      setBusy(false);
    }
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      /* navegador sem permissão: o texto continua selecionável */
    }
  };

  const download = (text: string) => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = '.env.agent';
    a.click();
    URL.revokeObjectURL(url);
  };

  const pending = (info?.tokens ?? []).filter((tk) => tk.id !== issued?.id);
  const ttlLabel = (h: number) => {
    const o = TTLS.find((x) => x.hours === h);
    return o ? (pt ? o.pt : o.en) : `${h} h`;
  };

  return (
    <Modal label={t('Agentes deste local')} onClose={onClose} width={620}>
      <div className="flex items-center gap-4">
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] bg-[#1E7BFF] text-[18px] font-bold text-white">
          {networkName.slice(0, 1).toUpperCase()}
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">
            {t('Agentes deste local')} · <span className="font-normal">{networkName}</span>
          </h2>
          <p className="text-[12px] text-[#6E6E73]">
            {t(
              'O agente é o programa que varre a rede do cliente. Cada local precisa de pelo menos um, rodando num computador Linux ligado na rede de lá.',
            )}
          </p>
        </div>
      </div>

      {loadErr && <p className="mt-4 text-[12px] text-[#D70015]">{t('Não consegui carregar os agentes.')}</p>}

      <h3 className="mt-5 text-[11px] font-semibold tracking-wide text-[#6E6E73]">{t('AGENTES')}</h3>
      <div className="mt-1.5 overflow-hidden rounded-[10px] border border-[#D2D2D7] bg-white">
        {agents === null && !loadErr && <p className="px-3 py-2 text-[12.5px] text-[#6E6E73]">…</p>}
        {agents?.length === 0 && (
          <p className="px-3 py-2 text-[12.5px] text-[#6E6E73]">{t('Nenhum agente neste local ainda. Use Adicionar agente.')}</p>
        )}
        {agents?.map((a) => (
          <div key={a.id} className="flex items-center gap-3 border-b border-[#E5E5EA] px-3 py-2 last:border-b-0">
            <span aria-hidden className="h-2 w-2 shrink-0 rounded-full" style={{ background: a.connected ? '#34C759' : '#AEAEB2' }} />
            <div className="min-w-0 flex-1">
              <div className="truncate text-[13px] text-[#1D1D1F]">{a.hostname || a.id}</div>
              <div className="text-[11.5px] text-[#6E6E73]">
                {a.connected
                  ? t('Conectado')
                  : a.offline_since
                    ? `${t('Offline desde ')}${when(a.offline_since, pt)}`
                    : t('Nunca conectou')}
                {a.version ? ` · ${t('versão')} ${a.version}` : ''}
                {a.version_status === 'outdated' && (
                  <span className="ml-1.5 inline-flex h-[16px] items-center rounded-full bg-[#FFF2DF] px-1.5 text-[10px] font-bold text-[#C46A00]">
                    {t('desatualizado')}
                  </span>
                )}
              </div>
              {a.version_status === 'outdated' && (
                <div className="text-[11.5px] text-[#8A5A00]">
                  {t('O servidor está na versão ')}
                  {a.server_version}
                  {t('. Atualize o agente no computador onde ele roda: ')}
                  <code className="font-mono text-[11px]">{UPDATE_CMD}</code>
                </div>
              )}
              {a.network_id && a.network_id !== networkId && (
                <div className="text-[11.5px] text-[#8A5A00]">
                  {t('Pareado em outro local. Atende este porque enxerga um roteador que foi movido para cá.')}
                </div>
              )}
            </div>
            {a.network_id && a.network_id !== networkId ? null : removing?.id === a.id ? (
              <div className="flex items-center gap-2">
                <button type="button" className={btn} onClick={() => setRemoving(null)}>
                  {t('Cancelar')}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  className="h-7 rounded-md bg-[#D70015] px-3 text-[13px] font-semibold text-white hover:bg-[#B80012] disabled:opacity-50"
                  onClick={() => void revoke(a)}
                >
                  {t('Remover')}
                </button>
              </div>
            ) : (
              <button type="button" className={btn} onClick={() => setRemoving(a)}>
                {t('Remover…')}
              </button>
            )}
          </div>
        ))}
      </div>
      {removing && (
        <p className="mt-2 rounded-md bg-[#FFF4E5] px-3 py-2 text-[12px] text-[#8A4B00]">
          {t(
            'Remover o agente faz ele parar de enviar dados para este servidor na hora. Os aparelhos e o histórico do local ficam. Para ele voltar, é preciso um convite novo e apagar o volume de dados do agente no computador do cliente.',
          )}
        </p>
      )}

      {pending.length > 0 && (
        <>
          <h3 className="mt-5 text-[11px] font-semibold tracking-wide text-[#6E6E73]">{t('CONVITES AINDA NÃO USADOS')}</h3>
          <div className="mt-1.5 overflow-hidden rounded-[10px] border border-[#D2D2D7] bg-white">
            {pending.map((tk) => (
              <div key={tk.id} className="flex items-center gap-3 border-b border-[#E5E5EA] px-3 py-2 last:border-b-0">
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px] text-[#1D1D1F]">{tk.label || t('Convite sem nome')}</div>
                  <div className="text-[11.5px] text-[#6E6E73]">
                    {t('vence em ')}
                    {when(tk.expires_at, pt)}
                  </div>
                </div>
                <button type="button" className={btn} onClick={() => void cancelToken(tk.id)}>
                  {t('Cancelar convite')}
                </button>
              </div>
            ))}
          </div>
        </>
      )}

      {noURL && (
        <div className="mt-5 rounded-[10px] bg-[#FFF4E5] px-3 py-2.5 text-[12px] text-[#8A4B00]">
          <p className="font-semibold">{t('Falta dizer aos agentes onde este servidor está.')}</p>
          <p className="mt-1">
            {t(
              'No arquivo .env ao lado do docker-compose do servidor, ponha em ASM_TLS_SANS o IP ou o nome que os computadores dos clientes alcançam (ou o endereço completo em ASM_AGENT_PUBLIC_URL), libere a porta dos agentes com ASM_AGENT_BIND=0.0.0.0 e reinicie o servidor.',
            )}
          </p>
        </div>
      )}

      {issued && (
        <div className="mt-5 rounded-[10px] border border-[#1E7BFF]/40 bg-white px-4 py-3">
          <h3 className="text-[13px] font-bold text-[#1D1D1F]">
            {t('Convite pronto')}
            {issued.label ? ` · ${issued.label}` : ''}
          </h3>
          <p className="mt-0.5 text-[11.5px] text-[#6E6E73]">
            {t('Vale uma vez e vence em ')}
            {when(issued.expires_at, pt)}
            {t('. Quem tiver este texto consegue ligar um agente neste local até ele ser usado, então mande só para quem vai instalar.')}
          </p>
          <ol className="mt-3 list-decimal space-y-3 pl-5 text-[12.5px] text-[#1D1D1F]">
            <li>
              {t(
                'No computador Linux do cliente (ligado na rede por cabo, VM em modo bridge ou Raspberry Pi), com Docker instalado, baixe o projeto:',
              )}
              <Code text={`git clone ${REPO_URL}\ncd ASM-Discovery-Docker`} />
            </li>
            <li>
              {t('Salve o texto abaixo num arquivo chamado .env.agent dentro dessa pasta:')}
              <Code text={issued.env_file} />
              <div className="mt-1.5 flex gap-2">
                <button type="button" className={btn} onClick={() => void copy(issued.env_file)}>
                  {copied ? t('Copiado') : t('Copiar')}
                </button>
                <button type="button" className={btn} onClick={() => download(issued.env_file)}>
                  {t('Baixar .env.agent')}
                </button>
              </div>
            </li>
            <li>
              {t('Ligue o agente:')}
              <Code text={UP_CMD} />
            </li>
            <li>
              {t(
                'Em até 1 minuto ele aparece na lista acima como Conectado. Se não aparecer, confira se o computador do cliente alcança a porta 8443 deste servidor.',
              )}
            </li>
          </ol>
        </div>
      )}

      {adding && (
        <form
          className="mt-5 rounded-[10px] border border-[#D2D2D7] bg-white px-4 py-3"
          onSubmit={(e) => {
            e.preventDefault();
            void issue();
          }}
        >
          <label className="block text-[12px] text-[#6E6E73]">
            {t('Nome para lembrar (opcional)')}
            <input
              autoFocus
              value={label}
              maxLength={64}
              placeholder={t('ex.: Raspberry da recepção')}
              onChange={(e) => setLabel(e.target.value)}
              className="mt-1 h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
            />
          </label>
          <label className="mt-3 block text-[12px] text-[#6E6E73]">
            {t('O convite vence em')}
            <select
              value={ttl}
              onChange={(e) => setTTL(Number(e.target.value))}
              className="mt-1 ml-2 h-7 rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] text-[#1D1D1F]"
            >
              {TTLS.map((o) => (
                <option key={o.hours} value={o.hours}>
                  {ttlLabel(o.hours)}
                </option>
              ))}
            </select>
          </label>
          <div className="mt-4 flex justify-end gap-2">
            <button type="button" className={btn} onClick={() => setAdding(false)}>
              {t('Cancelar')}
            </button>
            <button type="submit" className={btnPrimary} disabled={busy || noURL}>
              {t('Gerar convite')}
            </button>
          </div>
        </form>
      )}

      {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}

      <div className="mt-5 flex justify-between gap-2">
        <button type="button" className={btnPrimary} disabled={adding || noURL || info === null} onClick={() => setAdding(true)}>
          {t('Adicionar agente')}
        </button>
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </Modal>
  );
}
