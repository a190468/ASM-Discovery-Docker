import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, type Api, type DHCPCompare, type DHCPRow, type DHCPStatus } from '../api';
import { useLang } from '../i18n/i18n';
import { Pill } from './AuthorizedView';

/**
 * Comparar com DHCP (DHCPWindow do v0.8.5): o técnico copia do painel do
 * roteador a lista de aparelhos conectados agora e o servidor cruza com o que
 * a varredura achou (pelo MAC; sem MAC, pelo IP). A cobertura, com meta de
 * 95%, é o 1º critério do Guia do técnico. Na web dá para escolher o .txt ou
 * colar a tabela direto.
 */

interface Props {
  api: Api;
  networkId: string;
  networkName: string;
  canRun: boolean;
  refreshKey: number;
  /** Abre o histórico do aparelho (clique numa linha que o app conhece). */
  onDevice?: (id: string) => void;
}

const GREEN = '#34C759';
const ORANGE = '#FF9500';
const RED = '#FF3B30';

const MAX_BYTES = 512 * 1024;

/** Ordem e textos dos grupos do resultado, com o que fazer em cada um. */
const GROUPS: {
  status: DHCPStatus;
  title: string;
  color: string;
  todo: string;
}[] = [
  {
    status: 'dhcp',
    title: 'Só no DHCP (faltou)',
    color: RED,
    todo: 'O roteador conhece, mas a varredura nunca viu. Confira se o aparelho está ligado e na mesma rede do agente (cabo ou Wi-Fi principal, não a de visitantes). Celular dormindo costuma faltar: acorde a tela e varra de novo.',
  },
  {
    status: 'absent',
    title: 'No roteador, ausente no app',
    color: ORANGE,
    todo: 'O app já viu este aparelho, mas ele não respondeu nas últimas varreduras. Se o roteador diz que está conectado, clique em Varrer agora e compare de novo.',
  },
  {
    status: 'app_only',
    title: 'Só o app viu',
    color: '#8E8E93',
    todo: 'Está online para o app, mas não está na lista do roteador. Costuma ser aparelho com IP fixo, outro roteador/repetidor ou o próprio agente. Não entra na conta da cobertura.',
  },
  {
    status: 'ok',
    title: 'Vistos nos dois',
    color: GREEN,
    todo: 'Estão na lista do roteador e online no app.',
  },
];

export function DHCPView({ api, networkId, networkName, canRun, refreshKey, onDevice }: Props) {
  const { t } = useLang();
  const [last, setLast] = useState<DHCPCompare | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasted, setPasted] = useState('');
  const [showOK, setShowOK] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const d = await api.dhcp(networkId);
      setLast(d.last);
      setLoaded(true);
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  async function compare(fileName: string, text: string) {
    setNotice(null);
    setBusy(true);
    try {
      const res = await api.compareDHCP(networkId, fileName, text);
      setLast(res);
      setPasteOpen(false);
      setPasted('');
    } catch (err) {
      if (err instanceof ApiError && err.code === 'no_entries')
        setNotice(t('Não encontrei nenhum IP ou MAC no arquivo. Confira se copiou a tabela de aparelhos do roteador.'));
      else if (err instanceof ApiError && err.code === 'file_too_large') setNotice(t('Arquivo grande demais (máximo 512 KB).'));
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite comparar.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    } finally {
      setBusy(false);
    }
  }

  async function onFile(f: File | undefined) {
    if (!f) return;
    if (f.size > MAX_BYTES) {
      setNotice(t('Arquivo grande demais (máximo 512 KB).'));
      return;
    }
    let text: string;
    try {
      text = await f.text();
    } catch {
      setNotice(t('Não consegui ler o arquivo.'));
      return;
    }
    await compare(f.name, text);
  }

  if (error) return <p className="text-[13px] text-[#C46A00]">{error}</p>;
  if (!loaded) return <p className="text-[13px] text-[#6E6E73]">{t('Carregando…')}</p>;

  const steps = [
    t(
      'No painel do roteador, abra a lista de aparelhos conectados agora (não a de concessões ou reservas DHCP, que inclui quem já saiu). Copie a tabela e salve num arquivo .txt. Basta que cada linha tenha o IP ou o MAC do aparelho; o resto da linha é ignorado.',
    ),
    t(
      'Escolha o arquivo, ou cole a tabela direto aqui. O app cruza essa lista com o que as varreduras encontraram (pelo MAC; sem MAC, pelo IP) e mostra a cobertura, por exemplo: 26 de 28 (93%).',
    ),
    t('Aparelhos que só o roteador conhece aparecem como Só no DHCP.'),
    t('A meta é 95% ou mais. Antes de concluir, confira se os que faltaram estavam mesmo ligados.'),
  ];

  return (
    <div className="flex flex-col gap-4" data-testid="dhcp">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Comparar com a lista do roteador')}</h2>
          <p className="text-[12px] text-[#6E6E73]">
            {t('Confere se a varredura achou todos os aparelhos que o roteador conhece.')} · {networkName}
          </p>
        </div>
        {canRun && (
          <div className="flex items-center gap-2">
            <Pill onClick={() => setPasteOpen(!pasteOpen)} disabled={busy}>
              {t('Colar a lista')}
            </Pill>
            <Pill primary disabled={busy} onClick={() => fileRef.current?.click()}>
              {busy ? t('Comparando…') : t('Escolher arquivo e comparar...')}
            </Pill>
            <input
              ref={fileRef}
              type="file"
              accept=".txt,.csv,text/plain,text/csv"
              className="hidden"
              data-testid="dhcp-file"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                void onFile(f);
              }}
            />
          </div>
        )}
      </header>

      {notice && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
          {notice}
        </p>
      )}

      {pasteOpen && canRun && (
        <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3">
          <label className="block text-[12px] text-[#6E6E73]">
            {t('Cole aqui a tabela de aparelhos conectados, copiada do painel do roteador')}
            <textarea
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
              rows={6}
              className="mt-1 block w-full rounded-lg border border-[#D0D0D6] px-2 py-1 font-mono text-[12px] text-[#1D1D1F]"
              data-testid="dhcp-paste"
            />
          </label>
          <div className="mt-2 flex justify-end">
            <Pill primary disabled={busy || !pasted.trim()} onClick={() => void compare('', pasted)}>
              {t('Comparar')}
            </Pill>
          </div>
        </section>
      )}

      <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3">
        <h3 className="text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('Como funciona').toUpperCase()}</h3>
        <ol className="mt-1 space-y-1 text-[12.5px] text-[#1D1D1F]">
          {steps.map((s, i) => (
            <li key={i} className="flex gap-2">
              <span className="w-4 shrink-0 text-[#6E6E73]">{i + 1}.</span>
              <span>{s}</span>
            </li>
          ))}
        </ol>
      </section>

      {!last ? (
        <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="dhcp-empty">
          <p className="text-[14px] font-semibold text-[#6E6E73]">{t('Nenhuma comparação ainda')}</p>
          <p className="text-[12px] text-[#6E6E73]">
            {t('Escolha o arquivo com a lista do roteador. Faça uma varredura antes, para a comparação refletir a rede de agora.')}
          </p>
        </section>
      ) : (
        <>
          <Coverage last={last} />
          {GROUPS.map((g) => {
            const rows = last.rows.filter((r) => r.status === g.status);
            if (rows.length === 0) return null;
            const collapsed = g.status === 'ok' && !showOK;
            return (
              <section
                key={g.status}
                className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3"
                data-testid={`dhcp-group-${g.status}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-[12px] font-bold text-[#1D1D1F]">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: g.color }} aria-hidden />
                    {t(g.title)} ({rows.length})
                  </h3>
                  {g.status === 'ok' && <Pill onClick={() => setShowOK(!showOK)}>{showOK ? t('Esconder') : t('Mostrar')}</Pill>}
                </div>
                <p className="mt-0.5 text-[12px] text-[#6E6E73]">{t(g.todo)}</p>
                {!collapsed && <Rows rows={rows} onDevice={onDevice} />}
              </section>
            );
          })}
          {last.rows.every((r) => r.status === 'ok') && <p className="text-[13px] text-[#1F8A3B]">{t('Tudo confere')}</p>}
        </>
      )}
    </div>
  );
}

function Coverage({ last }: { last: DHCPCompare }) {
  const { t } = useLang();
  const [color, chip] = last.ok
    ? [GREEN, t('Dentro da meta')]
    : last.percent >= 80
      ? [ORANGE, t('Abaixo da meta de 95%')]
      : [RED, t('Bem abaixo da meta de 95%')];
  return (
    <section className="rounded-[14px] border border-[#E5E5EA] bg-white px-4 py-3" data-testid="dhcp-coverage" data-ok={last.ok}>
      <h3 className="text-[11px] font-bold tracking-wide text-[#6E6E73]">{t('COBERTURA')}</h3>
      <div className="mt-1 flex flex-wrap items-baseline gap-3">
        <span className="text-[28px] leading-none font-bold text-[#1D1D1F]">
          {last.matched}
          {t(' de ')}
          {last.total}
        </span>
        <span className="text-[15px] font-semibold text-[#6E6E73]">{last.percent}%</span>
        <span className="rounded-full px-2.5 py-0.5 text-[11px] font-bold text-white" style={{ background: color }}>
          {chip}
        </span>
      </div>
      <p className="mt-2 text-[12.5px] text-[#1D1D1F]">
        {t('Dos ')}
        {last.total}
        {t(' aparelhos da lista do roteador, o app viu ')}
        {last.matched} online. {t('Faltaram ')}
        {last.never}
        {t(' que o app nunca viu (só no DHCP) e ')}
        {last.absent}
        {t(' que o app conhece mas estão ausentes agora. ')}
        {t('O app viu ')}
        {last.app_only}
        {t(' online que não estão na lista do roteador.')}
      </p>
      {(last.no_mac ?? 0) > 0 && (
        <p className="mt-2 rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12px] text-[#1D1D1F]" data-testid="dhcp-no-mac">
          <b className="text-[#C46A00]">
            {last.no_mac}
            {t(' de ')}
            {last.total}
            {t(' linhas da lista vieram sem MAC')}
          </b>
          {t(
            ' (alguns roteadores, como o Deco, mostram "Não visível"). Essas linhas foram cruzadas só pelo IP, que é menos seguro: um aparelho que trocou de IP pode aparecer como ausente ou como "só o app viu". Se o roteador permitir, exporte a lista com o MAC.',
          )}
        </p>
      )}
      <p className="mt-1 text-[11.5px] text-[#6E6E73]">
        {new Date(last.at).toLocaleString()}
        {last.file_name ? ' · ' + last.file_name : ''}
        {last.by ? ' · ' + last.by : ''}
        {' · '}
        {t('Conta para o Guia do técnico (critério 1, meta de 95%).')}
      </p>
    </section>
  );
}

function Rows({ rows, onDevice }: { rows: DHCPRow[]; onDevice?: (id: string) => void }) {
  const { t } = useLang();
  return (
    <table className="mt-2 w-full text-left text-[12px]">
      <thead className="text-[10.5px] font-bold tracking-wide text-[#6E6E73]">
        <tr>
          <th className="py-1">IP</th>
          <th className="py-1">MAC</th>
          <th className="py-1">{t('Nome')}</th>
          <th className="py-1">{t('Fabricante')}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr
            key={(r.mac || r.ip || '') + i}
            className={`border-t border-[#F0F0F3] ${r.device_id && onDevice ? 'cursor-pointer hover:bg-[#F7F7FA]' : ''}`}
            onDoubleClick={() => r.device_id && onDevice?.(r.device_id)}
          >
            <td className="py-1 pr-2 text-[#1D1D1F]">{r.ip || '—'}</td>
            <td className="py-1 pr-2 font-mono text-[11.5px] text-[#6E6E73]">{r.mac || '—'}</td>
            <td className="py-1 pr-2 text-[#1D1D1F]">{r.name || (r.type ? t(r.type) : '—')}</td>
            <td className="py-1 text-[#6E6E73]">{r.vendor || '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
