import { useCallback, useEffect, useState } from 'react';
import { ApiError, type Api, type RiskFinding, type Risks, type Severity } from '../api';
import { useFocusTrap } from '../focusTrap';
import { useLang } from '../i18n/i18n';
import { confidenceLabel, maskIP, riskText, severityColor, severityLabel, severityOrder, severityWord, sourceLabel } from '../risks';
import { Counter, Pill } from './AuthorizedView';

/**
 * Riscos da rede (RiskCenterWindow do v0.8.5): checagens sem senha e sem
 * exploit nas portas que a sondagem já achou, mais a exposição do IP público
 * no Shodan InternetDB quando o admin da rede consentiu.
 */

interface Props {
  api: Api;
  networkId: string;
  /** scan.run: pode clicar em Verificar agora. */
  canCheck: boolean;
  /** internet.consent: pode decidir sobre mandar o IP público ao InternetDB. */
  canConsent: boolean;
  /** Muda quando chega aviso de verificação terminada (recarrega). */
  refreshKey: number;
  /** Verificação em andamento (entre o pedido e o aviso de fim). */
  checking: boolean;
  onChecking: (on: boolean) => void;
}

export function RisksView({ api, networkId, canCheck, canConsent, refreshKey, checking, onChecking }: Props) {
  const { t, lang } = useLang();
  const [data, setData] = useState<Risks | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [asking, setAsking] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await api.risks(networkId));
      setError(null);
    } catch {
      setError(t('Não consegui falar com o servidor.'));
    }
  }, [api, networkId, t]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const fmt = new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en', {
    dateStyle: 'short',
    timeStyle: 'short',
  });
  const when = (iso?: string) => (iso ? fmt.format(new Date(iso)) : '—');

  async function run() {
    setNotice(null);
    onChecking(true);
    try {
      await api.checkRisks(networkId);
    } catch (err) {
      onChecking(false);
      if (err instanceof ApiError && err.code === 'nothing_to_check')
        setNotice(t('Nenhum aparelho teve as portas sondadas ainda. Rode uma varredura (ou Sondar portas) e tente de novo.'));
      else if (err instanceof ApiError && err.code === 'no_agent') setNotice(t('Nenhum agente conectado nesta rede.'));
      else if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite varrer.'));
      else setNotice(t('Não consegui falar com o servidor.'));
    }
  }

  function check() {
    // 1ª vez: pergunta antes de mandar o IP público para fora (só o admin decide).
    if (data?.internet_consent === '' && canConsent) {
      setAsking(true);
      return;
    }
    void run();
  }

  async function consent(allow: boolean) {
    try {
      await api.setInternetConsent(networkId, allow);
      await load();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) setNotice(t('Seu papel nesta rede não permite mudar a consulta à internet.'));
      else setNotice(t('Não consegui falar com o servidor.'));
      return false;
    }
  }

  if (!data) {
    return error ? (
      <p role="alert" className="text-[13px] text-[#D70015]">
        {error}
      </p>
    ) : null;
  }

  const run_ = data.last_run;
  const inet = data.internet;
  const consented = data.internet_consent === '1';
  let inetSmall = t('não consultada');
  let inetValue: number | string = '—';
  let inetColor = '#6E6E73';
  if (consented && inet) {
    if (inet.status === 'ok' || inet.status === 'clean') {
      inetValue = data.counts.inet_ports;
      inetSmall = t(data.counts.inet_ports === 1 ? 'porta aberta' : 'portas abertas');
      inetColor = data.counts.inet_ports > 0 ? '#D70015' : '#1D1D1F';
    } else if (inet.status === 'error') {
      inetSmall = t('sem resposta');
    } else {
      inetSmall = t('desligada no agente');
    }
  }

  const groups = severityOrder
    .map((s) => [s, data.findings.filter((f) => f.severity === s)] as [Severity, RiskFinding[]])
    .filter(([, list]) => list.length > 0);

  return (
    <div className="flex flex-col gap-5" data-testid="risks">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-[15px] font-semibold text-[#1D1D1F]">{t('Riscos da rede')}</h2>
          <p className="text-[12px] text-[#6E6E73]" data-testid="risks-last">
            {checking
              ? t('Verificando… ')
              : run_
                ? `${t('Última verificação: ')}${when(run_.at)} · ${run_.devices}${t(run_.devices === 1 ? ' aparelho verificado' : ' aparelhos verificados')} · ${run_.checks}${t(' checagens')}`
                : t('Ainda não verificado. Clique em Verificar agora.')}
            {!checking && consented && inet?.ip && `${t(' Internet consultada para ')}${maskIP(inet.ip)}`}
          </p>
        </div>
        {canCheck && (
          <Pill primary disabled={checking} onClick={check}>
            {checking ? t('Verificando… ') : t('Verificar agora')}
          </Pill>
        )}
      </header>

      {notice && (
        <p role="status" className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[13px] text-[#C46A00]">
          {notice}
        </p>
      )}

      <div className="grid grid-cols-4 gap-2">
        <Counter label={t('ALTOS')} value={data.counts.high} color={data.counts.high > 0 ? '#D70015' : '#1D1D1F'} />
        <Counter label={t('MÉDIOS')} value={data.counts.medium} color={data.counts.medium > 0 ? '#C46A00' : '#1D1D1F'} />
        <Counter label={t('BAIXOS')} value={data.counts.low} />
        <article aria-label={t('INTERNET')} className="rounded-[20px] border border-[#E5E5EA] bg-white px-3 py-2.5">
          <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73]">{t('INTERNET')}</div>
          <div className="text-[24px] font-semibold" style={{ color: inetColor }}>
            {inetValue}
          </div>
          <div className="text-[11px] text-[#86868B]" data-testid="inet-state">
            {inetSmall}
          </div>
        </article>
      </div>

      <p className="text-[11.5px] text-[#86868B]">
        {t(
          'Checagens sem senha e sem exploit, nas portas que a sondagem já encontrou. Textos fixos, sem custo de API. Clique num achado para ver o resumo.',
        )}
      </p>

      {groups.length === 0 ? (
        <div className="rounded-2xl border border-[#E5E5EA] bg-white p-5 text-center">
          <p className="text-[13px] font-semibold text-[#1D1D1F]">{run_ ? t('Nenhum achado aberto') : t('Nenhuma verificação ainda')}</p>
          <p className="mt-1 text-[12px] text-[#6E6E73]">
            {run_
              ? t('Bom sinal. O app volta a conferir quando você clicar em Verificar agora.')
              : t('Clique em Verificar agora. Leva menos de um minuto numa rede de casa.')}
          </p>
        </div>
      ) : (
        groups.map(([sev, list]) => (
          <section key={sev} aria-label={t(severityLabel[sev])} className="flex flex-col gap-1.5">
            <h3 className="px-0.5 text-[10.5px] font-semibold tracking-wide text-[#6E6E73]">
              {t(severityLabel[sev])} ({list.length})
            </h3>
            <ul className="overflow-hidden rounded-2xl border border-[#E5E5EA] bg-white">
              {list.map((f) => (
                <FindingRow key={f.id} f={f} open={open === f.id} onToggle={() => setOpen(open === f.id ? null : f.id)} when={when} />
              ))}
            </ul>
          </section>
        ))
      )}

      <label className="flex items-center gap-2 text-[12.5px] text-[#1D1D1F]">
        <input
          type="checkbox"
          checked={consented}
          disabled={!canConsent}
          onChange={(e) => void consent(e.target.checked)}
          aria-describedby="inet-note"
        />
        {t('Consultar a exposição na internet')}
      </label>
      <p id="inet-note" className="-mt-4 text-[11px] text-[#86868B]">
        {t(
          'Envia só o IP público da rede ao Shodan InternetDB (gratuito, sem chave). Só o admin da rede muda isto; o agente também precisa permitir na política local.',
        )}
      </p>

      {asking && (
        <ConsentDialog
          onAnswer={(ok) => {
            setAsking(false);
            void consent(ok).then(() => run());
          }}
        />
      )}
    </div>
  );
}

function ConsentDialog({ onAnswer }: { onAnswer: (ok: boolean) => void }) {
  const { t } = useLang();
  const box = useFocusTrap<HTMLDivElement>();
  return (
    <div className="fixed inset-0 z-20 flex items-center justify-center bg-black/30 p-4">
      <div
        ref={box}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={t('Consultar a exposição da sua casa na internet?')}
        className="w-full max-w-md rounded-2xl bg-white p-5 shadow-xl outline-none"
      >
        <h3 className="text-[14px] font-semibold text-[#1D1D1F]">{t('Consultar a exposição da sua casa na internet?')}</h3>
        <p className="mt-2 text-[12.5px] text-[#3A3A3C]">
          {t(
            'Para isso o agente descobre o IP público da conexão (api.ipify.org) e o servidor envia só esse IP para o Shodan InternetDB, um serviço gratuito que mostra as portas que o Shodan viu abertas nele. Nenhum outro dado sai da rede. Dá para mudar depois na caixa "Consultar a exposição na internet", no pé desta tela.',
          )}
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <Pill onClick={() => onAnswer(false)}>
            {t('Agora não')}
          </Pill>
          <Pill primary onClick={() => onAnswer(true)}>
            {t('Consultar')}
          </Pill>
        </div>
      </div>
    </div>
  );
}

function FindingRow({ f, open, onToggle, when }: { f: RiskFinding; open: boolean; onToggle: () => void; when: (iso?: string) => string }) {
  const { t } = useLang();
  const x = riskText(f, t);
  const who =
    f.source === 'internet'
      ? sourceLabel(f, t)
      : `${f.device_name || t('Aparelho sem nome')}${f.device_ip ? ' · ' + f.device_ip : ''} · ${sourceLabel(f, t)}`;
  return (
    <li className="border-t border-[#ECECF0] first:border-t-0" data-testid="finding">
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-[#F7F7FA]"
      >
        <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: severityColor[f.severity] }} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[13px] font-semibold text-[#1D1D1F]">{x.title}</span>
          <span className="block truncate text-[12px] text-[#6E6E73]">{who}</span>
        </span>
        <span className="shrink-0 text-[11px] text-[#86868B]">{t(confidenceLabel[f.confidence] ?? f.confidence)}</span>
      </button>
      {open && (
        <div className="flex flex-col gap-2 px-4 pb-3 pl-[42px] text-[12.5px] text-[#1D1D1F]" data-testid="finding-detail">
          {x.what && <Block title={t('O que é')} text={x.what} />}
          {x.risk && <Block title={t('Risco real')} text={x.risk} />}
          {x.action && <Block title={t('O que fazer')} text={x.action} />}
          {x.evidence && <Block title={t('Evidência')} text={x.evidence} />}
          <p className="text-[11px] text-[#86868B]">
            {t('Gravidade ')}
            {t(severityWord[f.severity])} · {t(confidenceLabel[f.confidence] ?? f.confidence)} · {t('desde ')}
            {when(f.first_seen_at)}
          </p>
        </div>
      )}
    </li>
  );
}

function Block({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <div className="text-[10.5px] font-semibold tracking-wide text-[#6E6E73] uppercase">{title}</div>
      <p className="mt-0.5 leading-snug">{text}</p>
    </div>
  );
}
