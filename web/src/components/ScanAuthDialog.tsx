import { useEffect, useState, type ReactNode } from 'react';
import { ApiError, type Api, type ScanAuth, type ScanBasis } from '../api';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/**
 * Autorização da varredura: antes da primeira varredura de uma rede, alguém
 * declara quem autorizou. A resposta fica nos registros do ASM e na Auditoria.
 */

const basisLabel: Record<ScanBasis, string> = {
  own: 'A rede é minha',
  written: 'A empresa autorizou por escrito',
  verbal: 'A empresa autorizou só de boca',
};

const field =
  'mt-1 h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25';

/** "192.168.0.0/24 · roteador MAC (fabricante) · VLAN 20". */
function netDetail(n: ScanAuth, t: (s: string) => string): string {
  const mac = n.gateway_mac ? `${t('roteador')} ${n.gateway_mac}${n.vendor ? ` (${n.vendor})` : ''}` : '';
  return [n.subnet || n.gateway_ip, mac, n.vlan_id ? `VLAN ${n.vlan_id}` : ''].filter(Boolean).join(' · ');
}

/** Redes sem resposta em que o agente está agora: são as que a tela pergunta. */
export function waitingNetworks(list: ScanAuth[]): ScanAuth[] {
  return list.filter((n) => n.status === 'pending' && n.here);
}

/** Faixa no topo enquanto há rede nova sem resposta. */
export function ScanAuthBanner({ networks, canAnswer, onAnswer }: { networks: ScanAuth[]; canAnswer: boolean; onAnswer: () => void }) {
  const { t } = useLang();
  const first = networks[0];
  if (!first) return null;
  return (
    <div role="status" className="flex items-center gap-3 border-b border-[#F5D48A] bg-[#FFF6E0] px-5 py-2 text-[12.5px] text-[#5C4400]">
      <span aria-hidden className="text-[15px]">
        ⚠︎
      </span>
      <div className="min-w-0 flex-1">
        <span className="font-semibold">{t('Rede nova esperando autorização')}</span>
        {': '}
        {netDetail(first, t)}
        {networks.length > 1 ? ` (+${networks.length - 1})` : ''}
        {'. '}
        {canAnswer
          ? t('Ela só será varrida depois que você disser quem autorizou.')
          : t('Ela só será varrida depois que um técnico ou o admin do local disser quem autorizou.')}
      </div>
      {canAnswer && (
        <button type="button" className={btn} onClick={onAnswer}>
          {t('Responder…')}
        </button>
      )}
    </div>
  );
}

/** A pergunta (redes em `ask`) ou, sem ela, os registros do local. */
export function ScanAuthDialog({
  api,
  networkId,
  ask,
  canAnswer,
  onChanged,
  onClose,
}: {
  api: Api;
  networkId: string;
  ask: ScanAuth[];
  canAnswer: boolean;
  /** Gravou uma resposta: lista atualizada das redes do local. */
  onChanged: (list: ScanAuth[]) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [asking, setAsking] = useState(ask);
  const fromRecords = ask.length === 0;
  const label = asking.length > 0 ? t('Você tem autorização para varrer esta rede?') : t('Autorização da varredura');
  return (
    <Modal label={label} onClose={onClose} width={560}>
      <h2 className="text-[17px] font-semibold text-[#1D1D1F]">{label}</h2>
      {asking.length > 0 ? (
        <Question
          key={asking.map((n) => n.key).join(' ')}
          api={api}
          networkId={networkId}
          networks={asking}
          onCancel={() => (fromRecords ? setAsking([]) : onClose())}
          onSaved={(list) => {
            onChanged(list);
            if (fromRecords) setAsking([]);
            else onClose();
          }}
        />
      ) : (
        <Records api={api} networkId={networkId} canAnswer={canAnswer} onAsk={(n) => setAsking([n])} onChanged={onChanged} onClose={onClose} />
      )}
    </Modal>
  );
}

function Question({
  api,
  networkId,
  networks,
  onSaved,
  onCancel,
}: {
  api: Api;
  networkId: string;
  networks: ScanAuth[];
  onSaved: (list: ScanAuth[]) => void;
  onCancel: () => void;
}) {
  const { t } = useLang();
  const [keys, setKeys] = useState(networks.map((n) => n.key));
  const [basis, setBasis] = useState<ScanBasis | null>(null);
  const [by, setBy] = useState('');
  const [ref, setRef] = useState('');
  const [ai, setAi] = useState<boolean | null>(null);
  const [declared, setDeclared] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const chosen = networks.filter((n) => keys.includes(n.key));
  const ready = chosen.length > 0 && basis !== null && by.trim() !== '' && ai !== null && declared;
  const scanned = networks.every((n) => n.status === 'legacy' || n.status === 'authorized');

  const send = async (allow: boolean) => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      onSaved(
        await api.setScanAuth(
          networkId,
          allow ? { keys, allow, declared, basis: basis ?? undefined, authorized_by: by.trim(), reference: ref.trim(), ai_allowed: ai ?? false } : { keys: networks.map((n) => n.key), allow },
        ),
      );
    } catch (e) {
      setErr(
        e instanceof ApiError && e.status === 403
          ? t('O seu papel nesta rede não permite responder.')
          : t('Não consegui gravar a resposta. Tente de novo.'),
      );
      setBusy(false);
    }
  };

  return (
    <>
      <p className="mt-2 text-[12.5px] leading-snug text-[#6E6E73]">
        {t(
          'Varrer é perguntar a cada endereço da rede quem está ali e quais portas estão abertas. Em rede de outra pessoa ou empresa, isso só pode ser feito com autorização. A sua resposta fica guardada com o seu usuário, a data e a hora.',
        )}{' '}
        {networks.every((n) => n.status === 'pending') && <b className="font-semibold text-[#1D1D1F]">{t('Nada foi varrido até agora.')}</b>}
      </p>
      <div className="mt-3 rounded-[10px] border border-[#E5E5EA] bg-white px-3 py-2 text-[12.5px] text-[#1D1D1F]">
        {networks.length > 1 && (
          <div className="mb-1 text-[11.5px] text-[#6E6E73]">{t('O agente encontrou mais de uma rede. Desmarque as que não foram autorizadas:')}</div>
        )}
        {networks.map((n) =>
          networks.length > 1 ? (
            <label key={n.key} className="flex items-center gap-2 py-0.5">
              <input
                type="checkbox"
                checked={keys.includes(n.key)}
                onChange={(e) => setKeys((k) => (e.target.checked ? [...k, n.key] : k.filter((x) => x !== n.key)))}
              />
              {netDetail(n, t)}
            </label>
          ) : (
            <div key={n.key}>{netDetail(n, t)}</div>
          ),
        )}
      </div>
      {chosen.some((n) => !n.gateway_mac) && (
        <p className="mt-2 rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12px] leading-snug text-[#8A4B00]">
          {t(
            'O agente não conseguiu identificar o roteador, só a faixa de endereços. Outra rede com a mesma faixa seria tratada como esta. Se levar o agente para outro lugar, retire esta autorização antes.',
          )}
        </p>
      )}

      <Group title={t('Quem autorizou?')}>
        {(['own', 'written', 'verbal'] as ScanBasis[]).map((b) => (
          <Radio key={b} name="basis" checked={basis === b} onChange={() => setBasis(b)} label={t(basisLabel[b])} />
        ))}
        {basis === 'verbal' && (
          <p className="mt-1 text-[12px] leading-snug text-[#C46A00]">
            {t('Peça um e-mail confirmando antes de continuar. Se houver um problema depois, a autorização de boca é difícil de provar.')}
          </p>
        )}
        <div className="mt-2 grid grid-cols-2 gap-3 text-[12px] text-[#6E6E73]">
          <label>
            {t('Nome e cargo de quem autorizou')}
            <input className={field} value={by} maxLength={120} onChange={(e) => setBy(e.target.value)} />
          </label>
          <label>
            {t('Onde está o documento (opcional)')}
            <input className={field} value={ref} maxLength={200} placeholder={t('Ex.: contrato 12/2027, e-mail de 03/01')} onChange={(e) => setRef(e.target.value)} />
          </label>
        </div>
      </Group>

      <Group title={t('Pode enviar dados desta rede à Anthropic?')}>
        <p className="mb-1 text-[12px] leading-snug text-[#6E6E73]">
          {t(
            'Só acontece quando você usa Analisar aparelho ou Scan ativo: modelo, portas abertas e serviços do aparelho vão para a IA Claude, fora da empresa. A varredura funciona sem isso.',
          )}
        </p>
        <Radio name="ai" checked={ai === true} onChange={() => setAi(true)} label={t('Sim, isso também foi autorizado')} />
        <Radio name="ai" checked={ai === false} onChange={() => setAi(false)} label={t('Não, ou não sei. Bloquear a IA nesta rede')} />
      </Group>

      <label className="mt-4 flex items-start gap-2 text-[13px] font-semibold text-[#1D1D1F]">
        <input type="checkbox" className="mt-[3px]" checked={declared} onChange={(e) => setDeclared(e.target.checked)} />
        {t('Declaro que tenho autorização para varrer esta rede')}
      </label>
      {err && (
        <p role="alert" className="mt-3 text-[12px] text-[#D70015]">
          {err}
        </p>
      )}
      <div className="mt-5 flex items-center justify-end gap-2">
        {!scanned && (
          <button type="button" className={`${btn} mr-auto`} disabled={busy} onClick={() => void send(false)}>
            {t('Não tenho autorização')}
          </button>
        )}
        <button type="button" className={btn} onClick={onCancel}>
          {t(scanned ? 'Cancelar' : 'Responder depois')}
        </button>
        <button type="button" className={btnPrimary} disabled={!ready || busy} onClick={() => void send(true)}>
          {t(scanned ? 'Salvar' : 'Autorizar e varrer')}
        </button>
      </div>
    </>
  );
}

const statusText: Record<ScanAuth['status'], string> = {
  pending: 'Sem resposta: não é varrida',
  authorized: 'Autorizada',
  denied: 'Não autorizada: não é varrida',
  legacy: 'Varrida desde antes desta pergunta, sem registro de quem autorizou',
};
const statusColor: Record<ScanAuth['status'], string> = {
  pending: 'text-[#C46A00]',
  authorized: 'text-[#1F8A3B]',
  denied: 'text-[#D70015]',
  legacy: 'text-[#C46A00]',
};

function Records({
  api,
  networkId,
  canAnswer,
  onAsk,
  onChanged,
  onClose,
}: {
  api: Api;
  networkId: string;
  canAnswer: boolean;
  onAsk: (n: ScanAuth) => void;
  onChanged: (list: ScanAuth[]) => void;
  onClose: () => void;
}) {
  const { t, lang } = useLang();
  const [list, setList] = useState<ScanAuth[] | null>(null);
  const [revoking, setRevoking] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  useEffect(() => {
    let alive = true;
    api
      .scanAuth(networkId)
      .then((l) => alive && setList(l))
      .catch(() => alive && setErr(t('Não consegui falar com o servidor.')));
    return () => {
      alive = false;
    };
  }, [api, networkId, t]);
  const when = (iso: string) =>
    new Date(iso).toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });

  const revoke = async (key: string) => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      const l = await api.setScanAuth(networkId, { keys: [key], allow: false });
      setList(l);
      onChanged(l);
      setRevoking('');
    } catch {
      setErr(t('Não consegui gravar a resposta. Tente de novo.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <p className="mt-2 text-[12.5px] leading-snug text-[#6E6E73]">
        {t('Cada rede que o agente encontrou neste local e quem autorizou a varredura. As respostas anteriores continuam na Auditoria.')}
      </p>
      {list?.length === 0 && <p className="mt-4 text-[13px] text-[#6E6E73]">{t('Nenhuma rede encontrada pelo agente ainda.')}</p>}
      <ul className="mt-3 space-y-2" aria-label={t('Autorização da varredura')}>
        {(list ?? []).map((n) => (
          <li key={n.key} className="rounded-[10px] border border-[#E5E5EA] bg-white px-3 py-2.5 text-[12.5px] text-[#1D1D1F]">
            <div className="font-semibold">{netDetail(n, t)}</div>
            <div className={statusColor[n.status]}>{t(statusText[n.status])}</div>
            {n.status === 'authorized' && (
              <div className="mt-0.5 leading-snug text-[#3A3A3C]">
                {n.basis ? `${t(basisLabel[n.basis])} · ` : ''}
                {n.authorized_by}
                {n.reference ? ` · ${n.reference}` : ''}
                <br />
                {t('Envio de dados à Anthropic: ')}
                {n.ai_allowed ? t('autorizado') : t('bloqueado')}
              </div>
            )}
            {n.decided_at && (
              <div className="mt-0.5 text-[11.5px] text-[#86868B]">
                {t('Registrado por ')}
                {n.decided_by} · {when(n.decided_at)}
              </div>
            )}
            {canAnswer &&
              (revoking === n.key ? (
                <div className="mt-2">
                  <p className="leading-snug">{t('O ASM para de varrer esta rede e de enviar dados dela à IA. O que já foi encontrado continua guardado.')}</p>
                  <div className="mt-2 flex gap-2">
                    <button type="button" className={btn} onClick={() => setRevoking('')}>
                      {t('Cancelar')}
                    </button>
                    <button
                      type="button"
                      className="h-7 rounded-md bg-[#D70015] px-3 text-[13px] font-semibold text-white disabled:opacity-50"
                      disabled={busy}
                      onClick={() => void revoke(n.key)}
                    >
                      {t('Parar de varrer')}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="mt-2 flex gap-2">
                  <button type="button" className={btn} onClick={() => onAsk(n)}>
                    {t(n.status === 'legacy' ? 'Registrar quem autorizou…' : n.status === 'authorized' ? 'Alterar…' : 'Responder…')}
                  </button>
                  {(n.status === 'authorized' || n.status === 'legacy') && (
                    <button type="button" className={btn} onClick={() => setRevoking(n.key)}>
                      {t('Retirar autorização…')}
                    </button>
                  )}
                </div>
              ))}
          </li>
        ))}
      </ul>
      {err && (
        <p role="alert" className="mt-3 text-[12px] text-[#D70015]">
          {err}
        </p>
      )}
      <div className="mt-5 flex justify-end">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
      </div>
    </>
  );
}

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <fieldset className="mt-4">
      <legend className="mb-1 text-[13px] font-semibold text-[#1D1D1F]">{title}</legend>
      {children}
    </fieldset>
  );
}

function Radio({ name, label, checked, onChange }: { name: string; label: string; checked: boolean; onChange: () => void }) {
  return (
    <label className="flex cursor-pointer items-center gap-2 py-0.5 text-[13px] text-[#1D1D1F]">
      <input type="radio" name={name} checked={checked} onChange={onChange} />
      {label}
    </label>
  );
}
