import { useState, type ReactNode } from 'react';
import { ApiError, type Api, type Site, type SiteRouter } from '../api';
import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/** Nome mostrado de um roteador: apelido, sub-rede ou IP do gateway. */
export function routerName(r: Pick<SiteRouter, 'id' | 'nickname' | 'subnet' | 'gateway_ip'>): string {
  return r.nickname || r.subnet || r.gateway_ip || r.id;
}

/** "Sub-rede · roteador MAC (fabricante)", como no NewNetworkWindow da v0.8.5. */
export function routerDetail(r: SiteRouter, t: (s: string) => string): string {
  const mac = r.gateway_mac ? `${t('roteador')} ${r.gateway_mac}${r.vendor ? ` (${r.vendor})` : ''}` : '';
  return [r.subnet, mac].filter(Boolean).join(' · ');
}

/** "Visto por raspberry em eth0.20 (VLAN 20)"; vazio sem escopo. */
export function routerSeenBy(r: SiteRouter, t: (s: string) => string): string {
  const parts = (r.scopes ?? []).map(
    (s) => `${s.hostname || s.agent_id} ${t('em')} ${s.interface}${s.vlan_id ? ` (VLAN ${s.vlan_id})` : ''}`,
  );
  return parts.length ? `${t('Visto por ')}${parts.join(', ')}` : '';
}

const select =
  'h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25 disabled:bg-[#F2F2F7] disabled:text-[#8E8E93]';

/**
 * Faixa no topo quando o agente achou um roteador que o local ainda não
 * conhecia. Só o admin do local responde.
 */
export function NewRouterBanner({ router, more, canAnswer, onAnswer }: { router: SiteRouter; more: number; canAnswer: boolean; onAnswer: () => void }) {
  const { t } = useLang();
  return (
    <div role="status" className="flex items-center gap-3 border-b border-[#F5D48A] bg-[#FFF6E0] px-5 py-2 text-[12.5px] text-[#5C4400]">
      <span aria-hidden className="text-[15px]">
        ⚠︎
      </span>
      <div className="min-w-0 flex-1">
        <span className="font-semibold">{t('Roteador novo nesta rede')}</span>
        {': '}
        {routerDetail(router, t) || routerName(router)}
        {more > 0 ? ` (+${more})` : ''}
        {'. '}
        {canAnswer ? t('Diga se é um roteador a mais ou se entrou no lugar de outro.') : t('O admin da rede diz se é um roteador a mais ou se entrou no lugar de outro.')}
      </div>
      {canAnswer && (
        <button type="button" className={btn} onClick={onAnswer}>
          {t('Responder…')}
        </button>
      )}
    </div>
  );
}

type Choice = 'extra' | 'replaced' | 'other';

/**
 * "Roteador novo nesta rede" (NewNetworkWindow da v0.8.5, no modelo central
 * do Marco 2): o roteador já entrou na rede do agente; o admin diz se é um a
 * mais, se substituiu um roteador já cadastrado (junta histórico e aparelhos)
 * ou se é de outro local (move).
 */
export function NewRouterDialog({
  api,
  networkId,
  router,
  routers,
  sites,
  onDone,
  onClose,
}: {
  api: Api;
  networkId: string;
  router: SiteRouter;
  /** Todos os roteadores do local, o novo inclusive. */
  routers: SiteRouter[];
  /** Locais em que o usuário pode mover o roteador (admin, ativos, sem o atual). */
  sites: Site[];
  onDone: (msg: string) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const others = routers.filter((r) => r.id !== router.id);
  const [choice, setChoice] = useState<Choice>('extra');
  const [oldId, setOldId] = useState(others[0]?.id ?? '');
  const [dest, setDest] = useState(sites[0]?.id ?? '');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const confirm = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      if (choice === 'extra') {
        await api.confirmRouter(networkId, router.id);
        onDone(t('Roteador confirmado como um a mais nesta rede.'));
      } else if (choice === 'replaced') {
        const r = await api.replaceRouter(networkId, router.id, oldId);
        onDone(
          `${t('Roteadores juntados: ')}${r.merged}${t(' aparelho(s) reconhecido(s) pelo MAC e ')}${r.moved}${t(' aparelho(s) novo(s).')}`,
        );
      } else {
        await api.moveRouter(networkId, router.id, dest);
        onDone(`${t('Roteador movido para ')}${sites.find((s) => s.id === dest)?.name ?? dest}.`);
      }
    } catch (e) {
      setErr(
        e instanceof ApiError && e.code === 'router_exists'
          ? t('A rede de destino já tem este mesmo roteador. Para não misturar os aparelhos, ele não foi movido. Se esta for só uma cópia, use Remover esta faixa.')
          : t('Não consegui gravar a resposta. Tente de novo.'),
      );
      setBusy(false);
    }
  };

  const option = (value: Choice, title: string, help: string, disabled = false, extra?: ReactNode) => (
    <label
      className={`block rounded-[10px] border px-3 py-2.5 ${choice === value ? 'border-[#1E7BFF] bg-white' : 'border-[#D2D2D7] bg-white/60'} ${
        disabled ? 'opacity-50' : 'cursor-pointer'
      }`}
    >
      <div className="flex items-start gap-2.5">
        <input
          type="radio"
          name="new-router"
          className="mt-[3px]"
          checked={choice === value}
          disabled={disabled}
          onChange={() => setChoice(value)}
        />
        <div className="min-w-0 flex-1">
          <div className="text-[13px] font-semibold text-[#1D1D1F]">{title}</div>
          <div className="mt-0.5 text-[11.5px] leading-snug text-[#6E6E73]">{help}</div>
          {extra && <div className="mt-2">{extra}</div>}
        </div>
      </div>
    </label>
  );

  return (
    <Modal label={t('Roteador novo nesta rede')} onClose={onClose} width={520}>
      <h2 className="text-[17px] font-semibold text-[#1D1D1F]">{t('Roteador novo nesta rede')}</h2>
      <p className="mt-1 text-[12.5px] text-[#1D1D1F]">
        {routerDetail(router, t)}
        {' · '}
        {router.devices}
        {t(' aparelhos')}
      </p>
      {routerSeenBy(router, t) && <p className="text-[11.5px] text-[#6E6E73]">{routerSeenBy(router, t)}</p>}
      <p className="mt-2 text-[12.5px] leading-snug text-[#6E6E73]">
        {t(
          'O agente encontrou um roteador que esta rede ainda não conhecia. Ele já aparece na lista. Diga o que ele é, para o histórico dos aparelhos não ficar dividido em dois.',
        )}
      </p>
      <div className="mt-4 space-y-2">
        {option('extra', t('É um roteador a mais nesta rede'), t('Por exemplo, um segundo roteador ou uma rede de visitantes. Os dois continuam na lista, cada um com os seus aparelhos.'))}
        {option(
          'replaced',
          t('Substituiu um roteador que já estava cadastrado'),
          t(
            'O roteador antigo passa a ser reconhecido pelo MAC do novo e fica com o apelido e o histórico. Os aparelhos que o novo já viu são juntados aos mesmos aparelhos do antigo, pelo MAC.',
          ),
          others.length === 0,
          choice === 'replaced' && (
            <select aria-label={t('Roteador antigo')} className={select} value={oldId} onChange={(e) => setOldId(e.target.value)}>
              {others.map((r) => (
                <option key={r.id} value={r.id}>
                  {routerName(r)}
                  {r.gateway_mac ? ` · ${r.gateway_mac}` : ''}
                  {` · ${r.devices}${t(' aparelhos')}`}
                </option>
              ))}
            </select>
          ),
        )}
        {option(
          'other',
          t('É de outra rede'),
          t('O roteador vai com os aparelhos e o histórico. O agente que o enxerga continua nesta rede e passa a atender as duas.'),
          sites.length === 0,
          choice === 'other' && (
            <select aria-label={t('Rede de destino')} className={select} value={dest} onChange={(e) => setDest(e.target.value)}>
              {sites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          ),
        )}
      </div>
      {err && <p className="mt-3 text-[12px] text-[#D70015]">{err}</p>}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose} title={t('O aviso continua até alguém responder.')}>
          {t('Agora não')}
        </button>
        <button type="button" className={btnPrimary} disabled={busy} onClick={() => void confirm()}>
          {t('Confirmar')}
        </button>
      </div>
    </Modal>
  );
}
