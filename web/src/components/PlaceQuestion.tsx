import { useEffect, useState } from 'react';
import type { Api, ScanAuth, ScanPlace, Site, SiteRouter } from '../api';
import { useLang } from '../i18n/i18n';
import { networkLabel } from '../model';
import { Group, Radio } from './FormParts';
import { routerName } from './NewRouterDialog';

const field =
  'mt-1 h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-2 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25';

/**
 * "Que rede é esta?": o agente vê um roteador que o ASM não conhece. Outro
 * lugar vira uma rede separada; senão, é uma rede já cadastrada, com o roteador
 * trocado ou um a mais. A rede que já tem este roteador é só sugerida: quem
 * confirma é o usuário.
 */
export function PlaceQuestion({
  api,
  homeId,
  networks,
  sites,
  onChange,
}: {
  api: Api;
  /** Rede do agente. */
  homeId: string;
  networks: ScanAuth[];
  sites: Site[];
  /** null enquanto a resposta está incompleta. */
  onChange: (p: ScanPlace | null) => void;
}) {
  const { t, lang } = useLang();
  const known = networks.flatMap((n) => n.known_in ?? []).filter((k, i, all) => all.findIndex((x) => x.id === k.id) === i);
  // Somar um roteador a outra rede, ou trocar um, é do admin dela.
  const mine = sites.filter((s) => !s.archived && (s.id === homeId || s.role === 'admin')).sort((a, b) => Number(b.id === homeId) - Number(a.id === homeId));
  const [choice, setChoice] = useState('');
  const [name, setName] = useState('');
  const [net, setNet] = useState(mine[0]?.id ?? '');
  const [how, setHow] = useState<'' | 'replaced' | 'extra'>('');
  const [routers, setRouters] = useState<SiteRouter[]>([]);
  const [old, setOld] = useState('');

  useEffect(() => {
    if (choice !== 'mine' || !net) return;
    let alive = true;
    setRouters([]);
    setOld('');
    api
      .siteRouters(net)
      .then((l) => {
        if (!alive) return;
        setRouters(l);
        setOld(l.length === 1 ? l[0]!.id : '');
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [api, choice, net]);

  const admin = mine.find((s) => s.id === net)?.role === 'admin';
  const canReplace = networks.length === 1 && routers.length > 0 && admin;
  const replaced = how === 'replaced' && canReplace;
  let place: ScanPlace | null = null;
  if (choice === 'new' && name.trim()) place = { new_name: name.trim() };
  else if (choice === 'mine' && net && how === 'extra') place = { network_id: net };
  else if (choice === 'mine' && net && replaced && old) place = { network_id: net, replaces: old };
  else if (choice.startsWith('known:')) place = { network_id: choice.slice(6) };
  const answer = JSON.stringify(place);
  useEffect(() => {
    onChange(JSON.parse(answer) as ScanPlace | null);
  }, [answer, onChange]);

  return (
    <Group title={t('Que rede é esta?')}>
      <p className="mb-1 text-[12px] leading-snug text-[#6E6E73]">
        {t('O ASM não conhece este roteador. A sua resposta evita misturar os aparelhos de lugares diferentes.')}
      </p>
      {known.map((k) => (
        <div key={k.id}>
          <Radio name="place" checked={choice === `known:${k.id}`} onChange={() => setChoice(`known:${k.id}`)} label={`${t('Parece ser: ')}${networkLabel(k, lang)}`} />
          {choice === `known:${k.id}` && (
            <p className="ml-6 text-[12px] leading-snug text-[#6E6E73]">
              {t('Ela já tem um roteador com este mesmo MAC. A varredura continua o histórico dela.')}
            </p>
          )}
        </div>
      ))}
      <Radio name="place" checked={choice === 'new'} onChange={() => setChoice('new')} label={t('É outro lugar. Criar uma rede separada')} />
      {choice === 'new' && (
        <label className="ml-6 block text-[12px] text-[#6E6E73]">
          {t('Nome da rede')}
          <input className={field} value={name} maxLength={64} placeholder={t('Ex.: Escritório da Maria')} onChange={(e) => setName(e.target.value)} />
        </label>
      )}
      <Radio name="place" checked={choice === 'mine'} disabled={mine.length === 0} onChange={() => setChoice('mine')} label={t('É uma rede que eu já tenho')} />
      {choice === 'mine' && (
        <div className="ml-6">
          <select aria-label={t('Rede já cadastrada')} className={`${field} mb-1`} value={net} onChange={(e) => setNet(e.target.value)}>
            {mine.map((s) => (
              <option key={s.id} value={s.id}>
                {networkLabel(s, lang)}
              </option>
            ))}
          </select>
          <Radio name="place-how" checked={replaced} disabled={!canReplace} onChange={() => setHow('replaced')} label={t('O roteador foi trocado por este')} />
          {!admin && <p className="ml-6 text-[12px] leading-snug text-[#6E6E73]">{t('Só o admin da rede pode dizer que o roteador foi trocado, porque isso junta os históricos.')}</p>}
          {replaced && (
            <div className="ml-6 text-[12px] leading-snug text-[#6E6E73]">
              {t('O histórico continua e os aparelhos são reconhecidos pelo MAC. Não dá para desfazer.')}
              {routers.length > 1 && (
                <select aria-label={t('Roteador antigo')} className={field} value={old} onChange={(e) => setOld(e.target.value)}>
                  <option value="">{t('Escolha o roteador antigo…')}</option>
                  {routers.map((r) => (
                    <option key={r.id} value={r.id}>
                      {routerName(r)}
                      {r.gateway_mac ? ` · ${r.gateway_mac}` : ''}
                    </option>
                  ))}
                </select>
              )}
            </div>
          )}
          <Radio name="place-how" checked={how === 'extra'} onChange={() => setHow('extra')} label={t('É um roteador a mais, no mesmo lugar')} />
        </div>
      )}
    </Group>
  );
}
