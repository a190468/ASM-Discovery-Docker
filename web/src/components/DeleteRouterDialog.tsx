import { useState } from 'react';
import { ApiError, type Api, type DeletedSite, type Site, type SiteRouter } from '../api';
import { useLang } from '../i18n/i18n';
import { btn, Modal } from './Dialogs';
import { routerDetail, routerName } from './NewRouterDialog';

/** Remover esta faixa: tira um roteador e os aparelhos dele da rede, de vez. O resto da rede fica. */
export function DeleteRouterDialog({
  api,
  site,
  router,
  onExport,
  onDeleted,
  onClose,
}: {
  api: Api;
  site: Site;
  router: SiteRouter;
  onExport: () => void;
  onDeleted: (r: DeletedSite) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const go = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try {
      onDeleted(await api.deleteRouter(site.id, router.id));
    } catch (e) {
      setErr(
        e instanceof ApiError && e.code === 'router_in_use'
          ? t('O agente voltou a ver esta faixa. Ela não pode ser removida agora.')
          : t('Não consegui remover a faixa. Nada foi apagado.'),
      );
      setBusy(false);
    }
  };
  return (
    <Modal label={t('Remover esta faixa')} onClose={onClose} width={500}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Remover esta faixa')}</h2>
      <p className="mt-0.5 text-[12px] text-[#6E6E73]">{routerDetail(router, t) || routerName(router)}</p>
      <div className="mt-4 flex flex-col gap-2 text-[13px] leading-5 text-[#1D1D1F]">
        <p className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[#A10010]">
          {t('Sai da rede ')}
          <b>{site.name}</b>
          {t(' para sempre: ')}
          <b>
            {routerName(router)}
            {t(' e ')}
            {router.devices}
            {router.devices === 1 ? t(' aparelho') : t(' aparelhos')}
          </b>
          {t(', com nomes, notas, histórico e riscos. Não dá para desfazer.')}
        </p>
        <p className="text-[12.5px] text-[#424245]">
          {t('O resto da rede não muda, nem as outras redes que tenham a mesma faixa. Os indicadores e relatórios já gravados ficam como estão.')}
        </p>
        <div className="flex items-center justify-between gap-3 rounded-lg bg-[#F2F2F7] px-3 py-2">
          <p className="text-[12.5px] text-[#424245]">{t('Quer poder voltar atrás? Baixe antes o arquivo da rede.')}</p>
          <button type="button" className={`${btn} shrink-0`} onClick={onExport}>
            {t('Exportar antes…')}
          </button>
        </div>
      </div>
      {err && (
        <p role="alert" className="mt-3 text-[12px] text-[#D70015]">
          {err}
        </p>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Cancelar')}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void go()}
          className="h-7 rounded-md bg-[#D70015] px-3 text-[13px] font-semibold text-white hover:bg-[#B80012] disabled:opacity-50"
        >
          {busy ? t('Removendo…') : t('Remover para sempre')}
        </button>
      </div>
    </Modal>
  );
}
