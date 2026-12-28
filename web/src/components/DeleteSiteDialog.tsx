import { useState, type ReactNode } from 'react';
import { ApiError, type Api, type DeletedSite, type Site } from '../api';
import { useLang } from '../i18n/i18n';
import { btn, Modal } from './Dialogs';

/**
 * Excluir rede: apaga o local de vez, com tudo dentro. Pede o nome digitado e
 * oferece exportar antes, que é a única forma de voltar atrás. Quando não dá
 * para excluir, explica o que fazer no lugar.
 */
export function DeleteSiteDialog({
  api,
  site,
  onExport,
  onDeleted,
  onClose,
}: {
  api: Api;
  site: Site;
  onExport: () => void;
  onDeleted: (r: DeletedSite) => void;
  onClose: () => void;
}) {
  const { t } = useLang();
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const match = typed.trim() === site.name.trim();

  const message = (e: unknown): string => {
    switch (e instanceof ApiError ? e.code : '') {
      case 'last_site':
        return t('Este é o único local ativo. Crie ou desarquive outro antes de excluir.');
      case 'has_agents':
        return t('Um agente foi ligado a esta rede. Remova o agente antes de excluir.');
      case 'name_mismatch':
        return t('O nome da rede mudou. Feche, abra de novo e confira.');
      default:
        return t('Não consegui excluir a rede. Nada foi apagado.');
    }
  };
  const go = async () => {
    if (busy || !match) return;
    setBusy(true);
    setErr('');
    try {
      onDeleted(await api.deleteSite(site.id, typed.trim()));
    } catch (e) {
      setErr(message(e));
      setBusy(false);
    }
  };

  const frame = (children: ReactNode) => (
    <Modal label={t('Excluir rede')} onClose={onClose} width={500}>
      <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Excluir rede')}</h2>
      <p className="mt-0.5 text-[12px] text-[#6E6E73]">{site.name}</p>
      {children}
    </Modal>
  );

  if (site.delete_block) {
    return frame(
      <>
        <p className="mt-4 text-[13px] leading-5 text-[#1D1D1F]">
          {site.delete_block === 'main'
            ? t('Esta é a rede principal, criada na instalação do servidor. É nela que o agente deste servidor entra, então ela não pode ser excluída. Para tirá-la da lista, use Arquivar rede.')
            : t('Esta rede tem agente ligado, e ele continuaria mandando dados. Remova o agente antes: abra esta rede e, no seletor de rede, clique em Agentes deste local… > Remover….')}
        </p>
        <div className="mt-5 flex justify-end">
          <button type="button" className={btn} onClick={onClose}>
            {t('Entendi')}
          </button>
        </div>
      </>,
    );
  }

  return frame(
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void go();
      }}
    >
      <div className="mt-4 flex flex-col gap-2 text-[13px] leading-5 text-[#1D1D1F]">
        <p className="rounded-lg bg-[#FFE5E3] px-3 py-2 text-[#A10010]">
          {t('Apaga esta rede do servidor para sempre: ')}
          <b>
            {site.routers}
            {site.routers === 1 ? t(' roteador') : t(' roteadores')}
            {t(' e ')}
            {site.devices}
            {site.devices === 1 ? t(' aparelho') : t(' aparelhos')}
          </b>
          {t(', com nomes, notas, histórico, riscos, autorizados, indicadores e relatórios do Guia. Não dá para desfazer.')}
        </p>
        <p className="text-[12.5px] text-[#424245]">
          {t('As outras redes não mudam, mesmo que tenham aparelhos com os mesmos IPs. Ficam só o registro na Auditoria e o valor já gasto com a IA.')}
        </p>
        {site.agents > 0 && (
          <p className="rounded-lg bg-[#FFF2DF] px-3 py-2 text-[12.5px] text-[#7A4300]">
            {t('Um agente de outro local ainda enxerga um roteador desta rede. O que ele encontrar na próxima varredura aparece de novo, sem o histórico, no local dele.')}
          </p>
        )}
        <div className="flex items-center justify-between gap-3 rounded-lg bg-[#F2F2F7] px-3 py-2">
          <p className="text-[12.5px] text-[#424245]">
            {t('Quer poder voltar atrás? Baixe antes o arquivo da rede. Com ele, Importar rede traz tudo de volta.')}
          </p>
          <button type="button" className={`${btn} shrink-0`} onClick={onExport}>
            {t('Exportar antes…')}
          </button>
        </div>
        <label htmlFor="site-delete-name" className="mt-1">
          {t('Para confirmar, digite o nome da rede: ')}
          <b>{site.name}</b>
        </label>
        <input
          id="site-delete-name"
          autoComplete="off"
          value={typed}
          maxLength={64}
          onChange={(e) => setTyped(e.target.value)}
          className="h-8 w-full rounded-md border border-[#D2D2D7] bg-white px-3 text-[13px] text-[#1D1D1F] outline-none focus:border-[#1E7BFF] focus:ring-2 focus:ring-[#1E7BFF]/25"
        />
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
          type="submit"
          disabled={!match || busy}
          className="h-7 rounded-md bg-[#D70015] px-3 text-[13px] font-semibold text-white hover:bg-[#B80012] disabled:opacity-50"
        >
          {busy ? t('Excluindo…') : t('Excluir para sempre')}
        </button>
      </div>
    </form>,
  );
}
