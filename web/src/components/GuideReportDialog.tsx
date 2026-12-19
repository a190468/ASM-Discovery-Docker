import { useEffect, useRef, useState } from 'react';
import { guideReportURL, type Api, type GuideRun } from '../api';
import { useLang, type Lang } from '../i18n/i18n';
import { Modal, btn, btnPrimary } from './Dialogs';

function fmt(iso: string, lang: Lang): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(lang === 'en' ? 'en-US' : 'pt-BR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Relatório A4 do Guia (GuideReport da v0.8.5): pré-visualização da página
 * que o servidor monta com a foto da conclusão, com imprimir/salvar em PDF
 * (diálogo de impressão do navegador) e baixar o .html.
 */
export function GuideReportDialog({ api, networkId, onClose }: { api: Api; networkId: string; onClose: () => void }) {
  const { t, lang } = useLang();
  const [runs, setRuns] = useState<GuideRun[] | null>(null);
  const [run, setRun] = useState<number | null>(null);
  const [rlang, setRlang] = useState<Lang>(lang);
  const [error, setError] = useState<string | null>(null);
  const frame = useRef<HTMLIFrameElement>(null);

  useEffect(() => {
    api
      .guideRuns(networkId)
      .then((r) => {
        setRuns(r.runs);
        if (r.runs.length > 0) setRun(r.runs[0]!.id);
      })
      .catch(() => setError(t('Não consegui falar com o servidor.')));
  }, [api, networkId, t]);

  const cur = runs?.find((r) => r.id === run);
  const src = run ? guideReportURL(networkId, run, rlang) : '';

  return (
    <Modal label={t('Relatório da verificação')} onClose={onClose} width={900}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold text-[#1D1D1F]">{t('Relatório da verificação')}</h2>
          <p className="mt-0.5 text-[12.5px] text-[#3A3A3C]">
            {t(
              'Uma página A4 para o técnico e o cliente assinarem. Mostra a rede como estava na conclusão, com o técnico e o cliente daquele dia. Para um retrato novo, conclua a verificação de novo.',
            )}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {runs && runs.length > 1 && (
            <select
              aria-label={t('Verificação')}
              className="rounded-lg border border-[#D0D0D6] bg-white px-2 py-1 text-[12.5px]"
              value={run ?? ''}
              onChange={(e) => setRun(Number(e.target.value))}
              data-testid="guide-report-run"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {fmt(r.done_at, lang)} · {r.ok_count}/{r.total} · {r.technician || r.username}
                </option>
              ))}
            </select>
          )}
          <div
            className="flex rounded-lg border border-[#D0D0D6] bg-white p-0.5 text-[12px] font-semibold"
            role="group"
            aria-label={t('Idioma do relatório')}
          >
            {(['pt', 'en'] as const).map((l) => (
              <button
                key={l}
                type="button"
                aria-pressed={rlang === l}
                onClick={() => setRlang(l)}
                className={`rounded-md px-2 py-0.5 ${rlang === l ? 'bg-[#007AFF] text-white' : 'text-[#3A3A3C]'}`}
              >
                {l.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="mt-3 h-[62vh] overflow-hidden rounded-xl border border-[#D0D0D6] bg-[#E4E6EB]">
        {error && <p className="p-4 text-[13px] text-[#C46A00]">{error}</p>}
        {runs && runs.length === 0 && (
          <p className="p-4 text-[13px] text-[#6E6E73]">
            {t('Ainda não há verificação concluída nesta rede. Conclua o Guia para gerar o relatório.')}
          </p>
        )}
        {src && (
          <iframe
            ref={frame}
            src={src}
            title={t('Pré-visualização do relatório')}
            className="h-full w-full border-0"
            data-testid="guide-report-frame"
          />
        )}
      </div>
      {cur && (
        <p className="mt-2 text-[12px] text-[#6E6E73]">
          {t(
            'Para PDF: clique em Imprimir e escolha "Salvar como PDF" no destino. Deixe as margens no padrão e ligue "Gráficos de fundo" para sair com as cores.',
          )}
        </p>
      )}

      <div className="mt-3 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onClose}>
          {t('Fechar')}
        </button>
        {cur && (
          <a
            className={btn + ' inline-flex items-center'}
            href={guideReportURL(networkId, cur.id, rlang, true)}
            download
            data-testid="guide-report-download"
          >
            {t('Baixar .html')}
          </a>
        )}
        {cur && (
          <button
            type="button"
            className={btnPrimary}
            onClick={() => frame.current?.contentWindow?.print()}
            data-testid="guide-report-print"
          >
            {t('Imprimir ou salvar PDF')}
          </button>
        )}
      </div>
    </Modal>
  );
}
