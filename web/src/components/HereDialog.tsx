import { useLang } from '../i18n/i18n';
import { btn, btnPrimary, Modal } from './Dialogs';

/** Ao entrar com outra rede aberta: "você está na rede X, quer mudar para ela?". */
export function HereDialog({ here, current, onSwitch, onStay }: { here: string; current: string; onSwitch: () => void; onStay: () => void }) {
  const { t } = useLang();
  return (
    <Modal label={t('Mudar de rede?')} onClose={onStay}>
      <h2 className="text-[17px] font-semibold text-[#1D1D1F]">
        {t('Mudar para ')}“{here}”?
      </h2>
      <p className="mt-2 text-[12.5px] leading-snug text-[#1D1D1F]">
        {t('O agente está agora em ')}
        <b>{here}</b>
        {t(', que é a rede sendo varrida. A tela está mostrando ')}
        <b>{current}</b>.
      </p>
      <p className="mt-2 text-[12.5px] leading-snug text-[#6E6E73]">
        {t('Mudar só troca o que você vê. Nenhum aparelho passa de uma rede para a outra.')}
      </p>
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" className={btn} onClick={onStay}>
          {t('Continuar nesta')}
        </button>
        <button type="button" className={btnPrimary} onClick={onSwitch}>
          {t('Mudar de rede')}
        </button>
      </div>
    </Modal>
  );
}

/** Rede sem agente (visitada ou importada): dá para consultar, mas o ASM não varre. */
export function ReadOnlyBanner({ lastScanAt }: { lastScanAt?: string }) {
  const { t, lang } = useLang();
  const at = lastScanAt
    ? new Date(lastScanAt).toLocaleString(lang === 'pt' ? 'pt-BR' : 'en', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
    : '';
  return (
    <div role="status" className="border-b border-[#CFE0F7] bg-[#EEF5FE] px-5 py-2 text-[12.5px] text-[#1D3B66]">
      <span className="font-semibold">{t('Rede só para consulta')}</span>
      {t(': nenhum agente está ligado a ela, então o ASM não varre aqui.')}
      {at && ` ${t('Os dados são da última varredura, ')}${at}.`} {t('Histórico e relatórios continuam disponíveis.')}
    </div>
  );
}
