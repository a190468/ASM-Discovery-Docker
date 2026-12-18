import type { SessionLog as Log } from '../api';
import { useLang } from '../i18n/i18n';
import { sessionLogLines, type ProbeProgress } from '../sessionLog';

/**
 * Cartão "Log da sessão" no rodapé da lista (StatusCard + StatusLabel do
 * v0.8.5): bolinha verde, ou vermelha quando há erro, título e as linhas do
 * log em texto selecionável.
 */
export function SessionLog({ log, progress, error }: { log: Log | null; progress: ProbeProgress | null; error?: boolean }) {
  const { t, lang } = useLang();
  const lines = sessionLogLines(log, progress, lang);
  return (
    <section
      aria-label={t('Log da sessão')}
      data-testid="session-log"
      className="shrink-0 border-t border-[#DCDCE1] bg-[#F5F5F7] px-5 pt-2 pb-3"
    >
      <div className="rounded-[10px] border border-[#E5E5EA] bg-white px-4 pt-2.5 pb-3">
        <div className="flex items-center gap-2 border-b border-[#EDEDF0] pb-2 text-[12.5px] font-semibold text-[#1D1D1F]">
          <span className={`h-2 w-2 rounded-full ${error ? 'bg-[#FF3B30]' : 'bg-[#34C759]'}`} />
          {t('Log da sessão')}
        </div>
        <div className="mt-2 max-h-24 overflow-y-auto text-[11px] leading-[1.45] text-[#3A3A3C] select-text" role="log" aria-live="polite">
          {lines.map((l, i) => (
            <p key={i}>{l}</p>
          ))}
        </div>
      </div>
    </section>
  );
}
