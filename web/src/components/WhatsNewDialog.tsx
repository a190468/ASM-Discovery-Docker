import { useState, type ReactNode } from 'react';
import { useLang, type Lang } from '../i18n/i18n';
import { RELEASES, type NewsIcon, type Release } from '../whatsNew';
import { btnPrimary, Modal } from './Dialogs';

/** Ícones de linha (24×24) dos itens. */
const ICONS: Record<NewsIcon, ReactNode> = {
  shield: <path d="M12 3l7.5 2.7v5.6c0 4.6-3.1 7.9-7.5 9.7-4.4-1.8-7.5-5.1-7.5-9.7V5.7L12 3zM8.7 12l2.4 2.4 4.3-4.6" />,
  network: <path d="M9 3.5h6v5H9zM3 15.5h6v5H3zM15 15.5h6v5h-6zM12 8.5V12M6 15.5V12h12v3.5" />,
  device: <path d="M3.5 4.5h17v11.5h-17zM12 16v3.5M8 19.5h8" />,
  file: <path d="M6 3h8l4.5 4.5V21H6zM14 3v4.5h4.5M12.2 11v6M9.7 14.6l2.5 2.5 2.5-2.5" />,
  trash: <path d="M4 6.5h16M9 6.5V4h6v2.5M6 6.5l1 14h10l1-14M10 10.5v6M14 10.5v6" />,
  clock: <path d="M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5H8" />,
  people: <path d="M9 4.5a3.5 3.5 0 100 7 3.5 3.5 0 000-7zM2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M15.5 4.9a3.5 3.5 0 010 6.2M18 14.6c2.2.8 3.5 2.8 3.5 5.4" />,
  search: <path d="M10.5 4a6.5 6.5 0 100 13 6.5 6.5 0 000-13zM15.3 15.3L20.5 20.5" />,
  chart: <path d="M4 20.5h16M6.5 17v-5M12 17V5M17.5 17V9" />,
  check: <path d="M12 3a9 9 0 100 18 9 9 0 000-18zM8 12.2l2.8 2.8L16 9.5" />,
  spark: <path d="M12 3.5c.9 5.8 2.7 7.6 8.5 8.5-5.8.9-7.6 2.7-8.5 8.5-.9-5.8-2.7-7.6-8.5-8.5 5.8-.9 7.6-2.7 8.5-8.5z" />,
  star: <path d="M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9-4.3-4.1 5.9-.8z" />,
  bell: <path d="M5 17h14c-1.5-1.6-2-3-2-6.5a5 5 0 00-10 0C7 14 6.5 15.4 5 17zM10 20h4" />,
};

/** O desenho de novidades.svg (barra superior), com a cor do texto. */
function Sparkles() {
  return (
    <svg aria-hidden viewBox="0 0 18 18" fill="currentColor" className="h-[18px] w-[18px] shrink-0">
      <path d="M10.8 4.2c.5 3.6 1.4 4.6 5.2 5.2-3.8.6-4.7 1.6-5.2 5.2-.5-3.6-1.4-4.6-5.2-5.2 3.8-.6 4.7-1.6 5.2-5.2z" />
      <path d="M4.9 1.6c.3 2 .8 2.5 2.8 2.8-2 .3-2.5.8-2.8 2.8-.3-2-.8-2.5-2.8-2.8 2-.3 2.5-.8 2.8-2.8z" />
      <path d="M4.4 11.6c.2 1.6.7 2.1 2.3 2.3-1.6.2-2.1.7-2.3 2.3-.2-1.6-.7-2.1-2.3-2.3 1.6-.2 2.1-.7 2.3-2.3z" />
    </svg>
  );
}

function Line({ icon, className }: { icon: NewsIcon; className: string }) {
  return (
    <svg
      aria-hidden
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`shrink-0 ${className}`}
    >
      {ICONS[icon]}
    </svg>
  );
}

/** A data é só um dia, sem hora: lida e escrita em UTC para não mudar com o fuso. */
function dateText(date: string, lang: Lang): string {
  return new Intl.DateTimeFormat(lang === 'pt' ? 'pt-BR' : 'en-US', { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(`${date}T00:00:00Z`));
}

/** Novidades no desenho do "What's New" do app Vigia: versões à esquerda, o que mudou à direita. */
export function WhatsNewDialog({ onClose }: { onClose: () => void }) {
  const { t, lang } = useLang();
  const [selected, setSelected] = useState(0);
  const release = RELEASES[selected]!;
  const title = (r: Release) => (r.version ? `${t('Versão')} ${r.version}` : dateText(r.date, lang));
  const subtitle = (i: number) => (i === 0 ? t('Versão atual') : RELEASES[i]!.summary[lang]);
  return (
    <Modal label={t('Novidades')} onClose={onClose} width={720} flush>
      <div className="flex h-[640px] max-h-[calc(100vh-32px)] max-sm:flex-col">
        <nav
          aria-label={t('Versões')}
          className="w-[236px] shrink-0 overflow-y-auto border-r border-black/10 bg-[linear-gradient(160deg,#DAD9DB,#CDCDD8)] px-2.5 py-4 max-sm:max-h-[35%] max-sm:w-full max-sm:border-r-0 max-sm:border-b"
        >
          <div className="px-2.5 pb-1.5 text-[12px] font-bold text-[#5B5B60]">{t('Novidades')}</div>
          {RELEASES.map((r, i) => (
            <button
              key={r.date}
              type="button"
              aria-current={i === selected ? 'true' : undefined}
              onClick={() => setSelected(i)}
              className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left ${i === selected ? 'bg-[#BFC5E6]' : 'hover:bg-black/5'}`}
            >
              <span className="text-[#4A4A4F]">{i === 0 ? <Sparkles /> : <Line icon="clock" className="h-[18px] w-[18px]" />}</span>
              <span className="min-w-0">
                <span className="block text-[13px] leading-tight font-semibold text-[#1D1D1F]">{title(r)}</span>
                <span className="block text-[12px] leading-snug text-[#4F4F55]">{subtitle(i)}</span>
              </span>
            </button>
          ))}
        </nav>
        <div className="flex min-h-0 min-w-0 flex-1 flex-col px-7 pt-9 pb-5 max-sm:pt-5">
          {/* A chave recomeça a rolagem do topo ao trocar de versão. */}
          <div key={release.date} tabIndex={0} role="region" aria-label={title(release)} className="min-h-0 flex-1 overflow-y-auto outline-offset-2" data-testid="whatsnew-detail">
            <h2 className="text-[22px] leading-tight font-bold text-[#1D1D1F]">{title(release)}</h2>
            <p className="mt-1 text-[13px] text-[#6E6E73]">{release.version ? `${subtitle(selected)} · ${dateText(release.date, lang)}` : subtitle(selected)}</p>
            <ul className="mt-5 space-y-5 pb-4">
              {release.items.map((it) => (
                <li key={it.title.pt} className="flex gap-4">
                  <Line icon={it.icon} className="h-[26px] w-[26px] text-[#4A6CF0]" />
                  <div>
                    <h3 className="text-[13.5px] font-semibold text-[#1D1D1F]">{it.title[lang]}</h3>
                    <p className="mt-0.5 text-[13px] leading-snug text-[#6E6E73]">{it.text[lang]}</p>
                  </div>
                </li>
              ))}
            </ul>
          </div>
          <div className="flex justify-end border-t border-[#D8D8DD] pt-4">
            <button type="button" className={`${btnPrimary} min-w-[76px]`} onClick={onClose}>
              {t('Fechar')}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
