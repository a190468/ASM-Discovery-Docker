import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { extra } from './extra';
import v085 from './v085-pt-en.json';

/**
 * Tradução PT-BR → EN no mesmo esquema do Lang.xojo_code do v0.8.5: a chave é
 * o próprio texto em português, e o dicionário vem dos 1.557 pares extraídos do
 * original (src/i18n/v085-pt-en.json). Textos novos da versão web ficam em
 * extra.ts; o original tem precedência.
 */
export type Lang = 'pt' | 'en';

const dict: Record<string, string> = { ...extra, ...(v085 as Record<string, string>) };

export function translate(lang: Lang, pt: string): string {
  if (lang === 'pt') return pt;
  return dict[pt] ?? pt;
}

/** Item da barra lateral no formato do original ("I|chave|rótulo" ou "S|SEÇÃO|"). */
export function sidebarLabel(lang: Lang, key: string): string {
  const parts = translate(lang, key).split('|');
  return (parts[0] === 'S' ? parts[1] : parts[2]) ?? '';
}

/**
 * Traduz uma linha da linha do tempo, que o servidor manda em PT-BR (textos do
 * EventTimelineView do original). Tenta o texto inteiro e depois os prefixos
 * conhecidos, mantendo os valores (IPs, portas) como estão.
 */
const linePrefixes = [
  'IP mudou: ',
  'Tipo detectado mudou: ',
  'MAC mudou: ',
  'Porta(s) aberta(s): ',
  'Porta(s) fechada(s): ',
  'Porta abriu e fechou: ',
  'Portas abriram e fecharam: ',
  'Autorizado por ',
];
export function translateLine(lang: Lang, text: string): string {
  if (lang === 'pt') return text;
  if (dict[text]) return dict[text];
  for (const p of linePrefixes) {
    if (text.startsWith(p)) return translate(lang, p) + text.slice(p.length);
  }
  let m = /^IP alternando \((\d+) trocas\): (.*)$/.exec(text);
  if (m) return `${translate(lang, 'IP alternando (')}${m[1]}${translate(lang, ' trocas): ')}${m[2]}`;
  m = /^Porta\(s\) abrindo e fechando \((.*)\): (.*)$/.exec(text);
  if (m) return `${translate(lang, 'Porta(s) abrindo e fechando (')}${m[1]}): ${m[2]}`;
  m = /^Registros juntados \(MAC privado: (.*)\)$/.exec(text);
  if (m) {
    const why = m[1]!.split(', ').map((w) => translate(lang, w)).join(', ');
    return `${translate(lang, 'Registros juntados')}${translate(lang, ' (MAC privado: ')}${why})`;
  }
  m = /^Análise de vulnerabilidade: (\d+) se aplica\(m\), (\d+) provável\(is\), de (\d+) CVE\(s\) candidata\(s\)$/.exec(text);
  if (m) return `${translate(lang, 'Análise de vulnerabilidade: ')}${m[1]}${translate(lang, ' se aplica(m), ')}${m[2]}${translate(lang, ' provável(is), de ')}${m[3]}${translate(lang, ' CVE(s) candidata(s)')}`;
  m = /^Scan ativo: (\d+) alta\(s\), (\d+) média\(s\), (\d+) verificações$/.exec(text);
  if (m) return `${translate(lang, 'Scan ativo: ')}${m[1]}${translate(lang, ' alta(s), ')}${m[2]}${translate(lang, ' média(s), ')}${m[3]}${translate(lang, ' verificações')}`;
  m = /^Saiu e voltou à rede (\d+) vezes$/.exec(text);
  if (m) return `${translate(lang, 'Saiu e voltou à rede ')}${m[1]}${translate(lang, ' vezes')}`;
  return text;
}

type Ctx = { lang: Lang; setLang: (l: Lang) => void; t: (pt: string) => string };
const LangContext = createContext<Ctx>({ lang: 'pt', setLang: () => {}, t: (s) => s });

const storageKey = 'asm.lang';

function initialLang(): Lang {
  try {
    return localStorage.getItem(storageKey) === 'en' ? 'en' : 'pt';
  } catch {
    return 'pt';
  }
}

export function LangProvider({ children, initial }: { children: ReactNode; initial?: Lang }) {
  const [lang, setLangState] = useState<Lang>(initial ?? initialLang);
  const setLang = useCallback((l: Lang) => {
    setLangState(l);
    try {
      localStorage.setItem(storageKey, l);
    } catch {
      /* modo privado: só não lembra */
    }
    document.documentElement.lang = l === 'pt' ? 'pt-BR' : 'en';
  }, []);
  const value = useMemo(() => ({ lang, setLang, t: (pt: string) => translate(lang, pt) }), [lang, setLang]);
  return <LangContext.Provider value={value}>{children}</LangContext.Provider>;
}

export function useLang(): Ctx {
  return useContext(LangContext);
}
