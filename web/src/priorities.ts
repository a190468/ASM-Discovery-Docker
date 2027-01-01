import type { Priorities, PriorityClass, PriorityItem } from './api';

/**
 * Textos da fila de prioridades. A regra roda no servidor (pacote priority);
 * aqui cada resposta dela vira frase simples, sem sigla, para o técnico que
 * não é de segurança. São textos fixos: nada aqui vem de IA.
 */
type T = (pt: string) => string;

export const priorityOrder: PriorityClass[] = ['act', 'attend', 'track_star', 'track'];

export const priorityLabel: Record<PriorityClass, string> = {
  act: 'Corrigir agora',
  attend: 'Corrigir em breve',
  track_star: 'Acompanhar de perto',
  track: 'Manutenção normal',
};

export const priorityColor: Record<PriorityClass, string> = {
  act: '#D70015',
  attend: '#B25E00',
  track_star: '#1F5FBF',
  track: '#6E6E73',
};

export const priorityAction: Record<PriorityClass, string> = {
  act: 'Atualize o aparelho hoje. Se não der, tire-o da rede ou bloqueie o acesso a ele até corrigir.',
  attend: 'Não espere a manutenção normal: marque a correção para os próximos dias.',
  track_star: 'Pode esperar a manutenção normal, mas atualize os dados toda semana: se surgir ataque, o item sobe.',
  track: 'Corrija na próxima atualização de rotina.',
};

const levelWord = { high: 'Alta', medium: 'Média', low: 'Baixa', '': 'não informada' } as const;

/** Frase do item: o que há de errado e o que está em jogo. */
export function priorityReason(it: PriorityItem, t: T): string {
  const has = it.confirmed ? 'Tem uma falha' : 'Pode ter uma falha';
  const how = {
    active: ' que já está sendo usada em ataques',
    poc: ' com forma de ataque já publicada',
    none: it.exploitation_basis === 'assumed' ? ' conhecida' : ' conhecida, sem ataque registrado',
  }[it.exploitation];
  let s = t(has) + t(how) + '.';
  if (it.stop === 'high') s += ' ' + (it.stop_note ? t('Se ele parar, para também: ') + it.stop_note + '.' : t('Se ele parar, a empresa para.'));
  if (it.leak === 'high')
    s += ' ' + (it.leak_note ? t('Se os dados vazarem, expõe: ') + it.leak_note + '.' : t('Os dados dele são sigilosos.'));
  return s;
}

export interface PriorityWhy {
  question: string;
  answer: string;
  source: string;
}

/** AAAA-MM-DD no formato do idioma. */
const day = (iso: string, lang: string) => (lang === 'pt' ? iso.slice(0, 10).split('-').reverse().join('/') : iso.slice(0, 10));

const pct = (v: number, lang: string) =>
  new Intl.NumberFormat(lang === 'pt' ? 'pt-BR' : 'en', { style: 'percent', maximumFractionDigits: 1 }).format(v);

/** "Por que está aqui": as perguntas da regra, a resposta e de onde ela veio. */
export function priorityWhy(it: PriorityItem, t: T, lang: string): PriorityWhy[] {
  const assumed = t('sem dado: contei o pior caso');
  const impact = { cisa: t('avaliação da CISA'), cvss: t('características da falha (CVSS)'), assumed }[it.impact_basis];
  return [
    {
      question: t('Já é usada em ataques?'),
      answer: t({ active: 'Sim', poc: 'Não há registro, mas a forma de atacar é pública', none: 'Não há registro' }[it.exploitation]),
      source: {
        kev: t('lista de falhas em uso por atacantes (KEV, da CISA)') + (it.kev_added ? t(', desde ') + day(it.kev_added, lang) : ''),
        cisa: t('avaliação da CISA'),
        assumed: t('ainda sem avaliação da CISA'),
      }[it.exploitation_basis],
    },
    { question: t('Dá para atacar em massa, com programas automáticos?'), answer: t(it.automatable ? 'Sim' : 'Não'), source: impact },
    {
      question: t('Quem ataca toma o controle total?'),
      answer: t(it.total_impact ? 'Sim' : 'Não, só uma parte'),
      source: impact,
    },
    {
      question: t('O aparelho é importante para a empresa?'),
      answer: t(levelWord[it.importance]),
      source:
        t('se parar: ') + t(levelWord[it.stop]) + t(' · se os dados vazarem: ') + t(levelWord[it.leak]) +
        (it.importance_assumed ? t('. Sem resposta conta como média') : t('. Vale a pior')),
    },
    {
      question: t('Desempate'),
      answer: t(it.exposed ? 'Tem porta aberta para a internet' : 'Nenhuma porta aberta para a internet encontrada'),
      source: [
        it.epss != null
          ? t('chance de ataque em 30 dias (EPSS): ') + pct(it.epss, lang)
          : t('chance de ataque em 30 dias (EPSS): sem dado'),
        it.cvss != null
          ? t('gravidade (CVSS): ') + it.cvss.toFixed(1) + (it.cvss_source ? ` (${it.cvss_source})` : '')
          : t('gravidade (CVSS): sem nota'),
      ].join(' · '),
    },
  ];
}

/** Pior item de cada aparelho, para a etiqueta da lista. */
export function topByDevice(p: Priorities | null): Record<string, PriorityItem> {
  const out: Record<string, PriorityItem> = {};
  for (const it of p?.items ?? []) if (it.device_id) out[it.device_id] ??= it;
  return out;
}
