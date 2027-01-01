import type { Device } from './api';

/**
 * Criticidade do aparelho para a empresa, em duas perguntas simples: o que
 * acontece se ele parar e qual é o estrago se os dados dele vazarem. Mede o
 * tamanho do estrago, não a chance de ter problema (isso é Riscos da rede);
 * por isso nenhum nível usa vermelho.
 */
export type Criticality = 'high' | 'medium' | 'low' | '';

const label = { high: 'Alta', medium: 'Média', low: 'Baixa', '': 'Não informada' };
const cls = {
  high: 'bg-[#FFF2DF] text-[#8A4B00]',
  medium: 'bg-[#E8F1FF] text-[#1F5FBF]',
  low: 'bg-[#EEF0F4] text-[#6E6E73]',
  '': 'bg-[#F2F2F7] text-[#6E6E73]',
};

/** level: campo com o nível; note: campo com o texto curto do nível. */
export interface CriticalityQuestion {
  level: 'criticality' | 'leak';
  note: 'impact' | 'leak_data';
  question: string;
  help: Record<Criticality, string>;
  /** Nome curto na ficha e o rótulo do texto. */
  short: string;
  noteLabel: string;
  notePlaceholder: string;
}

const unknown = 'Ainda não sei. Pergunte a quem usa o aparelho e volte aqui depois.';

export const criticalityQuestions: CriticalityQuestion[] = [
  {
    level: 'criticality',
    note: 'impact',
    question: 'Se este aparelho parar, o que acontece na empresa?',
    help: {
      high: 'A empresa para ou deixa de atender os clientes. Ex.: roteador principal, servidor do sistema, computador do caixa.',
      medium: 'Uma pessoa ou um setor para, e o resto continua. Ex.: impressora do financeiro, computador de um funcionário.',
      low: 'O trabalho continua, e o conserto pode esperar alguns dias. Ex.: TV da recepção, celular de visitante.',
      '': unknown,
    },
    short: 'Se parar',
    noteLabel: 'O que para?',
    notePlaceholder: 'ex.: as vendas no caixa',
  },
  {
    level: 'leak',
    note: 'leak_data',
    question: 'Se os dados dele vazarem, qual é o estrago?',
    help: {
      high: 'Expõe dados de clientes ou funcionários, senhas ou contas da empresa. Ex.: servidor de arquivos, computador do financeiro, gravador das câmeras.',
      medium: 'Expõe informação interna, com dano limitado. Ex.: computador com planilhas do dia a dia, impressora que guarda documentos.',
      low: 'Não guarda nada importante. Ex.: TV da recepção, lâmpada inteligente.',
      '': unknown,
    },
    short: 'Se os dados vazarem',
    noteLabel: 'Que dados?',
    notePlaceholder: 'ex.: cadastro e CPF dos clientes',
  },
];

export function criticalityLabel(c: Criticality | undefined): string {
  return label[c ?? ''];
}

export function criticalityClass(c: Criticality | undefined): string {
  return cls[c ?? ''];
}

export const criticalityOrder: Criticality[] = ['high', 'medium', 'low', ''];

/** Perguntas com resposta Alta: uma já basta para o selo da lista. */
export function highQuestions(d: Device): CriticalityQuestion[] {
  return criticalityQuestions.filter((q) => d[q.level] === 'high');
}
