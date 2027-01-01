/**
 * Criticidade do aparelho para a empresa, em linguagem simples. Mede o estrago
 * se ele parar, não a chance de ter problema (isso é Riscos da rede); por isso nenhum
 * nível usa vermelho.
 */
export type Criticality = 'high' | 'medium' | 'low' | '';

export const criticalityLevels: { id: Criticality; label: string; help: string; cls: string }[] = [
  {
    id: 'high',
    label: 'Alta',
    help: 'A empresa para ou deixa de atender os clientes. Ex.: roteador principal, servidor do sistema, computador do caixa.',
    cls: 'bg-[#FFF2DF] text-[#8A4B00]',
  },
  {
    id: 'medium',
    label: 'Média',
    help: 'Uma pessoa ou um setor para, e o resto continua. Ex.: impressora do financeiro, computador de um funcionário.',
    cls: 'bg-[#E8F1FF] text-[#1F5FBF]',
  },
  {
    id: 'low',
    label: 'Baixa',
    help: 'O trabalho continua, e o conserto pode esperar alguns dias. Ex.: TV da recepção, celular de visitante.',
    cls: 'bg-[#EEF0F4] text-[#6E6E73]',
  },
  { id: '', label: 'Não informada', help: 'Ainda não sei. Pergunte a quem usa o aparelho e volte aqui depois.', cls: 'bg-[#F2F2F7] text-[#6E6E73]' },
];

export function criticalityOf(c: string | undefined) {
  return criticalityLevels.find((l) => l.id === (c ?? '')) ?? criticalityLevels[3]!;
}
