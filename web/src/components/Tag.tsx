import type { ReactNode } from 'react';

/**
 * Etiquetas com texto na linha do aparelho (opção E escolhida pelo André):
 * pílulas só de contorno, alinhadas à direita do nome, com explicação ao passar
 * o mouse. Ordem: primeiro "Corrigir agora", depois "Impacto alto".
 *  - danger: o que corrigir primeiro, na cor de perigo;
 *  - alert: o tamanho do estrago para a empresa, na cor de alerta.
 */
export type TagTone = 'danger' | 'alert';

const tones: Record<TagTone, string> = {
  danger: 'border-[#D70015] text-[#D70015]',
  alert: 'border-[#B25E00] text-[#B25E00]',
};

/** selected: a linha selecionada é azul; o fundo branco mantém a leitura. */
export function Tag({ tone, title, selected, children }: { tone: TagTone; title: string; selected?: boolean; children: string }) {
  return (
    <span
      title={title}
      className={`cursor-help whitespace-nowrap rounded-full border px-[9px] py-0.5 text-[12px] leading-4 font-normal ${tones[tone]} ${selected ? 'bg-white' : ''}`}
    >
      {children}
    </span>
  );
}

/** Ocupa até metade da coluna: sem espaço, a segunda etiqueta desce uma linha e o nome continua legível. */
export function Tags({ children }: { children: ReactNode }) {
  return <span className="ml-auto flex max-w-1/2 shrink-0 flex-wrap justify-end gap-x-2.5 gap-y-1">{children}</span>;
}
