import type { NetworkRole, Site } from './api';

/**
 * Rede em que o agente está agora, quando a tela está em outra. Só responde
 * com uma rede única: com agentes ao vivo em vários locais (modelo central) não
 * há como saber em qual deles a pessoa está.
 */
export function hereNetwork(sites: Site[], networks: NetworkRole[], currentId: string): NetworkRole | null {
  const here = sites.filter((s) => s.agent_here && !s.archived);
  if (here.length !== 1 || here[0]!.id === currentId) return null;
  return networks.find((n) => n.id === here[0]!.id) ?? null;
}

/**
 * Rede sobre a qual a pessoa já decidiu nesta entrada: recarregar a página não
 * pergunta de novo; entrar de novo, sim.
 */
const answeredKey = 'asm.here_answered';

export function hereAnswered(): string {
  try {
    return sessionStorage.getItem(answeredKey) ?? '';
  } catch {
    return '';
  }
}

export function setHereAnswered(networkId: string): void {
  try {
    if (networkId) sessionStorage.setItem(answeredKey, networkId);
    else sessionStorage.removeItem(answeredKey);
  } catch {
    // Sem sessionStorage: pergunta de novo ao recarregar.
  }
}
