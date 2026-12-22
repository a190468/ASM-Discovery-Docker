import type { Lang } from './i18n/i18n';

/**
 * Ajuda da tela Rede de visitantes (botão "?"), em palavras simples para o
 * técnico de campo: o que o teste faz, como ligar a 2ª interface no agente e
 * o que fazer com cada resultado.
 */
export interface GuestHelp {
  key: string;
  title: Record<Lang, string>;
  text: Record<Lang, string>;
}

export const GUEST_HELP: GuestHelp[] = [
  {
    key: 'what',
    title: { pt: 'Para que serve', en: 'What it is for' },
    text: {
      pt: 'A rede de visitantes (Wi-Fi de convidados) só protege a casa se quem está nela não enxergar os aparelhos da rede principal. O teste verifica isso de verdade: de dentro da rede de visitantes, tenta chegar em cada aparelho da casa.',
      en: 'The guest network (guest Wi-Fi) only protects the house if people on it cannot see the devices on the main network. The test checks this for real: from inside the guest network, it tries to reach each device in the house.',
    },
  },
  {
    key: 'setup',
    title: { pt: 'Como preparar (uma vez por cliente)', en: 'How to set it up (once per customer)' },
    text: {
      pt: 'O agente precisa de uma 2ª interface ligada na rede de visitantes: um adaptador Wi-Fi USB conectado no Wi-Fi de convidados, ou um cabo numa porta/VLAN de visitantes do roteador. Coloque o nome dela (ex.: wlan1) em guest_interfaces no policy.yaml do agente e reinicie o agente. Essa interface fica fora da varredura da rede principal.',
      en: 'The agent needs a 2nd interface on the guest network: a USB Wi-Fi adapter joined to the guest Wi-Fi, or a cable on a guest port/VLAN of the router. Put its name (e.g. wlan1) in guest_interfaces in the agent policy.yaml and restart the agent. That interface is left out of the main network scan.',
    },
  },
  {
    key: 'connect',
    title: { pt: 'Interface de visitantes', en: 'Guest interface' },
    text: {
      pt: 'Verde: está em outra rede, pode testar. Laranja: falta configurar, está sem IP, ou a rede de visitantes usa a mesma faixa de IP da principal (dá para testar, mas o ideal é faixa própria). Se o roteador também for o mesmo, como no Deco, digite o nome do Wi-Fi de visitantes no passo 1 para liberar o teste. Vermelho: a placa está em outro Wi-Fi; conecte ela no de visitantes.',
      en: 'Green: it is on another network, you can test. Orange: not set up yet, no IP, or the guest network uses the same IP range as the main one (you can test, but its own range is better). If the router is also the same, as on Deco, type the guest Wi-Fi name in step 1 to unlock the test. Red: the card is on another Wi-Fi; connect it to the guest one.',
    },
  },
  {
    key: 'result',
    title: { pt: 'Resultado', en: 'Result' },
    text: {
      pt: 'Isolada: nenhum aparelho da casa respondeu. Vaza: algum respondeu; o achado "Rede de visitantes não está isolada" aparece em Riscos da rede. Ligue o isolamento de clientes (AP isolation) da rede de convidados no roteador e teste de novo. Inconclusivo: nenhum aparelho estava ligado para testar; varra a rede principal e teste de novo. Sem rede de visitantes? Use "Não tem rede de visitantes?" e diga o motivo.',
      en: 'Isolated: no device in the house answered. Leaks: some answered; the finding "Guest network is not isolated" shows in Network risks. Turn on client isolation (AP isolation) for the guest network on the router and test again. Inconclusive: no device was on to test; scan the main network and test again. No guest network? Use "No guest network?" and give the reason.',
    },
  },
];
