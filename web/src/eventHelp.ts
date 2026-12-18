import type { Lang } from './i18n/i18n';

/**
 * Ajuda do painel de eventos (botão "?"): o que cada evento quer dizer e se o
 * técnico precisa fazer algo. Escrito para técnico de campo, não para
 * especialista em segurança: sem jargão, com o próximo passo.
 */
export interface EventHelp {
  /** Valores de HistoryLine.kind cobertos por este texto. */
  kinds: string[];
  /** Cor da bolinha (mesma do painel): 1 atenção, 2 boa notícia, 3 vaivém, 0 informação. */
  tone: 0 | 1 | 2 | 3;
  title: Record<Lang, string>;
  what: Record<Lang, string>;
  todo: Record<Lang, string>;
}

export const EVENT_HELP: EventHelp[] = [
  {
    kinds: ['new'],
    tone: 1,
    title: { pt: 'Apareceu na rede pela primeira vez', en: 'Appeared on the network for the first time' },
    what: {
      pt: 'Um aparelho que nunca tinha sido visto entrou na rede.',
      en: 'A device that had never been seen joined the network.',
    },
    todo: {
      pt: 'Confira se é de alguém conhecido. Se ninguém reconhecer, marque em Aparelhos autorizados.',
      en: 'Check whether it belongs to someone you know. If nobody recognizes it, flag it in Authorized devices.',
    },
  },
  {
    kinds: ['ports_opened'],
    tone: 1,
    title: { pt: 'Porta(s) aberta(s)', en: 'Port(s) open' },
    what: {
      pt: 'O aparelho passou a aceitar conexões nessa porta, ou seja, ligou algum serviço (compartilhamento de arquivos, acesso remoto, página de configuração).',
      en: 'The device started accepting connections on that port, meaning some service was turned on (file sharing, remote access, settings page).',
    },
    todo: {
      pt: 'Se você não sabe que serviço é, verifique o aparelho. Atenção maior para 22 (SSH), 23 (Telnet), 3389 (área de trabalho remota) e 445 (compartilhamento de arquivos).',
      en: 'If you do not know what service it is, check the device. Pay extra attention to 22 (SSH), 23 (Telnet), 3389 (remote desktop) and 445 (file sharing).',
    },
  },
  {
    kinds: ['mac_changed'],
    tone: 1,
    title: { pt: 'MAC mudou', en: 'MAC changed' },
    what: {
      pt: 'O MAC é a "placa" do aparelho na rede. O mesmo aparelho apareceu com outro MAC.',
      en: 'The MAC is the device\u2019s network "license plate". The same device showed up with a different MAC.',
    },
    todo: {
      pt: 'Normal se a placa ou o aparelho foi trocado, ou se é um celular com MAC privado. Se nada mudou, confira: pode ser outro aparelho se passando por este.',
      en: 'Normal if the card or the device was replaced, or if it is a phone with a private MAC. If nothing changed, check it: another device may be posing as this one.',
    },
  },
  {
    kinds: ['approval_pending'],
    tone: 1,
    title: { pt: 'Fora da lista aprovada', en: 'Not on the approved list' },
    what: {
      pt: 'O aparelho não está na lista de aparelhos que o cliente aprovou.',
      en: 'The device is not on the list the customer approved.',
    },
    todo: {
      pt: 'Abra Aparelhos autorizados e autorize, junte com um aparelho conhecido ou marque como não reconhecido.',
      en: 'Open Authorized devices and authorize it, merge it with a known device, or mark it as unrecognized.',
    },
  },
  {
    kinds: ['approval_unrecognized'],
    tone: 1,
    title: { pt: 'Marcado como não reconhecido', en: 'Marked as unrecognized' },
    what: {
      pt: 'Alguém disse que não conhece este aparelho.',
      en: 'Someone said they do not know this device.',
    },
    todo: {
      pt: 'Bloqueie o MAC no roteador e troque a senha do Wi-Fi.',
      en: 'Block the MAC on the router and change the Wi-Fi password.',
    },
  },
  {
    kinds: ['ip_flapping', 'presence_flapping', 'port_flapping'],
    tone: 3,
    title: { pt: 'Vaivém (fundo amarelo)', en: 'Back and forth (yellow background)' },
    what: {
      pt: 'A mesma coisa mudou várias vezes em pouco tempo: IP alternando, entrando e saindo da rede, ou porta abrindo e fechando.',
      en: 'The same thing changed many times in a short while: IP alternating, joining and leaving, or a port opening and closing.',
    },
    todo: {
      pt: 'Quase sempre é ruído: celular economizando bateria, Wi-Fi fraco ou dois aparelhos com o mesmo nome. Só investigue se for um aparelho fixo (câmera, impressora, servidor).',
      en: 'Almost always noise: a phone saving battery, weak Wi-Fi or two devices with the same name. Only look into it for a fixed device (camera, printer, server).',
    },
  },
  {
    kinds: ['returned'],
    tone: 2,
    title: { pt: 'Voltou à rede', en: 'Back on the network' },
    what: { pt: 'O aparelho estava fora e voltou.', en: 'The device was away and came back.' },
    todo: { pt: 'Nada a fazer.', en: 'Nothing to do.' },
  },
  {
    kinds: ['absent'],
    tone: 0,
    title: { pt: 'Saiu da rede', en: 'Left the network' },
    what: {
      pt: 'O aparelho parou de responder.',
      en: 'The device stopped answering.',
    },
    todo: {
      pt: 'Normal para celular e notebook (saíram ou dormiram). Só preocupe se for algo que deveria ficar sempre ligado, como câmera, roteador ou servidor.',
      en: 'Normal for phones and laptops (they left or went to sleep). Only worry if it should always be on, like a camera, router or server.',
    },
  },
  {
    kinds: ['ip_changed'],
    tone: 0,
    title: { pt: 'IP mudou', en: 'IP changed' },
    what: {
      pt: 'O roteador deu outro endereço para o aparelho. Isso é normal.',
      en: 'The router gave the device another address. This is normal.',
    },
    todo: {
      pt: 'Nada a fazer, a não ser que o aparelho precise de endereço fixo (impressora, câmera): nesse caso, reserve o IP no roteador.',
      en: 'Nothing to do, unless the device needs a fixed address (printer, camera): then reserve the IP on the router.',
    },
  },
  {
    kinds: ['ports_closed', 'port_open_close'],
    tone: 0,
    title: { pt: 'Porta fechada, ou abriu e fechou', en: 'Port closed, or opened and closed' },
    what: {
      pt: 'Um serviço do aparelho foi desligado, ou ligou e desligou logo depois.',
      en: 'A service on the device was turned off, or turned on and off shortly after.',
    },
    todo: { pt: 'Normalmente nada a fazer.', en: 'Usually nothing to do.' },
  },
  {
    kinds: ['type_changed', 'approval_authorized', 'approval_removed', 'merged', 'edited'],
    tone: 0,
    title: { pt: 'Outros registros', en: 'Other records' },
    what: {
      pt: 'Tipo do aparelho reclassificado, autorizações, junções e edições feitas por alguém da equipe.',
      en: 'Device type reclassified, approvals, merges and edits made by someone on the team.',
    },
    todo: { pt: 'Só informativo.', en: 'Information only.' },
  },
];

/** Texto curto (dica ao passar o mouse) de uma linha do painel. */
export function eventHint(kind: string, lang: Lang): string {
  const h = EVENT_HELP.find((e) => e.kinds.includes(kind));
  return h ? `${h.what[lang]} ${h.todo[lang]}` : '';
}
