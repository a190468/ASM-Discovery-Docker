import type { Lang } from './i18n/i18n';

/**
 * Ajuda da tela Roteador (botão "?"): em palavras simples, o que cada caixa
 * mostra e o que o técnico faz em cada cor. Mesmo padrão do painel de eventos
 * (eventHelp.ts): escrito para técnico de campo, não para especialista em
 * segurança.
 */
export interface RouterHelp {
  key: string;
  title: Record<Lang, string>;
  what: Record<Lang, string>;
  /** O que fazer quando a caixa está verde (ou cinza). */
  ok: Record<Lang, string>;
  /** O que fazer quando a caixa está laranja ou vermelha. */
  bad: Record<Lang, string>;
}

export const ROUTER_HELP: RouterHelp[] = [
  {
    key: 'upnp_map',
    title: { pt: 'Portas abertas pelo UPnP', en: 'Ports opened by UPnP' },
    what: {
      pt: 'Portas que algum aparelho da casa abriu sozinho no roteador para a internet. Quem está de fora consegue chegar nesse aparelho.',
      en: 'Ports some device in the house opened on the router by itself, toward the internet. People outside can reach that device.',
    },
    ok: { pt: 'Verde: nada aberto. Não precisa fazer nada.', en: 'Green: nothing open. Nothing to do.' },
    bad: {
      pt: 'Vermelho: clique na caixa para ver qual aparelho pediu cada porta. Se ninguém precisa daquilo de fora, desligue o UPnP no roteador e reinicie o aparelho.',
      en: 'Red: click the box to see which device asked for each port. If nobody needs it from outside, turn UPnP off on the router and restart the device.',
    },
  },
  {
    key: 'upnp_igd',
    title: { pt: 'UPnP', en: 'UPnP' },
    what: {
      pt: 'Recurso do roteador que deixa os aparelhos abrirem portas sem pedir. Facilita jogos e chamadas, mas também deixa uma câmera ruim se expor.',
      en: 'Router feature that lets devices open ports without asking. It helps games and calls, but also lets a bad camera expose itself.',
    },
    ok: { pt: 'Verde: desligado. Melhor assim.', en: 'Green: off. Better this way.' },
    bad: {
      pt: 'Laranja: ligado. Não é urgente. Se a caixa de portas estiver verde, pode deixar; se tiver porta aberta, desligue em Avançado > NAT > UPnP.',
      en: 'Orange: on. Not urgent. If the ports box is green you can leave it; if a port is open, turn it off under Advanced > NAT > UPnP.',
    },
  },
  {
    key: 'router_remote',
    title: { pt: 'Gerência remota', en: 'Remote management' },
    what: {
      pt: 'Se a página de configuração do roteador (ou a porta 7547 da operadora) responde para quem está na internet. Vem da consulta ao Shodan, na tela Riscos da rede.',
      en: 'Whether the router settings page (or the carrier port 7547) answers people on the internet. It comes from the Shodan lookup on the Network risks screen.',
    },
    ok: {
      pt: 'Verde: fechada. Cinza: a consulta à internet está desligada; ligue em Riscos da rede se o cliente concordar.',
      en: 'Green: closed. Gray: the internet lookup is off; turn it on in Network risks if the customer agrees.',
    },
    bad: {
      pt: 'Vermelho: desligue "Gerenciamento remoto" ou "Acesso pela WAN" no painel. Se for a 7547, ligue para a operadora e peça para restringir.',
      en: 'Red: turn off "Remote management" or "WAN access" in the panel. If it is 7547, call the carrier and ask them to restrict it.',
    },
  },
  {
    key: 'dns_unknown',
    title: { pt: 'DNS', en: 'DNS' },
    what: {
      pt: 'O "catálogo de endereços" que os aparelhos usam para achar sites. Se alguém troca o DNS do roteador, consegue mandar a casa para sites falsos de banco.',
      en: 'The "address book" devices use to find websites. If someone changes the router DNS, they can send the house to fake bank sites.',
    },
    ok: {
      pt: 'Verde: é o roteador, o provedor ou um serviço conhecido (Google, Cloudflare...). Não precisa fazer nada.',
      en: 'Green: it is the router, the provider or a known service (Google, Cloudflare...). Nothing to do.',
    },
    bad: {
      pt: 'Vermelho: pergunte ao cliente se alguém configurou esse DNS. Se sim, clique em Marcar como esperado. Se ninguém sabe, volte o DNS para automático e troque a senha do painel.',
      en: 'Red: ask the customer whether someone set this DNS. If so, click Mark as expected. If nobody knows, set DNS back to automatic and change the panel password.',
    },
  },
  {
    key: 'router_firmware',
    title: { pt: 'Firmware', en: 'Firmware' },
    what: {
      pt: 'Modelo do roteador, quando ele informa. Serve para conferir se ainda recebe atualização.',
      en: 'Router model, when it tells. Useful to check whether it still gets updates.',
    },
    ok: {
      pt: 'Cinza: só informação. Vale conferir no painel (Sistema > Atualização) se há versão nova.',
      en: 'Gray: information only. Worth checking in the panel (System > Update) for a new version.',
    },
    bad: { pt: '', en: '' },
  },
  {
    key: 'http_admin',
    title: { pt: 'Painel', en: 'Panel' },
    what: {
      pt: 'Se a página de configuração do roteador abre sem o cadeado (HTTP). A senha digitada passa aberta pela rede da casa.',
      en: 'Whether the router settings page opens without the padlock (HTTP). The password typed travels in the open over the home network.',
    },
    ok: {
      pt: 'Verde: sem problema. Cinza: rode Verificar agora em Riscos da rede.',
      en: 'Green: no problem. Gray: run Check now in Network risks.',
    },
    bad: {
      pt: 'Laranja: se o painel tiver HTTPS, ligue. Se não tiver, use uma senha só para o painel, diferente da do Wi-Fi.',
      en: 'Orange: if the panel has HTTPS, turn it on. If not, use a password only for the panel, different from the Wi-Fi one.',
    },
  },
  {
    key: 'manual',
    title: { pt: 'Confirmar à mão no painel', en: 'Confirm by hand in the panel' },
    what: {
      pt: 'WPS e o tipo de senha do Wi-Fi não dá para ler pela rede. Entre no painel do roteador, confira e marque aqui.',
      en: 'WPS and the Wi-Fi password type cannot be read over the network. Open the router panel, check and tick here.',
    },
    ok: {
      pt: 'WPS desligado (Sem fio > WPS) e Wi-Fi em WPA2 ou WPA3 (Sem fio > Segurança).',
      en: 'WPS off (Wireless > WPS) and Wi-Fi on WPA2 or WPA3 (Wireless > Security).',
    },
    bad: { pt: '', en: '' },
  },
];
