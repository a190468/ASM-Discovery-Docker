import type { Lang } from './i18n/i18n';

/**
 * Textos da janela Novidades, da versão mais nova para a mais antiga. Ao
 * entregar algo que o técnico percebe na tela, acrescente um item aqui: no
 * bloco do dia, se ele já existe, ou num bloco novo no topo. Correção interna
 * não entra. O número existe a partir da 0.1.0 e é o mesmo da tag do git
 * (v0.1.0), que o Sobre mostra; os blocos sem número aparecem pela data.
 */
export type NewsIcon = 'shield' | 'network' | 'device' | 'file' | 'trash' | 'clock' | 'people' | 'search' | 'chart' | 'check' | 'spark' | 'star' | 'bell';

type Text = Record<Lang, string>;

export interface NewsItem {
  icon: NewsIcon;
  title: Text;
  text: Text;
}

export interface Release {
  /** AAAA-MM-DD */
  date: string;
  /** Número da versão, igual ao da tag sem o "v". */
  version?: string;
  /** Resumo de duas a quatro palavras, na lista da esquerda. */
  summary: Text;
  items: NewsItem[];
}

export const RELEASES: Release[] = [
  {
    date: '2027-01-01',
    version: '0.1.0',
    summary: { pt: 'Autorização e criticidade', en: 'Authorization and criticality' },
    items: [
      {
        icon: 'shield',
        title: { pt: 'Autorização antes de varrer', en: 'Authorization before scanning' },
        text: {
          pt: 'Uma rede nova só é varrida depois que alguém registra quem autorizou. A resposta fica em Autorizar varredura e na Auditoria.',
          en: 'A new network is only scanned after someone records who authorized it. The answer is kept in Authorize scan and in the Audit log.',
        },
      },
      {
        icon: 'check',
        title: { pt: 'O que corrigir primeiro', en: 'What to fix first' },
        text: {
          pt: 'A tela Prioridades junta as falhas conhecidas dos aparelhos analisados numa fila, por regra fixa e sem IA, e explica cada posição. Na lista, a etiqueta Corrigir agora mostra por onde começar.',
          en: 'The Priorities screen puts the known flaws of analyzed devices in one queue, by a fixed rule and without AI, and explains each position. In the list, the Fix now tag shows where to start.',
        },
      },
      {
        icon: 'device',
        title: { pt: 'Criticidade do aparelho', en: 'Device criticality' },
        text: {
          pt: 'Em Editar informações, diga o que acontece na empresa se o aparelho parar ou se os dados dele vazarem. A resposta aparece na busca e no CSV, e uma resposta Alta mostra a etiqueta Impacto alto na lista.',
          en: 'In Edit details, say what happens to the company if the device stops or if its data leaks. The answer shows in the search and the CSV, and a High answer shows the High impact tag in the list.',
        },
      },
      {
        icon: 'star',
        title: { pt: 'Aparelho favorito', en: 'Favorite device' },
        text: {
          pt: 'Clique na estrela da lista para marcar ou desmarcar um aparelho. A marca vale para todos os usuários da rede.',
          en: 'Click the star in the list to mark or unmark a device. The mark is shared by all users of the network.',
        },
      },
      {
        icon: 'people',
        title: { pt: 'Fonte e tamanho em Ajustes', en: 'Font and size in Settings' },
        text: {
          pt: 'A escolha da letra e do tamanho do texto saiu da barra superior e virou uma aba de Ajustes. Cada usuário tem a sua.',
          en: 'The text font and size choice moved from the top bar to a tab in Settings. Each user has their own.',
        },
      },
      {
        icon: 'network',
        title: { pt: 'Redes mais simples', en: 'Simpler networks' },
        text: {
          pt: 'Tudo sobre as redes fica numa janela só: Gerenciar redes, no seletor de rede.',
          en: 'Everything about networks is now in one window: Manage networks, in the network selector.',
        },
      },
      {
        icon: 'trash',
        title: { pt: 'Remover só uma faixa', en: 'Remove a single range' },
        text: {
          pt: 'Tire de uma rede a faixa de IPs que não é dela, sem apagar o resto. Ao importar uma rede, escolha quais faixas entram.',
          en: 'Take an IP range that does not belong out of a network without deleting the rest. When importing a network, choose which ranges come in.',
        },
      },
    ],
  },
  {
    date: '2026-12-28',
    summary: { pt: 'Troca de rede', en: 'Switching networks' },
    items: [
      {
        icon: 'network',
        title: { pt: 'Volta à rede em que você estava', en: 'Back to the network you were on' },
        text: {
          pt: 'O app abre na última rede escolhida. Se o agente estiver em outra, ele pergunta se você quer mudar.',
          en: 'The app opens on the last network you chose. If the agent is on another one, it asks whether you want to switch.',
        },
      },
      {
        icon: 'trash',
        title: { pt: 'Excluir rede', en: 'Delete network' },
        text: {
          pt: 'O dono do servidor pode apagar uma rede inteira, com aparelhos e histórico. Para confirmar, digita o nome dela.',
          en: 'The server owner can delete a whole network, with its devices and history. To confirm, they type its name.',
        },
      },
      {
        icon: 'clock',
        title: { pt: 'Repetição desligada é respeitada', en: 'Repeat off is respected' },
        text: {
          pt: 'Com a repetição desligada, o agente não faz mais uma varredura ao ligar.',
          en: 'With repeat turned off, the agent no longer runs a scan when it starts.',
        },
      },
    ],
  },
  {
    date: '2026-12-25',
    summary: { pt: 'Levar redes em arquivo', en: 'Networks as files' },
    items: [
      {
        icon: 'file',
        title: { pt: 'Exportar e importar rede', en: 'Export and import a network' },
        text: {
          pt: 'Salve uma rede inteira num arquivo e abra em outra instalação. Ela entra como uma rede nova, sem se misturar com as que já existem.',
          en: 'Save a whole network to a file and open it in another installation. It comes in as a new network, without mixing with the existing ones.',
        },
      },
    ],
  },
  {
    date: '2026-12-23',
    summary: { pt: 'Aparelhos sem confusão', en: 'Clearer devices' },
    items: [
      {
        icon: 'device',
        title: { pt: 'Cabo e Wi-Fi da mesma máquina', en: 'Cable and Wi-Fi of one machine' },
        text: {
          pt: 'Um computador com duas placas de rede aparecia como dois aparelhos. Agora o app sugere juntar, e você decide.',
          en: 'A computer with two network cards showed up as two devices. The app now suggests merging them, and you decide.',
        },
      },
      {
        icon: 'search',
        title: { pt: 'Vários IPs no mesmo MAC', en: 'Several IPs on one MAC' },
        text: {
          pt: 'Cada IP vira um aparelho próprio, para nenhum ficar sem checagem de portas e riscos.',
          en: 'Each IP becomes its own device, so none goes without port and risk checks.',
        },
      },
      {
        icon: 'shield',
        title: { pt: 'Teste de visitantes mais confiável', en: 'More reliable guest test' },
        text: {
          pt: 'O teste não diz mais "Isolada" por engano quando a rede de visitantes usa a mesma faixa de IPs da principal.',
          en: 'The test no longer says "Isolated" by mistake when the guest network uses the same IP range as the main one.',
        },
      },
    ],
  },
  {
    date: '2026-12-21',
    summary: { pt: 'Auditoria e segurança', en: 'Audit and security' },
    items: [
      {
        icon: 'check',
        title: { pt: 'Auditoria', en: 'Audit log' },
        text: {
          pt: 'Veja quem fez o quê e quando, com filtros, e exporte em CSV.',
          en: 'See who did what and when, with filters, and export it as CSV.',
        },
      },
      {
        icon: 'shield',
        title: { pt: 'Login mais protegido', en: 'Stronger sign-in protection' },
        text: {
          pt: 'Muitas senhas erradas bloqueiam quem está tentando, sem trancar o dono da conta fora do servidor.',
          en: 'Too many wrong passwords block whoever is trying, without locking the account owner out of the server.',
        },
      },
      {
        icon: 'bell',
        title: { pt: 'Aviso de agente desatualizado', en: 'Outdated agent warning' },
        text: {
          pt: 'O app avisa quando um agente está numa versão anterior à do servidor e mostra o comando para atualizar.',
          en: 'The app warns you when an agent is on an older version than the server and shows the command to update it.',
        },
      },
    ],
  },
  {
    date: '2026-12-20',
    summary: { pt: 'IA, usuários e agentes', en: 'AI, users and agents' },
    items: [
      {
        icon: 'spark',
        title: { pt: 'Análise com Claude', en: 'Analysis with Claude' },
        text: {
          pt: 'Analise as falhas conhecidas de um aparelho ou faça um scan ativo. Na análise, você revisa o texto antes de enviar.',
          en: 'Analyze the known flaws of a device or run an active scan. In the analysis, you review the text before it is sent.',
        },
      },
      {
        icon: 'search',
        title: { pt: 'Três modos de sondar portas', en: 'Three port probing modes' },
        text: {
          pt: 'Escolha entre Rápido, Padrão e Profundo, em todos os aparelhos online ou só no selecionado.',
          en: 'Choose between Quick, Standard and Deep, on all online devices or only the selected one.',
        },
      },
      {
        icon: 'shield',
        title: { pt: 'Falhas do firmware do roteador', en: 'Router firmware flaws' },
        text: {
          pt: 'Informe a versão do firmware e o app procura falhas conhecidas e avisa quais já são usadas em ataques.',
          en: 'Enter the firmware version and the app looks for known flaws and tells you which ones are already used in attacks.',
        },
      },
      {
        icon: 'people',
        title: { pt: 'Usuários e acesso', en: 'Users and access' },
        text: {
          pt: 'O dono do servidor adiciona pessoas pela interface e escolhe o papel de cada uma em cada rede.',
          en: 'The server owner adds people from the interface and chooses the role of each one in each network.',
        },
      },
      {
        icon: 'network',
        title: { pt: 'Agentes em outros lugares', en: 'Agents in other places' },
        text: {
          pt: 'Acompanhe várias redes no mesmo servidor, com um agente instalado em cada uma.',
          en: 'Follow several networks on the same server, with an agent installed in each one.',
        },
      },
    ],
  },
  {
    date: '2026-12-19',
    summary: { pt: 'Guia do técnico', en: 'Technician guide' },
    items: [
      {
        icon: 'check',
        title: { pt: 'Guia do técnico', en: 'Technician guide' },
        text: {
          pt: 'Seis etapas para conferir a rede do cliente, com um relatório de uma página para assinar no fim.',
          en: 'Six steps to check the customer network, with a one-page report to sign at the end.',
        },
      },
      {
        icon: 'file',
        title: { pt: 'Comparar com DHCP e exportar CSV', en: 'Compare with DHCP and export CSV' },
        text: {
          pt: 'Confira a lista do roteador contra o que o app encontrou e leve o inventário para uma planilha.',
          en: 'Check the router list against what the app found and take the inventory to a spreadsheet.',
        },
      },
      {
        icon: 'device',
        title: { pt: 'Editar informações', en: 'Edit details' },
        text: {
          pt: 'Dê nome, tipo, cômodo e responsável a cada aparelho.',
          en: 'Give each device a name, type, room and owner.',
        },
      },
    ],
  },
  {
    date: '2026-12-18',
    summary: { pt: 'Riscos e indicadores', en: 'Risks and indicators' },
    items: [
      {
        icon: 'shield',
        title: { pt: 'Riscos da rede', en: 'Network risks' },
        text: {
          pt: 'O app aponta o que está exposto na rede e explica o que fazer em cada caso.',
          en: 'The app points out what is exposed on the network and explains what to do in each case.',
        },
      },
      {
        icon: 'chart',
        title: { pt: 'Indicadores', en: 'Indicators' },
        text: {
          pt: 'Cinco indicadores com meta mostram se a rede está melhorando.',
          en: 'Five indicators with targets show whether the network is improving.',
        },
      },
      {
        icon: 'network',
        title: { pt: 'Roteador e rede de visitantes', en: 'Router and guest network' },
        text: {
          pt: 'Confira a configuração do roteador e teste se os visitantes enxergam os aparelhos da rede principal.',
          en: 'Check the router settings and test whether guests can see the devices on the main network.',
        },
      },
      {
        icon: 'check',
        title: { pt: 'Aparelhos autorizados', en: 'Authorized devices' },
        text: {
          pt: 'Aprove os aparelhos conhecidos e saiba quando aparecer um novo.',
          en: 'Approve the devices you know and find out when a new one shows up.',
        },
      },
    ],
  },
  {
    date: '2026-12-17',
    summary: { pt: 'Início no Docker', en: 'Start on Docker' },
    items: [
      {
        icon: 'search',
        title: { pt: 'Aparelhos da rede no navegador', en: 'Network devices in the browser' },
        text: {
          pt: 'O ASM - Discovery passa a rodar em Docker: um agente encontra os aparelhos e as portas abertas, e você acompanha tudo pelo navegador.',
          en: 'ASM - Discovery now runs on Docker: an agent finds the devices and open ports, and you follow everything in the browser.',
        },
      },
    ],
  },
];
