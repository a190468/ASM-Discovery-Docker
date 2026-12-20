import type { GuideAction } from './api';
import type { Lang } from './i18n/i18n';

/**
 * Textos fixos da tela Guia do técnico (GuideTexts da v0.8.5), em PT e EN.
 * Os números de cada rede (quadro "Agora nesta rede" e detalhes dos
 * critérios) vêm prontos do servidor. Onde a versão Docker funciona diferente
 * do app de Mac (sondagem automática, ficha do aparelho, agente no lugar do
 * Mac), o texto foi adaptado.
 */

type T = Record<Lang, string>;

export interface StepText {
  title: T;
  short: T;
  subtitle: T;
}

export const STEP_TEXTS: StepText[] = [
  {
    title: { pt: 'Descobrir os aparelhos', en: 'Discover the devices' },
    short: { pt: 'Descobrir', en: 'Discover' },
    subtitle: { pt: 'Varredura, sondagem de portas e conferência com o roteador', en: 'Scan, port probing and check against the router' },
  },
  {
    title: { pt: 'Identificar cada aparelho', en: 'Identify each device' },
    short: { pt: 'Identificar', en: 'Identify' },
    subtitle: { pt: 'Todo aparelho com nome e responsável', en: 'Every device with a name and an owner' },
  },
  {
    title: { pt: 'Revisar as portas abertas', en: 'Review the open ports' },
    short: { pt: 'Portas', en: 'Ports' },
    subtitle: { pt: 'Só o que precisa estar ligado', en: 'Only what needs to be on' },
  },
  {
    title: { pt: 'Verificar os riscos', en: 'Check the risks' },
    short: { pt: 'Riscos', en: 'Risks' },
    subtitle: { pt: 'Configurações perigosas e o que a internet enxerga', en: 'Dangerous settings and what the internet sees' },
  },
  {
    title: { pt: 'Aprofundar com Claude', en: 'Go deeper with Claude' },
    short: { pt: 'Claude', en: 'Claude' },
    subtitle: { pt: 'Opcional, com custo na sua conta Anthropic', en: 'Optional, charged to your Anthropic account' },
  },
  {
    title: { pt: 'Rede OK?', en: 'Network OK?' },
    short: { pt: 'Rede OK', en: 'Network OK' },
    subtitle: {
      pt: 'Recalculado com os dados do app a cada abertura e varredura',
      en: 'Recalculated from the app data at every opening and scan',
    },
  },
];

/** Ação do botão de uma instrução (as do critério e as das etapas). */
export type StepAction = GuideAction | 'ajustes' | 'analisar' | 'none';

export interface Instruction {
  text: T;
  action: StepAction;
  label?: T;
}

export const INSTRUCTIONS: Instruction[][] = [
  [
    {
      text: {
        pt: 'Clique em Varrer agora. A sondagem de portas roda sozinha logo depois da varredura (10 a 40 s para uns 30 aparelhos).',
        en: 'Click Scan now. Port probing runs by itself right after the scan (10 to 40 s for about 30 devices).',
      },
      action: 'varrer',
      label: { pt: 'Varrer agora', en: 'Scan now' },
    },
    {
      text: {
        pt: 'Copie do painel do roteador a lista de aparelhos conectados agora e compare (pode colar direto, sem salvar arquivo). A meta é 95% ou mais.',
        en: 'Copy the list of devices connected now from the router panel and compare (you can paste it directly, no file needed). The goal is 95% or more.',
      },
      action: 'comparar',
      label: { pt: 'Comparar com DHCP', en: 'Compare with DHCP' },
    },
  ],
  [
    {
      text: {
        pt: 'Revise a lista, com atenção às seções Não identificados e Ausentes e só no roteador.',
        en: 'Review the list, paying attention to the Unidentified and Absent and router-only sections.',
      },
      action: 'none',
    },
    {
      text: {
        pt: 'Clique duas vezes em cada aparelho e, na ficha, use Editar informações para preencher Nome, Tipo, Cômodo e Responsável.',
        en: 'Double-click each device and, on its card, use Edit details to fill in Name, Type, Room and Owner.',
      },
      action: 'mostrar',
      label: { pt: 'Mostrar pendente', en: 'Show pending' },
    },
    {
      text: {
        pt: 'Celular · MAC privado ou MAC TROCADO: confirme com o dono e dê um nome. Para fixar o MAC, desligue o endereço privado no celular só para esta rede.',
        en: 'Phone · private MAC or CHANGED MAC: confirm with the owner and give it a name. To keep the MAC fixed, turn off the private address on the phone for this network only.',
      },
      action: 'none',
    },
    {
      text: {
        pt: 'Com o cliente, aprove a lista em Aparelhos autorizados. Aparelho que ninguém reconhece: marque Não reconheço, bloqueie no roteador e troque a senha do Wi-Fi.',
        en: 'With the customer, approve the list in Authorized devices. A device nobody recognizes: mark I do not recognize it, block it on the router and change the Wi-Fi password.',
      },
      action: 'autorizados',
      label: { pt: 'Aparelhos autorizados', en: 'Authorized devices' },
    },
  ],
  [
    {
      text: {
        pt: 'Chips verdes são portas TCP abertas; azuis são serviços UDP que responderam. Para cada porta: este serviço precisa estar ligado?',
        en: 'Green chips are open TCP ports; blue ones are UDP services that answered. For each port: does this service need to be on?',
      },
      action: 'none',
    },
    {
      text: {
        pt: 'Dê prioridade a acesso remoto (22, 23, 3389, 5900, 5555), compartilhamento (139, 445, 2049) e bancos de dados (3306, 5432, 6379).',
        en: 'Prioritize remote access (22, 23, 3389, 5900, 5555), sharing (139, 445, 2049) and databases (3306, 5432, 6379).',
      },
      action: 'none',
    },
    {
      text: {
        pt: 'Depois de desligar algo no aparelho, varra de novo para confirmar que a porta fechou.',
        en: 'After turning something off on the device, scan again to confirm the port closed.',
      },
      action: 'varrer',
      label: { pt: 'Varrer agora', en: 'Scan now' },
    },
  ],
  [
    {
      text: { pt: 'Abra a Central de riscos e clique em Verificar agora.', en: 'Open the Risk center and click Check now.' },
      action: 'riscos',
      label: { pt: 'Abrir Riscos da rede', en: 'Open Network risks' },
    },
    {
      text: {
        pt: 'Se perguntar, autorize a consulta à internet: só o IP público vai ao Shodan. Confirme que o agente sai pela internet desta rede, não por 4G ou VPN.',
        en: 'If asked, allow the internet lookup: only the public IP goes to Shodan. Make sure the agent goes out through this network’s internet, not 4G or VPN.',
      },
      action: 'none',
    },
    {
      text: {
        pt: 'Trate na ordem alta, média, baixa. Leia O que é, Risco real e O que fazer.',
        en: 'Handle them in order: high, medium, low. Read What it is, Real risk and What to do.',
      },
      action: 'riscos',
      label: { pt: 'Ver achados', en: 'See findings' },
    },
    {
      text: {
        pt: 'Confira o Roteador (UPnP, DNS, WPS/WPA) e teste a Rede de visitantes. Depois de corrigir, repita a verificação.',
        en: 'Check the Router (UPnP, DNS, WPS/WPA) and test the Guest network. After fixing, run the check again.',
      },
      action: 'roteador',
      label: { pt: 'Roteador', en: 'Router' },
    },
  ],
  [
    {
      text: {
        pt: 'Nos Ajustes (engrenagem na barra de cima), ligue a análise com Claude e informe a chave da API Anthropic.',
        en: 'In Settings (gear in the top bar), turn on analysis with Claude and enter your Anthropic API key.',
      },
      action: 'ajustes',
      label: { pt: 'Abrir Ajustes', en: 'Open Settings' },
    },
    {
      text: {
        pt: 'Selecione na lista o roteador, câmeras, NAS ou o que tiver porta vista da internet e analise (cerca de US$ 0,05 a 0,30 cada).',
        en: 'Select in the list the router, cameras, NAS or anything with a port seen from the internet and analyze it (about US$ 0.05 to 0.30 each).',
      },
      action: 'analisar',
      label: { pt: 'Analisar aparelho', en: 'Analyze device' },
    },
    {
      text: {
        pt: 'Scan ativo só com autorização e fora de horário crítico: aparelhos frágeis podem travar ou reiniciar.',
        en: 'Active scan only with authorization and outside critical hours: fragile devices may freeze or restart.',
      },
      action: 'none',
    },
  ],
];

/** Rótulo do botão de cada critério (etapa 6). */
export const CRIT_BUTTON: Record<GuideAction, T> = {
  comparar: { pt: 'Comparar', en: 'Compare' },
  mostrar: { pt: 'Mostrar', en: 'Show' },
  riscos: { pt: 'Riscos da rede', en: 'Network risks' },
  varrer: { pt: 'Varrer agora', en: 'Scan now' },
  marcar: { pt: 'Marcar…', en: 'Mark…' },
  autorizados: { pt: 'Autorizados', en: 'Authorized' },
  roteador: { pt: 'Roteador', en: 'Router' },
  isolamento: { pt: 'Visitantes', en: 'Guests' },
};

export interface GuideHelp {
  key: string;
  title: T;
  text: T;
}

/** Ajuda "?" da tela, em palavras simples para o técnico de campo. */
export const GUIDE_HELP: GuideHelp[] = [
  {
    key: 'what',
    title: { pt: 'Para que serve', en: 'What it is for' },
    text: {
      pt: 'É o roteiro da visita: seis etapas que levam da descoberta dos aparelhos até uma rede que você pode dar como verificada, com um relatório para o cliente assinar. O app confere sozinho o que dá para medir; o que não dá (senhas, WPS/WPA) você confirma à mão.',
      en: 'It is the visit checklist: six steps from discovering the devices to a network you can sign off as checked, with a report for the customer to sign. The app checks by itself what it can measure; what it cannot (passwords, WPS/WPA) you confirm by hand.',
    },
  },
  {
    key: 'steps',
    title: { pt: 'Etapas', en: 'Steps' },
    text: {
      pt: 'Cada etapa tem as instruções com o botão que leva à tela certa e o quadro "Agora nesta rede": verde é o que já está bom, laranja o que falta, vermelho o que é grave. A etapa fica com ✓ sozinha quando a regra dela é cumprida. Próximo só libera com a etapa ok ou pulada.',
      en: 'Each step has instructions with a button that takes you to the right screen and the "Now on this network" box: green is what is already good, orange what is missing, red what is serious. The step gets a ✓ by itself when its rule is met. Next only unlocks when the step is ok or skipped.',
    },
  },
  {
    key: 'skip',
    title: { pt: 'Pular e retomar', en: 'Skip and resume' },
    text: {
      pt: 'Não dá para fazer uma etapa agora (cliente sem a senha do roteador, aparelho desligado)? Use Pular… e escreva o motivo: ele vai para o relatório. Retomar desfaz o pulo. Etapa que já está ok não precisa ser pulada.',
      en: 'Cannot do a step now (customer without the router password, device turned off)? Use Skip… and write the reason: it goes into the report. Resume undoes the skip. A step that is already ok does not need to be skipped.',
    },
  },
  {
    key: 'criteria',
    title: { pt: 'Os 10 critérios', en: 'The 10 criteria' },
    text: {
      pt: 'OK (verde): atendido. PENDENTE (laranja): falta corrigir; o botão ao lado abre a tela que resolve. CONFIRMAR (cinza): o app não tem como medir sozinho, como as senhas de fábrica ou a consulta à internet desligada; confirme à mão ou ligue o que falta.',
      en: 'OK (green): met. PENDING (orange): still needs fixing; the button next to it opens the screen that solves it. CONFIRM (grey): the app cannot measure it by itself, like default passwords or the internet lookup turned off; confirm by hand or turn on what is missing.',
    },
  },
  {
    key: 'conclude',
    title: { pt: 'Concluir e validade', en: 'Complete and validity' },
    text: {
      pt: 'Concluir verificação guarda uma foto de tudo como está agora: é ela que o relatório imprime, mesmo que a rede mude depois. Com pendência, o app pede um motivo, que vai para o relatório. O selo da barra lateral mostra quantos critérios estavam ok na conclusão: verde só com todos atendidos, laranja se ficou pendência. A verificação vale 30 dias; depois o selo vira "vencida" e é hora de refazer. Repita também quando entrar aparelho novo ou trocar o roteador.',
      en: 'Complete check saves a snapshot of everything as it is now: that is what the report prints, even if the network changes later. With pending items, the app asks for a reason, which goes into the report. The sidebar badge shows how many criteria were ok at the conclusion: green only when all are met, orange if something was left pending. The check is valid for 30 days; after that the badge reads "expired" and it is time to redo it. Also repeat it when a new device joins or the router is replaced.',
    },
  },
];

/** Ajuda do "?" ao lado do Próximo: quando ele libera e como seguir. */
export const NEXT_HELP: { pt: string; en: string }[] = [
  {
    pt: 'O Próximo libera quando a etapa fica com ✓ (a regra dela foi cumprida) ou quando você a pula com um motivo.',
    en: 'Next unlocks when the step gets a ✓ (its rule is met) or when you skip it with a reason.',
  },
  {
    pt: 'O que falta aparece em laranja ou vermelho no quadro "Agora nesta rede". Os botões das instruções levam à tela que resolve; volte aqui depois e a etapa é recalculada.',
    en: 'What is missing shows in orange or red in the "Now on this network" box. The instruction buttons take you to the screen that solves it; come back afterwards and the step is recalculated.',
  },
  {
    pt: 'Não dá para resolver agora (lista do roteador com aparelhos desligados, cliente sem a senha)? Clique em Pular… e escreva o motivo. Ele vai para o relatório, e Retomar desfaz o pulo.',
    en: 'Cannot solve it now (router list with devices turned off, customer without the password)? Click Skip… and write the reason. It goes into the report, and Resume undoes the skip.',
  },
  {
    pt: 'Você também pode ir direto a qualquer etapa clicando nela na lista à esquerda. Nada é perdido: a etapa pendente continua pendente até ser resolvida ou pulada.',
    en: 'You can also go straight to any step by clicking it in the list on the left. Nothing is lost: the pending step stays pending until it is solved or skipped.',
  },
];
