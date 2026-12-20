/**
 * Textos da interface web que não existiam no app v0.8.5 (login, agente remoto,
 * períodos do histórico). Chave = texto em PT-BR, como no dicionário do original.
 */
export const extra: Record<string, string> = {
  Entrar: 'Sign in',
  'Entrando…': 'Signing in…',
  Usuário: 'Username',
  Senha: 'Password',
  Sair: 'Sign out',
  'Encerrar a sessão': 'Sign out',
  'Usuário ou senha incorretos.': 'Wrong username or password.',
  'Muitas tentativas. Tente de novo depois de ': 'Too many attempts. Try again after ',
  'Não consegui falar com o servidor.': 'I could not reach the server.',
  'Primeiro acesso': 'First access',
  'Ainda não há administrador. No host do servidor, rode:': 'There is no administrator yet. On the server host, run:',
  'Depois recarregue esta página.': 'Then reload this page.',
  'Agente online': 'Agent online',
  'Agente offline desde ': 'Agent offline since ',
  'Sem agente nesta rede': 'No agent on this network',
  'sincronizando ': 'syncing ',
  ' varreduras': ' scans',
  varreduras: 'scans',
  'aparelho medido': 'device measured',
  'aparelhos medidos': 'devices measured',
  'Últimas 24 horas': 'Last 24 hours',
  'Últimos 7 dias': 'Last 7 days',
  'Nenhum evento no período.': 'No events in this period.',
  'Selecione um aparelho na lista para ver o histórico.': 'Select a device in the list to see its history.',
  'Porta(s) aberta(s): ': 'Port(s) opened: ',
  'Porta(s) fechada(s): ': 'Port(s) closed: ',
  'Porta abriu e fechou: ': 'Port opened and closed: ',
  'Portas abriram e fecharam: ': 'Ports opened and closed: ',
  'Tipo detectado mudou: ': 'Detected type changed: ',
  'MAC mudou: ': 'MAC changed: ',
  'IP alternando (': 'IP alternating (',
  ' trocas): ': ' changes): ',
  'Porta(s) abrindo e fechando (': 'Port(s) opening and closing (',
  'Saiu e voltou à rede ': 'Left and came back to the network ',
  ' vezes': ' times',
  'Pode ser outro aparelho com o mesmo nome, ou MAC privado.': 'It may be another device with the same name, or a private MAC.',
  'Provável ruído: sondagem instável ou IP trocando de aparelho.': 'Probably noise: unstable probing or an IP moving between devices.',
  'Sinal fraco ou economia de bateria costumam causar isso.': 'Weak signal or battery saving usually cause this.',
  'Nenhum agente conectado nesta rede.': 'No agent connected on this network.',
  'Seu papel nesta rede não permite varrer.': 'Your role on this network does not allow scanning.',
  'Chega num próximo marco': 'Coming in a later milestone',
  'Nenhum aparelho ainda. Clique em Varrer agora.': 'No devices yet. Click Scan now.',
  'Nenhum aparelho bate com a busca.': 'No device matches the search.',
  ' novo': ' new',
  ' novos': ' new',
  AGENTE: 'AGENT',
  DESCONHECIDO: 'UNKNOWN',
  'Agente offline: estado desconhecido': 'Agent offline: unknown state',
  'Você não tem acesso a nenhuma rede.': 'You have no access to any network.',
  // Aparelhos autorizados (Marco 3)
  'Aparelhos a decidir': 'Devices to decide',
  'Seu papel nesta rede não permite aprovar aparelhos.': 'Your role on this network does not allow approving devices.',
  'Autorizado por ': 'Authorized by ',
  ' (MAC privado: ': ' (private MAC: ',
  hostname: 'hostname',
  modelo: 'model',
  portas: 'ports',
  tipo: 'type',
  IP: 'IP',
  // Tipo do host do agente ("Este Mac" no original) e rede criada pelo servidor.
  'Host do agente': 'Agent host',
  'Rede padrão': 'Default network',
  Filtro: 'Filter',
  // Log da sessão: linhas que o original não tinha (agente Linux, avisos).
  'Última varredura (': 'Last scan (',
  ' Tabela ARP do kernel: ': ' Kernel ARP table: ',
  ', ARP ativo: ': ', active ARP: ',
  'Aviso do agente: ': 'Agent warning: ',
  'Próxima varredura': 'Next scan',
  novos: 'new',
  diária: 'daily',
  Resumo: 'Summary',
  // Barra superior (botões da TopBarView).
  'Ajustes da análise com Claude':
    'Claude analysis settings',
  'Essa chave não parece válida: cole a chave inteira, sem espaços.':
    'That key doesn\'t look valid: paste the whole key, with no spaces.',
  'O servidor está sem chave mestra para guardar a chave. Veja o aviso acima.':
    'The server has no master key to store the key. See the warning above.',
  'Só o dono do servidor muda estes ajustes.':
    'Only the server owner can change these settings.',
  'Na lista ou no Histórico, Analisar aparelho busca no NVD (o catálogo público de falhas conhecidas, as CVEs) o que existe para o fabricante e o modelo do aparelho. Antes de enviar, o ASM mostra exatamente o texto que vai para o Claude, e você pode editar. Nada sai sem o seu clique.':
    'In the list or in History, Analyze device searches the NVD (the public catalog of known flaws, the CVEs) for the device\'s maker and model. Before sending, ASM shows exactly the text that goes to Claude, and you can edit it. Nothing leaves without your click.',
  'A chave é da sua conta na Anthropic (crie em console.anthropic.com). Ela fica cifrada no servidor do ASM e nunca volta para a tela. Cada análise sai na sua conta, em geral de US$ 0,05 a 0,30; o Scan ativo, de US$ 0,20 a 1,50.':
    'The key belongs to your Anthropic account (create it at console.anthropic.com). It is stored encrypted on the ASM server and never comes back to the screen. Each analysis is billed to your account, usually US$ 0.05 to 0.30; Active scan, US$ 0.20 to 1.50.',
  'Ligada: os técnicos podem usar Analisar aparelho e Scan ativo, sempre revisando antes o que vai ser enviado.':
    'On: technicians can use Analyze device and Active scan, always reviewing what will be sent first.',
  'Desligada: nenhum dado da rede vai para a Anthropic.':
    'Off: no network data goes to Anthropic.',
  'Guardada no servidor, cifrada':
    'Stored on the server, encrypted',
  'Definida no servidor (ANTHROPIC_API_KEY)':
    'Set on the server (ANTHROPIC_API_KEY)',
  'A chave guardada não abre com a chave mestra atual do servidor (ela foi trocada). Cole a chave da API de novo.':
    'The stored key can\'t be opened with the server\'s current master key (it was changed). Paste the API key again.',
  'O servidor está sem chave mestra, então não dá para guardar a chave por aqui. Defina ASM_MASTER_KEY_FILE (ou ASM_MASTER_KEY, com 32 caracteres ou mais) no servidor e reinicie, ou ponha a chave em ANTHROPIC_API_KEY no arquivo .env.':
    'The server has no master key, so the key can\'t be stored from here. Set ASM_MASTER_KEY_FILE (or ASM_MASTER_KEY, 32 characters or more) on the server and restart, or put the key in ANTHROPIC_API_KEY in the .env file.',
  'Guardar assim mesmo':
    'Store anyway',
  'Guardar chave':
    'Store key',
  'A chave mestra que cifra esta chave foi criada pelo servidor na pasta de dados. Para guardá-la separada dos backups do banco, use ASM_MASTER_KEY_FILE.':
    'The master key that encrypts this key was created by the server in the data folder. To keep it apart from database backups, use ASM_MASTER_KEY_FILE.',
  'Testar chave':
    'Test key',
  'Níveis da análise e preço de cada modelo':
    'Analysis levels and price of each model',
  'Preço em dólar por milhão de tokens enviados / recebidos. Token é um pedaço de texto de 3 a 4 letras; uma análise usa poucos milhares. Tabela de ':
    'Price in dollars per million tokens sent / received. A token is a piece of text of 3 to 4 letters; an analysis uses a few thousand. Table from ',
  'Todas as redes':
    'All networks',
  '(atual)':
    '(current)',
  'Valores estimados pelos tokens de cada resposta e pelo preço do modelo que respondeu. Recusas e respostas cortadas também são cobradas e entram aqui. A Anthropic não informa o saldo pela API.':
    'Amounts estimated from each response\'s tokens and the price of the model that answered. Refusals and cut-off responses are billed too and are counted here. Anthropic doesn\'t report the balance through the API.',
  'Rede aberta': 'Open network',
  Ferramentas: 'Tools',
  'Fonte do sistema': 'System font',
  'Nenhum contato configurado. Defina ASM_SUPPORT_EMAIL no servidor.': 'No contact configured. Set ASM_SUPPORT_EMAIL on the server.',
  'Não foi possível mudar a repetição.': 'Could not change the repeat setting.',
  // Renomear rede.
  'Renomear rede': 'Rename network',
  'Renomear esta rede…': 'Rename this network…',
  'Nome da rede': 'Network name',
  'O nome aparece na barra superior e no seletor de redes.': 'The name shows in the top bar and in the network picker.',
  'Não foi possível renomear a rede.': 'Could not rename the network.',
  // Centro de Riscos (Marco 3).
  informativa: 'informational',
  'O agente usa ': 'The agent uses ',
  'Descubra qual aparelho atende essas portas (Encaminhamento de portas no roteador) e atualize-o, ou feche a porta.':
    'Find out which device serves those ports (Port Forwarding on the router) and update it, or close the port.',
  'Seu papel nesta rede não permite mudar a consulta à internet.': 'Your role on this network does not allow changing the internet lookup.',
  'desligada no agente': 'disabled on the agent',
  'Checagens sem senha e sem exploit, nas portas que a sondagem já encontrou. Textos fixos, sem custo de API. Clique num achado para ver o resumo.':
    'Checks with no password and no exploit, on the ports the probe already found. Fixed texts, no API cost. Click a finding to see the summary.',
  'Consultar a exposição na internet': 'Look up exposure on the internet',
  'Envia só o IP público da rede ao Shodan InternetDB (gratuito, sem chave). Só o admin da rede muda isto; o agente também precisa permitir na política local.':
    "Sends only the network's public IP to Shodan InternetDB (free, no key). Only the network admin changes this; the agent's local policy must also allow it.",
  'Para isso o agente descobre o IP público da conexão (api.ipify.org) e o servidor envia só esse IP para o Shodan InternetDB, um serviço gratuito que mostra as portas que o Shodan viu abertas nele. Nenhum outro dado sai da rede. Dá para mudar depois na caixa "Consultar a exposição na internet", no pé desta tela.':
    'To do this the agent finds the connection\'s public IP (api.ipify.org) and the server sends only that IP to Shodan InternetDB, a free service that shows the ports Shodan saw open on it. No other data leaves the network. You can change this later with the "Look up exposure on the internet" box at the bottom of this screen.',
  // Seletor de fonte (fontes embutidas).
  'A do próprio sistema: SF no Mac, Segoe no Windows.': "The system's own: SF on Mac, Segoe on Windows.",
  'Feita para telas; números alinhados em IPs e contagens.': 'Made for screens; aligned digits in IPs and counts.',
  'Cara técnica, boa para MAC e IP.': 'Technical look, good for MAC and IP.',
  'Para baixa visão: diferencia 0/O e 1/l/I.': 'For low vision: tells 0/O and 1/l/I apart.',
  'Neutra, com muitos acentos e símbolos.': 'Neutral, with wide accent and symbol coverage.',
  Pequeno: 'Small',
  Médio: 'Medium',
  Grande: 'Large',
  // Ajuda do painel de eventos.
  'Ajuda: o que significa cada evento': 'Help: what each event means',
  'A letra é a inicial do nome do aparelho; sem nome, vem do tipo. Clique no aparelho para ver o histórico.':
    'The letter is the first letter of the device name; without a name, it comes from the type. Click the device to see its history.',
  'Vermelho: algo novo que pede atenção. Cinza: aviso do dia a dia. Negrito: ainda não visto.':
    'Red: something new that needs attention. Grey: everyday notice. Bold: not seen yet.',
  atenção: 'attention',
  'vaivém, quase sempre ruído': 'back and forth, almost always noise',
  'boa notícia': 'good news',
  informação: 'information',
  'O que fazer: ': 'What to do: ',
  // Tela Roteador (Marco 3).
  'Ajuda: o que significa cada caixa':
    'Help: what each box means',
  'Roteadores desta rede':
    'Routers on this network',
  'Marcado como esperado. O achado do DNS foi resolvido.':
    'Marked as expected. The DNS finding was resolved.',
  'Sem senha e sem mudar nada no roteador: lê o DNS que o agente usa e consulta o UPnP (só leitura). Gerência remota vem do Shodan, pela tela Riscos da rede. Achados vão para Riscos da rede.':
    'No password and nothing changed on the router: it reads the DNS the agent uses and queries UPnP (read-only). Remote management comes from Shodan, through the Network risks screen. Findings go to Network risks.',
  'tudo certo':
    'all good',
  'vale olhar, não é urgente':
    'worth a look, not urgent',
  'precisa agir':
    'needs action',
  'sem dado ainda ou só informação':
    'no data yet or information only',
  'Clique numa caixa para ver os detalhes. Nada aqui muda o roteador: só lemos o que ele informa.':
    'Click a box to see the details. Nothing here changes the router: we only read what it reports.',
  'Não testado (porta 1900 fora da política do agente)':
    'Not tested (port 1900 outside the agent policy)',
  'Ligue a consulta à internet em Riscos da rede':
    'Turn on the internet lookup in Network risks',
  'Shodan sem resposta · verifique Riscos da rede':
    'No answer from Shodan · check Network risks',
  'O host usa um DNS local (ex.: 127.0.0.53); veja o checklist do agente':
    'The host uses a local DNS (e.g. 127.0.0.53); see the agent checklist',
  'Sem DNS no agente':
    'No DNS on the agent',
  'Só informação: confira se há atualização':
    'Information only: check for updates',
  'Rode Riscos da rede':
    'Run Network risks',
  'Confira a versão no painel (Sistema > Atualização) e no site do fabricante. Se o modelo não recebe atualização há anos, considere trocar.':
    'Check the version in the panel (System > Update) and on the maker\'s website. If the model has not been updated in years, consider replacing it.',
  'Sem permissão nesta rede.':
    'No permission on this network.',
  'Carregando…':
    'Loading…',
  'Ajuda: o que significa cada indicador':
    'Help: what each indicator means',
  ' semanas, de segunda a domingo (a azul é a mais recente)':
    ' weeks, Monday to Sunday (blue is the latest)',
  'na meta':
    'on target',
  'quase lá ou igual à semana passada':
    'almost there or same as last week',
  'fora da meta, precisa agir':
    'off target, needs action',
  'sem dado ainda (primeira semana)':
    'no data yet (first week)',
  'a semana passada':
    'last week',
  'a semana de ':
    'the week of ',
  'Ainda não há dados nesta rede':
    'No data on this network yet',
  'Primeira semana desta rede':
    'First week of this network',
  ' A comparação começa na semana que vem.':
    ' The comparison starts next week.',
  ' Na semana, resolvidos: ':
    ' This week, fixed: ',
  'Nesta semana apareceram mais achados do que foram resolvidos. Veja os novos na Central de riscos.':
    'This week more findings appeared than were fixed. See the new ones in the Risk center.',
  'Nada a fazer agora. Na semana que vem, confira se continua assim.':
    'Nothing to do now. Next week, check that it stays this way.',
  ' · semana de ':
    ' · week of ',
  ' (em andamento)':
    ' (in progress)',
  ' · última semana com dados: ':
    ' · last week with data: ',
  ' dia com foto':
    ' day with a snapshot',
  ' dias com foto':
    ' days with a snapshot',
  ' está ligada, mas sem IP':
    ' is up, but has no IP',
  ' não deu para alcançar a rede principal. Aparelho fora do ar no último scan não entra na conta.':
    ' could not reach the main network. Devices offline in the last scan are not counted.',
  ' tem IP, mas o roteador de visitantes não respondeu':
    ' has an IP, but the guest router did not answer',
  '. Mesma faixa e mesmo roteador da principal: conecte esta interface no Wi-Fi de visitantes.':
    '. Same range and same router as the main network: connect this interface to the guest Wi-Fi.',
  '1. Redes':
    '1. Networks',
  '2. Interface de visitantes do agente':
    '2. Agent\'s guest interface',
  '3. ÚLTIMO TESTE':
    '3. LAST TEST',
  'A interface ':
    'Interface ',
  'A interface de visitantes está na rede principal':
    'The guest interface is on the main network',
  'Ainda não verificado. Clique em Verificar interface.':
    'Not checked yet. Click Check interface.',
  'Ajuda: como funciona o teste da rede de visitantes':
    'Help: how the guest network test works',
  'Confira se ela conectou no Wi-Fi de visitantes e se o roteador entregou um endereço (DHCP).':
    'Check that it joined the guest Wi-Fi and that the router handed out an address (DHCP).',
  'Desfazer':
    'Undo',
  'Motivo (ex.: cliente não recebe visitas no Wi-Fi)':
    'Reason (e.g. customer has no guests on Wi-Fi)',
  'Motivo':
    'Reason',
  'O agente não conseguiu abrir o socket de rede':
    'The agent could not open the network socket',
  'O agente não tem interface de visitantes configurada':
    'The agent has no guest interface configured',
  'Sem o roteador da rede de visitantes o teste não sai. Desligue e ligue a conexão da interface e verifique de novo.':
    'Without the guest network router the test cannot run. Turn the interface connection off and on and check again.',
  'Seu papel nesta rede não permite testar.':
    'Your role on this network does not allow testing.',
  'Testando a partir da interface de visitantes… Leva menos de 1 minuto.':
    'Testing from the guest interface… Takes under 1 minute.',
  'Verificar interface':
    'Check interface',
  'Desligada no agente':
    'Turned off on the agent',
  'O agente não tem permissão para ver o IP público':
    'The agent is not allowed to look up the public IP',
  'A rede autorizou a consulta, mas a política local do agente ainda bloqueia. No host do agente, edite deploy/agent/policy.yaml, troque internet_lookup_enabled para true, rode make up e clique em Verificar agora em Riscos da rede.':
    'The network allowed the lookup, but the agent\'s local policy still blocks it. On the agent host, edit deploy/agent/policy.yaml, set internet_lookup_enabled to true, run make up and click Check now in Network risks.',
  'Ainda não consultada':
    'Not looked up yet',
  'Clique em Verificar agora em Riscos da rede':
    'Click Check now in Network risks',
  'Confira se o host tem internet e tente de novo em Riscos da rede.':
    'Check that the host has internet access and try again in Network risks.',
  'O host usa DNS local (127.0.0.53): suba com make up para o agente ver o DNS real':
    'The host uses local DNS (127.0.0.53): start with make up so the agent sees the real DNS',
  'Erro: ':
    'Error: ',
  // Ficha e janela Editar do aparelho (histórico).
  'nome dado por você (a varredura achou: ': 'name you set (the scan found: ',
  'nome dado por você (a varredura não achou nome)': 'name you set (the scan found no name)',
  'sem nome: clique em Editar para dar um nome e reconhecer o aparelho depois': 'no name: click Edit to name it so you can recognize it later',
  'nome encontrado pela varredura': 'name found by the scan',
  'O aparelho inventa um endereço MAC diferente para cada rede, por privacidade. Por isso o fabricante não aparece sozinho: dê um nome para reconhecê-lo.': 'The device makes up a different MAC address for each network, for privacy. That is why the vendor does not show up on its own: give it a name to recognize it.',
  'Editar informações': 'Edit details',
  'Endereço IP': 'IP address',
  "Endereço do aparelho dentro desta rede. Pode mudar quando o roteador renova o DHCP.": "The device's address inside this network. It can change when the router renews DHCP.",
  'Endereço MAC': 'MAC address',
  "Identificação da placa de rede. É o que o app usa para reconhecer o aparelho entre uma varredura e outra.": "The network card's ID. The app uses it to recognize the device from one scan to the next.",
  'Visto pela 1ª vez': 'First seen',
  'Visto por último': 'Last seen',
  'Serviços que o aparelho deixa acessíveis na rede. Veja em Sondar portas o que cada uma significa.': 'Services the device leaves reachable on the network. See Probe ports for what each one means.',
  'Mês e ano da compra. Aparelhos antigos costumam parar de receber atualizações de segurança.': 'Month and year of purchase. Old devices often stop getting security updates.',
  "Como o aparelho aparece na lista. Ex.: Celular da Nina, TV da sala.": "How the device shows in the list. E.g. Nina's phone, Living room TV.",
  'Muda o grupo e o ícone na lista. Ex.: Celular, Computador, TV, Impressora, Câmera.': 'Changes the group and icon in the list. E.g. Phone, Computer, TV, Printer, Camera.',
  'Quem usa ou cuida do aparelho.': 'Who uses or looks after the device.',
  'Mês e ano. Ajuda a lembrar de aparelhos antigos, que param de receber atualização.': 'Month and year. Helps you spot old devices that stop getting updates.',
  'Estas informações servem para você reconhecer o aparelho na lista e nos relatórios.': 'These details help you recognize the device in the list and in reports.',
  'Deixe um campo vazio': 'Leave a field empty',
  'para voltar a mostrar o que a varredura detectou (o texto cinza dentro do campo).': 'to go back to showing what the scan detected (the grey text inside the field).',
  'ex.: trocou de aparelho em dez/2026, fica ligado só à noite': 'e.g. replaced in Dec/2026, only on at night',
  'A alteração fica registrada na auditoria.': 'The change is recorded in the audit log.',
  'Sem informação': 'No information',
  'O agente que vigia esta rede está desligado, então não dá para saber se o aparelho está ligado.': 'The agent watching this network is off, so there is no way to know if the device is on.',
  'Online agora': 'Online now',
  'Respondeu na última varredura da rede.': 'Answered in the latest network scan.',
  'Fora da rede': 'Off the network',
  'Não respondeu nas últimas varreduras. Pode estar desligado, dormindo (celulares fazem isso) ou longe do Wi-Fi.': 'Did not answer in the latest scans. It may be off, asleep (phones do this) or out of Wi-Fi range.',
  'Compra: use mês e ano, como 2024-05 ou 05/2024.': 'Purchase: use month and year, like 2024-05 or 05/2024.',
  'Nome: até 200 caracteres, em uma linha só.': 'Name: up to 200 characters, on one line.',
  'Tipo: até 200 caracteres, em uma linha só.': 'Type: up to 200 characters, on one line.',
  'Cômodo: até 200 caracteres, em uma linha só.': 'Room: up to 200 characters, on one line.',
  'Responsável: até 200 caracteres, em uma linha só.': 'Owner: up to 200 characters, on one line.',
  'Notas: até 2.000 caracteres.': 'Notes: up to 2,000 characters.',
  'Seu papel nesta rede não permite editar aparelhos.': 'Your role on this network does not allow editing devices.',
  'Não foi possível salvar. Tente de novo.': 'Could not save. Try again.',
  // Comparar com DHCP (Marco 4, PR 1).
  'Aparelhos que só o roteador conhece aparecem como Só no DHCP.': 'Devices only the router knows show up as Only in DHCP.',
  'Arquivo grande demais (máximo 512 KB).': 'File too large (512 KB max).',
  'Colar a lista': 'Paste the list',
  'Cole aqui a tabela de aparelhos conectados, copiada do painel do roteador': 'Paste here the table of connected devices, copied from the router panel',
  'Comparando…': 'Comparing…',
  'Conta para o Guia do técnico (critério 1, meta de 95%).': 'Counts for the Technician guide (criterion 1, 95% goal).',
  'Escolha o arquivo, ou cole a tabela direto aqui. O app cruza essa lista com o que as varreduras encontraram (pelo MAC; sem MAC, pelo IP) e mostra a cobertura, por exemplo: 26 de 28 (93%).': 'Choose the file, or paste the table right here. The app cross-checks this list with what the scans found (by MAC; without MAC, by IP) and shows the coverage, for example: 26 of 28 (93%).',
  'Esconder': 'Hide',
  'Está online para o app, mas não está na lista do roteador. Costuma ser aparelho com IP fixo, outro roteador/repetidor ou o próprio agente. Não entra na conta da cobertura.': "Online for the app, but not on the router's list. Usually a device with a fixed IP, another router/repeater or the agent itself. It does not count toward coverage.",
  'Estão na lista do roteador e online no app.': "On the router's list and online in the app.",
  'O app já viu este aparelho, mas ele não respondeu nas últimas varreduras. Se o roteador diz que está conectado, clique em Varrer agora e compare de novo.': 'The app has seen this device before, but it did not answer the last scans. If the router says it is connected, click Scan now and compare again.',
  'O roteador conhece, mas a varredura nunca viu. Confira se o aparelho está ligado e na mesma rede do agente (cabo ou Wi-Fi principal, não a de visitantes). Celular dormindo costuma faltar: acorde a tela e varra de novo.': 'The router knows it, but the scan never saw it. Check that the device is on and on the same network as the agent (cable or main Wi-Fi, not the guest one). Sleeping phones often go missing: wake the screen and scan again.',
  'Seu papel nesta rede não permite comparar.': 'Your role on this network does not allow comparing.',
  'Vistos nos dois': 'Seen in both',
  // Guia do técnico (Marco 4, PR 3).
  'Comparar com DHCP': 'Compare with DHCP',
  Etapas: 'Steps',
  vencida: 'expired',
  'Cliente / local': 'Client / site',
  'Verificação do Guia do técnico': 'Technician guide check',
  'Ajuda: como funciona o Guia do técnico': 'Help: how the Technician guide works',
  'Seu papel nesta rede não permite alterar o Guia.': 'Your role on this network does not allow changing the Guide.',
  '. O relatório desta visita imprime a foto de agora.': '. The report for this visit prints the snapshot taken now.',
  'Explique por que a rede pode ser dada como verificada assim. O motivo vai para o relatório.':
    'Explain why the network can be marked as checked this way. The reason goes into the report.',
  'O relatório imprime uma foto de tudo como está agora, com estes nomes no cabeçalho. Vale por 30 dias.':
    'The report prints a snapshot of everything as it is now, with these names in the header. Valid for 30 days.',
  'Recalculado com os dados do app. Cada pendência tem o botão para corrigir. Concluir com pendência pede um motivo, que vai para o relatório. O agente vê só as sub-redes em que está ligado.':
    'Recalculated from the app data. Each pending item has a button to fix it. Concluding with pending items asks for a reason, which goes into the report. The agent only sees the subnets it is connected to.',
  // Relatório A4 do Guia (Marco 4, PR 4).
  'Relatório da verificação': 'Check report',
  'Uma página A4 para o técnico e o cliente assinarem. Mostra a rede como estava na conclusão, com o técnico e o cliente daquele dia. Para um retrato novo, conclua a verificação de novo.':
    'One A4 page for the technician and the client to sign. It shows the network as it was at the conclusion, with that day’s technician and client. For a fresh picture, conclude the check again.',
  Verificação: 'Check',
  'Idioma do relatório': 'Report language',
  'Ainda não há verificação concluída nesta rede. Conclua o Guia para gerar o relatório.':
    'No check has been concluded on this network yet. Conclude the Guide to generate the report.',
  'Pré-visualização do relatório': 'Report preview',
  'Para PDF: clique em Imprimir e escolha "Salvar como PDF" no destino. Deixe as margens no padrão e ligue "Gráficos de fundo" para sair com as cores.':
    'For PDF: click Print and choose "Save as PDF" as the destination. Keep the default margins and turn on "Background graphics" to keep the colors.',
  'Baixar .html': 'Download .html',
  'Imprimir ou salvar PDF': 'Print or save PDF',
  'Conclua a verificação para gerar o relatório.': 'Conclude the check to generate the report.',
  'Use Exportar relatório para guardar o registro da visita.': 'Use Export report to keep the record of the visit.',
  // Guia: como avançar de etapa.
  'Para liberar o Próximo, falta: ': 'To unlock Next, still missing: ',
  'Corrija pelos botões acima, ou clique em Pular… e escreva o motivo. Também dá para ir a qualquer etapa pela lista à esquerda.':
    'Fix it with the buttons above, or click Skip… and write the reason. You can also go to any step from the list on the left.',
  'Corrija pelos botões acima, ou vá a qualquer etapa pela lista à esquerda.': 'Fix it with the buttons above, or go to any step from the list on the left.',
  'Como avançar de etapa': 'How to move to the next step',
  'Ajuda: como avançar de etapa': 'Help: how to move to the next step',
  ' linhas da lista vieram sem MAC': ' lines of the list came without a MAC',
  ' (alguns roteadores, como o Deco, mostram "Não visível"). Essas linhas foram cruzadas só pelo IP, que é menos seguro: um aparelho que trocou de IP pode aparecer como ausente ou como "só o app viu". Se o roteador permitir, exporte a lista com o MAC.':
    ' (some routers, like Deco, show "Not visible"). Those lines were matched by IP only, which is less reliable: a device that changed IP may show as absent or as "only the app saw". If the router allows it, export the list with the MAC.',
  // Exportar CSV
  'Exportar CSV': 'Export CSV',
  'Online': 'Online',
  'Uma planilha para abrir no Excel, Numbers ou Google Planilhas.': 'A spreadsheet to open in Excel, Numbers or Google Sheets.',
  'O arquivo tem IPs, MACs e nomes dos aparelhos da rede do cliente. Guarde e envie só para quem precisa.': 'The file has the IPs, MACs and names of the devices on the customer\'s network. Keep it safe and send it only to who needs it.',
  'Onde você vai abrir o arquivo?': 'Where will you open the file?',
  'Excel em português': 'Excel in Portuguese',
  'Separa as colunas com ponto e vírgula, que é o que o Excel brasileiro espera.': 'Separates columns with semicolons, which is what Excel in Portuguese (and other languages that use a decimal comma) expects.',
  'Outro programa (formato padrão)': 'Another program (standard format)',
  'Separa com vírgula. Use para Excel em inglês, Google Planilhas, Numbers ou sistemas que importam CSV.': 'Separates with commas. Use it for Excel in English, Google Sheets, Numbers or systems that import CSV.',
  'Baixar CSV': 'Download CSV',
  'Gera uma planilha com todos os aparelhos desta rede (': 'Creates a spreadsheet with all devices on this network (',
  ' no total), inclusive os que a busca ou o filtro estão escondendo agora.': ' in total), including the ones the search or the filter are hiding right now.',
  'Colunas: estado, nome, tipo, IP, MAC, portas abertas, fabricante, cômodo, responsável, compra, notas, última vez visto, fontes, resultado da última comparação com o DHCP e detalhes. Serve para guardar o inventário da visita, mandar para o cliente ou conferir com outra lista.': 'Columns: state, name, type, IP, MAC, open ports, vendor, room, owner, purchase, notes, last seen, sources, result of the last DHCP comparison and details. Use it to keep the inventory of the visit, send it to the customer or check it against another list.',
  'Exportar histórico em CSV': 'Export history as CSV',
  'Gera uma planilha com os eventos deste aparelho no período escolhido (': 'Creates a spreadsheet with the events of this device in the chosen period (',
  ' eventos), do mais recente para o mais antigo.': ' events), from newest to oldest.',
  'Colunas: data e hora, evento e detalhe. Serve para mostrar ao cliente quando o aparelho entrou, saiu ou mudou de IP ou de portas.': 'Columns: date and time, event and detail. Use it to show the customer when the device joined, left or changed IP or ports.',
  'Data e hora': 'Date and time',
  'Evento': 'Event',
  'Detalhe': 'Detail',
  // Atualizar fabricantes
  'Atualizar fabricantes': 'Update vendors',
  'A lista que diz quem fabricou cada aparelho, pelo MAC.': 'The list that tells who made each device, by its MAC.',
  'Todo aparelho de rede tem um MAC. O começo dele diz quem fabricou (Apple, Samsung, Intelbras…). Essa lista é publicada pela IEEE, a entidade que distribui esses números, e ganha fabricantes novos toda semana. Com a lista velha, aparelhos lançados há pouco aparecem sem fabricante.': 'Every network device has a MAC. Its beginning tells who made it (Apple, Samsung, Intelbras…). This list is published by the IEEE, the body that hands out these numbers, and gets new vendors every week. With an old list, recently released devices show up without a vendor.',
  'Lista em uso: ': 'List in use: ',
  ' prefixos, de ': ' prefixes, from ',
  'veio junto com esta versão do ASM': 'came with this version of ASM',
  'baixada da IEEE': 'downloaded from the IEEE',
  'baixada da cópia conferida do projeto': 'downloaded from the project\'s checked copy',
  'importada de arquivo': 'imported from a file',
  ', por ': ', by ',
  'Tem mais de 2 meses. Vale atualizar.': 'It is more than 2 months old. Worth updating.',
  'De onde a lista é baixada (no automático e no Baixar agora):': 'Where the list is downloaded from (automatically and with Download now):',
  'Da IEEE, a fonte oficial (uns 5 MB):': 'From the IEEE, the official source (about 5 MB):',
  'lista principal (prefixos de 6 dígitos)': 'main list (6-digit prefixes)',
  'blocos médios (7 dígitos)': 'medium blocks (7 digits)',
  'blocos pequenos (9 dígitos)': 'small blocks (9 digits)',
  'cópia conferida do projeto': 'project\'s checked copy',
  'Só se a IEEE recusar: a cópia já conferida que o projeto atualiza toda semana:': 'Only if the IEEE refuses: the already checked copy the project updates every week:',
  'Só um administrador pode atualizar a lista, porque ela vale para todas as redes.': 'Only an administrator can update the list, because it applies to all networks.',
  'Baixando e conferindo a lista… pode levar até 1 minuto.': 'Downloading and checking the list… it may take up to 1 minute.',
  'Lendo e conferindo o arquivo…': 'Reading and checking the file…',
  'Pronto. Lista nova com ': 'Done. New list with ',
  ' prefixos (antes ': ' prefixes (before ',
  ').': ').',
  '1 aparelho teve o fabricante atualizado.': '1 device had its vendor updated.',
  ' aparelhos tiveram o fabricante atualizado.': ' devices had their vendor updated.',
  'O arquivo tinha só parte da lista; ele foi somado à lista que já estava em uso.': 'The file had only part of the list; it was added to the list already in use.',
  'A IEEE não respondeu direito, então usei a cópia conferida do projeto. Detalhe: ': 'The IEEE did not answer properly, so I used the project\'s checked copy. Detail: ',
  'A lista foi recusada e nada mudou: ': 'The list was rejected and nothing changed: ',
  'Não consegui baixar e nada mudou: ': 'I could not download it and nothing changed: ',
  'Já há uma atualização em andamento. Espere terminar.': 'An update is already running. Wait for it to finish.',
  'Arquivos grandes demais (máximo de 40 MB no total).': 'Files too large (40 MB maximum in total).',
  'Sem internet? Importe oui.csv, mam.csv, oui36.csv ou oui.txt da IEEE.': 'No internet? Import the IEEE\'s oui.csv, mam.csv, oui36.csv or oui.txt.',
  'Importar arquivo…': 'Import file…',
  'Baixar agora': 'Download now',
  // Atualizar fabricantes automaticamente
  'Atualizar automaticamente a cada ': 'Update automatically every ',
  'Ligado, o servidor baixa sozinho desses endereços, sem precisar de clique. Deixar ligado é a sua permissão para isso.': 'When on, the server downloads from these addresses by itself, with no click needed. Leaving it on is your permission for that.',
  'Desligado: nada é baixado sem o seu clique em Baixar agora.': 'Off: nothing is downloaded unless you click Download now.',
  'Desligado por ': 'Turned off by ',
  'Próxima atualização automática: ': 'Next automatic update: ',
  ' (na próxima hora)': ' (within the next hour)',
  'Última automática: ': 'Last automatic update: ',
  ', deu certo': ', it worked',
  ', falhou: ': ', it failed: ',
  'O servidor tenta de novo no dia seguinte. Se continuar falhando, confira se ele tem acesso à internet.': 'The server tries again the next day. If it keeps failing, check that it has internet access.',
  'A atualização automática de fabricantes falhou': 'The automatic vendor update failed',
  'falhou': 'failed',
  'O servidor do ASM precisa de acesso à internet nesses endereços. A lista nova é conferida antes de entrar e vale na hora para todos os aparelhos.': 'The ASM server needs internet access to these addresses. The new list is checked before it is used and applies right away to all devices.',
  ', concluída com ': ', concluded with ',
  ' pendência': ' pending item',
  ' pendências': ' pending items',
  // Analisar aparelho com Claude (Marco 5, PR 2)
  'Há análises demais abertas no servidor. Feche alguma e tente de novo.': 'There are too many analyses open on the server. Close one and try again.',
  'O seu papel nesta rede não permite analisar aparelhos.': 'Your role on this network does not allow analyzing devices.',
  'O texto está vazio ou grande demais.': 'The text is empty or too large.',
  'A análise com Claude foi desligada nos Ajustes.': 'Analysis with Claude was turned off in Settings.',
  'Esta análise já foi enviada.': 'This analysis was already sent.',
  'Esta análise expirou. Feche a janela e comece de novo.': 'This analysis expired. Close the window and start again.',
  'É opcional e sai na sua conta Anthropic, em geral de US$ 0,05 a 0,30 por análise. Só o dono do servidor liga o recurso e guarda a chave.':
    'It is optional and billed to your Anthropic account, usually US$ 0.05 to 0.30 per analysis. Only the server owner turns the feature on and stores the key.',
  'Profundidade da análise': 'Analysis depth',
  'custo estimado ': 'estimated cost ',
  'Não encontrei IP, MAC nem nomes da sua rede no texto.': 'I found no IP, MAC or names from your network in the text.',
  'Destino: a API da Anthropic (/v1/messages), enviado pelo servidor do ASM. Cabeçalhos: x-api-key (sua chave, não mostrada), anthropic-version 2026-10-21':
    'Destination: the Anthropic API (/v1/messages), sent by the ASM server. Headers: x-api-key (your key, not shown), anthropic-version 2026-10-21',
  'A busca leva só o fabricante e o modelo.': 'The search carries only the vendor and the model.',
  'Análise concluída, mas não consegui gravar no banco.': 'Analysis finished, but I could not save it to the database.',
  ' candidata(s). Clique numa linha para ver o motivo.': ' candidate(s). Click a row to see the reason.',
  'O app busca no NVD as falhas conhecidas do fabricante e do modelo, mostra exatamente o que vai mandar e só envia ao Claude depois do seu clique.':
    "The app searches the NVD for the known flaws of the vendor and model, shows exactly what it will send and only sends it to Claude after your click.",
  'Selecione um aparelho na lista e clique em Analisar aparelho de novo.': 'Select a device in the list and click Analyze device again.',
  'Análise de vulnerabilidade: ': 'Vulnerability analysis: ',
  'Ainda não foi sondado.': 'Not probed yet.',
  'Descobre quais serviços cada aparelho deixa abertos na rede.': 'Finds which services each device leaves open on the network.',
  'Esse aparelho está offline agora.': 'This device is offline right now.',
  'Esse aparelho não está online agora. Faça uma varredura e tente de novo.':
    'This device is not online right now. Run a scan and try again.',
  'Não por si só. Veja em Riscos da rede quais merecem atenção e o que fazer.':
    'Not by itself. See Network risks for which ones need attention and what to do.',
  'O QUE SONDAR': 'WHAT TO PROBE',
  'O que acontece: ': 'What happens: ',
  'Porta aberta é problema? ': 'Is an open port a problem? ',
  'Quanto demora: ': 'How long it takes: ',
  'Recomendado na primeira visita ao cliente.': 'Recommended on the first visit to a customer.',
  'Selecione um aparelho online na lista para sondar só ele.': 'Select an online device in the list to probe only that one.',
  'Seu papel nesta rede não permite sondar portas.': 'Your role on this network does not allow probing ports.',
  'Sondagem concluída. As portas abertas já aparecem na lista de aparelhos.':
    'Probing finished. The open ports already show in the device list.',
  'Sondando...': 'Probing...',
  'Sondar agora': 'Probe now',
  'Sondar de novo': 'Probe again',
  'Só o aparelho selecionado': 'Only the selected device',
  'Só o selecionado: ': 'Only the selected one: ',
  'Todos os aparelhos online': 'All online devices',
  'portas abertas até agora': 'open ports so far',
  'Última sondagem: ': 'Last probe: ',
  'o agente tenta conectar nas portas do modo escolhido abaixo. Só testa se a porta responde: não manda senha nem muda nada no aparelho.':
    'the agent tries to connect to the ports of the mode chosen below. It only checks whether the port answers: it sends no password and changes nothing on the device.',
  'depende do modo. Pode fechar esta janela: a sondagem continua e as portas aparecem na lista de aparelhos.':
    'it depends on the mode. You can close this window: probing goes on and the ports show up in the device list.',
  'QUANTAS PORTAS': 'HOW MANY PORTS',
  'Quantas portas': 'How many ports',
  'Rápido': 'Quick',
  'Padrão': 'Standard',
  'Profundo': 'Deep',
  '94 portas TCP e 10 UDP': '94 TCP and 10 UDP ports',
  '247 portas TCP e 14 UDP': '247 TCP and 14 UDP ports',
  'cerca de 1.240 portas TCP e 14 UDP': 'about 1,240 TCP and 14 UDP ports',
  '1 a 2 minutos': '1 to 2 minutes',
  '2 a 5 minutos': '2 to 5 minutes',
  '5 a 15 minutos': '5 to 15 minutes',
  'As mais comuns em casa. É o mesmo que roda sozinho depois de cada varredura.':
    'The most common at home. It is the same one that runs by itself after each scan.',
  'Rápido mais câmeras e DVRs, alarmes, NAS, casa inteligente, fibra da operadora e serviços de empresa. Bom na primeira visita.':
    'Quick plus cameras and DVRs, alarms, NAS, smart home, the ISP fiber box and business services. Good on the first visit.',
  'Padrão mais todas as portas TCP de 1 a 1024. Para investigar um aparelho suspeito.':
    'Standard plus every TCP port from 1 to 1024. To look into a suspicious device.',
  'Em todos os aparelhos, o Profundo pode levar até 15 minutos e deixar aparelhos simples (câmeras baratas, tomadas inteligentes) mais lentos enquanto isso. Prefira sondar só o aparelho selecionado.':
    'On all devices, Deep can take up to 15 minutes and make simple devices (cheap cameras, smart plugs) slower meanwhile. Prefer probing only the selected device.',
  'Ver as portas de cada modo': 'See the ports of each mode',
  'Ver todas as portas': 'See all ports',
  'Portas de cada modo': 'Ports of each mode',
  'Cada modo inclui as portas do anterior. Passe o mouse numa linha para ver para que a porta costuma servir.':
    'Each mode includes the ports of the previous one. Hover a row to see what the port is usually for.',
  'Modo': 'Mode',
  'Buscar porta, serviço ou tipo de aparelho': 'Search port, service or device type',
  'O Profundo também sonda todas as portas TCP de 1 a 1024, além das listadas abaixo.':
    'Deep also probes every TCP port from 1 to 1024, besides the ones listed below.',
  'Porta': 'Port',
  'Para que serve': 'What it is for',
  'Grupo': 'Group',
  'Entra no': 'Included in',
  'A porta': 'Port',
  'não tem descrição, mas entra no Profundo (faixa de 1 a 1024).': 'has no description, but Deep covers it (range 1 to 1024).',
  'Nenhuma porta deste modo bate com a busca.': 'No port in this mode matches the search.',
  'com a busca': 'matching the search',
  '+ a faixa de 1 a 1024': '+ the range 1 to 1024',
  'Acesso remoto': 'Remote access',
  'Sites e painéis web': 'Websites and web panels',
  'Câmeras, DVR e alarmes': 'Cameras, DVRs and alarms',
  'Impressoras': 'Printers',
  'Arquivos, NAS e mídia': 'Files, NAS and media',
  'Casa inteligente, TV e jogos': 'Smart home, TV and games',
  'Roteador, operadora e VPN': 'Router, ISP and VPN',
  'E-mail': 'Email',
  'Bancos de dados e servidores': 'Databases and servers',
  'Descoberta e serviços de rede': 'Discovery and network services',
  'Automação industrial e predial': 'Industrial and building automation',
  'modo Padrão': 'Standard mode',
  'modo Profundo': 'Deep mode',
  'Info': 'Info',
  'Já há um scan ativo neste aparelho.': 'An active scan is already running on this device.',
  'O seu papel nesta rede não permite o Scan ativo.': 'Your role on this network does not allow the Active scan.',
  'Este é o computador do agente. O scan ativo é para os outros aparelhos da rede.': 'This is the agent\'s computer. The active scan is for the other devices on the network.',
  'Nenhum agente conectado cobre este aparelho. O Scan ativo é feito pelo agente, de dentro da rede do cliente. Confira se o agente está ligado e já varreu esta rede.': 'No connected agent covers this device. The Active scan is done by the agent, from inside the customer\'s network. Check that the agent is running and has already scanned this network.',
  'O Scan ativo está desligado no agente ': 'The Active scan is turned off on agent ',
  '. É uma trava do cliente, e o servidor não consegue ligá-la.': '. It is a lock on the customer\'s side, and the server cannot turn it on.',
  'O scan ativo usa o Claude para escolher as verificações. Ligue a análise com Claude e informe sua chave da API Anthropic.': 'The active scan uses Claude to choose the checks. Turn on analysis with Claude and enter your Anthropic API key.',
  'O agente da rede faz as verificações que o Claude escolhe.': 'The network\'s agent runs the checks that Claude chooses.',
  'Ainda não dá para rodar': 'Cannot run yet',
  'Para ligar: no computador do cliente onde o agente roda, abra o arquivo ': 'To turn it on: on the customer\'s computer where the agent runs, open the file ',
  ', troque ': ', change ',
  ' e reinicie o agente (': ' and restart the agent (',
  '). Desligue de novo depois, se o cliente preferir.': '). Turn it off again afterwards if the customer prefers.',
  'Agente ': 'Agent ',
  ' conectado e com o Scan ativo ligado. As verificações saem dele, de dentro da rede do cliente.': ' is connected with the Active scan turned on. The checks come from it, inside the customer\'s network.',
  'verificações': 'checks',
  'O QUE FOI ENVIADO E RECEBIDO': 'WHAT WAS SENT AND RECEIVED',
  'Pode fechar esta janela: o scan continua no servidor e aparece aqui de novo quando você abrir.': 'You can close this window: the scan keeps running on the server and shows up here again when you reopen it.',
  'Novo scan': 'New scan',
  'Resultado: ': 'Result: ',
  ' no total. Clique numa linha para ver a evidência.': ' in total. Click a row to see the evidence.',
  'Scan concluído, mas não consegui gravar no banco.': 'Scan finished, but I could not save it to the database.',
  'Scan ativo...': 'Active scan...',
  'Selecione um aparelho na lista e clique em Scan ativo de novo.': 'Select a device in the list and click Active scan again.',
  'O código é livre. O nome ASM - Discovery e o ícone são marcas: versões modificadas precisam usar outro nome.':
    'The code is free. The ASM - Discovery name and icon are trademarks: modified versions must use a different name.',
  // Firmware do roteador × CVE/KEV
  'Procurando falhas…': 'Looking up flaws…',
  'O roteador não anuncia o modelo: digite-o aqui': 'The router does not tell its model: type it here',
  'Clique para procurar falhas conhecidas': 'Click to look up known flaws',
  'Digite a versão e procure falhas conhecidas': 'Type the version and look up known flaws',
  'Versão mudou': 'Version changed',
  'Procure de novo para esta versão': 'Look up again for this version',
  'Falha usada por atacantes': 'Flaw used by attackers',
  'atualize hoje': 'update today',
  ' falha nesta versão': ' flaw in this version',
  ' falhas nesta versão': ' flaws in this version',
  'atualize': 'update',
  'Modelo com falha do KEV': 'Model with a KEV flaw',
  'Digite a versão para saber se a sua está afetada': 'Type the version to know whether yours is affected',
  ' falha no modelo': ' flaw in the model',
  ' falhas no modelo': ' flaws in the model',
  'Confira a versão': 'Check the version',
  'Falha do KEV sem faixa de versão no NVD': 'KEV flaw with no version range in the NVD',
  'Nenhuma falha confirmada': 'No confirmed flaw',
  ' sem faixa de versão no NVD': ' with no version range in the NVD',
  'Nenhuma falha conhecida': 'No known flaw',
  'não é garantia': 'not a guarantee',
  'Nenhuma falha no NVD': 'No flaw in the NVD',
  'Não deu para cruzar': 'Could not match',
  'Modelo não encontrado no NVD': 'Model not found in the NVD',
  'NVD não respondeu': 'NVD did not answer',
  'Tente de novo mais tarde': 'Try again later',
  'Sem modelo para procurar': 'No model to look up',
  'A versão ': 'Version ',
  ' tem falha que atacantes já usam de verdade (lista KEV da CISA). Atualize o firmware hoje. Se não houver atualização, troque o roteador.': ' has a flaw attackers already use for real (CISA KEV list). Update the firmware today. If there is no update, replace the router.',
  ' tem falha conhecida e corrigida em versão mais nova. Atualize o firmware.': ' has a known flaw fixed in a newer version. Update the firmware.',
  'Este modelo já teve ': 'This model has had ',
  ' falha(s) usadas por atacantes. Sem a versão não dá para saber se a sua está afetada: copie a versão do painel (Sistema > Atualização) e procure de novo.': ' flaw(s) used by attackers. Without the version there is no way to know whether yours is affected: copy the version from the panel (System > Update) and look up again.',
  ' falha(s) conhecida(s). Sem a versão não dá para saber se a sua está afetada: copie a versão do painel e procure de novo.': ' known flaw(s). Without the version there is no way to know whether yours is affected: copy the version from the panel and look up again.',
  'Nenhuma falha confirmada para esta versão, mas há falha usada por atacantes que o NVD ainda não diz quais versões afeta. Confira no site do fabricante se a sua versão já corrige.': 'No confirmed flaw for this version, but there is a flaw used by attackers for which the NVD does not yet say which versions are affected. Check on the vendor\'s site whether your version already fixes it.',
  'Nenhuma falha confirmada para esta versão. Algumas falhas do modelo ainda não têm faixa de versão no NVD.': 'No confirmed flaw for this version. Some flaws of the model do not have a version range in the NVD yet.',
  'Nenhuma falha conhecida para esta versão no NVD. Não é garantia: falhas novas aparecem toda semana, e o NVD pode estar atrasado. Mantenha a atualização automática ligada.': 'No known flaw for this version in the NVD. It is not a guarantee: new flaws show up every week, and the NVD may lag behind. Keep automatic updates on.',
  'O modelo está no NVD sem nenhuma falha registrada. Não é garantia de segurança.': 'The model is in the NVD with no flaw recorded. It is not a guarantee of security.',
  'O modelo não aparece no NVD nem no catálogo KEV. É comum em roteadores de operadora (firmware próprio). Confira com a operadora se o aparelho recebe atualização.': 'The model is not in the NVD nor in the KEV catalog. This is common with ISP routers (custom firmware). Ask the ISP whether the device gets updates.',
  'O NVD não respondeu. Nada foi alterado; tente de novo mais tarde.': 'The NVD did not answer. Nothing was changed; try again later.',
  'Sem modelo para procurar. Digite o modelo do roteador (está na etiqueta).': 'No model to look up. Type the router model (it is on the label).',
  'Afeta a sua versão': 'Affects your version',
  ' (todas as versões)': ' (all versions)',
  'Não afeta a sua versão': 'Does not affect your version',
  'Sem dado de versão (só no catálogo KEV)': 'No version data (only in the KEV catalog)',
  'Sem dado de versão': 'No version data',
  'Texto grande demais ou com caracteres inválidos.': 'Text too long or with invalid characters.',
  'Já há uma busca em andamento.': 'A lookup is already running.',
  'Modelo': 'Model',
  'anunciado pelo UPnP': 'announced over UPnP',
  'Corrigir': 'Correct',
  'Modelo (da etiqueta)': 'Model (from the label)',
  'Versão do firmware': 'Firmware version',
  'ex.: 1.1.4 Build 20230105': 'e.g. 1.1.4 Build 20230105',
  'Copie do painel do roteador (Sistema > Atualização de firmware, ou Status). Quase nenhum roteador informa a versão pela rede.': 'Copy it from the router panel (System > Firmware update, or Status). Almost no router tells its version over the network.',
  'Procurar falhas conhecidas': 'Look up known flaws',
  'Este resultado é da versão "': 'This result is for version "',
  '". Procure de novo para a versão atual.': '". Look up again for the current version.',
  ' falha(s) no modelo': ' flaw(s) in the model',
  ' afeta(m) a versão': ' affect the version',
  ' no KEV': ' in KEV',
  'Na lista KEV da CISA desde ': 'On the CISA KEV list since ',
  'ransomware': 'ransomware',
  'Corrigida na versão ': 'Fixed in version ',
  'Mostrar todas (': 'Show all (',
  'Fontes: NVD (NIST) e catálogo KEV da CISA': 'Sources: NVD (NIST) and the CISA KEV catalog',
  ' versão ': ' version ',
  'A comparação da versão é feita aqui no servidor. Limites: a revisão de hardware (v1, v2...) não é conferida, e falhas recentes podem ainda não ter faixa de versão no NVD.': 'The version is compared here on the server. Limits: the hardware revision (v1, v2...) is not checked, and recent flaws may not have a version range in the NVD yet.',
  'Para procurar, o servidor vai falar com a internet. Confira o que sai:': 'To look up, the server will talk to the internet. Check what leaves:',
  'Vai para ': 'Goes to ',
  'Só o nome do modelo, para achar o produto e as falhas dele no banco público do NIST.': 'Only the model name, to find the product and its flaws in NIST\'s public database.',
  'Catálogo KEV da CISA': 'CISA KEV catalog',
  'Download do catálogo inteiro de ': 'Download of the whole catalog from ',
  ' ou ': ' or ',
  '. Nada é enviado.': '. Nothing is sent.',
  'Já baixado hoje: nada sai.': 'Already downloaded today: nothing leaves.',
  'Não sai': 'Does not leave',
  'A versão do firmware, o IP, o nome da rede, os aparelhos e qualquer dado do cliente. A comparação da versão é feita aqui.': 'The firmware version, the IP, the network name, the devices and any customer data. The version is compared here.',
  'Buscas repetidas em 7 dias usam o cache e não saem de novo. Pode levar até 1 minuto.': 'Repeated lookups within 7 days use the cache and do not go out again. It may take up to 1 minute.',
  ' · na lista KEV da CISA (atacantes já usam): ': ' · on the CISA KEV list (attackers already use them): ',
  'Firmware do roteador com falha usada por atacantes (KEV)': 'Router firmware with a flaw used by attackers (KEV)',
  'Firmware do roteador com falha conhecida': 'Router firmware with a known flaw',
  'Falha do KEV no modelo; sem a versão do firmware não dá para confirmar. ': 'KEV flaw in the model; without the firmware version it cannot be confirmed. ',
  ' cai na faixa afetada informada pelo NVD. ': ' falls in the affected range given by the NVD. ',
  'Modelo do roteador (anunciado pelo UPnP ou digitado) e a versão do firmware copiada do painel. Com os dois, o app procura falhas conhecidas no NVD e na lista KEV da CISA.': 'Router model (announced over UPnP or typed) and the firmware version copied from the panel. With both, the app looks up known flaws in the NVD and in the CISA KEV list.',
  'CVE é o número de uma falha de segurança conhecida. KEV é a lista da CISA (agência de segurança dos EUA) com as falhas que atacantes já usam de verdade, não só na teoria.': 'A CVE is the number of a known security flaw. KEV is the list from CISA (the US security agency) of the flaws attackers already use for real, not just in theory.',
  'Falha do KEV em roteador é usada em massa por robôs (botnets como Mirai) para tomar o aparelho, trocar o DNS e espionar ou derrubar a rede. Não precisa de ninguém dentro da casa.': 'KEV flaws in routers are used at scale by bots (botnets like Mirai) to take over the device, change the DNS and spy on or knock down the network. Nobody needs to be inside the house.',
  'Atualize o firmware hoje (painel > Sistema > Atualização, ou o app do fabricante). Se não houver versão nova, troque o roteador. Se a versão não foi digitada, copie do painel e procure de novo na tela Roteador.': 'Update the firmware today (panel > System > Update, or the vendor\'s app). If there is no new version, replace the router. If the version was not typed, copy it from the panel and look up again on the Router screen.',
  'A versão do firmware digitada cai numa faixa de versões que o NVD lista como afetada por uma falha conhecida (CVE).': 'The typed firmware version falls in a version range the NVD lists as affected by a known flaw (CVE).',
  'Não há registro de ataque em massa por essa falha (não está no KEV), mas ela é pública: quanto mais tempo sem atualizar, maior a chance de alguém usar.': 'There is no record of mass attacks with this flaw (it is not in KEV), but it is public: the longer without updating, the higher the chance someone uses it.',
  'Atualize o firmware para a versão corrigida (aparece no detalhe da caixa Firmware) e procure de novo na tela Roteador.': 'Update the firmware to the fixed version (shown in the Firmware box detail) and look up again on the Router screen.',
  ': atacantes já usam esta falha de verdade.': ': attackers already use this flaw for real.',
  // Parâmetros: tempo de inatividade e intervalo da varredura.
  'Só um administrador muda estes parâmetros.': 'Only an administrator can change these parameters.',
  'Ajustes: parâmetros e análise com Claude': 'Settings: parameters and Claude analysis',
  'Ajustes': 'Settings',
  'Parâmetros': 'Parameters',
  'minutos': 'minutes',
  'Padrão: ': 'Default: ',
  '. Aceita de ': '. Accepts from ',
  ' a ': ' to ',
  'Valem para todos os usuários e todas as redes deste servidor.': 'They apply to all users and all networks on this server.',
  'Tempo de inatividade da página': 'Page inactivity time',
  'Se ninguém mexer na página (mouse, teclado ou toque) por esse tempo, o ASM sai sozinho e pede a senha de novo. Um minuto antes aparece um aviso para continuar conectado.': 'If nobody touches the page (mouse, keyboard or touch) for this long, ASM signs out on its own and asks for the password again. One minute before, a warning lets you stay signed in.',
  'Para que serve: se o técnico esquecer o computador aberto no cliente, ninguém mais usa o ASM com o acesso dele. Num computador só seu, dá para aumentar; num computador compartilhado, use pouco tempo.': 'Why: if the technician leaves the computer open at the customer, nobody else uses ASM with their access. On a computer that is only yours you can raise it; on a shared computer, keep it short.',
  'Intervalo da próxima varredura': 'Interval until the next scan',
  'De quanto em quanto tempo o agente procura sozinho os aparelhos da rede, quando a repetição (na barra de cima) está ligada. A mudança chega na hora aos agentes conectados e conta a partir da última varredura.': 'How often the agent looks for the network devices on its own, when repeat (in the top bar) is on. The change reaches connected agents right away and counts from the last scan.',
  'Para que serve: menos tempo mostra mais rápido quem entrou ou saiu da rede, mas gera mais tráfego e mais registros. Mais tempo deixa a rede mais quieta, e aparelhos que ficam pouco tempo conectados podem passar sem ser vistos.': 'Why: a shorter time shows sooner who joined or left the network, but creates more traffic and more records. A longer time keeps the network quieter, and devices that stay connected only briefly may go unseen.',
  'Algum valor está fora dos limites. Confira os números abaixo de cada campo.': 'A value is out of range. Check the numbers below each field.',
  'Parâmetros salvos.': 'Parameters saved.',
  'Você ainda está aí?': 'Are you still there?',
  'Por segurança, o ASM vai sair sozinho em ': 'For security, ASM will sign out on its own in ',
  ' porque a página está sem uso. Para continuar trabalhando, clique no botão.': ' because the page is not being used. To keep working, click the button.',
  'Continuar conectado': 'Stay signed in',
  'Você saiu automaticamente depois de ': 'You were signed out automatically after ',
  ' sem uso da página. Entre de novo para continuar.': ' without using the page. Sign in again to continue.',
  'Repetir a cada ': 'Repeat every ',
  'Liga ou desliga a varredura automática a cada ': 'Turns the automatic scan every ',
  '. O intervalo muda em Ajustes > Parâmetros.': ' on or off. Change the interval in Settings > Parameters.',
};
