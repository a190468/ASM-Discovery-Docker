# Guia de uso do software

Para o técnico que atende a rede. Cada tela é explicada em linguagem simples: o que ela
mostra, o que significa e o que fazer. As imagens usam a rede de demonstração do
`make dev-demo`; numa rede real os nomes e números mudam.

> **Dica:** quase toda tela tem um **?** no canto. Ele abre uma explicação mais longa, ali
> mesmo, sem sair da tela.

---

## 1. Entrar

![Tela de login](img/01-login.jpg)

Abra `https://<endereço do servidor>` e entre com o usuário e a senha que o administrador
passou. Se foi o administrador quem criou seu usuário, o ASM pede para trocar a senha no
primeiro acesso. Se a página ficar sem uso pelo
tempo definido em Ajustes (padrão 30 min), o ASM avisa um minuto antes e depois sai sozinho.

### Antes da primeira varredura

Quando o agente chega a uma rede que o ASM não conhece, ele para e pergunta **Você tem
autorização para varrer esta rede?**. Até alguém responder, nada é varrido.

1. Se o ASM não conhece o roteador, responda **Que rede é esta?**:
   - **É outro lugar:** dê um nome. Os aparelhos ficam em uma rede separada, sem se misturar
     com os que você já tem.
   - **É uma rede que eu já tenho:** escolha qual e diga se o roteador foi trocado (o histórico
     continua) ou se é um roteador a mais no mesmo lugar.
   - **Parece ser: (nome):** aparece quando uma rede sua, também importada, já tem este mesmo
     roteador. Confirme só se for ela; a varredura continua o histórico.
2. Diga quem autorizou: a rede é sua, a empresa autorizou por escrito ou só de boca. Prefira
   sempre por escrito: um e-mail já serve.
3. Escreva o nome e o cargo de quem autorizou e onde está o documento.
4. Diga se os dados podem ser enviados à Anthropic. Se responder **não**, a varredura funciona
   e só a análise com IA fica bloqueada nessa rede.
5. Marque a declaração e clique em **Autorizar e varrer**.

A resposta fica em **Autorizar varredura** (barra lateral), com o seu usuário, a data e a
hora, e também na **Auditoria**. Ali você retira a autorização quando o trabalho acabar.

- **Trocou o roteador?** O monitoramento da rede para até alguém responder. Escolha **É uma rede
  que eu já tenho** e **O roteador foi trocado por este** (só o administrador da rede).
- **O agente foi levado para outro lugar?** A rede anterior mostra **Esta rede não está sendo
  varrida** até ele voltar.
- **Redes que já eram varridas antes desta versão** continuam, marcadas como *sem registro de
  quem autorizou*. Clique em **Registrar quem autorizou…** para completar.

## 2. A tela principal: Aparelhos

![Lista de aparelhos](img/02-aparelhos.jpg)

**Barra lateral (esquerda):** todas as telas, agrupadas em Visão geral, Análise com IA,
Ferramentas, Segurança, Consumo e Administração. No rodapé, o cartão do **agente**: verde
quando está online, laranja com "offline desde HH:MM" quando parou de falar com o servidor.

**Barra superior:**

| Item | O que faz |
| :--- | :--- |
| Seletor de rede | Troca a rede que você está vendo. Só aparecem as redes em que você tem acesso |
| **Varrer agora** | Pede ao agente uma varredura na hora. Depois dela as portas são sondadas sozinhas |
| Chave + "10 min" | Liga ou desliga a varredura automática. O intervalo muda em Ajustes |
| Busca | Filtra por qualquer palavra: nome, tipo, IP, MAC, fabricante, cômodo, responsável, criticidade |
| Todos / Online / Offline | Filtra pelo estado, com a contagem de cada um |
| Sino | Eventos das últimas 24 h ou 7 dias |
| Engrenagem | Ajustes: parâmetros, fonte e tamanho do texto e análise com Claude |
| Estrelas | Novidades: o que mudou em cada versão |
| (i) e inseto | Sobre (versão) e Relatar um problema |
| PT / EN | Troca o idioma na hora |
| Porta vermelha | Sair |

**Cartões de resumo:** aparelhos online, tipos de aparelho, portas abertas e tempo médio de
resposta, com a variação desde a varredura anterior e um minigráfico das últimas.

**Lista:** os aparelhos agrupados (Rede, Celulares e tablets, Computadores, TV e casa
conectada, Não identificados e, recolhido, Ausentes e só no roteador). Em cada linha:

- **Bolinha:** verde = online agora; cinza = sem resposta ou estado desconhecido.
- **Estrela:** marca o aparelho como favorito. Clique para marcar (fica laranja) e de novo para
  desmarcar. É só uma marca para achar o aparelho mais rápido: vale para todos que veem a rede, não
  muda a ordem da lista e não tem relação com a criticidade. Quem só consulta não consegue mudar.
- **Etiquetas:** `GATEWAY` é o roteador; `AGENTE` é o computador onde o agente roda;
  `AUSENTE` sumiu há 2 varreduras seguidas.
- **Fabricante:** vem do começo do MAC. "MAC privado" quer dizer que o aparelho (quase
  sempre um celular) usa um MAC sorteado, então não dá para saber o fabricante.
- **Chips:** portas abertas. Verdes são TCP; azuis com `/udp` são UDP. Porta aberta não é
  problema por si só: é um serviço que o aparelho oferece. Os riscos ficam em Riscos da rede.
- **Tempo de resposta:** em ms, com barrinhas de sinal.

**Log da sessão (rodapé):** o que a última varredura e a última sondagem fizeram, em números.
É o primeiro lugar para olhar quando algo parece estranho.

Clique numa linha para selecionar; **duplo clique** abre o histórico do aparelho.

O selo **MESMO MAC** indica que outro aparelho responde com o mesmo endereço MAC. Quase sempre é
um computador com máquinas virtuais. Cada IP aparece em uma linha, com as próprias portas e
riscos. Abra o histórico para ver com quem ele divide o MAC e dê um nome a cada um.

Um **+1** ao lado do IP indica um aparelho com mais de uma placa de rede (cabo e Wi-Fi, por
exemplo). Passe o mouse para ver os outros IPs. As portas e os riscos são a soma de todas as placas.

Quando dois registros parecem ser a mesma máquina, o app sugere juntar em **Aparelhos
autorizados**, na seção *Parece a mesma máquina (duas placas de rede)*. Confira os IPs na própria
máquina antes de aceitar: depois de juntar, não dá para separar.

## 3. Redes

![Menu do seletor de rede](img/03-seletor-de-rede.jpg)

Clique no seletor de rede para:

- trocar de rede (a bolinha mostra se o agente dali está online). O ASM guarda a sua escolha
  e abre nela da próxima vez, também em outro navegador. Se ao entrar o agente estiver em
  outra rede já cadastrada, a tela pergunta se você quer mudar para ela; **Continuar nesta**
  mantém a que você estava vendo;
- **Gerenciar redes…**: abre a janela **Redes**, com a lista à esquerda e as faixas da rede
  escolhida à direita. **Dados da rede** guarda nome, contato, endereço e notas. Em **Mais**
  ficam renomear, exportar, arquivar e [excluir](#excluir-uma-rede);
- **Renomear esta rede…** e **Agentes desta rede…** (só administrador da rede). O passo a
  passo do agente adicional está no [Guia de instalação](instalacao.md#4-agente-adicional-em-outro-computador).

Uma rede **sem agente** (visitada ou importada) aparece como **Rede só para consulta**: o ASM não
varre ali, mas histórico, riscos e relatórios continuam disponíveis.

Quando um agente encontra um roteador que o servidor ainda não conhece, o ASM pergunta
[que rede é](#antes-da-primeira-varredura) antes de varrer. O aviso **Roteador novo nesta rede**
só aparece para roteadores encontrados por versões anteriores.

### Levar uma rede de um servidor para outro

Use quando a rede foi coletada em outra instalação do ASM (por exemplo, um computador que
ficou no cliente) e você quer ver tudo na sua. Os dois servidores não precisam se enxergar.

1. **Nos dois servidores**, confira se a versão tem os botões abaixo. Se não tiver, atualize
   como no [Guia técnico](tecnico.md#2-atualizar); os dados já coletados ficam.
2. **No servidor de origem:** seletor de rede > **Gerenciar redes…**, escolha a rede e clique
   em **Mais > Exportar… > Baixar arquivo** (só administrador da rede).
   Faça isso ainda no local visitado: um agente ligado em outra rede varre essa rede e a grava
   na mesma instalação. Se for exportar depois, desligue **Repetir a cada 10 min** antes de sair.
3. **No seu servidor:** seletor de rede > **Gerenciar redes… > Importar…**, escolha o
   arquivo `.asmrede` e clique em **Importar** (só o dono do servidor). Se o arquivo trouxer
   mais de uma faixa, desmarque o que não é daquele lugar, como a rede da sua casa.

Ela entra como uma **rede nova**, com aparelhos, nomes, notas, portas, histórico, riscos,
autorizados, indicadores e relatórios do Guia. Não vão usuários, senhas, chave da IA, auditoria
nem a autorização para consultar o Shodan, que você dá de novo se quiser.

- **É uma foto.** O que mudar na origem depois não aparece aqui. Importar de novo cria outra
  rede; arquive ou exclua a antiga.
- **Os aparelhos aparecem com o selo DESCONHECIDO**, porque nenhum agente daqui os vê, e o
  filtro *Online* fica em zero. Os cartões do topo mostram os números da última varredura feita lá.
- **Para continuar ao vivo**, instale um agente naquela rede e ligue-o a esta rede
  ([Agente adicional](instalacao.md#4-agente-adicional-em-outro-computador)). Ele reconhece o
  roteador e segue o histórico importado.
- **O arquivo não tem senha** e mostra os aparelhos e as falhas da rede do cliente. Trate como
  documento confidencial e apague depois de importar.

### Excluir uma rede

**Arquivar** tira a rede do seletor e guarda tudo: use quando o cliente parou, mas pode voltar.
**Excluir** apaga do servidor, para sempre, os roteadores, os aparelhos, o histórico, os riscos, os
autorizados, os indicadores e os relatórios do Guia daquela rede. Só o dono do servidor exclui.

1. Seletor de rede > **Gerenciar redes…**, escolha a rede e clique em **Mais > Excluir rede…**.
2. Se houver qualquer dúvida, clique em **Exportar antes…** e guarde o arquivo. Com ele,
   **Importar…** traz a rede de volta.
3. Digite o nome da rede e clique em **Excluir para sempre**.

As outras redes não mudam, mesmo que tenham aparelhos com os mesmos IPs. Ficam a Auditoria e o valor
já gasto com a IA, sem o nome do aparelho. Não dá para excluir a **rede principal**, criada na
instalação (arquive), nem uma rede com **agente ligado** (remova o agente antes, em *Agentes desta
rede…*). As cópias de segurança feitas antes continuam com os dados.

### Remover só uma faixa

Use quando uma rede tem uma faixa que não é dela, como a rede da sua casa que veio junto num
arquivo importado. Em **Gerenciar redes…**, escolha a rede e clique em **Remover esta faixa…** na
linha certa (só o dono do servidor). Saem, para sempre, os aparelhos daquela faixa com nomes,
histórico e riscos. O resto da rede e as outras redes não mudam. Os indicadores e relatórios já
gravados e os eventos da rede ficam como estavam.

A faixa marcada **em uso** foi vista na última varredura de um agente e não pode ser removida:
ela voltaria na varredura seguinte.

## 4. Histórico e edição de um aparelho

![Histórico do aparelho](img/04-historico.jpg)

O histórico mostra o resumo do aparelho (IP, MAC, visto pela primeira vez, portas) e a linha
do tempo: apareceu, saiu, voltou, porta abriu ou fechou, IP mudou, MAC trocado. Eventos que se
repetem muito (aparelho que entra e sai, porta que abre e fecha) aparecem agrupados em
amarelo. **Exportar CSV…** baixa os eventos do período.

![Editar aparelho](img/05-editar-aparelho.jpg)

**Editar informações** deixa dar nome, tipo, cômodo, responsável, mês de compra, criticidade e notas.
Campo vazio volta a mostrar o que a varredura detectou. Cada mudança entra no histórico e na
auditoria. O nome e o responsável contam no Guia do técnico.

**Criticidade** são duas perguntas. Responda Alta, Média ou Baixa em cada uma. Se ainda não
sabe, deixe **Não informada** e pergunte a quem usa o aparelho.

*1. Se este aparelho parar, o que acontece na empresa?*

| Nível | Quando escolher | Exemplos |
| :--- | :--- | :--- |
| Alta | A empresa para ou deixa de atender os clientes | Roteador principal, servidor do sistema, computador do caixa |
| Média | Uma pessoa ou um setor para, e o resto continua | Impressora do financeiro, computador de um funcionário |
| Baixa | O trabalho continua, e o conserto pode esperar alguns dias | TV da recepção, celular de visitante |

*2. Se os dados dele vazarem, qual é o estrago?*

| Nível | Quando escolher | Exemplos |
| :--- | :--- | :--- |
| Alta | Expõe dados de clientes ou funcionários, senhas ou contas da empresa | Servidor de arquivos, computador do financeiro, gravador das câmeras |
| Média | Expõe informação interna, com dano limitado | Computador com planilhas do dia a dia, impressora que guarda documentos |
| Baixa | Não guarda nada importante | TV da recepção, lâmpada inteligente |

Em **O que para?** e **Que dados?**, escreva em poucas palavras, como "as vendas no caixa" ou
"cadastro dos clientes". Nunca escreva senhas nem os próprios dados.

Basta uma resposta Alta para o aparelho ganhar a etiqueta **Impacto alto** na lista. Ela não
quer dizer que ele está com problema: os problemas ficam em Riscos da rede. Para achar os que
ainda têm pergunta sem resposta, digite `criticidade não informada` na busca.

## 5. Sondar portas

![Sondar portas](img/06-sondar-portas.jpg)

A sondagem já roda sozinha depois de cada varredura (modo Rápido). Use esta janela para
sondar de novo, num aparelho só ou em todos, e para escolher um modo mais completo:

| Modo | Portas | Tempo típico (25 aparelhos) | Quando usar |
| :--- | :--- | :--- | :--- |
| **Rápido** | 94 TCP + 10 UDP | 1 a 2 min | Sempre; é o automático |
| **Padrão** | + câmeras, alarmes, impressoras, NAS, automação | 2 a 5 min | Visita técnica |
| **Profundo** | + todas as TCP de 1 a 1024 | 5 a 15 min | Investigar um aparelho específico |

A sondagem só testa se a porta responde: não manda senha e não muda nada no aparelho. Dá
para fechar a janela; ela continua.

## 6. Indicadores

![Indicadores](img/07-indicadores.jpg)

A resposta vem primeiro: **a segurança melhorou, piorou ou ficou igual** desde a semana
passada, e quantos indicadores estão na meta. Os pontos de risco somam os achados abertos
(alto = 3, médio = 2, baixo = 1). Cada medidor tem um **?** com o que significa e o que fazer
para chegar à meta. Use esta tela para mostrar evolução ao cliente.

## 7. Riscos da rede

![Riscos da rede](img/08-riscos.jpg)

Checagens **sem senha e sem exploit**, só nas portas que a sondagem já achou: Telnet, ADB,
SMBv1, FTP, UPnP, SNMP com comunidade "public", painel de administração sem criptografia,
TLS antigo ou certificado vencido. Os achados vêm por gravidade: **alto** (resolva logo),
**médio** e **baixo**.

![Detalhe de um risco](img/09-riscos-detalhe.jpg)

Clique num achado para ver **O que é, Risco real, O que fazer e Evidência**. **Verificar
agora** roda de novo depois que você corrigir.

**Consultar a exposição na internet** (caixa no fim) manda só o IP público da rede ao Shodan
InternetDB, para saber se alguma porta está aberta para a internet. Só o administrador da
rede liga, e o agente também precisa permitir na política local.

### Prioridades: o que corrigir primeiro

![Fila de prioridades](img/24-prioridades.jpg)

**Prioridades**, na barra lateral, junta as falhas conhecidas (CVE) de todos os aparelhos numa
fila só. Comece pelo topo. A ordem vem de uma **regra fixa, sem IA**, baseada na árvore que a CISA
(agência de cibersegurança dos EUA) publica. Falha **já usada em ataques** fica no mínimo em *Corrigir
em breve*, mesmo quando a tabela da CISA daria menos; nesse caso, o detalhe do item avisa:

| Urgência | O que fazer |
| :--- | :--- |
| **Corrigir agora** | Atualize hoje. Se não der, tire o aparelho da rede ou bloqueie o acesso |
| **Corrigir em breve** | Marque para os próximos dias, sem esperar a manutenção normal |
| **Acompanhar de perto** | Pode esperar, mas atualize os dados toda semana |
| **Manutenção normal** | Corrija na próxima atualização de rotina |

Clique num item para ver **por que ele está nessa posição**, com a origem de cada resposta. A regra
pergunta se a falha já é usada em ataques, se dá para atacar em massa, se quem ataca toma o controle
total e se o aparelho é importante para a empresa. A importância vem do que você informou em *Editar
informações* (seção 4): vale a **pior** das duas respostas, e a que falta conta como média.

**Atualizar dados das falhas** busca as informações públicas de cada CVE. Antes, uma janela mostra o
que sai: só o código das falhas, nunca o aparelho, o IP ou o cliente. Sem esses dados, a regra conta
o pior caso.

A fila só conhece aparelhos que passaram por **Analisar aparelho** e o roteador com **Procurar falhas
conhecidas**. Fila vazia não quer dizer rede segura. Problemas sem código CVE, como Telnet aberto,
continuam em Riscos da rede.

Na lista de aparelhos, a etiqueta **Corrigir agora** ou **Corrigir em breve** mostra a maior urgência
daquele aparelho.

## 8. Aparelhos autorizados

![Aparelhos autorizados](img/10-autorizados.jpg)

Serve para saber quando entra um aparelho que ninguém conhece. O fluxo:

1. Junte as duplicatas que o ASM sugerir (o mesmo celular com MAC privado novo).
2. Clique em **Aprovar todos os atuais…**: isso grava a "foto" da rede como conhecida.
3. Daí em diante, todo aparelho novo fica **a decidir** (selo laranja na barra lateral).
   **Autorizar** pede nome e responsável; **Não reconheço** abre um achado alto em Riscos;
   **Retirar** tira da lista.

Só o administrador da rede aprova. Técnico e leitura só veem.

## 9. Roteador

![Roteador](img/11-roteador.jpg)

Seis caixas com cor de semáforo: **Portas abertas pelo UPnP** (portas que aparelhos abriram
sozinhos para a internet), **UPnP** ligado ou não, **Gerência remota** vista da internet,
**DNS** entregue aos aparelhos, **Firmware** e **Painel** de administração. Clique na caixa
para ver a explicação e o que fazer; **Abrir painel do roteador** leva direto à página de
configuração dele.

Em **Firmware**, digite a versão que aparece no painel do roteador. **Procurar falhas
conhecidas** mostra antes o que vai sair (só o modelo, para o NVD) e só consulta depois que
você confirma. O resultado cruza com o catálogo da CISA de falhas que atacantes já usam.

## 10. Rede de visitantes

![Rede de visitantes](img/12-visitantes.jpg)

Confere se quem está no Wi-Fi de visitantes consegue chegar nos aparelhos da rede principal.
Precisa de uma 2ª placa no host do agente ligada à rede de visitantes (Wi-Fi USB, cabo ou
VLAN), listada em `guest_interfaces` na política local. O resultado é **Isolada**, **Vaza N
aparelhos** ou **Inconclusivo**. Se o roteador usa a mesma faixa de IP para visitantes (o
Deco faz isso), digite o nome do Wi-Fi de visitantes: o teste só libera se for o mesmo em que a
placa está. O passo a passo para ligar uma placa Wi-Fi está no
[Guia técnico](tecnico.md#ligar-uma-placa-wi-fi-na-rede-de-visitantes). Se o cliente não tem rede de visitantes, marque e escreva o
motivo: fica registrado para o Guia do técnico.

## 11. Guia do técnico

![Guia do técnico](img/13-guia.jpg)

Um roteiro de 6 etapas para fechar um atendimento: **Descobrir, Identificar, Portas,
Riscos, Claude e Rede OK**. Cada etapa diz o que fazer, tem um botão para a tela certa e
mostra o que já está ok na rede agora. O **Próximo** só libera quando a etapa está ok, ou se
você clicar **Pular…** e escrever o motivo.

Ao concluir, o ASM tira uma foto dos 10 critérios e o selo na barra lateral fica verde
(10 de 10) ou laranja (com pendência). A verificação vale 30 dias. **Exportar relatório…**
gera uma página A4, em português ou inglês, para imprimir ou salvar em PDF e entregar ao
cliente.

## 12. Ferramentas

### Comparar com DHCP

![Comparar com DHCP](img/14-comparar-dhcp.jpg)

Confere se a varredura achou todos os aparelhos que o roteador conhece. Copie do painel do
roteador a lista de aparelhos conectados e cole aqui (ou escolha o arquivo `.txt`). A meta é
95% ou mais. Os que só o roteador conhece aparecem em "Ausentes e só no roteador".

### Exportar CSV

![Exportar CSV](img/15-exportar-csv.jpg)

Baixa uma planilha com **todos** os aparelhos da rede (ignora a busca e o filtro), para abrir
no Excel, Numbers ou Google Planilhas.

### Atualizar fabricantes

![Atualizar fabricantes](img/22-fabricantes.jpg)

Atualiza a lista da IEEE que diz quem fabricou cada aparelho pelo MAC. A atualização
automática a cada 15 dias vem ligada; a janela mostra de onde baixa e quando foi a última.
Só o dono do servidor atualiza, porque a lista vale para todas as redes.

## 13. Análise com IA (opcional, pago à parte)

Precisa de uma chave da Anthropic, colada em engrenagem > **Ajustes** > **Análise com
Claude**. Sem a chave, as telas explicam e oferecem abrir os Ajustes.

![Analisar aparelho](img/16-analisar.jpg)

**Analisar aparelho:** selecione um aparelho na lista e clique em *Analisar aparelho*. O ASM
busca falhas conhecidas (NVD) pelo fabricante e modelo, monta o texto e **mostra para você
revisar** antes de enviar. IP, MAC e nomes não vão. O custo típico aparece antes.

![Scan ativo](img/17-scan-ativo.jpg)

**Scan ativo (intrusivo):** o Claude escolhe até 15 verificações de uma lista fixa (testar
porta, ler banner, abrir página sem login) e o agente executa. **Só em aparelhos do cliente
com autorização dele.** Precisa estar ligado na política local do agente; você pode parar a
qualquer momento.

**Consumo API:** quanto foi gasto no mês, número de análises e scans, e os últimos usos.

![Consumo API](img/21-consumo.jpg)

## 14. Eventos, ajustes e usuários

![Eventos](img/18-eventos.jpg)

**Sino:** tudo o que aconteceu nas últimas 24 h ou 7 dias (entrou, saiu, voltou, porta
abriu), com o **?** explicando cada tipo de evento.

![Ajustes](img/19-ajustes.jpg)

**Ajustes > Parâmetros** (só o dono do servidor muda): tempo de inatividade da página e intervalo da
varredura automática. Valem para todos os usuários e todas as redes.

**Ajustes > Fonte e tamanho** (qualquer usuário): muda a letra e o tamanho do texto só para você.

![Usuários e acesso](img/20-usuarios.jpg)

**Usuários e acesso** (só o dono do servidor): adicionar pessoas, dar a cada uma um papel
por rede (administrador, técnico ou leitura), redefinir senha e desativar. Veja o que cada
papel pode fazer no [Guia técnico](tecnico.md#4-usuários-e-senhas).

![Auditoria](img/23-auditoria.jpg)

**Auditoria** (dono e administradores): quem fez o quê, quando e de onde: logins, varreduras,
aprovações, convites de agente, envios para a Anthropic. Filtre por rede, ação, pessoa e
período; **Exportar CSV** baixa o resultado. Cada administrador vê só as redes que
administra.

---

## 15. Roteiro de um atendimento típico

1. Escolha a rede no seletor de rede e confira que o agente está **online**.
2. Responda à pergunta de autorização, se for a primeira vez nesta rede. Depois, **Varrer agora** e espere a sondagem terminar (log da sessão).
3. **Comparar com DHCP** com a lista do roteador.
4. Dê nome e responsável aos aparelhos importantes (duplo clique > Editar informações).
5. Olhe **Riscos da rede** e **Roteador**; corrija os altos primeiro e clique em
   *Verificar agora*.
6. Em **Aparelhos autorizados**, aprove a lista atual.
7. Siga o **Guia do técnico** até o fim e exporte o relatório A4 para o cliente.
8. Na próxima visita, abra **Indicadores** para mostrar a evolução.
