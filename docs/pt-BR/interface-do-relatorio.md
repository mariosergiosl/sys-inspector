# Interface do relatório e da tela Manager

> Como operar as duas telas da ferramenta, e por que cada controle existe.
>
> Este documento cobre a interface a partir da versão 1.1.0, com o que as versões
> seguintes mudaram. Ele não repete o
> que cada achado significa (isso está no próprio relatório, em tooltip) nem a
> arquitetura (ver `docs/pt-BR/`).

## 1. Tela Manager (os hosts)

![Tela Manager](../Capturas/01_hosts/hosts.jpg)

É a primeira tela: uma linha por agente.

### 1.1 Identidade do host

As colunas **HOSTNAME / UUID**, **IP** e **FQDN** identificam a máquina. O UUID é
estável e sobrevive a mudança de nome ou de endereço, então é ele que amarra as
capturas de um mesmo host ao longo do tempo.

A partir da 1.1.0, **IP e FQDN mostram todos os valores**, e não apenas o
principal. O primeiro endereço é o usado na rota até o servidor, que é o que o
servidor de fato enxerga; os demais aparecem abaixo, menores. O mesmo vale para
os nomes: aliases de `/etc/hosts` e o reverso de DNS entram como linhas
adicionais.

**Por que isso importa:** o mesmo host aparece com nomes diferentes em sistemas
diferentes (inventário, chamado, firewall). Mostrar um nome só esconde metade do
que amarra a máquina ao relatório.

### 1.1.1 Barra superior, cabeçalho e etiquetas

Todas as telas e o relatório usam uma folha de estilo e uma barra superior
comuns, na largura inteira e presa ao topo, de modo que trocar de tela não a
desloca. Em Hosts, o cabeçalho da tabela fica sob a barra, o selo da
distribuição fica acima do UUID, IP e Last Seen usam fonte menor e as linhas
recolhidas têm 28 px. Os filtros de etiqueta (ambiente, criticidade, dono)
listam os valores em uso; sem etiqueta em nenhum host, um aviso diz onde
cadastrar (ícone de etiqueta na linha do host).

### 1.2 Severidade

Uma célula com os quatro contadores lado a lado: Critical, High, Medium e Low da
**última captura**. O zero continua visível, apenas apagado. Um contador que some
deixa o operador sem saber se é zero ou se a tela parou de reportar.

### 1.3 O bloco "Agente: presença e ritmo"

Quatro colunas sob um rótulo comum, porque respondem à mesma pergunta:

| Coluna | Responde |
|---|---|
| **Last Seen** | quando chegou a última captura, hora local e UTC |
| **Next / cadência** | quando a próxima é esperada, a partir do ciclo do agente |
| **Uptime** | há quanto tempo o host está ligado, e há quanto tempo o agente captura |
| **Status do agente** | se o agente falou com o servidor dentro do esperado, e há quanto tempo |

O status é **do agente**, não do host. Um host pode estar de pé com o agente
mudo, e essa é justamente a situação que interessa: por isso a coluna diz
"agente ativo" ou "agente mudo", e não apenas uma cor.

**Cadência.** Abaixo do próximo contato, a coluna Next mostra a cadência que o
agente informa ("captura a cada 1h", "só por pedido", "captura a cada ciclo") e
leva à página que a muda, para aquele agente ou para todos: captura a cada N
segundos (0, ou de 60 a 604800) e o modo ocioso ligado ou desligado. A troca entra
na fila de comandos como as demais ações; o agente valida de novo, grava
`daemon.capture_every` e `daemon.idle_mode` no próprio `config.yaml` (só essas duas
linhas, com troca atômica do arquivo e conferência do texto novo antes de gravar)
e relê a configuração. O desfecho aparece no Registro de comandos.

### 1.4 Coluna Action

Cinco ícones: abrir o relatório, capturas anteriores, pedir captura agora, cenário de
teste (apenas laboratório) e reiniciar o agente. Ao lado, o número da fila de
comandos daquele agente, clicável.

Abaixo dos ícones aparece o estado do último comando, em etapas.
Acima das etapas, uma frase diz o que o agente faz agora ou o que aconteceu por
último ("Agora: cenário de teste em execução no agente, desde 14:02:10 (há 40s)";
"Último pedido: reinício do agente foi concluído às 11:06:29 (há 38m). Nada em
execução agora."), para um desfecho antigo não ser lido como estado atual.

Os ícones de ação enviam o pedido por POST: abrir o endereço da ação numa aba,
ou numa página de terceiros, não enfileira nada. O cenário de teste, o reinício do
agente e a limpeza da fila pedem confirmação antes; a do cenário avisa que ele só
roda em host de laboratório descartável, que planta artefatos e um módulo de
kernel de demonstração (o kernel fica marcado até o próximo boot) e que, em host
com EDR ou antivírus ativo, dispara os alertas desse produto. Depois da ação, a tela volta para
onde estava, com um aviso do desfecho.

A duração do cenário vem da configuração do servidor: `server.chaos_duration`
(padrão 90 s) e, por agente, `server.chaos_duration_per_agent`. A faixa do cenário
muda de cor conforme a rodada anda (azul aguardando o agente, amarelo montando,
laranja ativo, verde encerrado, vermelho falhou, cinza cancelado); a dica da faixa
e a tela Cenários trazem essa legenda.

### 1.4.1 Filtros, ordenação da lista e OpenSCAP

Acima da lista, filtros por estado (online, offline), severidade (crítica, alta
ou mais, média ou mais, com achados) e uma busca por nome, IP e FQDN; clicar no
cabeçalho de uma coluna ordena por ela, e clicar de novo inverte. Hosts fixados
continuam no topo; mover uma linha à mão desliga a ordenação por coluna.
Filtros e ordenação ficam guardados no navegador.

Dois ícones da coluna Action servem ao OpenSCAP: um pede a avaliação com o
perfil padrão do servidor (com confirmação; o agente executa no próximo
check-in) e o outro abre a tela **Conformidade** do host.

### 1.4.2 Tela Conformidade

A tela de um host mostra esse host abaixo do cabeçalho, com link para o
relatório dele. No topo, o seletor de perfil e "Avaliar agora", desligado
enquanto há pedido aguardando ou em execução, e a caixa de requisitos: o que o
agente reportou como presente e, para o que falta, o comando de instalação da
distribuição do host; com tudo presente, a caixa fica recolhida. Pedido que
falhou aparece em vermelho, com o motivo exato e a instrução.

Abaixo: a taxa de conformidade da última rodada (aprovadas sobre aprovadas mais
violadas), com barra e cartões, e as regras fora do perfil como nota; a deriva
em relação à rodada anterior do mesmo perfil, em uma linha quando nada mudou;
as regras violadas em tabela (severidade, domínio, título com o ID, vista em
execução), com busca e filtros; e as rodadas, com contagens coloridas, filtro
por perfil e os scripts de correção, com o nome
`openscap-correcao_<host>_<AAAAMMDD-HHMMSSZ>_<uuid>_rodada-<n>.sh`.

A tela **Capabilities** tem a coluna "Coletas que dependem de instalação":
OpenSCAP (`oscap`, conteúdo SCAP) e YARA, presentes ou faltando, com o comando
para o host.

### 1.5 Colunas ajustáveis

Todas as colunas têm uma **divisa arrastável** na borda direita do título. O
traço fica destacado ao passar o mouse, e o cursor muda para o de
redimensionamento.

**Ordem das linhas.** Cada linha tem, ao lado do nome do host, os controles de
fixar no topo (📌) e de subir e descer (▲ ▼). A ordem fica guardada no navegador
de quem olha. A tabela se atualiza sozinha a cada 30 s sem recarregar a página,
mantendo a ordem e a rolagem; o horário da última atualização aparece ao lado da
contagem de agentes.

### 1.6 Calendários: Linha do tempo e Capturas / Coletas

![Calendário da Linha do tempo](../Capturas/02_linha_do_tempo/calendario_todos_os_hosts.jpg)

![Capturas / Coletas, um dia](../Capturas/03_capturas_coletas/dia_horas_e_lista.jpg)

Dois botões da barra de navegação abrem calendários do mês, e os mesmos dois
botões existem dentro de cada host (na barra do relatório), já filtrados por ele.
Acima do mês, um seletor alterna entre todos os hosts e cada host.

Os dois usam as mesmas cores: a borda do dia tem a cor da severidade mais alta, e
a faixa mostra a composição por severidade (C crítico, A alto, M médio, B baixo).
Info fica de fora, porque é inventário e aparece em toda captura.

**Linha do tempo** abre no calendário de **achados e descobertas**. Em cada dia:
os achados distintos (o mesmo achado do mesmo host conta uma vez no dia), quantos
são novos (primeira vez que aquele host mostra aquele achado) e quantos outros
eventos houve. Clicar no dia abre a lista de eventos daquele dia, a mesma lista
de antes, com a leitura da sequência no topo; uma leitura repetida a cada captura
aparece uma vez, com "visto N vezes". A lista do dia tem no topo a mesma faixa de
24 horas do outro calendário, contando os achados distintos de cada hora; clicar
numa hora restringe a lista, e os filtros de tipo mantêm o dia e a hora. O mesmo
evento repetido a cada captura (mesmo tipo, host, assunto, severidade e PID)
ocupa uma linha só, na primeira vez em que apareceu, com "visto N vezes, de
HH:MM:SS a HH:MM:SS"; clicar abre os horários, cada um levando à captura de
onde saiu. Os botões
de janela (15min, 1h, 6h, 24h) continuam levando à lista recente.

**Capturas / Coletas** conta as capturas por dia. Capturar é o agente obtendo os
dados do host; coletar é o servidor recebendo o que foi capturado, e a diferença
entre os dois instantes é o atraso da coleta. Marcas do dia: Δ para capturas cuja
composição mudou em relação à anterior do mesmo host, ≠ para capturas cujo total
foge do padrão do host (o valor mais comum nas últimas capturas dele, até doze
nas 24 horas anteriores, sem as do cenário de teste e com pelo menos três para
comparar), e ⚠ para lacunas, intervalos sem captura bem maiores que o típico
recente do host. Contar capturas, e não horas, faz o estado novo virar padrão
em poucas capturas qualquer que seja a cadência; e, quando a cadência muda (ao
passar ao modo ocioso, por exemplo), só as primeiras capturas da nova saem como
lacuna. Na visão geral, o dia diz quantos hosts têm
algo a olhar. As três marcas olham só os achados Médio ou acima: o Baixo varia
com a atividade normal do host e, se contasse, quase toda captura sairia marcada.
Ele continua na faixa e, num grupo, aparece como intervalo ("Baixo de 4 a 23").
Cada pedaço da faixa e cada marca dizem por extenso o que contam ao passar o
mouse, e o "?" ao lado da legenda, das horas e da coluna Marcas explica a leitura.
Na lista, a coluna Marcas traz o detalhe: o que mudou ("Crítico 2→3"), qual é o
padrão do host e quanto durou a lacuna.

Ao clicar no dia, uma faixa de 24 horas mostra quantas capturas houve em cada
hora, com as mesmas cores; clicar numa hora restringe a lista. Na lista, capturas
iguais e seguidas aparecem numa linha só ("N capturas iguais", do primeiro ao
último horário), que abre sob demanda; uma captura que mudou ou que vem depois de
uma lacuna sempre começa um grupo novo. Cada captura leva ao relatório e à lista
de eventos dela.

### 1.6.1 Filtros, páginas e cliques na linha do tempo

Uma barra abaixo do menu fica visível na rolagem e filtra por host, por
severidade e por busca em comando, caminho e usuário, mantendo a janela
escolhida. A tabela mostra 50 linhas por página. Cada cartão da "Leitura da
sequência" cita os hosts da conclusão, cada um com link para a linha do tempo
dele e para a captura mais recente dele na janela; o cartão com um host só e a
linha que veio de uma captura abrem essa captura ao clicar.

Com "todos os hosts", o calendário de Capturas termina com um bloco recolhido
por host: quantidade de capturas no mês, pior severidade vista e atalho para a
captura mais recente; dentro, links para o calendário e para a linha do tempo
daquele host.

### 1.7 Idioma, ajuda e páginas de erro

O menu de toda tela traz **PT | EN**: o idioma escolhido fica num cookie
(`si_lang`) e vale para o menu, os avisos das ações, as páginas de erro, os
rótulos das colunas da Manager, a página de cadência e o relatório executivo.
Também valem `?lang=en` no endereço, `general.language` na configuração do
servidor e o idioma do navegador. Texto ainda sem tradução continua em português.

As bolhas de ajuda **?** das telas do servidor abrem por clique, Enter ou Espaço e
fecham pelo ✕ ou por Esc. Erros (identificador inválido, página inexistente, ação
recusada) aparecem dentro da moldura das telas, com o menu para voltar.

## 2. Relatório (por agente)

![Relatório, aba Findings](../Capturas/07_relatorio/achados.jpg)

### 2.1 Barra superior

Botão **Manager** (volta para os hosts), o carimbo de quando a captura foi feita e
a idade dela, a navegação entre capturas, o botão de baixar o relatório e os mesmos
comandos da tela anterior para aquele agente.

Acima dela fica o mesmo menu das telas do servidor (Hosts, Linha do tempo,
Capturas / Coletas, Fila, Registro de comandos, Cenários, Capacidades). Na barra
do relatório, a caixa **Detalhe de todos os processos** escolhe o que a tela
renderiza: por padrão, só o detalhe dos processos com algum sinal, porque o
relatório passa de 10 MB e a maior parte é detalhe de processo de rotina. O
arquivo baixado traz sempre o detalhe completo. Quando um processo do
`chaos_maker` estava vivo na captura, uma faixa laranja no topo do relatório diz
isso; o relatório não separa quais achados vieram do teste.

**Navegação entre capturas.** Quatro controles: captura anterior (mais antiga),
próxima (mais recente), ir para a mais recente, e a posição atual no formato
"captura N de M". A contagem é cronológica, da mais antiga para a mais recente,
que é como se lê uma linha do tempo; o banco devolve na ordem inversa.

Uma seta sem destino fica **visível e apagada**, e não some. O limite da coleção
é informação: uma seta que desaparece muda a largura da barra e deixa quem lê sem
saber se chegou ao fim ou se a tela quebrou. Com uma única captura não há setas,
mas a contagem continua sendo dita, porque "captura 1 de 1" também é resposta.

**Tipo da captura.** Ao lado da contagem, um selo diz que captura está na tela:
"completa" (ciclo normal do agente), "cenário de teste" (em amarelo) ou "ociosa"
(heartbeat do modo ocioso). A dica de cada seta diz o tipo da captura para onde
ela leva, para decidir antes de clicar. Uma captura é "cenário de teste" quando o
agente viu o `chaos_maker.sh` rodando durante ela, tenha o cenário sido disparado
pelo botão ou à mão: os achados dela foram plantados de propósito. Captura
gravada antes de o tipo existir aparece como "tipo não registrado", e não é
presumida completa.

**Baixar o relatório.** O ícone de disquete entrega o relatório como **arquivo**, com
nome no formato `sys-inspector_<host>_<AAAAMMDD-HHMMSS>.html`. O instante no nome
é o da **captura**, não o do download: quem recebe a peça precisa saber a que
momento ela se refere sem abrir o arquivo.

Três propriedades importam:

- **É sempre a versão completa.** Uma peça que mudasse de conteúdo conforme quem
  clicou não se anexa a processo nenhum.
- **É a mesma montagem que a tela.** Arquivo e página saem do mesmo código, para
  que a peça anexada seja a peça lida.
- **Não leva a barra de navegação.** Ela aponta para um servidor que quem lê o
  processo não alcança, e botão morto num documento pericial é pior que botão
  nenhum.

O download também está na tela de **Histórico**, em coluna própria, para baixar
qualquer captura sem precisar abri-la antes.

O relatório fica no **servidor**, e não no agente. Não é conveniência: o agente
escrever no host inspecionado contaminaria o alvo, o agente cifra com a chave
pública e não consegue ler o que coletou, e o agente não tem servidor web, só
chamadas de saída, de modo que um download abriria porta no processo mais
privilegiado entre os hosts.

**Relatório executivo.** O botão 📄 da barra abre a página executiva da captura:
a situação do host numa frase, a contagem por severidade, os achados que pedem
ação com o que fazer e o que a ação destrói, se o host pede aquisição de memória
antes de conter, a integridade da captura e o que não foi medido. A página se
imprime em fundo branco e aponta para o relatório técnico.

**Detalhe sob demanda.** Na visualização reduzida, o detalhe de um processo sem
sinal vem do servidor quando a linha é aberta; se a busca falhar, o painel diz
isso. O arquivo baixado continua completo.

**Entre as capturas.** No topo da aba Findings, um bloco diz o que as sondas
viram fora da janela de captura desde a captura anterior, conforme o modo das
sondas do agente (`daemon.probe_mode`): só na captura (nada observado, e o bloco
diz isso), híbrido (os eventos de segurança, cada um com o próprio horário) ou
contínuo (também conexões, e disco e arquivos somados por processo). Os que
dispararam gatilho vêm primeiro, em laranja. Quando a captura nasceu de uma
escalada, uma faixa laranja diz a regra, o evento, a posição na cadeia
(“1 de 3”) e se o teto foi atingido. Eventos perdidos pelo kernel por buffer
cheio aparecem contados.

### 2.2 Mostrar / ocultar inventário

Os três blocos do topo (System, Storage Topology, Network Topology) recolhem no
controle **MOSTRAR INVENTÁRIO / OCULTAR INVENTÁRIO**.

**Por que existe:** esses blocos ocupam metade da altura útil e quase nunca mudam
durante uma análise, enquanto a árvore de processos, que é onde se trabalha,
ficava espremida. O estado é lembrado pelo navegador, então quem trabalha na
árvore não precisa recolher o bloco a cada relatório que abre.

O inventário abre recolhido. Ao lado do controle, uma linha resume o que está
dentro: sistema operacional, kernel, número de discos e de interfaces; campo sem
dado aparece como "não informado".

### 2.3 Abas

![Achado com o encaminhamento para análise](../Capturas/07_relatorio/achado_encaminhamento_para_analise.jpg)

**Findings** (o que está errado), **Processes** (quem executa), **Vulnerabilidades**,
**Coleta e Custódia**, **Controles e Resposta** e **ATT&CK** (que técnica é). A faixa "COMO LER" segue as seis
abas, na ordem em que aparecem, e cada passo abre a aba.

Cada achado traz, abaixo do alvo, um botão para cada aba onde o mesmo caso aparece: Processes e Vulnerabilidades
pelos processos do achado, Coleta e Custódia pela captura, Controles e Resposta e ATT&CK pela técnica. Destino sem
ligação para aquele achado aparece apagado, com o motivo na dica (achado sem processo, achado sem técnica). Cada aba
tem o caminho de volta: a linha de vulnerabilidade e a linha de controles levam aos achados, e o cartão da técnica
leva aos controles dela.

A aba Findings abre com um resumo: quantos achados, quantos apontam processo, quantos citam técnica (e quantas técnicas
distintas) e de quais coletores eles vêm. Achado cujo coletor não declarou a confiança mostra "confiança não
informada", em cinza. A aba ATT&CK abre com o resumo (técnicas, táticas, quantas ligadas a processo e quantas com
controle ou resposta publicada) e com uma matriz compacta: as táticas em colunas, na ordem do kill chain, e as técnicas
desta captura em cada coluna, com a cor da maior severidade; clicar leva ao cartão. Cada cartão diz quantas defesas
D3FEND, controles do NIST SP 800-53 e salvaguardas CIS a técnica tem, e o bloco recolhido "Fonte do catálogo" diz de
onde vêm o nome, a tática e a descrição. Prioridade e gravidade (Vulnerabilidades) e estado (Coleta e Custódia)
aparecem em pílulas coloridas, sem perder o texto; a aba Controles e Resposta mostra um cartão por técnica, com os
botões no cabeçalho, a resposta de um lado e os controles do outro. Todo botão de salto tem o mesmo estilo, e o
destino fica marcado com contorno depois do salto.

Os cartões da aba Controles e Resposta vêm recolhidos, com uma linha por técnica: o identificador, o nome, quantas
defesas D3FEND, controles do NIST SP 800-53, salvaguardas CIS e subcategorias do CSF 2.0 ela tem, e os botões de
salto. O cartão abre ao clicar na linha ou quando se chega a ele por um botão de outra aba; "Expandir todas" e
"Recolher todas", no topo da aba, abrem ou fecham todos. Em todas as abas, o que explica a aba (fontes, critério,
normas, a referência da LGPD) fica no topo, recolhido, e o conteúdo vem depois: "Normas e base de cada uma" na Coleta e
Custódia, "Fontes e critério" em Vulnerabilidades, "LGPD" e "Fontes e atribuição" em Controles e Resposta, "Fonte do
catálogo" em ATT&CK.

O botão **Visão em 3 camadas**, na barra do relatório, abre em nova aba a página `/normas/<uuid>?capture=<id>`, com a
captura em três colunas: o fato técnico (achados com a técnica ATT&CK e o PID, vulnerabilidades com prioridade de
ação, com CWE quando o catálogo KEV informa), a resposta (técnicas defensivas do D3FEND por tática, recomendação e
encaminhamento de cada achado, versão que corrige cada pacote) e a custódia e governança (requisitos de coleta medidos
na captura, controles do NIST SP 800-53, CIS Controls e subcategorias do CSF 2.0, referência da LGPD). Clicar num item
destaca, nas três colunas, o que se liga a ele pela técnica (a subtécnica liga também à técnica-mãe), pelo processo ou
pela CVE; clicar de novo, Esc ou "Limpar" limpa. Uma barra fixa no topo diz o que está selecionado, por qual ligação
e quantos itens há em cada camada; "Só ligados" esconde o resto, e cada coluna rola até o primeiro item ligado. O item
clicado tem cor própria, diferente dos ligados a ele. Achados com a mesma técnica, a mesma recomendação e o mesmo
encaminhamento aparecem uma vez só, com os PIDs juntos. Na terceira coluna, a referência da LGPD fica no topo,
recolhida; depois vêm os controles tocados e, recolhida, a coleta e custódia da captura. O que a ferramenta não mede
aparece escrito: a conformidade SCAP, o SSVC e a
ligação com o NIST SP 800-61, para a qual não há mapeamento publicado.

O botão **Pacotes / SBOM**, na mesma barra (e o link "Ver todos os pacotes e baixar o SBOM", na aba
Vulnerabilidades), abre em nova aba a página `/pacotes/<uuid>?capture=<id>`: o inventário completo da captura, com um
resumo no topo (total, em uso, com CVE, em escuta e as chaves de assinatura) e uma linha por pacote com versão,
arquitetura, fornecedor, chave de assinatura, processos que o usam (link para o processo no relatório), endereços em
escuta, CVEs (link para a linha na aba Vulnerabilidades) e licença. A página tem busca, os filtros "Em uso", "Com CVE",
"Sem assinatura" e por chave, ordenação pelo título de cada coluna e os botões **SBOM CycloneDX** e **SBOM SPDX**, que
baixam o inventário como arquivo JSON (CycloneDX 1.5 ou SPDX 2.3) pela rota
`/sbom/<uuid>?capture=<id>&formato=cyclonedx|spdx`, com o nome do host e o instante da coleta em UTC no nome do
arquivo. O relatório baixado também leva o instante da coleta em UTC no nome. Captura sem o inventário de pacotes
(agente anterior ao coletor, ou coletor desligado) responde que não há o que mostrar.

A tela **Fontes**, no menu do servidor (`/fontes`), mostra cada base que o servidor usa para cruzar as capturas (OVAL,
EPSS e KEV; os mapeamentos do CTID, a planilha do NIST OLIR e o D3FEND): itens, data do conteúdo publicado, quando foi
obtida e há quantos dias, SHA-256, origem (baixada ou importada) e atribuição. Tipo que falta aparece com o comando que
o traz. A tela só mostra; baixar e importar continuam sendo feitos no servidor, pelo comando. Numa captura de cenário de teste, a aferição do cenário vem recolhida, com o veredito na linha do
título, e abre sozinha quando algum artefato gerado não foi detectado.

Um achado que diz respeito a um processo traz o botão **Ver processo**, que pula
para ele na árvore e o destaca. Isso acontece em dois casos: quando o achado
**nomeia o PID** (memória gravável-e-executável, processo oculto, divergência de
threads) e quando o **caminho denunciado** está sendo executado por algum
processo capturado.

Se o processo já não estiver na captura, a tela **diz isso** e sugere procurar no
histórico do agente, em vez de simplesmente não reagir. Ausência é resposta.

Um achado que não é sobre processo (um módulo de kernel, um arquivo, um padrão
de todos os hosts) continua **sem** o botão, e essa ausência também informa: não há
processo a que ir.

Na aba **Findings**, um filtro ativo (severidade ou técnica) fica numa pílula
amarela no topo, que o remove ao clicar; um filtro que não deixa nenhum achado
diz isso ("Nenhum achado Critical nesta captura"). A evidência estruturada
(caminhos, módulos, regiões de memória) aparece em tabela. O achado que pede
reação diz, abaixo da ação recomendada, o que essa ação destrói: encerrar o
processo apaga a memória dele; descarregar um módulo tira da memória o código
do rootkit; parar uma unit executa o `ExecStop` e pode girar o log; desabilitar
uma conta pode avisar o atacante; apagar ou mover um arquivo destrói inode e
datas. Quando há achado de memória ou de processo oculto acima de Low, o topo da
aba declara que o host pede aquisição de memória, com o PID e a região. O aviso
diz para copiar a memória desses processos antes de isolar, encerrar ou
reiniciar, lembra que a região gravável e executável pode ser normal em
programas que compilam em tempo de execução (navegadores, Java, Node.js) e nasce
recolhido com mais de 3 motivos. O rótulo "Prioridade (clique para filtrar)"
fica acima dos selos de severidade.

A aba **ATT&CK** traz no rótulo o número de técnicas ("ATT&CK (7 técnicas)"). Cada
técnica leva aos achados que a citam e, quando eles apontam processo, direto aos
processos na árvore; a borda do cartão tem a cor da maior severidade entre esses
achados.

A aba **Vulnerabilidades** cruza os pacotes instalados no host (inventário que o
agente manda em cada captura completa) com o OVAL da SUSE ou do openSUSE do produto,
o EPSS e o catálogo KEV guardados no servidor. Cada linha é um CVE: prioridade,
gravidade, CVSS (4.0 quando a fonte traz, senão 3.1), EPSS, KEV (com o CWE que o
catálogo informa), pacote com a versão instalada e a corrigida, e o uso nesta captura:
quantos processos, se executam o binário, se ainda usam a cópia apagada de um arquivo
atualizado e se algum deles escuta na rede, com o endereço. **Ver processo** leva à
árvore. Filtros rápidos: no KEV, em uso, escutando na rede. A prioridade é uma regra
da ferramenta, escrita no bloco "Fontes e critério": imediata (em uso e com exploração
registrada no KEV ou EPSS de 0,1 ou mais), alta (em uso com CVSS de 7 ou mais, ou no
KEV), planejar (o restante, com correção publicada). Os pacotes com versão menor que a
corrigida, mas assinados por outra chave que a esperada pelo OVAL do produto, ficam
num bloco recolhido, "a conferir", sem prioridade de ação. O mesmo bloco de fontes diz
de onde veio cada dado (produto, data do conteúdo, origem e SHA-256) e traz a
atribuição pedida por cada fonte. Sem fonte guardada, ou com distribuição sem OVAL, a
aba diz o motivo e o rótulo mostra "(não avaliado)", nunca zero.

Os dados de vulnerabilidade não vêm no pacote: o servidor baixa sob comando
(`--vuln-baixar opensuse.leap.15.6`) ou importa um arquivo (`--vuln-importar ARQUIVO
--vuln-tipo oval --vuln-produto opensuse.leap.15.6`); `--vuln-situacao` lista o que
está guardado. O SBOM do host, em CycloneDX e SPDX, sai do mesmo inventário.

A aba **Coleta e Custódia** mede, nesta captura, o que as normas de coleta e custódia
pedem: identificação do equipamento, instante e desvio do relógio, integridade e cadeia
de custódia, ordem de volatilidade e perdas, desfecho de cada coletor, registro do
método, mínima alteração do host e registro de quem acessou a evidência. Cada
requisito aparece em um de três estados (atendido nesta captura, com problema, não
medido), com o que foi medido e as normas que o pedem (RFC 3227, ISO/IEC 27037, 27042 e
27043, NIST SP 800-86 e 800-92, CPP arts. 158-A a 158-F), cada uma com a seção ou o
artigo e o trecho. É evidência técnica da captura, não declaração de conformidade
jurídica.

A aba **Controles e Resposta** liga cada técnica ATT&CK da captura à resposta e aos
controles, só por mapeamentos publicados pelos donos das bases: a resposta pelo MITRE
D3FEND (técnica defensiva, tática e o artefato pelo qual ela se liga à técnica), os
controles do NIST SP 800-53 Rev. 5 e dos CIS Controls 8.1.2 pelos mapeamentos do Center
for Threat-Informed Defense e, pelos controles do 800-53, as subcategorias do NIST CSF
2.0 e os itens da ISO/IEC 27001:2022 e do PCI DSS que o NIST liga a elas. A ligação diz
que o controle mitiga a técnica, não que o host o atende. Sem ligação própria, a
sub-técnica usa a da técnica-mãe, e a tela diz isso. Cada base tem três respostas
possíveis: ligado, "a base cita a técnica sem controle ligado" e "a base não cita esta
técnica"; base não guardada no servidor fica "não avaliado". A LGPD não tem mapeamento
publicado a partir do ATT&CK: o bloco dela, recolhido, traz os artigos de segurança e de
comunicação de incidente (arts. 6º, VIII, 46, 48 e 49) como referência da própria
ferramenta, para o caso de o host tratar dados pessoais. Na coluna da resposta, as táticas do D3FEND seguem a
ordem da matriz (Model, Harden, Detect, Isolate, Deceive, Evict, Restore), cada uma com o que ela quer dizer, e cada
técnica defensiva, controle ou salvaguarda ocupa uma linha. As bases não vêm no pacote: o
servidor baixa com `--controles-baixar` ou importa com `--controles-importar ARQUIVO
--controles-tipo {ctid_80053,ctid_cis,olir,d3fend}`; `--controles-situacao` lista o que
está guardado. O bloco "Fontes e atribuição" traz a data, a origem, o SHA-256 e a
atribuição de cada base.

### 2.3.1 Linhas de contexto, cartões de achado e ATT&CK

A linha Namespaces lista quais tipos de namespace foram comparados com o PID 1
e, no PID 1, os identificadores. Capabilities tem um "?" que explica CapEff,
NoNewPrivs e Seccomp. O cartão do achado mostra o alvo (PID, caminho, unit) na
primeira linha, cortado com reticências quando longo. A aba ATT&CK põe o link
do MITRE na primeira linha de cada técnica e uma legenda curta acima da
matriz: as colunas são táticas, os quadrados são técnicas, e a cor da borda é
a pior severidade dos achados que a citam.

### 2.4 Árvore de processos

![Árvore de processos](../Capturas/07_relatorio/processos_arvore.jpg)

- **Rolagem própria**: a árvore rola dentro da própria caixa, nos dois eixos, e o
  cabeçalho das colunas acompanha. A página em si não rola.
- **Colunas ajustáveis**: mesma divisa arrastável da tela Manager.
- **COMMAND TREE quebra em até três linhas**, para o argumento do fim da linha de
  comando não ficar escondido atrás de reticências. É frequentemente ali que está
  o caminho de onde o binário foi lançado.
- **ALERTS usa duas linhas** quando há muitos sinais.
- **ALERTS mostra o nome dos sinais**, e não o número do campo de bits: até dois
  nomes e "+N" para o resto, em fonte menor que os ícones. O número continua na
  dica, junto com a explicação de cada sinal, e o "?" da tabela traz a legenda.

### 2.5 Painel de detalhe do processo

![Detalhe do processo](../Capturas/07_relatorio/processo_detalhe.jpg)

Clicar numa linha abre o detalhe. **Todos os blocos aparecem sempre**, mesmo sem
dado:

| Bloco | Quando vazio, diz |
|---|---|
| Executable Provenance | "sem binário em disco (processo de kernel, ou caminho ilegível)" |
| Process Ancestry | "sem ancestral capturado nesta janela" |
| Probe Signals | cada campo com "nada encontrado", ou "não capturado" |
| Security Forensics | "nenhum motivo de segurança disparou para este processo" |

**Por que a ferramenta insiste nisso (decisão D-020):** um campo omitido faz o
leitor deduzir, e as duas deduções possíveis levam a lugares opostos: "o host não
tinha" contra "a ferramenta não olhou". A segunda invalida qualquer conclusão
tirada da ausência. Por isso todo campo aparece, em um de três estados:

- **um valor**: a captura olhou e havia;
- **"nada encontrado"**: olhou e não havia. A ausência aqui é observação, não
  falha;
- **"não capturado"**: esta captura não produziu o campo, o que costuma acontecer
  com relatório gerado por agente anterior à versão que passou a capturar aquilo.
  Nada se pode concluir dessa ausência.

No bloco Probe Signals entram também os nomes (pasta/nome) dos arquivos apagados e
renomeados, as datas de arquivo alteradas (`utimensat`), os arquivos zerados ou
cortados (`truncate`) e os arquivos especiais criados (`mknod`); quando o programa
age por descritor, como o `touch` e o `truncate`, aparece o descritor e não o
caminho. O comando de um processo que terminou antes da captura traz os
argumentos copiados pela sonda do `execve` (até quatro, com "..." quando havia
mais).

No bloco Probe Signals, os sinais que dispararam vêm primeiro, com a explicação;
os demais continuam na tela, num bloco recolhido que diz quantos estão sem disparo
e quantos não foram medidos, cada um também com a explicação do que a sonda procura. A explicação é a mesma em todo
processo, então vem uma vez só no relatório e entra na linha quando o bloco é aberto ou quando a página é impressa.
No bloco Security Forensics, cada motivo traz abaixo dele a explicação do badge
correspondente. Bibliotecas dos diretórios do sistema e descritores
sem nome (sockets, pipes, inodes anônimos) ficam recolhidos da mesma forma, com a
contagem no título; o que está fora do padrão aparece primeiro. O botão **Fechar
detalhe**, no canto do painel, fecha sem rolar de volta até a linha.

### 2.6 Filtros e badges

**O badge de falha de rede conta a subárvore.** O número ao lado do ❌ soma
retransmissões TCP e pacotes descartados **deste processo e de todos os
descendentes dele**, inclusive os ramos que ainda não foram expandidos. Por isso
o badge de um pai pode ser maior que a soma dos filhos visíveis na tela.

O painel de detalhe mostra as duas leituras lado a lado, "Deste processo" e "Com
os descendentes", e declara qual é o total que o badge exibe. Sem esses rótulos,
um pai com badge 7 e detalhe 0 parecia erro de contagem, quando era apenas o pai
não ter descarte próprio.

Cada sinal detectado vira um badge com ícone próprio na árvore, e a barra de
FILTROS tem um botão por sinal. **Cada sinal tem um ícone exclusivo** e isso é
verificado por teste: dois sinais com o mesmo desenho são um sinal só aos olhos
de quem lê, e num relatório forense dois fatos diferentes não podem ter a mesma
aparência.

**Filtro sem resultado responde.** Um filtro que não casa com nenhum processo
escreve na tela quantos processos foram examinados e que a ausência é a resposta,
em vez de apenas esvaziar a árvore. Da tela, "nenhum resultado" e "quebrado"
eram indistinguíveis, e foi essa ambiguidade que fez um filtro correto ser
reportado como defeito.

O aviso fica no fluxo do documento e permanece até o filtro mudar, porque
descreve o **estado atual** da tela e não um evento passageiro.

**Filtro de badge é exato.** O ícone de um sinal isola os processos que têm aquele
badge; a caixa de busca procura texto livre, e os dois se combinam. Clicar de novo
no badge ativo desliga o filtro, e uma pílula amarela ao lado da busca mostra o
filtro ligado. Cada botão de filtro traz quantos processos da captura têm o sinal,
e os que não têm nenhum ficam atenuados. Ao lado da busca, "Exibindo X de Y
processos". Filtro, ordenação e reset passam a respeitar uns aos outros: ordenar
com filtro ligado mantém o filtro, limpar o filtro mantém a ordenação, e o reset
volta à árvore e tira o aviso de filtro vazio.

Os controles do relatório recebem foco pelo teclado (Tab) e respondem a Enter e
Espaço.

**Histórico e comparação.** Na tela de histórico do agente, um seletor "de / até"
compara quaisquer duas capturas, o cabeçalho da tabela fica fixo ao rolar, e
capturas seguidas iguais (mesmo risco e mesmo tipo) ficam agrupadas sob a
primeira. Com mais de 100 capturas, um aviso diz quantas existem. Na comparação,
cada tabela tem cabeçalho, e os processos que sumiram aparecem junto dos que
surgiram.

## 3. Tela Relatórios

A tela **Relatórios** (`/relatorios`) reúne os 26 relatórios e as exportações
OCSF e CASE/UCO em sete divisões: diretoria e gestão, auditoria e GRC, SOC,
vulnerabilidades, operações, perícia e intercâmbio.

- **Filtros:** host, ambiente, criticidade, dono, perfil OpenSCAP e período em
  UTC valem para o relatório do botão clicado. O filtro **Time** fica só na tela:
  mostra os cartões de um time (Blue, Red, Gray Team, Diretoria, GRC, Ops,
  Perícia) e esconde as divisões sem cartão.
- **Divisões:** cada uma se recolhe pelo título, que mostra a quantidade de
  relatórios. O botão **Recolher todos / Expandir todos** age em todas, e o estado
  fica guardado no navegador.
- **Cartão:** título, para que serve, descrição, times (pílulas roxas), normas
  e referências (pílulas verdes), se o relatório decifra capturas ou usa dados em
  claro, os filtros que usa e os botões de formato. Os relatórios de uma captura
  (executivo, comparação, três camadas, pericial) abrem a página do host; a
  comparação já abre com as duas últimas capturas completas.
- **Relatório HTML:** cabeçalho com escopo, filtros usados e ignorados, data em
  UTC, versão e SHA-256, times e normas; tabelas com até 200 linhas e os links
  para o CSV e o JSON completos; o PDF sai do botão Imprimir.

## 4. Limitações conhecidas da interface

Registradas para que a ausência não seja lida como esquecimento.

**Resolvidas na 1.2.0.** As quatro limitações listadas aqui até a 1.1.0 deixaram
de existir: o relatório voltou a ter download, o botão **Ver processo** passou a
aparecer em todo achado que diz respeito a um processo, a navegação entre
capturas entrou na barra do relatório, e filtro sem resultado passou a avisar. O
registro fica aqui porque ele dizia a verdade sobre a versão anterior, e um
histórico de limitações apagado não serve a quem lê um relatório antigo.

**Resolvido depois da 1.4.1.** A **custódia da captura inteira** (digest, elo
com a captura anterior, assinatura e impressão digital da chave que assinou)
aparece no topo da aba Findings, na tela e no relatório baixado. Até a 1.4.1 ela
vivia só no banco e na tela de custódia do agente (`/custodia/<uuid>`).

**Correção, 2026-11-23.** Esta lista dizia que a comparação entre duas capturas
não mostrava os processos que desapareceram. A comparação mostra os que
apareceram e os que sumiram desde a primeira versão dela (agosto de 2026); a
linha estava errada e saiu da lista.
