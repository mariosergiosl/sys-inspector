# Manual do Analista e da Interface Web

> Guia operacional completo das telas do painel web do Sys-Inspector `v2.1.0`, cobrindo navegação unificada, internacionalização (`pt-BR` e `en-US`), acessibilidade WCAG 2.2 AA, triagem de hosts, leitura do relatório forense por abas, linha do tempo, comparação entre capturas, conformidade OpenSCAP, custódia criptográfica, motor de relatórios e administração.

**Language / Idioma:** [English](../en/report-interface.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.3` |
| Data | 2026-12-23 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Criação do Manual do Analista e da Interface Web sincronizado à `v2.0.0` (`a887d8a`), incluindo barra superior comum (`estilo_comum.py`), WCAG 2.2 AA, i18n integral (`pt-BR`/`en-US`), tela `/custodia`, `/relatorios`, `/saude`, `/fontes`, `/retencao`, nova tela de Conformidade OpenSCAP e marcações explícitas dos pontos para inserção das capturas de tela da `v2.0.0`. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. O termo usado para o local de testes passou a ser "laboratório". |
| 2.3 | 2026-12-23 | Mario Luz | Telas Custódia de todos os hosts, Configurações e Máquina de referência; abas do Calendário, caminho host / dia / hora / captura, ir para data e hora, faixas de 10 minutos, eventos inferidos, vulnerabilidade sem versão corrigida e títulos dos achados no idioma da tela. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |

## Documentos relacionados

A tabela abaixo indica onde encontrar os detalhes técnicos subjacentes às informações exibidas na interface.

| Documento | Relação com este manual |
| --- | --- |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Explica a origem dos 32 bits de risco, dos 18 módulos de detecção, dos níveis de confiança/custódia e da verificação de assinatura/TSA. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Detalha as regras de priorização OVAL/EPSS/KEV, os quatro estados de mapeamento normativo e os limites da conformidade. |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Catálogo completo dos 28 itens acessíveis na tela `/relatorios` e via `--report`. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Mostra como cada equipe utiliza essas telas no ciclo operacional. |

---

## Índice

1. [Acesso, idioma (`pt-BR` / `en-US`), acessibilidade WCAG 2.2 AA e barra superior](#1-acesso-idioma-pt-br--en-us-acessibilidade-wcag-22-aa-e-barra-superior)
2. [Tela principal de Hosts (Manager)](#2-tela-principal-de-hosts-manager)
3. [Relatório do host (`/agent/{uuid}`) e contrato de leitura](#3-relatório-do-host-agentuuid-e-contrato-de-leitura)
4. [Visão Executiva (`/executivo/{uuid}`), Visão em 3 Camadas (`/normas/{uuid}`) e Pacotes/SBOM (`/pacotes/{uuid}`)](#4-visão-executiva-executivouuid-visão-em-3-camadas-normasuuid-e-pacotessbom-pacotesuuid)
5. [Linha do tempo (`/timeline`), Calendário (`/calendario`), Histórico (`/history/{uuid}`) e Diferencial (`/diff/`)](#5-linha-do-tempo-timeline-calendário-calendario-histórico-historyuuid-e-diferencial-diff)
6. [Conformidade OpenSCAP, Custódia (`/custodia`) e Motor de Relatórios (`/relatorios`)](#6-conformidade-openscap-custódia-custodia-e-motor-de-relatórios-relatorios)
7. [Telas operacionais e administrativas (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)](#7-telas-operacionais-e-administrativas-saude-fontes-retencao-log-conta-admin)
8. [Capturas de tela da v2.1.0](#8-capturas-de-tela-da-v210)

---

## 1. Acesso, idioma (`pt-BR` / `en-US`), acessibilidade WCAG 2.2 AA e barra superior

O acesso ao painel ocorre sempre via HTTPS com login obrigatório em `/login` (usuário local com senha forte `>= 12` caracteres e segundo fator TOTP opcional, ou botão de login corporativo OIDC). Toda tela do servidor compartilha folha de estilo e barra superior unificada (`src/exporters/estilo_comum.py`), com três garantias transversais introduzidas na `v2.0.0`:

- **Internacionalização completa (`PT` / `EN`):** todos os rótulos, menus, alertas, telas auxiliares e o relatório do host vêm de um catálogo único em `pt-BR` e `en-US` (alternável pelo seletor `PT`/`EN` da barra superior, cookie `si_lang`, parâmetro `?lang=` ou cabeçalho `Accept-Language`). Dados coletados do host nunca são traduzidos, e exportações CSV/JSON preservam os valores base.
- **Acessibilidade WCAG 2.2 AA:** contraste mínimo de `4,5:1` verificado por testes automatizados sobre todas as cores literais e variáveis CSS (`var(--...)`) em `src/`, navegação por teclado e fechamento de dicas de ajuda via tecla `Escape`.
- **Três estados explícitos por dado ([D-020](decisoes-de-arquitetura.md#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)):** nenhuma célula exibe traço vazio; todo campo declara valor encontrado, `"nada encontrado"` ou motivo da ausência (`"nao capturado"`, `"sem captura"`, `"sem base"`).

![Tela de login v2.1.0](../Capturas/v2.1.0/pt-BR/00_login_cartao.png)

---

## 2. Tela principal de Hosts (Manager)

A rota raiz (`/`) apresenta todos os agentes conhecidos com filtros por texto, etiquetas (`ambiente`, `criticidade`, `dono`), estado de alerta, opção para ocultar agentes inativos e ordenação clicável nas colunas. Os recursos operacionais principais incluem:

- **Recolher/expandir todos os hosts:** seta única ao lado de `Hostname / UUID` alterna entre visão compacta (uma linha por host com selos de severidade inteiros) e visão detalhada.
- **Selos de contexto:** indica motor eBPF ativo (`CO-RE` ou `BCC`), execução em contêiner (`SI_EM_CONTEINER=1`), estado do último contato e severidade máxima observada (apenas achados `Medium` ou superiores acendem alerta).
- **Aviso de chave à espera:** quando algum agente aparece com outra chave de assinatura, o Manager mostra um aviso com o link para a tela **Custódia**, e o item **Custódia** do menu mostra quantos esperam.
- **Fila de comandos e ações:** permite enfileirar os cinco comandos fechados (`collect`, `scap`, `cadence`, `restart` e `chaos` conforme perfil RBAC), com aviso prévio ao enfileirar para agente mudo, progresso em etapas (*stepper*) e cancelamento individual ou em lote.

![Tela Hosts v2.1.0 (agentes parados e alerta de contato)](../Capturas/v2.1.0/pt-BR/01_hosts.png)

---

## 3. Relatório do host (`/agent/{uuid}`) e contrato de leitura

Logo abaixo do menu fica o título com o host, seguido do caminho **host / dia / hora / captura**, em que cada parte é um link.

Ao abrir um host, a barra de navegação permite alternar entre capturas anteriores, próxima e mais recente (`captura N de M`), exibindo o tipo de captura (`completa`, `cenario de teste` ou `ociosa`) e o botão de download do **relatório HTML autônomo** (gerado sem barra de navegação para arquivamento pericial offline).

A mesma barra traz:

- **Ir para data e hora:** abre a captura mais próxima do momento informado.
- **Comparar:** abre a comparação com a captura anterior.
- **Antes do cenario:** compara uma captura de cenário de teste com a última captura anterior a ele.
- **Máquina de referência:** compara o host com uma captura escolhida de outra máquina (seção 5).

Os títulos dos achados e dos eventos aparecem no idioma da tela. O dado guardado não muda: a tradução é só de exibição, e a exportação mantém o texto original.

O relatório organiza a investigação em abas dedicadas e segue a faixa de leitura **Achados -> Processos -> ATT&CK**:

1. **Achados (*Findings*):** lista ordenada por severidade (`Critical` a `Info`), cada item com selo de confiança (`confirmed`, `probable`, `heuristic`), nível de custódia (`none`, `metadata`, `hash`, `full`), pivô bidirecional para o processo na árvore, pivô para a técnica MITRE ATT&CK e bloco **Encaminhamento para análise** (`referral`) quando o achado requer coleta de laboratório.
2. **Árvore de Processos:** colunas redimensionáveis, cabeçalho fixo com rolagem nos dois eixos, propagação recursiva de alertas de filhos para pais, selos `[SSH]`, `[SUDO]`, `[UNSAFE]`, `[NET ERR]` e painel detalhado dos 32 bits de risco decodificados.
3. **Vulnerabilidades (OVAL):** cruzamento dos pacotes instalados contra OVAL multi-distribuição, CVSS v3.1/v4.0 (com vetor em tooltip), EPSS e CISA KEV, agrupados por prioridade contextual (`imediata`, `alta`, `planejar`, `conferir`), destacando `em_uso`, portas em `escuta` e `copias_apagadas` (serviços que exigem reinício). O pacote vulnerável sem correção publicada aparece como "sem versao corrigida", até 1.000 linhas na página; o restante é contado ali e listado por inteiro no relatório de vulnerabilidades.
4. **Coleta e Custódia:** exibe os 8 requisitos medidos (`standards.py`), estado da assinatura `rsa-pss-sha256` verificada contra `agent_signing_keys`, estado do carimbo RFC 3161 (`custody.tsa`), desvio de relógio (`clock_offset`) e desfecho individual de cada coletor e módulo de detecção.
5. **Controles e Normas:** lista contramedidas MITRE D3FEND (com nomes oficiais), controles diretos (NIST SP 800-53r5, CIS v8.1.2), indiretos via NIST OLIR (CSF 2.0, ISO/IEC 27001:2022, PCI DSS) e os blocos próprios de **LGPD** e **GDPR**.

![Relatório do host: aba Achados v2.1.0](../Capturas/v2.1.0/pt-BR/07_relatorio_achados.png)

![Relatório do host: aba Árvore de Processos v2.1.0](../Capturas/v2.1.0/pt-BR/08_relatorio_processos.png)

![Relatório do host: aba Coleta e Custódia v2.1.0](../Capturas/v2.1.0/pt-BR/10_relatorio_custodia.png)

---

## 4. Visão Executiva (`/executivo/{uuid}`), Visão em 3 Camadas (`/normas/{uuid}`) e Pacotes/SBOM (`/pacotes/{uuid}`)

Três páginas complementares por host atendem públicos específicos sem exigir navegar pela árvore completa de processos:

- **Visão Executiva (`/executivo/<uuid>`):** resumo gerencial de uma captura em linguagem objetiva para tomada de decisão rápida.
- **Visão em 3 Camadas (`/normas/<uuid>`, `src/exporters/visao_tres_camadas.py`):** reúne em uma única página o comportamento observado (MITRE ATT&CK/D3FEND), as vulnerabilidades priorizadas por execução (OVAL/EPSS/KEV) e os resultados de conformidade **OpenSCAP** do host.
- **Pacotes e SBOM (`/pacotes/<uuid>` e `/sbom/<uuid>`):** exibe o inventário completo de pacotes (RPM ou `dpkg`), versões, assinaturas e processos associados, oferecendo download direto de SBOM em **CycloneDX 1.5** e **SPDX 2.3** JSON.

![Visão em 3 Camadas v2.1.0](../Capturas/v2.1.0/pt-BR/15_visao_tres_camadas.png)

![Pacotes e SBOM v2.1.0](../Capturas/v2.1.0/pt-BR/16_pacotes_sbom.png)

---

## 5. Linha do tempo (`/timeline`), Calendário (`/calendario`), Histórico (`/history/{uuid}`) e Diferencial (`/diff/`)

Para investigação temporal e caça a ameaças entre múltiplos servidores:

As duas visões são abas de um só item do menu, **Calendário**, e mantêm o filtro de host ao trocar de uma para a outra.

- **Linha do tempo (`/timeline`):** fluxo paginado consolidando eventos e achados de todos os hosts (inclusive logs `journald`/`auditd` da janela quando habilitados), ordenados pelo instante corrigido por `clock_offset` e exibindo dois tempos por fato. Cada hora aberta mostra até 20.000 eventos, em faixas de 10 minutos. O evento marcado como inferido não foi medido num instante: ele sai da comparação de duas capturas seguidas (processo que terminou, que trocou de linha de comando ou de executável, achado que deixou de aparecer) e mostra o intervalo entre elas. Quando o coletor do achado não terminou a leitura na captura mais nova, o evento diz "achado não conferido", com o motivo, e não que ele deixou de aparecer. Se só algumas pastas não puderam ser lidas, isso vale apenas para o achado que está dentro de uma delas; os outros continuam como novos ou sumidos. O achado que espera uma leitura completa fica só na memória do servidor: se o servidor reiniciar nesse intervalo, o desaparecimento desse achado não vira evento na linha do tempo. A comparação de duas capturas completas, uma de antes e outra de depois, continua mostrando que ele sumiu.
- **Calendário (`/calendario`):** visão mensal global e por host com faixa de 24 horas por dia, agrupamento de capturas idênticas consecutivas e legenda clara de cores e marcas.
- **Histórico (`/history/<uuid>`) e Diferencial (`/diff/`):** compara duas capturas completas do mesmo host, separando os processos que apareceram, sumiram ou mudaram (executável, dono, processo pai ou linha de comando) e os achados novos e os que deixaram de aparecer. O achado cujo coletor não terminou a leitura em uma das duas capturas fica numa seção própria, com o motivo: não dá para dizer se ele sumiu ou se é novo. Tudo abre o detalhe: a captura, a seção, o processo na árvore da captura em que existe e o achado. Os filtros ocultam as threads do kernel e o que não tem risco.
- **Máquina de referência (`/referencia/<uuid>`):** compara o host com uma captura de outra máquina, escolhida pelo analista. Quem escolheu, quando e o resumo da captura ficam guardados e são conferidos. Uma linha por tipo de dado (pacotes, portas em escuta por programa, serviços habilitados, contas locais e tarefas agendadas), com a contagem e a lista do que difere.

![Linha do Tempo v2.1.0](../Capturas/v2.1.0/pt-BR/02_timeline.png)

![Calendário de Capturas v2.1.0](../Capturas/v2.1.0/pt-BR/03_calendario.png)

![Comparação de capturas v2.1.0](../Capturas/v2.1.0/pt-BR/25_host_diff.png)

---

## 6. Conformidade OpenSCAP, Custódia (`/custodia`) e Motor de Relatórios (`/relatorios`)

Três telas centrais consolidadas na `v2.0.0` atendem auditoria, perícia e governança:

- **Conformidade OpenSCAP (na página do host):** exibe resumo visual das regras (`pass`, `fail`, `notapplicable`), tabela de regras violadas, seletor de perfil XCCDF, cálculo compacto de deriva entre rodadas (`ScapStore`), aviso claro quando o conteúdo SCAP do host pertence a outra versão e botões para download dos scripts de correção (`bash`/`ansible`, nomeados com host, data e UUID, nunca executados pela ferramenta).
- **Custódia (`/custodia`, item Custódia do menu):** uma linha por agente. Os que apareceram com outra chave de assinatura vêm no topo, com as duas impressões digitais e os botões **Aprovar** e **Recusar** (só administrador). A chave recusada não volta a pedir aprovação, e as capturas dela continuam marcadas. O nome do host abre a cadeia dele.
- **Cadeia de custódia do host (`/custodia/<uuid>`):** apresenta o estado consolidado da cadeia de custódia por host (`GENESIS`, elos `previous_digest`, integridade de assinatura `rsa-pss-sha256` contra `agent_signing_keys`, eventuais chaves pendentes ou `key_mismatch` e estado dos carimbos RFC 3161).
- **Motor de Relatórios (`/relatorios`):** catálogo interativo dos **28 relatórios** agrupados por finalidade (Gestão, GRC, SOC, Vulnerabilidades, Operações, Perícia e Troca), com filtros por agente, etiquetas (`ambiente`, `criticidade`, `dono`), período (`desde`/`ate`) e perfil SCAP, e geração em **HTML**, **CSV**, **JSON** ou anexo de intercâmbio (**STIX 2.1**, **OCSF 1.1**, **CASE/UCO**).

![Conformidade OpenSCAP v2.1.0](../Capturas/v2.1.0/pt-BR/18_conformidade_geral.png)

![Cadeia de Custódia v2.1.0](../Capturas/v2.1.0/pt-BR/17_custodia_host.png)

![Portal de Relatórios v2.1.0](../Capturas/v2.1.0/pt-BR/14_relatorios_portal.png)

---

## 7. Telas operacionais e administrativas (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)

A tabela abaixo resume as telas auxiliares de operação e administração, respeitando o perfil RBAC do usuário autenticado.

| Rota | Perfil mínimo | Finalidade operacional |
| --- | :---: | --- |
| `/saude` | `auditor` | Saúde do servidor, último contato dos agentes em colunas, com a entrega das capturas de cada host (atraso e capturas perdidas antes da entrega), fila de ingestão, métricas de descartes do SIEM (`siem_events_dropped_total`) e link para `/metrics`. |
| `/fontes` | `auditor` | Situação, datas, contagem de itens e caminho em disco das bases de vulnerabilidades (`vuln/`) e controles (`controles/`). |
| `/log` | `auditor` | Histórico auditável da fila de comandos com filtro de estado direto no banco. |
| `/cenarios` | `analista` | Aferição dos cenários de teste (`chaos_maker`) agrupados por faixa, indicando marca e técnica esperada versus detectada. |
| `/planos` | `auditor` vê, `analista` cria e cancela | Plano de coleta: capturas agendadas por um tempo ou uma vez por dia, com estimativa de espaço e carga, andamento por host e capturas perdidas. |
| `/exportacao` | `auditor` | Todos os formatos para baixar, de um host ou de todos, e o estado de cada saída automática. |
| `/retencao` | `admin` | Uso de armazenamento por tipo de captura (`full`, `chaos`, `idle`), ajuste da política de retenção e limpeza sob demanda por lápide (`TOMBSTONE`). |
| `/configuracoes` | `admin` | Carimbo RFC 3161, retenção, destinos de exportação e alertas: valor em vigor, efeito de cada opção, conferência antes de aplicar, confirmação com a senha, histórico e desfazer. Mostra também o que só muda no arquivo do servidor e como. Ver a seção 5.4 do [Manual de Instalação](manual-instalacao-configuracao.md#54-tela-configurações). |
| `/conta` | Todos | Troca de senha, ativação/desativação de 2FA **TOTP** (com QR code SVG) e criação/revogação de tokens pessoais (`si_...`) para a API pública `/api/pub/v1/`. |
| `/admin/usuarios` | `admin` | Criação, edição de perfil (`admin`, `analista`, `auditor`), bloqueio e revogação de sessões de usuários. |
| `/admin/certificados` | `admin` | Emissão de tokens de registro mTLS de uso único (opcionalmente amarrados ao UUID de um agente; agente já registrado exige token amarrado), visualização de certificados ativos e renovações de agentes. |

![Saúde do servidor v2.1.0](../Capturas/v2.1.0/pt-BR/22_saude.png)

![Conta do usuário v2.1.0](../Capturas/v2.1.0/pt-BR/23_conta.png)

---

## 8. Capturas de tela da v2.1.0

As capturas vinculadas acima foram registradas em `docs/Capturas/v2.1.0/pt-BR/` (com paridade em `docs/Capturas/v2.1.0/en/`) na resolução `1280x800`, usando exclusivamente dados de laboratório e o tema WCAG 2.2 AA da `v2.1.0`.
