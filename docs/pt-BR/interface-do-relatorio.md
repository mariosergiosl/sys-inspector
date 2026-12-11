# Manual do Analista e da Interface Web

> Guia operacional completo das telas do painel web do Sys-Inspector `v2.0.0`, cobrindo navegação unificada, internacionalização (`pt-BR` e `en-US`), acessibilidade WCAG 2.2 AA, triagem de hosts, leitura do relatório forense por abas, linha do tempo, comparação entre capturas, conformidade OpenSCAP, custódia criptográfica, motor de relatórios e administração.

**Language / Idioma:** [English](../en/report-interface.md) | Português

> **Status:** A v2.0.0 está em fase final de testes e estará disponível em breve. A versão publicada atual é a 1.4.1.

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.0.0` (`src/version.py`, commit `a887d8a`) |
| Versão do documento | `2.0` |
| Data | 2026-12-08 |
| Status | Em revisão (`v2.0.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Criação do Manual do Analista e da Interface Web sincronizado à `v2.0.0` (`a887d8a`), incluindo barra superior comum (`estilo_comum.py`), WCAG 2.2 AA, i18n integral (`pt-BR`/`en-US`), tela `/custodia`, `/relatorios`, `/saude`, `/fontes`, `/retencao`, nova tela de Conformidade OpenSCAP e marcações explícitas dos pontos para inserção das capturas de tela da `v2.0.0`. |

## Documentos relacionados

A tabela abaixo indica onde encontrar os detalhes técnicos subjacentes às informações exibidas na interface.

| Documento | Relação com este manual |
| --- | --- |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Explica a origem dos 31 bits de risco, dos 8 módulos de detecção, dos níveis de confiança/custódia e da verificação de assinatura/TSA. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Detalha as regras de priorização OVAL/EPSS/KEV, os quatro estados de mapeamento normativo e os limites da conformidade. |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Catálogo completo dos 28 itens acessíveis na tela `/relatorios` e via `--report`. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Mostra como cada equipe utiliza essas telas no ciclo operacional. |

---

## Índice

1. [Acesso, idioma (`pt-BR` / `en-US`), acessibilidade WCAG 2.2 AA e barra superior](#1-acesso-idioma-pt-br--en-us-acessibilidade-wcag-22-aa-e-barra-superior)
2. [Tela principal de Hosts (Manager)](#2-tela-principal-de-hosts-manager)
3. [Relatório do host (`/agent/<uuid>`) e contrato de leitura](#3-relatório-do-host-agentuuid-e-contrato-de-leitura)
4. [Visão Executiva (`/executivo/<uuid>`), Visão em 3 Camadas (`/normas/<uuid>`) e Pacotes/SBOM (`/pacotes/<uuid>`)](#4-visão-executiva-executivouuid-visão-em-3-camadas-normasuuid-e-pacotessbom-pacotesuuid)
5. [Linha do tempo (`/timeline`), Calendário (`/calendario`), Histórico (`/history/<uuid>`) e Diferencial (`/diff/`)](#5-linha-do-tempo-timeline-calendário-calendario-histórico-historyuuid-e-diferencial-diff)
6. [Conformidade OpenSCAP, Custódia (`/custodia`) e Motor de Relatórios (`/relatorios`)](#6-conformidade-openscap-custódia-custodia-e-motor-de-relatórios-relatorios)
7. [Telas operacionais e administrativas (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)](#7-telas-operacionais-e-administrativas-saude-fontes-retencao-log-conta-admin)
8. [Roteiro de capturas de tela da v2.0.0](#8-roteiro-de-capturas-de-tela-da-v200)

---

## 1. Acesso, idioma (`pt-BR` / `en-US`), acessibilidade WCAG 2.2 AA e barra superior

O acesso ao painel ocorre sempre via HTTPS com login obrigatório em `/login` (usuário local com senha forte `>= 12` caracteres e segundo fator TOTP opcional, ou botão de login corporativo OIDC). Toda tela do servidor compartilha folha de estilo e barra superior unificada (`src/exporters/estilo_comum.py`), com três garantias transversais introduzidas na `v2.0.0`:

- **Internacionalização completa (`PT` / `EN`):** todos os rótulos, menus, alertas, telas auxiliares e o relatório do host vêm de um catálogo único em `pt-BR` e `en-US` (alternável pelo seletor `PT`/`EN` da barra superior, cookie `si_lang`, parâmetro `?lang=` ou cabeçalho `Accept-Language`). Dados coletados do host nunca são traduzidos, e exportações CSV/JSON preservam os valores base.
- **Acessibilidade WCAG 2.2 AA:** contraste mínimo de `4,5:1` verificado por testes automatizados sobre todas as cores literais e variáveis CSS (`var(--...)`) em `src/`, navegação por teclado e fechamento de dicas de ajuda via tecla `Escape`.
- **Três estados explícitos por dado ([D-020](decisoes-de-arquitetura.md#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)):** nenhuma célula exibe traço vazio; todo campo declara valor encontrado, `"nada encontrado"` ou motivo da ausência (`"nao capturado"`, `"sem captura"`, `"sem base"`).

> **[CAPTURA PENDENTE v2.0.0: 01_login_e_barra_superior]** inserir aqui captura da tela `/login` centralizada (com opção TOTP/OIDC) e da barra superior unificada em `pt-BR` com seletor `PT`/`EN`.

---

## 2. Tela principal de Hosts (Manager)

A rota raiz (`/`) apresenta todos os agentes conhecidos com filtros por texto, etiquetas (`ambiente`, `criticidade`, `dono`), estado de alerta, opção para ocultar agentes inativos e ordenação clicável nas colunas. Os recursos operacionais principais incluem:

- **Recolher/expandir todos os hosts:** seta única ao lado de `Hostname / UUID` alterna entre visão compacta (uma linha por host com selos de severidade inteiros) e visão detalhada.
- **Selos de contexto:** indica motor eBPF ativo (`CO-RE` ou `BCC`), execução em contêiner (`SI_EM_CONTEINER=1`), estado do último contato e severidade máxima observada (apenas achados `Medium` ou superiores acendem alerta).
- **Fila de comandos e ações:** permite enfileirar os cinco comandos fechados (`collect`, `scap`, `cadence`, `restart` e `chaos` conforme perfil RBAC), com aviso prévio ao enfileirar para agente mudo, progresso em etapas (*stepper*) e cancelamento individual ou em lote.

> **[CAPTURA PENDENTE v2.0.0: 02_hosts_manager]** inserir aqui captura da tela `/` (Hosts) mostrando filtros, etiquetas, selo de contêiner, setas de ordenação e fila de comandos.

---

## 3. Relatório do host (`/agent/<uuid>`) e contrato de leitura

Ao abrir um host, a barra de navegação permite alternar entre capturas anteriores, próxima e mais recente (`captura N de M`), exibindo o tipo de captura (`completa`, `cenario de teste` ou `ociosa`) e o botão de download do **relatório HTML autônomo** (gerado sem barra de navegação para arquivamento pericial offline).

O relatório organiza a investigação em abas dedicadas e segue a faixa de leitura **Achados -> Processos -> ATT&CK**:

1. **Achados (*Findings*):** lista ordenada por severidade (`Critical` a `Info`), cada item com selo de confiança (`confirmed`, `probable`, `heuristic`), nível de custódia (`none`, `metadata`, `hash`, `full`), pivô bidirecional para o processo na árvore, pivô para a técnica MITRE ATT&CK e bloco **Encaminhamento para análise** (`referral`) quando o achado requer coleta de bancada.
2. **Árvore de Processos:** colunas redimensionáveis, cabeçalho fixo com rolagem nos dois eixos, propagação recursiva de alertas de filhos para pais, selos `[SSH]`, `[SUDO]`, `[UNSAFE]`, `[NET ERR]` e painel detalhado dos 31 bits de risco decodificados.
3. **Vulnerabilidades (OVAL):** cruzamento dos pacotes instalados contra OVAL multi-distribuição, CVSS v3.1/v4.0 (com vetor em tooltip), EPSS e CISA KEV, agrupados por prioridade contextual (`imediata`, `alta`, `planejar`, `conferir`), destacando `em_uso`, portas em `escuta` e `copias_apagadas` (serviços que exigem reinício).
4. **Coleta e Custódia:** exibe os 8 requisitos medidos (`standards.py`), estado da assinatura `rsa-pss-sha256` verificada contra `agent_signing_keys`, estado do carimbo RFC 3161 (`custody.tsa`), desvio de relógio (`clock_offset`) e desfecho individual de cada coletor e módulo de detecção.
5. **Controles e Normas:** lista contramedidas MITRE D3FEND (com nomes oficiais), controles diretos (NIST SP 800-53r5, CIS v8.1.2), indiretos via NIST OLIR (CSF 2.0, ISO/IEC 27001:2022, PCI DSS) e os blocos próprios de **LGPD** e **GDPR**.

> **[CAPTURA PENDENTE v2.0.0: 03_relatorio_host_abas]** inserir aqui capturas do relatório `/agent/<uuid>` destacando a aba Achados (com Encaminhamento para análise), a árvore de processos e a aba Coleta e Custódia com assinatura verificada e TSA.

---

## 4. Visão Executiva (`/executivo/<uuid>`), Visão em 3 Camadas (`/normas/<uuid>`) e Pacotes/SBOM (`/pacotes/<uuid>`)

Três páginas complementares por host atendem públicos específicos sem exigir navegar pela árvore completa de processos:

- **Visão Executiva (`/executivo/<uuid>`):** resumo gerencial de uma captura em linguagem objetiva para tomada de decisão rápida.
- **Visão em 3 Camadas (`/normas/<uuid>`, `src/exporters/visao_tres_camadas.py`):** reúne em uma única página o comportamento observado (MITRE ATT&CK/D3FEND), as vulnerabilidades priorizadas por execução (OVAL/EPSS/KEV) e os resultados de conformidade **OpenSCAP** do host.
- **Pacotes e SBOM (`/pacotes/<uuid>` e `/sbom/<uuid>`):** exibe o inventário completo de pacotes (RPM ou `dpkg`), versões, assinaturas e processos associados, oferecendo download direto de SBOM em **CycloneDX 1.5** e **SPDX 2.3** JSON.

> **[CAPTURA PENDENTE v2.0.0: 04_visao_tres_camadas_e_pacotes]** inserir aqui capturas da página `/normas/<uuid>` (incluindo o bloco OpenSCAP integrado) e da página `/pacotes/<uuid>` com botões de SBOM.

---

## 5. Linha do tempo (`/timeline`), Calendário (`/calendario`), Histórico (`/history/<uuid>`) e Diferencial (`/diff/`)

Para investigação temporal e caça a ameaças entre múltiplos servidores:

- **Linha do tempo (`/timeline`):** fluxo paginado consolidando eventos e achados de todos os hosts (inclusive logs `journald`/`auditd` da janela quando habilitados), ordenados pelo instante corrigido por `clock_offset` e exibindo dois tempos por fato.
- **Calendário (`/calendario`):** visão mensal global e por host com faixa de 24 horas por dia, agrupamento de capturas idênticas consecutivas e legenda clara de cores e marcas.
- **Histórico (`/history/<uuid>`) e Diferencial (`/diff/`):** compara duas capturas completas do mesmo host, destacando processos novos ou encerrados, novos mecanismos de persistência, alteração de módulos de kernel e achados ganhos ou resolvidos.

> **[CAPTURA PENDENTE v2.0.0: 05_timeline_calendario_diff]** inserir aqui capturas da linha do tempo paginada, do calendário por host e da comparação diferencial `/diff/`.

---

## 6. Conformidade OpenSCAP, Custódia (`/custodia`) e Motor de Relatórios (`/relatorios`)

Três telas centrais consolidadas na `v2.0.0` atendem auditoria, perícia e governança:

- **Conformidade OpenSCAP (na página do host):** exibe resumo visual das regras (`pass`, `fail`, `notapplicable`), tabela de regras violadas, seletor de perfil XCCDF, cálculo compacto de deriva entre rodadas (`ScapStore`), aviso claro quando o conteúdo SCAP do host pertence a outra versão e botões para download dos scripts de correção (`bash`/`ansible`, nomeados com host, data e UUID, nunca executados pela ferramenta).
- **Custódia (`/custodia`):** apresenta o estado consolidado da cadeia de custódia por host (`GENESIS`, elos `previous_digest`, integridade de assinatura `rsa-pss-sha256` contra `agent_signing_keys`, eventuais chaves pendentes ou `key_mismatch` e estado dos carimbos RFC 3161).
- **Motor de Relatórios (`/relatorios`):** catálogo interativo dos **28 relatórios** agrupados por finalidade (Gestão, GRC, SOC, Vulnerabilidades, Operações, Perícia e Troca), com filtros por agente, etiquetas (`ambiente`, `criticidade`, `dono`), período (`desde`/`ate`) e perfil SCAP, e geração em **HTML**, **CSV**, **JSON** ou anexo de intercâmbio (**STIX 2.1**, **OCSF 1.1**, **CASE/UCO**).

> **[CAPTURA PENDENTE v2.0.0: 06_conformidade_custodia_relatorios]** inserir aqui capturas da nova tela de Conformidade OpenSCAP, da tela `/custodia` e da tela `/relatorios`.

---

## 7. Telas operacionais e administrativas (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)

A tabela abaixo resume as telas auxiliares de operação e administração, respeitando o perfil RBAC do usuário autenticado.

| Rota | Perfil mínimo | Finalidade operacional |
| --- | :---: | --- |
| `/saude` | `auditor` | Saúde do servidor, último contato dos agentes em colunas, fila de ingestão, métricas de descartes do SIEM (`siem_events_dropped_total`) e link para `/metrics`. |
| `/fontes` | `auditor` | Situação, datas, contagem de itens e caminho em disco das bases de vulnerabilidades (`vuln/`) e controles (`controles/`). |
| `/log` | `auditor` | Histórico auditável da fila de comandos com filtro de estado direto no banco. |
| `/cenarios` | `analista` | Aferição dos cenários de teste (`chaos_maker`) agrupados por faixa, indicando marca e técnica esperada versus detectada. |
| `/retencao` | `admin` | Uso de armazenamento por tipo de captura (`full`, `chaos`, `idle`), ajuste da política de retenção e limpeza sob demanda por lápide (`TOMBSTONE`). |
| `/conta` | Todos | Troca de senha, ativação/desativação de 2FA **TOTP** (com QR code SVG) e criação/revogação de tokens pessoais (`si_...`) para a API pública `/api/pub/v1/`. |
| `/admin/usuarios` | `admin` | Criação, edição de perfil (`admin`, `analista`, `auditor`), bloqueio e revogação de sessões de usuários. |
| `/admin/certificados` | `admin` | Emissão de tokens de registro mTLS de uso único, visualização de certificados ativos e renovações de agentes. |

> **[CAPTURA PENDENTE v2.0.0: 07_saude_conta_admin]** inserir aqui capturas das telas `/saude`, `/conta` (em cartões com TOTP e tokens API) e `/admin/usuarios`.

---

## 8. Roteiro de capturas de tela da v2.0.0

Antes da geração final dos PDFs e da publicação da tag `v2.0.0`, capturar e salvar em `docs/Capturas/` as sete sequências marcadas acima (`01_login_e_barra_superior` a `07_saude_conta_admin`), todas em resolução padronizada (`1440x900`), usando exclusivamente dados de laboratório (sem IPs ou nomes de clientes) e garantindo consistência com o tema WCAG 2.2 AA da `v2.0.0`.
