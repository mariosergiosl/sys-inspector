# Guia de Equipes de Segurança, Papéis e Casos de Uso

> Mapeamento operacional de como cada equipe de segurança, operações e governança (SOC, Blue Team, DFIR e Peritos Forenses, Purple Team, Red Team, Green Team / DevSecOps, Gray Team / SRE e Auditores / GRC / DPO) utiliza os módulos, telas, comandos e artefatos do Sys-Inspector, com normas aplicáveis, fluxos integrados e limites explícitos de cobertura.

**Language / Idioma:** [English](../en/teams-and-use-cases.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.4` |
| Data | 2026-12-24 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 1.0 | 2026-12-03 | Mario Luz | Criação do guia por equipes de segurança, operações e governança sincronizado ao commit `648f7fc`, com matriz comparativa por papel, oito seções dedicadas, fluxo interequipes, segregação RBAC e 2 diagramas vetoriais em `pt-BR`. |
| 2.0 | 2026-12-08 | Mario Luz | Sincronização para `v2.0.0` (`a887d8a`): incorporação dos **8 módulos de detecção** (`2026.12.2`, novos `bit_setid.py` e `utilitario_renomeado.py`), catálogo de **28 relatórios** (`src/reports/`, `--report` e `--report-index`), assinatura verificada no servidor (`chaves_agentes.py`) + carimbo RFC 3161 opcional (`carimbo_tempo.py`), GDPR em `controls.py`, API pública `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`) e Prometheus `/metrics`. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. O termo usado para o local de testes passou a ser "laboratório". |
| 2.3 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.4 | 2026-12-24 | Mario Luz | Matriz de cobertura: 31 técnicas emitidas e as três situações possíveis. |

## Documentos relacionados

A tabela abaixo orienta a navegação entre este guia de equipes e os demais documentos técnicos da suíte do Sys-Inspector.

| Documento | Relação com este guia |
| --- | --- |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Detalha as 80 sondas eBPF (CO-RE e BCC), os 18 módulos de detecção, os 31 bits de risco, a aquisição dirigida e a cadeia criptográfica consumidos por SOC, Blue Team e DFIR. |
| [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) | Especifica o modelo RBAC (`admin`, `analista`, `auditor`), TOTP, OIDC, mTLS, trilha nominal de acesso (`acessos.py`), contêineres, PostgreSQL e pipeline de segurança do projeto. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Detalha as três camadas normativas (`standards.py`, `vulndb.py`, `controls.py`), as 35 técnicas MITRE ATT&CK, OpenSCAP/ARF, OVAL multi-distribuição e LGPD. |
| [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md) | Documenta os trade-offs que definem as fronteiras de uso para cada equipe, em especial o escopo passivo (`D-024`), a forense distribuída (`D-027`) e a aquisição dirigida (`D-032`). |
| [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md) | Consolida portas, URLs oficiais externas, pacotes por papel, previsão de espaço em disco e o mapa de diretórios onde o gerenciador de configuração entrega arquivos personalizados. |

---

## Índice

1. [Visão geral: ecossistema de equipes e matriz consolidada](#1-visão-geral-ecossistema-de-equipes-e-matriz-consolidada)
2. [SOC (Centro de Operações de Segurança, N1 a N3)](#2-soc-centro-de-operações-de-segurança-n1-a-n3)
3. [Blue Team (Defesa, Detecção e Caça a Ameaças)](#3-blue-team-defesa-detecção-e-caça-a-ameaças)
4. [DFIR e Peritos Forenses (Resposta a Incidentes e Perícia Digital)](#4-dfir-e-peritos-forenses-resposta-a-incidentes-e-perícia-digital)
5. [Purple Team (Engenharia de Detecção e Validação Contínua)](#5-purple-team-engenharia-de-detecção-e-validação-contínua)
6. [Red Team (Simulação Adversária e Testes Ofensivos)](#6-red-team-simulação-adversária-e-testes-ofensivos)
7. [Green Team (Engenharia de Segurança, DevSecOps e Gestão de Vulnerabilidades)](#7-green-team-engenharia-de-segurança-devsecops-e-gestão-de-vulnerabilidades)
8. [Gray Team (SRE, Infraestrutura e Operações de Plataforma)](#8-gray-team-sre-infraestrutura-e-operações-de-plataforma)
9. [Auditores, GRC, Compliance e DPO](#9-auditores-grc-compliance-e-dpo)
10. [Fluxo integrado entre equipes e segregação de acesso (RBAC)](#10-fluxo-integrado-entre-equipes-e-segregação-de-acesso-rbac)
11. [Referências](#11-referências)

---

## 1. Visão geral: ecossistema de equipes e matriz consolidada

Com o avanço da automação e dos modelos de linguagem, inclusive executados localmente, qualquer serviço Linux exposto sofre varredura e tentativa de exploração em escala e velocidade cada vez maiores. Manter a infraestrutura segura, em conformidade com normas de mercado e com visibilidade contínua normalmente obriga as equipes a costurar quatro ou cinco ferramentas separadas: uma para telemetria, outra para vulnerabilidades em disco, outra para conformidade, outra para coleta forense e relatórios manuais para a gestão. Esse modelo fragmentado torna a operação lenta, cara e imprecisa.

O Sys-Inspector foi construído a partir dessa lacuna: combina telemetria de kernel Linux via eBPF, detecções comportamentais modulares, cadeia de custódia criptográfica, inventário de pacotes com OVAL multi-distribuição, auditoria OpenSCAP/ARF sob demanda e cruzamento normativo no servidor central. Por reunir coleta passiva de host e enriquecimento centralizado, diferentes equipes consomem recortes distintos dos mesmos dados verificáveis, sem necessidade de múltiplos agentes concorrentes no mesmo servidor. A Figura 1 apresenta a ligação entre os quatro núcleos técnicos da ferramenta e os oito perfis organizacionais.

![Ecossistema de Equipes de Segurança Atendidas pelo Sys-Inspector](../assets/diagrams/pt-BR/22_vis_ecossistema_equipes_seguranca.svg)

*Figura 1: Conexão entre os quatro núcleos técnicos do Sys-Inspector (`v2.1.0`, versão `2.1.0`) e as oito equipes de segurança, operações e governança atendidas.*

A tabela abaixo consolida a relação entre cada equipe, o perfil RBAC recomendado no servidor (`src/core/autenticacao.py`), os módulos e comandos mais utilizados, as normas de referência e o limite principal de cobertura.

| Equipe / Papel | Perfil RBAC recomendado | Módulos, telas e comandos principais | Normas e frameworks aplicáveis | Limite principal (o que não substitui) |
| --- | :---: | --- | --- | --- |
| **SOC (N1 a N3)** | `analista` | Painel de alertas, linha do tempo (`events.py`), `vigilancia.py`, modo `hibrido`, comando `collect`. | NIST SP 800-61 Rev. 3, NIST SP 800-92, MITRE ATT&CK. | Não substitui SIEM corporativo, SOAR nem NDR de rede. |
| **Blue Team** | `analista` | 80 sondas eBPF (`base_trace.bpf.c`), 31 bits (`risk.py`), 18 módulos (`src/detections/`), YARA, `snapshot_diff.py`, D3FEND (`controls.py`). | MITRE ATT&CK (35 técnicas), MITRE D3FEND, CIS Controls v8.1.2. | Não bloqueia processos nem executa contenção automática (escopo passivo `D-024`). |
| **DFIR e Peritos Forenses** | `analista` ou `auditor` | `custody.py`, `acquisition.py` (`4 KiB` + `referral`), `retention.py` (`TOMBSTONE`), `acessos.py`, dois tempos por fato, relatório HTML autônomo. | RFC 3227, NIST SP 800-86, ISO/IEC 27037/27042/27043, CPP arts. 158-A a 158-F. | Não faz dump integral de RAM (`LiME`) nem imagem de disco; carimbo TSA RFC 3161 opcional (`custody.tsa`, desligado por padrão). |
| **Purple Team** | `analista` | `cobertura.py` (matriz ATT&CK e catálogo Atomic Red Team), `src/detections/`, regras YARA, `snapshot_diff.py`. | MITRE ATT&CK, MITRE D3FEND, Atomic Red Team, NIST SP 800-53r5 (`CA-8`). | Cobre técnicas observáveis no host Linux; não valida controles de phishing, WAF ou nuvem. |
| **Red Team** | `analista` (em laboratório) | Comando `chaos` (`chaos_maker.sh`), `cobertura.py`, 80 sondas eBPF e módulos de evasão (`T1620`, `T1611`, `T1036.003`). | MITRE ATT&CK, PTES, OWASP / NIST SP 800-115. | Não é framework de exploração ofensiva nem C2; serve como sensor de referência e medição de ruído. |
| **Green Team (DevSecOps)** | `analista` | `vulndb.py` (OVAL multi-distro, CVSS, EPSS, KEV, `em_uso`), `sbom.py` (`/sbom/<uuid>`), `scap.py` (scripts `bash`/`ansible`), `.github/workflows/security.yml`. | CVE, CWE (via KEV), OVAL, CVSS v3.1/v4.0, EPSS, CISA KEV, CycloneDX 1.5, SPDX 2.3, OWASP ASVS. | Não substitui scanner de código-fonte de aplicações terceiras nem gerenciador de patches automatizado. |
| **Gray Team (SRE / Infra)** | `admin` | Motor CO-RE (`backend_core.py`, `selecao.py`, `requisitos.py`), `containers/agent/Containerfile`, PostgreSQL 16, `init-server`/`init-agent`, `cadence`, `restart`, `mtls.py`. | CIS Benchmarks (via `scap`), NIST SP 800-123, ITIL / gestão de mudanças. | Não substitui APM, monitoramento de métricas de negócio (Prometheus/Grafana) nem orquestrador de configuração (Ansible). |
| **Auditores, GRC e DPO** | `auditor` | `standards.py` (8 requisitos), `controls.py` (800-53r5, CSF 2.0, CIS, ISO 27001, PCI DSS, LGPD), `acessos.py`, `scap.py` (ARF/deriva). | ISO/IEC 27001:2022, NIST CSF 2.0, NIST SP 800-53r5, PCI DSS, LGPD (Lei 13.709/2018), CPP art. 158-E. | Entrega evidência técnica de host; não substitui políticas, gestão de riscos de negócio nem comunicação formal à ANPD. |

---

## 2. SOC (Centro de Operações de Segurança, N1 a N3)

O SOC atua no monitoramento contínuo, triagem inicial de alertas, correlação entre múltiplos hosts e escalonamento para equipes especializadas. Em servidores Linux críticos, o principal desafio do SOC é distinguir atividade administrativa legítima de sinais iniciais de intrusão sem afogar o turno em falsos positivos nem perder eventos curtos que ocorrem entre varreduras periódicas.

### Módulos, telas e comandos que atendem o SOC

Os recursos abaixo operam diretamente na rotina de turnos N1, N2 e N3:

- **Modo `hibrido` com escalada automática (`src/core/vigilancia.py`):** mantém sondas leves ativas entre capturas periódicas e dispara captura completa imediata quando um evento atinge critérios de severidade (como execução em memória, shell reverso ou fuga de contêiner), evitando janelas cegas entre ciclos.
- **Painel de alertas e linha do tempo multi-host (`src/core/events.py`):** consolida eventos e achados de todos os hosts monitorados com ordenação temporal corrigida por `clock_offset` e dois tempos por fato (instante de ocorrência separado do instante de observação).
- **Comando fechado `collect` (`src/core/commands.py`):** permite ao analista N2/N3 requisitar uma captura sob demanda em um host específico assim que um alerta externo (SIEM, firewall ou chamado) aponta atividade suspeita.
- **Classificação por severidade e 31 bits de risco (`src/core/risk.py`):** resume em uma pontuação auditável quais sinais de kernel e postura dispararam em cada processo, acelerando a triagem N1.

### Normas e exemplo operacional

A atuação do SOC alinha-se ao **NIST SP 800-61 Rev. 3** (etapas de Detecção e Análise), ao **NIST SP 800-92** (gestão de registros centralizados com proteção contra adulteração) e à taxonomia **MITRE ATT&CK**.

**Exemplo concreto de rotina:** o alerta de `shell_reverso` (`T1059.004`) chega ao painel durante a madrugada porque um processo de servidor web abriu shell com descritores redirecionados para um IP externo. O analista N1 verifica na linha do tempo multi-host se outros servidores abriram conexão para o mesmo destino, dispara `collect` no host afetado para capturar o estado completo de processos e conexões e escala o caso para o Blue Team e DFIR com o link da captura já selada.

### Fronteira honesta para o SOC

O Sys-Inspector **não substitui** um SIEM corporativo, uma plataforma SOAR de orquestração nem sensores NDR de rede. Ele não ingere logs de firewalls, Active Directory ou aplicações web, e o buffer de vigilância fora da janela possui teto de `5.000` registros (`vigilancia.py`). O uso recomendado é operar o Sys-Inspector como fonte forense de alta fidelidade para hosts Linux em paralelo ao encaminhamento de `journald`/`auditd` ao SIEM.

---

## 3. Blue Team (Defesa, Detecção e Caça a Ameaças)

O Blue Team é responsável por aprofundar investigações de ameaças, conduzir caça ativa (*threat hunting*) por técnicas de persistência e evasão, afinar detecções e recomendar endurecimento (*hardening*) técnico nos servidores Linux.

### Módulos, telas e comandos que atendem o Blue Team

A equipe defensiva utiliza a camada completa de telemetria e detecção do agente e do servidor:

- **80 sondas eBPF (`src/probes/core/base_trace.bpf.c` CO-RE e `src/probes/base_trace.c` BCC):** capturam execução inclusive sem arquivo em disco (`execveat` + `memfd_create`), escrita em memória alheia (`process_vm_writev`), carga de módulos e `kexec_file_load`, alteração de bits `setuid`/`setgid` (`chmod`/`fchmodat`), anti-forense (`utimensat`, `truncate`, `unlink`) e primitivas de kernel (`io_uring_setup`, `userfaultfd`).
- **18 módulos de detecção plugáveis (`src/detections/`, conjunto `2026.12.8`):** cobrem contas e chaves SSH (`contas_e_chaves`), acesso indevido a chaves privadas, chaveiros e navegadores (`credenciais`), escape de contêiner (`fuga_de_conteiner`), programa executado de pasta temporária (`pasta_temporaria`), processo root da sessão de um usuário comum sem mediador (`root_sem_mediador`), contêiner privilegiado (`conteiner_privilegiado`), arquivo setuid ou setgid fora de pacote (`setid_fora_de_pacote`), socket de pacotes dentro de namespace de usuário próprio (`namespace_e_packet`), execução inédita em relação à linha de base (`primeira_execucao`), shells reversos (`shell_reverso`), ativação do bit `setid` (`bit_setid`), utilitário do sistema renomeado (`utilitario_renomeado`), nome de thread do kernel em programa comum (`nome_de_thread_do_kernel`), programa só na memória (`execucao_na_memoria`), processos parados por um inspetor (`espera_por_inspetor`), disco mais lento que os iguais (`disco_lento`), memória que cresce até o reinício (`memoria_crescente`) e varredura por regras YARA (`yara_arquivos`, desligado por padrão em `forensics.yara.enabled: false`, exigindo `yara-python` e arquivos `.yar`/`.yara` depositados localmente no host na pasta `forensics.yara.rules_dir`, sem upload pelo painel web).
- **Comparador diferencial entre capturas (`src/core/snapshot_diff.py`, rota `/diff/`):** destaca processos novos, serviços `systemd` adicionados, entradas `cron`, regras `sudo`/`PAM` alteradas e módulos de kernel carregados entre dois pontos no tempo.
- **Mapeamento para contramedidas MITRE D3FEND (`src/core/controls.py`):** a partir de cada técnica ATT&CK observada, lista diretamente as contramedidas defensivas oficiais nas táticas `Detect`, `Harden`, `Isolate` e `Evict`.

### Normas e exemplo operacional

O trabalho do Blue Team apoia-se em **MITRE ATT&CK Enterprise** (35 técnicas locais), **MITRE D3FEND** e **CIS Controls v8.1.2** (especialmente `CIS 4`, `CIS 8` e `CIS 10`).

**Exemplo concreto de rotina:** em uma rodada de caça a ameaças, a equipe de infraestrutura distribui arquivos `.yar` para famílias de *implants* Linux conhecidas no diretório local `forensics.yara.rules_dir` dos servidores monitorados (com `forensics.yara.enabled: true` no `config.yaml` do agente e `yara-python` instalado) para que o módulo `yara_arquivos` varra executáveis de processos sinalizados ou de diretórios graváveis. Em paralelo, o analista compara no painel (`/diff/`) o estado atual dos servidores de banco de dados contra a captura da semana anterior via `snapshot_diff.py`. Ao identificar uma biblioteca listada em `/etc/ld.so.preload` (`T1574.006`) e um bit `setuid` recém-ativado (`T1548.001`), consulta no próprio relatório as contramedidas D3FEND e prepara o pacote de endurecimento para o time de infraestrutura.

### Fronteira honesta para o Blue Team

Por decisão arquitetural ([D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)), o Sys-Inspector é **estritamente passivo**: ele não encerra processos, não isola interfaces de rede e não aplica políticas de bloqueio em tempo de execução (papel de um EDR/LSM como SELinux, AppArmor ou Tetragon em modo enforcement). Essa escolha evita interferir em serviços críticos e impede a destruição de evidências voláteis antes da preservação.

---

## 4. DFIR e Peritos Forenses (Resposta a Incidentes e Perícia Digital)

Equipes de DFIR (*Digital Forensics and Incident Response*) e peritos forenses (judiciais ou extrajudiciais) precisam coletar vestígios digitais de forma reprodutível, comprovar que a evidência não sofreu adulteração desde a coleta, documentar quem a manipulou e manter a cronologia confiável mesmo quando o relógio do host comprometido foi alterado.

### Módulos, telas e comandos que atendem DFIR e Peritos

Todo o núcleo de custódia e preservação do Sys-Inspector foi projetado em torno de requisitos forenses formais:

- **Cadeia de custódia criptográfica (`src/core/custody.py`):** gera resumo `SHA-256` canônico da captura, assina no agente com `RSA-3072-PSS`, vincula cada captura à anterior por `previous_digest`, registra `agent_key_fingerprint`, `agent_key_event` (`existing`/`migrated`/`created`) e desvio de relógio (`clock_offset`/`corrected_ts`).
- **Aquisição dirigida com recorte verificável (`src/core/acquisition.py`):** preserva `copy_sha256`, `hash_scope` explícito (`full`, `excerpt`, `prefix`), recorte de `4 KiB` dos artefatos sinalizados e gera o bloco `referral` indicando exatamente quando o perito deve avançar para aquisição de laboratório (memória RAM ou imagem de disco).
- **Trilha nominal de acesso encadeada (`src/core/acessos.py`):** registra usuário, perfil, data/hora e captura consultada ou baixada a cada decifragem no servidor, encadeando os registros por `SHA-256` em atendimento ao registro de manipulação previsto na RFC 3227 e no CPP (`art. 158-E, § 3º`).
- **Retenção auditável por lápide (`src/core/retention.py`):** quando capturas antigas expiram pela política de retenção, preserva o registro `TOMBSTONE` com o `digest` original para que a cadeia `previous_digest` nunca perca continuidade verificável.
- **Dois tempos por fato e relatório HTML autônomo (`src/exporters/html_report.py`):** separa o instante de ocorrência do instante de coleta e entrega relatório autocontido operável offline (inclusive com o catálogo local de 35 técnicas ATT&CK).

### Normas e exemplo operacional

A camada forense cobre **IETF RFC 3227**, **NIST SP 800-86**, **ISO/IEC 27037:2012**, **ISO/IEC 27042:2015**, **ISO/IEC 27043:2015** e o **Código de Processo Penal (Brasil, arts. 158-A a 158-F)**, com medição automática dos 8 requisitos em `src/core/standards.py`.

**Exemplo concreto de rotina:** após detecção de carregamento reflexivo em memória (`memfd_create` + `execveat`, `T1620`), o perito baixa o relatório HTML autônomo e o envelope criptografado da captura, verifica a assinatura `RSA-3072-PSS` e a continuidade `previous_digest`, extrai o bloco `referral` apontando o PID ainda ativo em memória e solicita à equipe local a aquisição de dump de RAM (`LiME`) apenas daquele host específico, preservando a trilha de quem acessou a captura em `acessos.py`.

### Fronteira honesta para DFIR e Peritos

O Sys-Inspector **não substitui** ferramentas de aquisição integral de laboratório (`LiME`, `Volatility`, `dd`/`dc3dd`, `Autopsy`, `Plaso`) conforme [D-027](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar). Também **não emite carimbo de tempo externo RFC 3161 (TSA)**: em casos litigiosos que exijam prova de anterioridade perante terceiros independentes, o perito deve ancorar o `digest` da ponta da cadeia em uma autoridade TSA ou repositório WORM externo.

---

## 5. Purple Team (Engenharia de Detecção e Validação Contínua)

O Purple Team integra ataque e defesa para responder de forma mensurável a uma pergunta objetiva: *as técnicas que afirmamos detectar realmente disparam alerta com a configuração atual do agente e do servidor?*

### Módulos, telas e comandos que atendem o Purple Team

O projeto oferece instrumentação direta para ciclos contínuos de validação de cobertura:

- **Matriz automática de cobertura (`src/core/cobertura.py`, executada em linha de comando ou CI sobre o código-fonte):** correlaciona cada uma das 31 técnicas emitidas em `src/collectors/`, `src/detections/` e `src/core/correlation.py` contra o manifesto do cenário de testes (`detection_check.ARTEFATOS` e testes alinhados ao **Atomic Red Team**), apontando técnicas exercitadas e detectadas, detectadas com prova só nos testes automáticos (as que exigiriam mudar o host) e lacunas medidas, sem depender de planilhas manuais.
- **Módulos de detecção versionados (`src/detections/`, `VERSAO_DOS_MECANISMOS = "2026.12.8"`):** permitem rastrear exatamente qual versão do conjunto de detecções produziu ou deixou de produzir um achado em cada experimento.
- **Regras YARA locais (`yara_arquivos`) e comparador `/diff/` (`snapshot_diff.py`):** possibilitam testar novas assinaturas `.yar`/`.yara` depositadas em `forensics.yara.rules_dir` no host de laboratório e medir taxa de falsos positivos antes de distribuí-las por automação (Ansible/RPM) para outros hosts.

### Normas e exemplo operacional

A atuação do Purple Team alinha-se a **MITRE ATT&CK**, **MITRE D3FEND**, **Atomic Red Team** e ao controle **NIST SP 800-53 Rev. 5 `CA-8` (Penetration Testing / Exercícios de Validação)**.

**Exemplo concreto de rotina:** durante um ciclo quinzenal, o Purple Team seleciona cinco testes atômicos Linux (`T1098.004`, `T1548.001`, `T1552.004`, `T1611`, `T1620`), executa-os em uma máquina virtual de laboratório monitorada pelo agente em modo `hibrido`, confirma no relatório da captura que cada técnica disparou no módulo esperado (`contas_e_chaves`, `credenciais`, `fuga_de_conteiner`, sondas `setid_bit`/`execveat`) e roda `src/core/cobertura.py` na esteira de validação para registrar o fechamento de lacunas.

### Fronteira honesta para o Purple Team

A matriz de cobertura mede exclusivamente comportamentos observáveis dentro do host Linux (8 táticas da matriz *Enterprise* com cobertura ativa; 6 táticas sem cobertura de host, como *Reconnaissance*, *Resource Development* e *Exfiltration* fora de `TCP/443` e `UDP/53`). Avaliações de detecção de ponta a ponta (*kill chain* completa desde phishing até exfiltração de rede) exigem combinar o Sys-Inspector com telemetria de e-mail, proxy, NDR e nuvem.

---

## 6. Red Team (Simulação Adversária e Testes Ofensivos)

O Red Team emula adversários para testar a capacidade efetiva de detecção e resposta da organização. No ecossistema do Sys-Inspector, o papel da ferramenta para o Red Team não é servir como instrumento ofensivo, mas como **referência de visibilidade de kernel** durante simulações controladas e revisões pós-exercício (*debriefing*).

### Módulos, telas e comandos que atendem o Red Team

Em ambientes de laboratório ou em exercícios autorizados com observação controlada, o Red Team utiliza:

- **Comando fechado `chaos` (`tools/chaos_maker.sh`):** dispara um cenário controlado e reproduzível de comportamentos suspeitos (persistência, evasão, manipulação de arquivos) para validar rapidamente se o pipeline agente -> servidor está operacional antes de iniciar um exercício mais complexo. Conforme [D-034](decisoes-de-arquitetura.md#12-d-034-acoplamento-mínimo-com-o-cenário-de-teste), apenas o nome do processo `chaos_maker.sh` é reconhecido, evitando validação circular.
- **Telemetria de técnicas de evasão (`src/probes/core/base_trace.bpf.c` e `src/core/risk.py`):** permite ao Red Team verificar, na revisão conjunta após o teste, se técnicas como execução em memória (`memfd_create` + `execveat`), renomeação de utilitários (`T1036.003`), escrita em memória de processo alheio (`process_vm_writev`) ou escape de contêiner (`T1611`) deixaram rastro observável no kernel.
- **Linha do tempo e bits de risco:** na fase de relatório de pós-exercício, ajudam a demonstrar com precisão temporal em qual etapa da intrusão simulada a defesa teve sinal e em qual etapa permaneceu cega.

### Normas e exemplo operacional

A atuação do Red Team referencia **MITRE ATT&CK**, **PTES** (*Penetration Testing Execution Standard*) e **NIST SP 800-115** (*Technical Guide to Information Security Testing and Assessment*).

**Exemplo concreto de rotina:** após concluir um exercício autorizado em um cluster Linux com contêineres, o Red Team compara seu diário de operações com a linha do tempo do Sys-Inspector junto ao Blue Team. O cruzamento mostra que a leitura de chave SSH (`T1552.004`) e a tentativa de montagem do host (`T1611`) geraram alerta imediato, mas a movimentação lateral para um servidor vizinho sem agente passou despercebida, fornecendo evidência objetiva para priorizar a expansão da cobertura.

### Fronteira honesta para o Red Team

O Sys-Inspector **não é** ferramenta de exploração, varredura ofensiva, pós-exploração nem infraestrutura C2. Seu valor para o Red Team está na etapa de laboratório (testar ruído de técnicas em kernel Linux) e na fase de revisão pós-exercício para quantificar o tempo médio de detecção (MTTD) e os pontos cegos do ambiente.

---

## 7. Green Team (Engenharia de Segurança, DevSecOps e Gestão de Vulnerabilidades)

O Green Team (frequentemente estruturado como Engenharia de Segurança, AppSec ou DevSecOps) tem como foco reduzir a superfície de ataque de forma preventiva: corrigir vulnerabilidades priorizadas pelo risco efetivo, manter inventário de software (SBOM), endurecer configurações base e garantir segurança na própria esteira de entrega de software.

### Módulos, telas e comandos que atendem o Green Team

O Sys-Inspector entrega diretamente artefatos de inventário, vulnerabilidades e remediação assistida:

- **Motor OVAL multi-distribuição com exposição em memória (`src/core/vulndb.py`):** cruza pacotes RPM e `dpkg` contra feeds oficiais de **SUSE/openSUSE**, **Red Hat / AlmaLinux / Rocky Linux**, **Oracle Linux**, **Ubuntu** e **Debian** (incluindo `extend_definition`, `rpmverifyfile` e o kernel em execução no Ubuntu), e contra os avisos de **Fedora**, **Amazon Linux 2023** e **RHEL 10**, evitando falsos positivos de *backport*. Combina `CVSS v3.1/v4.0`, `EPSS`, `CISA KEV`, estado `em_uso` (carregado em `/proc/<pid>/maps` ou `/proc/<pid>/exe`) e `escuta` (portas TCP/UDP abertas) para separar o que é `imediata` do que é `planejar`.
- **Detecção de `copias_apagadas`:** sinaliza processos que continuam executando bibliotecas vulneráveis em memória mesmo depois que o pacote foi atualizado em disco, apontando serviços que ainda precisam de reinício.
- **Exportação SBOM (`src/core/sbom.py`, rotas `/sbom/<uuid>` e `/pacotes/<uuid>`):** gera inventário de componentes do host nos padrões **CycloneDX 1.5** e **SPDX 2.3** com identificadores `purl` (`pkg:rpm`, `pkg:deb`), pronto para consumo por plataformas de gestão de vulnerabilidades e cadeia de suprimentos.
- **Scripts de remediação OpenSCAP (`src/core/scap.py`):** gera scripts `bash` e `ansible` (limitados a `512 KiB`) a partir das regras reprovadas no perfil XCCDF para revisão e incorporação em playbooks versionados pelo time de engenharia.
- **Referência de pipeline seguro (`.github/workflows/security.yml`):** o próprio repositório do Sys-Inspector aplica Bandit (SAST), `pip-audit` (SCA), CycloneDX + `SHA256SUMS` + Sigstore `attest-build-provenance` (proveniência de artefatos) e OWASP ZAP baseline (DAST), facilitando a auditoria interna antes da adoção da ferramenta.

### Normas e exemplo operacional

A atuação do Green Team apoia-se em **CVE**, **CWE** (extraído do CISA KEV), **OVAL**, **CVSS v3.1/v4.0**, **EPSS**, **CISA KEV**, **CycloneDX 1.5**, **SPDX 2.3** e **OWASP ASVS**.

**Exemplo concreto de rotina:** na janela semanal de gestão de vulnerabilidades, a engenharia consulta o painel OVAL e filtra apenas achados classificados como `imediata` (`em_uso = True` com KEV ou `EPSS >= 0.1`). Em vez de abrir centenas de chamados baseados apenas em CVSS alto de bibliotecas ociosas, prioriza a atualização de `openssl` carregado em serviços que escutam em `0.0.0.0:443`, verifica na captura seguinte se `copias_apagadas` zerou após o reinício do serviço e arquiva o SBOM CycloneDX atualizado via `/sbom/<uuid>`.

### Fronteira honesta para o Green Team

O Sys-Inspector **não substitui** scanners SAST/SCA de código-fonte de aplicações próprias (bibliotecas Java/Node/Python empacotadas fora do gerenciador RPM/`dpkg` da distribuição não entram no OVAL de sistema operacional), **não executa** remediação automática de pacotes nem de benchmarks SCAP (preservando `D-024`) e **não implementa** árvore SSVC formal com variáveis de impacto de negócio (a priorização contextual utiliza limiares configuráveis em `config.yaml`).

---

## 8. Gray Team (SRE, Infraestrutura e Operações de Plataforma)

O Gray Team (engenharia de confiabilidade de sistemas, SRE e operações de infraestrutura Linux) busca manter disponibilidade, desempenho previsível, implantação padronizada e baixo custo operacional de manutenção, sem que ferramentas de segurança degradem servidores ou quebrem atualizações de kernel.

### Módulos, telas e comandos que atendem o Gray Team

A arquitetura de implantação do Sys-Inspector foi desenhada para reduzir atrito operacional:

- **Motor eBPF CO-RE como padrão (`src/probes/backend_core.py`, `selecao.py`, `requisitos.py`):** executa o objeto compilado `base_trace.bpf.o` diretamente via BTF do kernel, dispensando a instalação de `kernel-devel`, cabeçalhos de kernel, `clang`/`llvm` e compilação em tempo de execução nos servidores monitorados (mantendo fallback automático para BCC quando necessário e saída clara com código `78` se faltarem pré-requisitos).
- **Implantação em contêiner e banco relacional suportado:** imagem dedicada do agente (`containers/agent/Containerfile` em build multi-estágio com montagens do host somente leitura) e servidor com suporte a PostgreSQL (`registry.opensuse.org/opensuse/postgres:16`), além dos assistentes `init-server` e `init-agent` para geração guiada de configuração.
- **Comunicação *pull-only* com mTLS por agente (`src/core/mtls.py`):** o agente nunca abre porta de escuta no servidor monitorado; toda comunicação parte do agente para a porta dedicada `server.agent_port` do servidor, simplificando regras de firewall e reduzindo superfície de exposição.
- **Entrega exclusiva de arquivos personalizados via gerenciador de configuração:** nenhum arquivo personalizado (regras YARA em `forensics.yara.rules_dir`, datastreams SCAP em `/usr/share/xml/scap/ssg/content/`, `config.yaml`, chaves públicas ou certificados) é enviado pelo servidor aos agentes; toda entrega ocorre exclusivamente por RPM/DEB, Ansible, Salt ou Uyuni (mapa completo no [Guia de Infraestrutura](infraestrutura-requisitos-e-dimensionamento.md#4-mapa-completo-de-diretórios-arquivos-personalizados-e-permissões)).
- **Controle operacional fechado (`cadence`, `restart`, `scap`):** permite ajustar a cadência de coleta sem reiniciar serviços manualmente, reiniciar o agente de forma controlada e acompanhar deriva de configuração OpenSCAP (`ScapStore`) sem sobrecarregar a rede (o arquivo ARF completo permanece compactado em `.xz` no host).

### Normas e exemplo operacional

A atuação do Gray Team alinha-se aos **CIS Benchmarks** (verificados sob demanda via `scap`), ao **NIST SP 800-123** (*Guide to General Server Security*) e às práticas de gestão de mudanças e disponibilidade.

**Exemplo concreto de rotina:** ao migrar servidores Linux para uma nova versão de kernel, a equipe de SRE atualiza a imagem do agente CO-RE sem precisar distribuir pacotes de compilador nas máquinas. Durante uma janela de alta carga, ajusta temporariamente a cadência via comando `cadence` e valida no painel que o modo `hibrido` permanece estável sem `eventos_perdidos` nem impacto perceptível de CPU.

### Fronteira honesta para o Gray Team

O Sys-Inspector **não substitui** ferramentas de observabilidade de desempenho e métricas de negócio (Prometheus, Grafana, OpenTelemetry) nem sistemas de automação e gerenciamento de configuração em escala (Ansible, Salt, Puppet). Seu escopo em infraestrutura limita-se à postura de segurança, integridade do sistema operacional e telemetria forense com baixo impacto.

---

## 9. Auditores, GRC, Compliance e DPO

Auditores internos e externos, equipes de GRC (*Governance, Risk and Compliance*) e o Encarregado de Proteção de Dados (DPO) precisam de evidências rastreáveis, reprodutíveis e honestas sobre o estado dos controles técnicos, sem depender de capturas de tela manuais nem de relatórios que ocultem lacunas.

### Módulos, telas e comandos que atendem Auditores, GRC e DPO

O servidor central disponibiliza acesso segregado e trilhas verificáveis voltadas diretamente à auditoria:

- **Perfil RBAC `auditor` (somente leitura, `src/core/autenticacao.py` + `oidc.py`):** permite ao auditor externo ou interno consultar capturas, relatórios de conformidade, trilha de acessos e resultados SCAP com autenticação individual (senha forte + TOTP RFC 6238 ou SSO OIDC com PKCE), sem permissão para disparar comandos nos agentes nem alterar configurações.
- **Medição automática dos 8 requisitos forenses (`src/core/standards.py`):** apresenta estado objetivo (`atendido`, `parcial`, `nao atendido`, `nao medido`) para integridade, assinatura, encadeamento, retenção, desvio de relógio, identificação, reprodutibilidade e registro nominal de acesso (`_medir_acesso`).
- **Cruzamento exclusivo por mapeamentos oficiais (`src/core/controls.py`):** associa técnicas observadas a **MITRE D3FEND**, **NIST SP 800-53 Rev. 5** e **CIS Controls v8.1.2** de forma direta (CTID) e a **NIST CSF 2.0**, **ISO/IEC 27001:2022** e **PCI DSS** de forma indireta via NIST OLIR, exibindo sempre os quatro estados explícitos (`ligado`, `sem controle publicado`, `fora da base`, `nao avaliado`).
- **Bloco dedicado da LGPD (`referencia_lgpd()`):** destaca os dispositivos técnicos pertinentes (`art. 6, VIII`, `art. 46`, `art. 48`, `art. 48, § 1º, IV e VI`, `art. 49`), entregando ao DPO insumos objetivos sobre escopo do incidente, cronologia e controles afetados.
- **Trilha nominal de acessos (`src/core/acessos.py`) e histórico OpenSCAP (`ScapStore`):** comprovam quem acessou cada evidência e como a aderência a benchmarks de configuração evoluiu entre ciclos de auditoria.

### Normas e exemplo operacional

A atuação de Auditores, GRC e DPO apoia-se em **ISO/IEC 27001:2022**, **NIST CSF 2.0**, **NIST SP 800-53 Rev. 5**, **PCI DSS**, **CIS Controls v8.1.2**, **LGPD (Lei nº 13.709/2018)** e **CPP arts. 158-A a 158-F**.

**Exemplo concreto de rotina:** durante uma auditoria anual ISO/IEC 27001 (controles tecnológicos `A.8.*`) e revisão de postura LGPD, a equipe de GRC cria uma conta com perfil `auditor` e TOTP habilitado para o auditor externo. O auditor inspeciona o histórico de varreduras `scap`, exporta o SBOM CycloneDX (`/sbom/<uuid>`), verifica a integridade da trilha de acessos em `acessos.py` e confirma a cobertura dos 8 requisitos de `standards.py`, sem precisar de acesso SSH aos servidores monitorados.

### Fronteira honesta para Auditores, GRC e DPO

Conforme detalhado nos três planos de conformidade da [Matriz de Cobertura de Normas](conformidade-normas.md#45-separação-entre-evidência-técnica-automática-infraestrutura-externa-e-controle-organizacional), o Sys-Inspector entrega **evidência técnica automática de host**, nunca atestado legal de conformidade. Políticas organizacionais, treinamentos, contratos com fornecedores, bases legais de tratamento de dados pessoais e a comunicação formal de incidente à ANPD (`LGPD art. 48`) permanecem sob responsabilidade humana e jurídica.

---

## 10. Fluxo integrado entre equipes e segregação de acesso (RBAC)

Na prática operacional, as oito equipes não trabalham de forma isolada: um evento detectado pelo SOC desencadeia análise técnica do Blue Team, preservação forense pelo DFIR, contenção e estabilidade operacional pelo Gray Team, correção estrutural pelo Green Team, validação de regressão pelo Purple Team, teste adversário pelo Red Team e fechamento regulatório por Auditores, GRC e DPO. A Figura 2 ilustra essa passagem de bastão contínua apoiada pelos artefatos do Sys-Inspector.

![Ciclo Operacional de Incidente e Melhoria Contínua entre Equipes](../assets/diagrams/pt-BR/23_vis_fluxo_incidente_entre_equipes.svg)

*Figura 2: Passagem de bastão de evidências e artefatos do Sys-Inspector ao longo de oito etapas integradas entre SOC, Blue Team, DFIR, Gray Team, Green Team, Purple Team, Red Team e Auditores/GRC/DPO.*

Para sustentar esse fluxo multi-equipe sem que um papel interfira nas atribuições de outro, o servidor central aplica segregação nativa de privilégios (`src/core/autenticacao.py` e `src/core/oidc.py`) com registro nominal obrigatório em `src/core/acessos.py`. A tabela abaixo resume a atribuição recomendada dos três perfis RBAC implementados.

| Perfil RBAC | Equipes típicas | Permissões operacionais no servidor | Restrições de segurança aplicadas |
| --- | --- | --- | --- |
| `auditor` | Auditores internos/externos, GRC, DPO, Perito em revisão | Leitura de capturas, relatórios HTML, matriz de normas (`standards.py`/`controls.py`), resultados `scap`, SBOM e trilha de acessos. | Somente leitura: bloqueado para enfileirar comandos (`collect`, `chaos`, `restart`, `cadence`, `scap`), alterar usuários ou modificar configuração. |
| `analista` | SOC (N1 a N3), Blue Team, DFIR, Purple Team, Green Team, Red Team (em laboratório) | Todas as leituras do perfil `auditor`, mais disparo de comandos operacionais autorizados (`collect`, `scap`, e em laboratório `chaos`), gestão de triagem e download de artefatos forenses. | Não gerencia contas de usuários, chaves de CA mTLS nem parâmetros estruturais de autenticação/OIDC. |
| `admin` | Gray Team (SRE / Infraestrutura), Administrador da plataforma | Administração completa do servidor: gestão de contas e papéis RBAC, configuração OIDC/TOTP, emissão/revogação de certificados mTLS (`mtls.py`), cadência global e manutenção do banco. | Toda ação administrativa e toda leitura de captura continuam sujeitas a autenticação obrigatória (inclusive em `127.0.0.1`) e registro encadeado em `acessos.py`. |

---

## 11. Referências

1. **NIST SP 800-181 Rev. 1** (Workforce Framework for Cybersecurity, NICE Framework): [https://csrc.nist.gov/pubs/sp/800/181/r1/final](https://csrc.nist.gov/pubs/sp/800/181/r1/final)
2. **NIST SP 800-61 Rev. 3** (Incident Response Recommendations and Considerations for Cybersecurity Risk Management, abril de 2025): [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
3. **NIST SP 800-86** (Guide to Integrating Forensic Techniques into Incident Response): [https://csrc.nist.gov/pubs/sp/800/86/final](https://csrc.nist.gov/pubs/sp/800/86/final)
4. **NIST SP 800-92** (Guide to Computer Security Log Management): [https://csrc.nist.gov/pubs/sp/800/92/final](https://csrc.nist.gov/pubs/sp/800/92/final)
5. **NIST SP 800-115** (Technical Guide to Information Security Testing and Assessment): [https://csrc.nist.gov/pubs/sp/800/115/final](https://csrc.nist.gov/pubs/sp/800/115/final)
6. **NIST SP 800-123** (Guide to General Server Security): [https://csrc.nist.gov/pubs/sp/800/123/final](https://csrc.nist.gov/pubs/sp/800/123/final)
7. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving): [https://www.rfc-editor.org/rfc/rfc3227](https://www.rfc-editor.org/rfc/rfc3227)
8. **IETF RFC 6238** (TOTP: Time-Based One-Time Password Algorithm): [https://www.rfc-editor.org/rfc/rfc6238](https://www.rfc-editor.org/rfc/rfc6238)
9. **ISO/IEC 27037:2012** (Guidelines for identification, collection, acquisition and preservation of digital evidence): [https://www.iso.org/standard/44381.html](https://www.iso.org/standard/44381.html)
10. **MITRE ATT&CK for Enterprise**: [https://attack.mitre.org/](https://attack.mitre.org/)
11. **MITRE D3FEND** (Knowledge Graph of Cybersecurity Countermeasures): [https://d3fend.mitre.org/](https://d3fend.mitre.org/)
12. **Atomic Red Team** (Red Canary, biblioteca de testes comportamentais ATT&CK): [https://github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team)
13. **OpenSCAP** (Security Content Automation Protocol para Linux): [https://www.open-scap.org/](https://www.open-scap.org/)
14. **OWASP CycloneDX** (SBOM v1.5): [https://cyclonedx.org/](https://cyclonedx.org/)
15. **Linux Foundation SPDX** (Software Package Data Exchange v2.3): [https://spdx.dev/](https://spdx.dev/)
16. **Código de Processo Penal (Brasil)** (Decreto-Lei nº 3.689/1941, arts. 158-A a 158-F): [https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm](https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm)
17. **Lei Geral de Proteção de Dados Pessoais (LGPD)** (Lei nº 13.709/2018, Brasil): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
