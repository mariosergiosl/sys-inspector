# Catálogo Público de Decisões de Arquitetura (ADR)

> Registro das decisões de arquitetura que definem o escopo forense, a integridade criptográfica, o contrato de evidências e o comportamento de segurança do Sys-Inspector.

**Language / Idioma:** [English](../en/architecture-decisions.md) | Português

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
| 1.0 | 2026-11-30 | Mario Luz | Publicação do catálogo de decisões arquiteturais (ADR) em português para referência direta dos demais documentos oficiais. |
| 1.1 | 2026-11-30 | Mario Luz | Explicação da convenção de numeração dos IDs `D-NNN`, inclusão de metadados MADR (data verificada, módulos/testes de implementação, benefícios e restrições aceitas) e links bidirecionais para os documentos da suíte. |
| 2.0 | 2026-12-08 | Mario Luz | Atualização para `v2.0.0` (`a887d8a`): inclusão das decisões públicas de foco exclusivo em Linux, entrega exclusiva de arquivos personalizados via gerenciador de configuração, motor eBPF CO-RE padrão (`D-051`), verificação de assinatura do agente + carimbo RFC 3161 opcional e licenciamento `AGPL-3.0-only` / eBPF duplo / Open Core em próximas versões (Open Core). |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. O termo usado para o local de testes passou a ser "laboratório". |
| 2.3 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |

---

## Índice

1. [Convenção de numeração e resumo das decisões](#1-convenção-de-numeração-e-resumo-das-decisões)
2. [D-015: O agente que emudece é pior que o agente que encerra](#2-d-015-o-agente-que-emudece-é-pior-que-o-agente-que-encerra)
3. [D-018: Fonte única de versão](#3-d-018-fonte-única-de-versão)
4. [D-019: Tempo comparável é requisito pericial](#4-d-019-tempo-comparável-é-requisito-pericial)
5. [D-020: Todo campo sempre visível em três estados explícitos](#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)
6. [D-022: Contrato de resposta do achado como eixo do produto](#6-d-022-contrato-de-resposta-do-achado-como-eixo-do-produto)
7. [D-024: Escopo forense passivo e detecção modular](#7-d-024-escopo-forense-passivo-e-detecção-modular)
8. [D-025: Gerador de cenário como instrumento de calibração](#8-d-025-gerador-de-cenário-como-instrumento-de-calibração)
9. [D-027: Forense distribuída de hosts, não análise de laboratório](#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório)
10. [D-032: Aquisição dirigida limitada a identificar e direcionar](#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)
11. [D-033: HTTPS como transporte único, sem caminho em texto claro](#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)
12. [D-034: Acoplamento mínimo com o cenário de teste](#12-d-034-acoplamento-mínimo-com-o-cenário-de-teste)
13. [D-038: Conferência ativa de custódia e desfecho por coletor](#13-d-038-conferência-ativa-de-custódia-e-desfecho-por-coletor)

---

## 1. Convenção de numeração e resumo das decisões

Os identificadores `D-NNN` preservam a numeração original do registro de engenharia do projeto, garantindo rastreabilidade direta com comentários de código e testes automatizados. A numeração não é contígua neste catálogo porque decisões puramente internas de organização de fluxo de trabalho ou planejamento permanecem fora da documentação pública; aqui figuram todas as decisões que governam o comportamento público, forense e de segurança do Sys-Inspector.

| ID | Data | Título | Situação | Impacto principal |
| --- | --- | --- | --- | --- |
| `D-015` | 2026-08-07 | O agente que emudece é pior que o agente que encerra | Ativa | Previne vazamento de descritores, travamento em FIFO e falhas silenciosas de coleta. |
| `D-018` | Não registrada no histórico original | Fonte única de versão | Ativa | `src/version.py` governa versão de código, carimbo forense, `setup.py` e empacotamento. |
| `D-019` | Não registrada no histórico original | Tempo comparável é requisito pericial | Ativa | Medição explícita de desvio via `chronyc` (`clock_offset`) e `corrected_ts`. |
| `D-020` | 2026-08-07 | Todo campo sempre visível em três estados explícitos | Ativa | Separa "valor encontrado", "verificado e vazio" e "não medido" em tela e dados. |
| `D-022` | 2026-08-13 | Contrato de resposta do achado como eixo do produto | Ativa | `Finding` exige `confidence`, `custody`, `evidence` e `referral` estruturados. |
| `D-024` | Não registrada no histórico original | Escopo forense passivo e detecção modular | Ativa | A ferramenta observa e preserva evidências; não executa bloqueio ou resposta ativa (EDR). |
| `D-025` | Não registrada no histórico original | Gerador de cenário como instrumento de calibração | Ativa | `chaos_maker.sh` valida sensores em laboratório descartável; não é framework de ataque. |
| `D-027` | Não registrada no histórico original | Forense distribuída de hosts, não análise de laboratório | Ativa | Exclui captura integral de RAM (LiME) e análise de dump (Volatility) do agente. |
| `D-032` | 2026-08-19 | Aquisição dirigida limitada a identificar e direcionar | Ativa | `Acquirer` coleta hash, metadados, recorte (`4 KiB`) e cópia pequena (`<= 256 KiB`) sob orçamento. |
| `D-033` | 2026-08-19 | HTTPS como transporte único, sem caminho em texto claro | Ativa | Remove HTTP puro do código; o servidor recusa iniciar se o TLS falhar. |
| `D-034` | 2026-08-20 | Acoplamento mínimo com o cenário de teste | Ativa | Apenas o nome do script `chaos_maker.sh` é reconhecido; os achados precisam surgir por detecção legítima. |
| `D-038` | 2026-11-18 | Conferência ativa de custódia e desfecho por coletor | Ativa | Obriga verificar selo na ingestão, hash próprio da cópia e registrar `concluido`/`falhou`/`nao executado`. |

## 2. D-015: O agente que emudece é pior que o agente que encerra

- **Data:** 2026-08-07.
- **Contexto:** um agente em execução contínua esgotou o limite de descritores de arquivo (1.024) após reabrir buffers `perf` a cada ciclo sem liberar os anteriores. O processo continuou vivo sem gravar capturas, induzindo o operador a acreditar que o host seguia monitorado.
- **Decisão:** recursos de ciclo longo (buffers eBPF, conexões, descritores) são abertos uma única vez por processo; operações sobre caminhos controlados por terceiros (como arquivos de aquisição) usam aberturas não bloqueantes (`O_NONBLOCK`) e revalidação de tipo (`fstat`), e orçamentos por captura (`Acquirer`) são instanciados por ciclo para nunca silenciar o agente ao longo do tempo.
- **Alternativas descartadas:** ignorar erros de abertura ou aumentar `ulimit` mascararia o defeito em vez de eliminá-lo.
- **Benefícios:** falhas críticas encerram o serviço ou registram erro explícito nos logs e na tela, preservando a confiabilidade do monitoramento.
- **Restrições aceitas:** exige disciplinas mais rígidas de gerenciamento de recursos e testes de ciclo contínuo em cada coletor novo.
- **Implementação:** `src/core/engine.py`, `src/core/acquisition.py`, `src/collectors/manager.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 5 (Aquisição dirigida de evidências)](metodologia-forense-e-captura.md#5-aquisição-dirigida-de-evidências).

## 3. D-018: Fonte única de versão

- **Data:** não registrada no histórico original.
- **Contexto:** o número de versão aparecia duplicado em dezenas de cabeçalhos e chegou a divergir em cinco valores simultâneos. Em documentação e evidência forense, a versão exata identifica o código que produziu a captura.
- **Decisão:** manter `__version__` exclusivamente em `src/version.py` (sem imports externos), consumido por `setup.py`, `src/core/custody.py`, telas do servidor e conferido por teste automatizado.
- **Alternativas descartadas:** atualização manual em cada módulo.
- **Benefícios:** toda captura carimba exatamente a versão do coletor que a gerou, permitindo reprodução posterior.
- **Restrições aceitas:** `src/version.py` não pode importar módulos internos nem bibliotecas externas para continuar legível durante o empacotamento.
- **Implementação:** `src/version.py`, `src/core/custody.py`, `tests/test_version_single_source.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 6.1 (Registro de custódia)](metodologia-forense-e-captura.md#61-registro-de-custódia-e-identidade-persistente-do-agente).

## 4. D-019: Tempo comparável é requisito pericial

- **Data:** não registrada no histórico original.
- **Contexto:** divergências de poucos segundos entre relógios de hosts distintos invertem a ordem causal de eventos numa linha do tempo distribuída, produzindo uma narrativa plausível e incorreta.
- **Decisão:** medir o desvio do relógio em cada captura via `chronyc tracking` (`src/core/clock.py`), transportar `clock_offset` junto da captura (distinguindo `measured: true` de `measured: false`) e ordenar eventos e regras de correlação pelo instante corrigido (`corrected_ts = ts - offset`).
- **Alternativas descartadas:** assumir `offset = 0.0` fixo ou confiar apenas no horário de recepção do servidor.
- **Benefícios:** permite correlação temporal verificável entre hosts e expõe explicitamente máquinas sem sincronização.
- **Restrições aceitas:** depende de `chronyc` no host inspecionado; na ausência dele, o desvio permanece `measured: false` (não substituído por estimativa).
- **Implementação:** `src/core/clock.py`, `src/core/events.py`, `src/core/correlation.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 6.4 (Medição de desvio de relógio)](metodologia-forense-e-captura.md#64-medição-de-desvio-de-relógio).

## 5. D-020: Todo campo sempre visível em três estados explícitos

- **Data:** 2026-08-07.
- **Contexto:** ocultar um campo ou bloco quando vazio leva o leitor a confundir "a ferramenta verificou e não havia ocorrência" com "a ferramenta não verificou este item".
- **Decisão:** todo campo técnico, bloco de detalhe e verificação de norma exibe sempre um de três estados distintos: (1) valor observado; (2) verificado sem ocorrência ("nada encontrado"); (3) não medido ou não capturado, com o motivo explícito.
- **Alternativas descartadas:** omitir linhas vazias ou exibir traço isolado (`-`).
- **Benefícios:** a ausência de um dado no relatório é interpretável com segurança e nunca mascara falha de coleta ou incompatibilidade de versão de agente.
- **Restrições aceitas:** aumenta a densidade visual dos painéis de detalhe, exigindo agrupamento recolhível para itens sem disparo.
- **Implementação:** `src/core/risk.py`, `src/core/custody.py`, `src/exporters/html_report.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 1 (Escopo forense)](metodologia-forense-e-captura.md#1-escopo-forense-e-princípios-de-arquitetura) e Manual do Analista e da Interface Web (Documento 3).

## 6. D-022: Contrato de resposta do achado como eixo do produto

- **Data:** 2026-08-13.
- **Contexto:** achados entregues apenas como texto livre ou pontuação numérica deixam sem resposta se o evento é fato ou heurística, o que foi preservado e qual análise complementar deve ser feita.
- **Decisão:** padronizar todo achado na classe `Finding` (`src/core/findings.py`) com escala única de severidade (`Info` a `Critical`), origem (`source`), evidência bruta (`evidence`), nível de confiança (`confirmed`, `probable`, `heuristic`), nível de custódia (`none`, `metadata`, `hash`, `full`) e encaminhamento estruturado (`referral`).
- **Alternativas descartadas:** manter formatos livres por coletor.
- **Benefícios:** heurísticas nunca são apresentadas como fatos confirmados, e a interface renderiza qualquer coletor novo de forma uniforme.
- **Restrições aceitas:** todo novo coletor precisa declarar explicitamente severidade, confiança, custódia e encaminhamento antes de ser integrado.
- **Implementação:** `src/core/findings.py`, `src/collectors/manager.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 7 (Contrato de resposta do achado)](metodologia-forense-e-captura.md#7-contrato-de-resposta-do-achado-e-modelo-de-domínio).

## 7. D-024: Escopo forense passivo e detecção modular

- **Data:** não registrada no histórico original.
- **Contexto:** misturar coleta forense com bloqueio ativo (encerrar processos, isolar rede, remover arquivos) destrói evidências voláteis e transforma a ferramenta em EDR, elevando o risco operacional em servidores críticos.
- **Decisão:** o Sys-Inspector é uma ferramenta de coleta e triagem forense passiva, com coletores modulares independentes do motor central. Ações de contenção permanecem sob decisão humana, acompanhadas do aviso do que cada ação destrói.
- **Alternativas descartadas:** resposta automatizada no agente.
- **Benefícios:** reduz o risco de interferência sobre o alvo investigado e preserva a integridade da memória e dos metadados até a atuação do analista.
- **Restrições aceitas:** a ferramenta não bloqueia ataques em curso; atua em complemento a EDRs e controles preventivos.
- **Implementação:** `src/collectors/manager.py`, `src/controllers/daemon_controller.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 1 (Escopo forense)](metodologia-forense-e-captura.md#1-escopo-forense-e-princípios-de-arquitetura) e [Dossiê de Arquitetura e Segurança, Seção 1](seguranca-e-auditoria.md#1-propósito-e-postura-de-segurança).

## 8. D-025: Gerador de cenário como instrumento de calibração

- **Data:** não registrada no histórico original.
- **Contexto:** testar sensores forenses exige reproduzir sinais previsíveis sem introduzir exploits ou ferramentas ofensivas no repositório.
- **Decisão:** `tools/chaos_maker.sh` atua exclusivamente em hosts descartáveis de laboratório, plantando artefatos discretos e reversíveis para validar sensores. Testes unitários usam árvores sintéticas (`raiz`) sem depender de comprometimento no host de desenvolvimento.
- **Alternativas descartadas:** incorporar exploits ou técnicas ofensivas completas no repositório.
- **Benefícios:** permite validação contínua de regressão sem criar artefatos de risco operacional.
- **Restrições aceitas:** o cenário valida o funcionamento dos sensores, não substitui testes adversariais completos.
- **Implementação:** `tools/chaos_maker.sh`, `src/core/detection_check.py`, `src/collectors/rootkit.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 3.4 (Indicadores de rootkit)](metodologia-forense-e-captura.md#34-indicadores-de-rootkit-em-cinco-camadas-srccollectorsrootkitpy) e Manual do Analista (Documento 3).

## 9. D-027: Forense distribuída de hosts, não análise de laboratório

- **Data:** não registrada no histórico original.
- **Contexto:** captura integral de memória RAM (LiME) exige módulo de kernel compilado no alvo e gera imagens de gigabytes incompatíveis com transporte store-and-forward distribuído; análise de dump (Volatility) pertence à laboratório do perito.
- **Decisão:** manter o foco do Sys-Inspector em triagem distribuída de múltiplos hosts, excluindo aquisição integral de RAM e análise de imagem de memória do escopo do agente.
- **Alternativas descartadas:** embutir captura integral de RAM no agente.
- **Benefícios:** mantém o agente leve e aplicável a parques maiores sem exigir compilação de módulos de aquisição no host.
- **Restrições aceitas:** exige aquisição dirigida complementar (`D-032`) e encaminhamento estruturado (`referral`) para análise de laboratório quando necessário.
- **Implementação:** `src/core/acquisition.py`, `src/core/findings.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 1](metodologia-forense-e-captura.md#1-escopo-forense-e-princípios-de-arquitetura) e [Seção 8.1 (Posicionamento frente à RFC 3227)](metodologia-forense-e-captura.md#81-posicionamento-frente-às-camadas-da-rfc-3227).

## 10. D-032: Aquisição dirigida limitada a identificar e direcionar

- **Data:** 2026-08-19.
- **Contexto:** após excluir coleta massiva (`D-027`), permanecia a lacuna de evidências voláteis desaparecerem antes da chegada do perito.
- **Decisão:** implementar aquisição dirigida (`src/core/acquisition.py`), desligada por padrão, limitada por orçamento por captura (`4 MiB`), que coleta na ordem: hash SHA-256 (declarando `hash_scope`), metadados, recorte inicial (`4 KiB`) e cópia integral somente de arquivos pequenos (`<= 256 KiB`), acompanhada de `referral` estruturado (`analysis`, `reason`, `object`).
- **Alternativas descartadas:** copiar arquivos arbitrários sem teto ou omitir qualquer preservação no agente.
- **Benefícios:** preserva o mínimo necessário para identificar o artefato e direcionar a perícia aprofundada sem saturar disco nem rede.
- **Restrições aceitas:** artefatos acima de `256 KiB` não têm cópia integral preservada; acima de `16 MiB`, o hash cobre apenas o recorte (`hash_scope = "excerpt"`).
- **Implementação:** `src/core/acquisition.py`, `src/collectors/memory_forensics.py`, `src/collectors/rootkit.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 5 (Aquisição dirigida de evidências)](metodologia-forense-e-captura.md#5-aquisição-dirigida-de-evidências).

## 11. D-033: HTTPS como transporte único, sem caminho em texto claro

- **Data:** 2026-08-19.
- **Contexto:** opções como `tls_enabled: false` ou inferência de TLS pela porta (`443`) permitiam tráfego acidental de capturas e tokens Bearer em texto claro em portas como `8080` ou `8443`.
- **Decisão:** remover completamente o transporte HTTP em texto claro do código do servidor e do agente. O servidor gera par autoassinado na primeira subida quando não há certificado próprio e recusa iniciar caso o TLS falhe (falha fechada).
- **Alternativas descartadas:** manter `tls_enabled` ligado apenas por padrão.
- **Benefícios:** elimina a possibilidade de retorno silencioso a texto claro por erro de configuração.
- **Restrições aceitas:** primeira subida sem PKI corporativa exibe aviso de certificado autoassinado no navegador até a instalação de certificado próprio.
- **Implementação:** `src/core/tls.py`, `src/core/outbox.py`, `src/controllers/server_controller.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 1](metodologia-forense-e-captura.md#1-escopo-forense-e-princípios-de-arquitetura) e [Dossiê de Arquitetura e Segurança, Seção 4.1 (HTTPS obrigatório)](seguranca-e-auditoria.md#41-https-obrigatório-e-recusa-a-texto-claro-d-033).

## 12. D-034: Acoplamento mínimo com o cenário de teste

- **Data:** 2026-08-20.
- **Contexto:** o relatório precisa avisar quando uma captura ocorreu durante a execução do cenário de teste (`chaos_maker.sh`), sem comprometer a validade do teste de detecção.
- **Decisão:** o único acoplamento permitido é reconhecer o nome do processo do script para marcar a captura como cenário de teste. O agente nunca conhece a lista de artefatos, caminhos ou PIDs gerados pelo cenário.
- **Alternativas descartadas:** marcar ou filtrar achados gerados pelo script de teste.
- **Benefícios:** evita prova circular; todo achado disparado durante o cenário comprova detecção genuína dos coletores e sondas.
- **Restrições aceitas:** o relatório não separa automaticamente quais achados individuais vieram do teste e quais ocorreram simultaneamente no host.
- **Implementação:** `src/core/cenario.py`, `src/exporters/html_report.py`.
- **Onde é detalhada:** Manual do Analista e da Interface Web (Documento 3).

## 13. D-038: Conferência ativa de custódia e desfecho por coletor

- **Data:** 2026-11-18.
- **Contexto:** gerar selos criptográficos sem conferi-los na ingestão, copiar arquivos sem hash próprio da cópia gravada ou silenciar exceções de coletores enfraquece a cadeia de custódia.
- **Decisão:** executar conferência automática na ingestão (`conferir_na_ingestao`), calcular `copy_sha256` sobre os bytes gravados na cópia (detectando `copy_mismatch`) e registrar o desfecho individual de cada coletor (`concluido`, `falhou`, `nao executado`) em toda captura.
- **Alternativas descartadas:** validar custódia apenas sob demanda manual.
- **Benefícios:** quebras de cadeia, adulterações, trocas silenciosas de chave e falhas parciais de coleta ficam imediatamente visíveis na captura.
- **Restrições aceitas:** adiciona custo de decifragem e conferência de hash durante a ingestão no servidor (quando a chave privada do analista está presente).
- **Implementação:** `src/core/custody.py`, `src/core/acquisition.py`, `src/collectors/manager.py`, `src/controllers/server_controller.py`.
- **Onde é detalhada:** [Metodologia Forense, Seção 3.8 (Desfecho por coletor)](metodologia-forense-e-captura.md#38-desfecho-por-coletor-e-correlação-de-achados) e [Seção 6.3 (Conferência na ingestão)](metodologia-forense-e-captura.md#63-conferência-na-ingestão-conferência-de-série-e-retenção-por-lápide).

---

## 14. Decisões consolidadas na v2.0.0

A partir da `v2.0.0`, cinco decisões estruturais adicionais regem o produto, o empacotamento e a governança:

- **Foco exclusivo em Linux:** o Sys-Inspector é projetado exclusivamente para Linux, permitindo profundidade em eBPF CO-RE/BCC, `/proc`, `auditd`/`journald`, integridade RPM/`dpkg`, OVAL multi-distribuição e OpenSCAP sem diluir a arquitetura em abstrações multiplataforma.
- **Motor eBPF CO-RE como padrão com BCC de reserva (`D-051`):** em kernels Linux `>= 5.8` com BTF (`/sys/kernel/btf/vmlinux`), o agente carrega o objeto pré-compilado `base_trace.bpf.o` via `libbpf1`, dispensando `clang`, `llvm` e cabeçalhos de kernel no host monitorado; em kernels mais antigos sem BTF (como openSUSE Leap `15.3`), utiliza `python3-bcc`.
- **Entrega exclusiva de arquivos personalizados via gerenciador de configuração:** o servidor central nunca envia arquivos arbitrários para os agentes; regras YARA locais (`forensics.yara.rules_dir`), datastreams SCAP personalizados (`/usr/share/xml/scap/ssg/content/`), `config.yaml`, chaves públicas e certificados são entregues exclusivamente via RPM/DEB, Ansible, Salt ou Uyuni ([Guia de Infraestrutura](infraestrutura-requisitos-e-dimensionamento.md#1-regra-de-entrega-de-arquivos-personalizados-sem-envio-pelo-servidor)).
- **Verificação de assinatura do agente no servidor e carimbo RFC 3161 opcional:** o servidor mantém `agent_signing_keys` (`src/core/chaves_agentes.py`, TOFU com prova de posse e bloqueio de `key_mismatch`) para validar `rsa-pss-sha256`, e oferece carimbo de tempo externo RFC 3161 assíncrono (`src/core/carimbo_tempo.py`, desligado por padrão para preservar ambientes isolados).
- **Licenciamento `AGPL-3.0-only`, sondas eBPF duplas e núcleo aberto com módulos premium:** o núcleo da `v2.1.0` permanece integralmente aberto sob `AGPL-3.0-only` (com sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`), acompanhado de `CLA.md`, `TRADEMARK.md` e `SECURITY.md` (`sys-inspector@nordico.club`); o núcleo aberto continua na 3.x com a mesma licença, e os módulos comerciais opcionais (alta disponibilidade, campos e grupos de hosts e saída completa de dados) serão instalados sobre a mesma versão do núcleo aberto.
