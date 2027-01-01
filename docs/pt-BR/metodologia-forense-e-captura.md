# Metodologia Forense, Métodos de Captura e Cadeia de Custódia

> Especificação técnica auditável dos mecanismos de instrumentação de kernel (eBPF), coletores estáticos, campo de bits de risco, aquisição dirigida, cadeia de custódia criptográfica, verificação independente, falsos positivos e limitações metodológicas do Sys-Inspector.

**Language / Idioma:** [English](../en/forensic-methodology-and-capture.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.8` |
| Data | 2026-12-30 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | Elaboração inicial baseada na inspeção direta do código-fonte (`v1.4.1`) com seis elementos visuais em SVG (`pt-BR` e `en-US`). |
| 1.1 | 2026-11-30 | Mario Luz | Aprofundamento técnico: catálogo individual das sondas eBPF e guardas de kernel, detalhamento interno de cada coletor, tabela dos bits de `src/core/risk.py`, exemplos JSON, verificação offline, falsos positivos e links para o Catálogo de ADRs. |
| 1.2 | 2026-11-30 | Mario Luz | Origem dos códigos de evento (Seção 2.1) e das camadas `S1` a `S5` (Seção 3.4); explicação em três níveis do campo de bits de risco com infográfico `07_vis_bitmask_risco.svg` e potências `2^n` (Seção 4); origem arquitetônica de cada limite de aquisição (Seção 5); detalhamento completo das escalas de severidade, confiança e custódia (Seção 7). |
| 1.3 | 2026-11-30 | Mario Luz | Origem exata, cálculo `1 << n` e imutabilidade dos valores de bit (Seção 4); exemplos executáveis passo a passo na verificação offline (Seção 6.5); catálogo de emissores de `Finding` com exemplos concretos e prosa explicativa nas Seções 7.2 e 8.1 a 8.3. |
| 1.4 | 2026-11-30 | Mario Luz | Ajuste da contagem de bits na Seção 4 e ordenação por severidade; mapa de navegação na Seção 1; portas `UDP/53` e `TCP/443`, `eventos_perdidos`, exemplo numérico de escalada, MD5 em `process_tree.py`, `rule_fleet_campaign`, `acquire_file()`/`_abre_regular()`, `ASSINATURA_NAO_CONFERIDA`, insumos na Seção 6.5, `HTTP 200` (`duplicate`) e `acquired_at`. |
| 1.5 | 2026-11-30 | Mario Luz | Correção do caminho JSON de `eventos_perdidos` na Seção 2.3 (transferido para o campo raiz do payload da captura em `src/controllers/daemon_controller.py`). |
| 2.0 | 2026-12-03 | Mario Luz | Sincronização ao commit `648f7fc`: motor eBPF CO-RE como padrão (`backend_core.py`, `base_trace.bpf.c`) com BCC de reserva (`backend.py`) e expansão de 37 para **44 sondas** (`execveat`, `process_vm_writev`, `kexec_file_load`, `chmod`, `fchmodat`, `io_uring_setup`, `userfaultfd`); expansão de 28 para **31 bits de risco** (`2^28` a `2^30`); inclusão dos **6 módulos de detecção** em `src/detections/` (incluindo YARA); pré-validação de host (`requisitos.py`, código `78`); registro nominal de acessos (`acessos.py`) e dois tempos por fato (bitemporalidade). |
| 2.1 | 2026-12-08 | Mario Luz | Sincronização para `v2.0.0` (`a887d8a`): expansão de `src/detections/` para **8 módulos** (`VERSAO_DOS_MECANISMOS = "2026.12.2"`, novos `bit_setid.py` e `utilitario_renomeado.py`); verificação criptográfica da assinatura `rsa-pss-sha256` do agente no servidor (`src/core/chaves_agentes.py`, `agent_signing_keys`, TOFU com prova de posse e CLI `--register-agent-key`/`--approve-agent-key`/`--list-agent-keys`); carimbo de tempo externo RFC 3161 opcional (`src/core/carimbo_tempo.py`, `custody.tsa`, `nonce`, `openssl ts -verify`), tela `/custodia`, certidão e CASE/UCO (`DigitalSignatureInfoFacet`). |
| 2.2 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. O termo usado para o local de testes passou a ser "laboratório". |
| 2.4 | 2026-12-23 | Mario Luz | Seção 3.10: conferência com os registros do kernel, eventos inferidos e filas do `at`; contagem dos módulos de detecção; correção sobre o transporte do pedido RFC 3161. |
| 2.5 | 2026-12-23 | Mario Luz | Conexões abertas antes da captura e um achado por programa em pasta temporária. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.6 | 2026-12-24 | Mario Luz | Seção 6.3: prazo dos eventos da Linha do tempo. |
| 2.7 | 2026-12-29 | Mario Luz | Seção 2.1: chamadas feitas por programas de 32 bits. |
| 2.8 | 2026-12-30 | Mario Luz | Seção 2: 85 sondas, com `module_load`, `sched_process_exec`, as chamadas novas de montagem e as que têm o mesmo efeito de outra já observada; códigos de evento `F` e `I`; mapas BPF e limites por usuário; regras de gatilho decididas pelo que o kernel diz de quem chamou. Seção 2.5: cota de eventos por usuário e limites conhecidos das sondas. Seção 6.4: limite das datas escritas pelo host. Bits de risco: 32, com `ns_child`. |

---

## Índice

1. [Escopo forense e princípios de arquitetura](#1-escopo-forense-e-princípios-de-arquitetura)
2. [Instrumentação de kernel por eBPF e vigilância entre capturas](#2-instrumentação-de-kernel-por-ebpf-co-re-e-bcc-e-vigilância-entre-capturas)
3. [Coletores estáticos, mecanismos internos e correlação](#3-coletores-estáticos-mecanismos-internos-e-correlação)
4. [Sistema de sinais e pontuação de risco](#4-sistema-de-sinais-e-pontuação-de-risco)
5. [Aquisição dirigida de evidências](#5-aquisição-dirigida-de-evidências)
6. [Cadeia de custódia, criptografia, relógio, retenção e auditoria offline](#6-cadeia-de-custódia-criptografia-relógio-retenção-e-auditoria-offline)
7. [Contrato de resposta do achado e modelo de domínio](#7-contrato-de-resposta-do-achado-e-modelo-de-domínio)
8. [Ordem de volatilidade (RFC 3227), falsos positivos e vetores de evasão](#8-ordem-de-volatilidade-rfc-3227-falsos-positivos-e-vetores-de-evasão)
9. [Referências](#9-referências)

---

## 1. Escopo forense e princípios de arquitetura

O Sys-Inspector executa coleta e triagem forense distribuída em hosts Linux. A arquitetura separa estritamente dois papéis: o **agente**, executado no host inspecionado apenas com chamadas de saída (sem abrir porta de escuta), e o **servidor**, responsável por receber, conferir, armazenar e renderizar os relatórios.

Quatro princípios de arquitetura governam o método de captura e impedem que a triagem produza conclusões não sustentadas. Cada princípio possui registro completo de contexto, alternativas descartadas e consequências no [Catálogo Público de Decisões de Arquitetura](decisoes-de-arquitetura.md):

- **Triagem distribuída e passiva, sem resposta ativa** ([decisão D-024, escopo forense passivo e detecção modular](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)): o agente observa, coleta e preserva evidências sem encerrar processos, descarregar módulos de kernel ou alterar regras de firewall, preservando o estado volátil do alvo até a atuação do analista.
- **Identificar e direcionar, sem coleta massiva** ([decisão D-027, forense distribuída de hosts](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [decisão D-032, aquisição dirigida](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)): a ferramenta não executa aquisição integral de memória RAM (LiME) nem captura integral de tráfego de rede. Coleta o necessário para reconhecer o indicador, preservar amostra limitada sob orçamento declarado e encaminhar o objeto para análise aprofundada fora do host.
- **Ausência declarada como dado** ([decisão D-020, três estados explícitos por campo](decisoes-de-arquitetura.md#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)): cada campo, coletor e verificação distingue explicitamente três estados: valor observado, verificado sem ocorrência ("nada encontrado") e não medido (com o motivo registrado). Nenhum erro de coleta ou recurso desligado aparece como ausência de comprometimento.
- **Separação entre fato observado e heurística** ([decisão D-022, contrato de resposta do achado](decisoes-de-arquitetura.md#6-d-022-contrato-de-resposta-do-achado-como-eixo-do-produto)): todo achado declara seu nível de confiança (`confirmed`, `probable` ou `heuristic`), seu nível de custódia (`none`, `metadata`, `hash` ou `full`) e, quando aplicável, o encaminhamento estruturado para análise complementar (`referral`).

### Modelo de detecção em três camadas

A detecção combina três camadas complementares sem depender de nomes fixos de ferramentas ou hashes isolados:

1. **Comportamental / por primitiva de kernel (núcleo principal):** as `85` sondas eBPF (`CO-RE`/`BCC`) e os `18` detectores modulares (`src/detections/`) observam diretamente a ação no kernel (`memfd_create` + `execveat`, memória `W+X`, shell reverso via `dup2` + socket, `setuid`/`setgid` fora do gerenciador de pacotes, `setns`/`unshare` em contêiner e divergência de PID oculto).
2. **Heurística de risco e correlação:** a máscara de `32` bits de risco (`src/core/risk.py`), o contexto de execução (`CONTAINER`, `SSH`, `SUDO`, binário apagado em disco, utilitário renomeado) e as regras de correlação entre processos e capturas.
3. **Por assinatura e integridade determinística (camada complementar):** regras YARA sobre arquivos (`src/detections/yara_arquivos.py`), cruzamento OVAL com CISA KEV e EPSS, integridade de pacotes (`rpmverifyfile`/`dpkg`) e hashes `SHA-256`.

![Diagrama de sequência UML do ciclo completo de captura, custódia, cifra híbrida e conferência no servidor](../assets/diagrams/pt-BR/01_uml_seq_captura_custodia.svg)

A sequência acima ilustra o ciclo ponta a ponta de uma captura: as sondas eBPF alimentam eventos e mapas do kernel para o motor do agente (`src/core/engine.py`), que compõe a árvore de processos, o desvio de relógio (`src/core/clock.py`) e os coletores estáticos (`src/collectors/manager.py`). Antes da cifragem, `src/core/custody.py` calcula o resumo criptográfico SHA-256 sobre o JSON canônico, encadeia o registro ao resumo anterior do mesmo agente e assina o bloco com a chave RSA-3072 local. Em seguida, `src/core/crypto.py` comprime e cifra o conteúdo com chave efêmera AES-256-GCM envelopada na chave pública RSA-4096 do analista. O agente persiste o pacote cifrado na fila local SQLite (`src/core/outbox.py`) e só libera a cópia local após confirmação do servidor via HTTPS (`HTTP 201` `"received"` ou `HTTP 200` `"duplicate"` em reenvio idempotente, conforme [decisão D-033, HTTPS como transporte único](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)).

### 1.1 Onde encontrar tópicos relacionados

Este documento cobre a metodologia forense, os mecanismos de captura e a cadeia de custódia. Tópicos operacionais, de interface, segurança corporativa e integração estão distribuídos nos demais documentos oficiais do conjunto:

| Tópico | Documento oficial correspondente |
| --- | --- |
| Instalação, `conf/config.yaml`, CLI, `systemd`, PostgreSQL e chaves | Manual de Instalação, Configuração e Operação (Documento 2) |
| Operação do painel web, leitura das 6 abas, pivôs e relatório executivo | Manual do Analista e da Interface Web (Documento 3) |
| Arquitetura C4, modelo de ameaças STRIDE, menor privilégio, RBAC, mTLS, TLS e LGPD | [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) |
| Mapeamento para ATT&CK, D3FEND, NIST, ISO, CIS/OpenSCAP, PCI DSS e OVAL/CVSS/EPSS/KEV | [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) |
| Equipes de segurança (SOC, Blue, DFIR, Purple, Red, Green, Gray e GRC) e casos de uso | [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) |
| Rotas HTTP/API pública e exportadores SIEM/SOAR (OCSF, STIX, CASE/UCO, syslog) | Referência de API Pública e Integrações SIEM/SOAR (Documento 7) |
| Decisões de arquitetura (`D-015` a `D-038`), contexto e alternativas descartadas | [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md) |

## 2. Instrumentação de kernel por eBPF (CO-RE e BCC) e vigilância entre capturas

A observação em tempo de execução opera atrás de uma interface unificada de motor de sondas (`src/probes/backend.py` e `src/probes/selecao.py`), orquestrada por `src/core/engine.py` em conjunto com `src/core/vigilancia.py`. O **motor CO-RE (*Compile Once, Run Everywhere*)** (`src/probes/backend_core.py`, carregando o objeto pré-compilado `src/probes/core/base_trace.bpf.c` via `libbpf` e BTF do kernel) é o **padrão**, dispensando compilador e cabeçalhos do kernel nos hosts monitorados; o **motor BCC** (`src/probes/base_trace.c`, carregado por `src/probes/loader.py`) permanece como reserva para kernels sem BTF. Antes de gravar qualquer chave ou banco, `src/core/requisitos.py` valida se o host atende aos requisitos mínimos (Linux, Python `>= 3.6`, kernel `>= 4.1`, `root`, motor CO-RE ou BCC) e recusa iniciar com código de saída `78` quando incompatível, evitando reinícios em loop no systemd.

### 2.1 Catálogo técnico das 85 sondas eBPF

Tanto o objeto CO-RE (`src/probes/core/base_trace.bpf.c`) quanto o código BCC de reserva (`src/probes/base_trace.c`) observam os mesmos pontos do kernel Linux. O objeto CO-RE tem **85 sondas**: **41 de chamada de sistema** (`syscall__*`), **29 de função interna do kernel** (`si_kp_*` e `si_kr_*`), **8 tracepoints** e **7 alternativas `fexit`** (`si_fx_*`) de sondas de função. Cada alternativa entra no lugar da sonda correspondente quando o kernel permite, então até **78** ficam ativas ao mesmo tempo; o BCC tem as mesmas 78, sem as alternativas. Uma chamada que o kernel não tem (`fchmodat2` antes do 6.6, `mount_setattr` antes do 5.12, `openat2` antes do 5.6) fica de fora e é registrada como ausente.

**Programas de 32 bits.** Em `x86_64`, a chamada feita por um programa de 32 bits, ou por um de 64 bits que use `int $0x80`, entra no kernel por outra função (`__ia32_sys_*` ou `__ia32_compat_sys_*`). Os dois motores prendem também essas entradas, com 43 programas (`si_32_*`) que leem os argumentos de 32 bits e geram os mesmos eventos. Eles não entram na contagem das 85 sondas, porque observam as mesmas chamadas. Ficam de fora: programas da ABI x32, desligada na maioria das distribuições; as entradas de 32 bits de kernels anteriores ao 4.17, que têm outro nome; e programas de 32 bits em outras arquiteturas.

A coluna **Código do evento** informa o identificador interno de 1 byte (`char type_id`), **definido pelo próprio Sys-Inspector** em `src/probes/base_trace.c` e decodificado por `NOME_DO_TIPO` em `src/core/vigilancia.py` (não se trata de uma codificação externa do kernel Linux). O uso de um único caractere ASCII mantém a struct compacta na pilha eBPF (limite de 512 bytes) e governa a função `si_pode_enviar()` / mapa `si_nivel` no kernel. As primeiras sondas receberam iniciais mnemônicas (`E` execução, `O` abertura, `R` leitura, `W` escrita, `N` rede, `X` encerramento, `M` módulo, `L` escuta, `A` aceite, `P` ptrace, `B` bpf, `U` unlink, `K` kexec, `D` descarte); sondas adicionadas posteriormente receberam letras ASCII livres distintas (`S`, `G`, `Z`, `C`, `T`, `H`, `J`, `V`, `F`, `I`, `Q`, `Y`) exclusivamente para garantir unicidade sem colisão de código:

- **`E, S, M, P, G, Z, B, C, T, K, L, U, H, J, V, F, I` (`TIPOS_SEGURANCA`):** eventos de segurança de baixa frequência emitidos fora da janela nos modos `hibrido` e `continuo`.
- **`N, A, Q, Y`:** eventos de rede, DNS e TLS SNI emitidos fora da janela apenas no modo `continuo`.
- **`R, W, O` (`TIPOS_SOMADOS`):** leitura, escrita e abertura de arquivos, somados por PID (nunca gravados evento a evento fora da janela). Até 2.000 processos por intervalo, com no máximo 500 de um usuário e 500 sempre reservados para o root; as medidas acima disso são contadas por usuário.
- **`X` (interno) e `D` (descarte):** `X` (`sched_process_exit`) atualiza o ciclo de vida do processo no motor, uma vez por processo: o fim de uma thread enquanto outras continuam não gera evento; `D` (`kfree_skb`) sinaliza descarte de pacote além da contagem agregada em `tcp_drop_map`.
- **`agregado`:** contadores somados diretamente em mapas `BPF_HASH` no kernel por PID (`net_bytes_sent`, `net_bytes_recv`, `tcp_retrans_map`, `tcp_drop_map`), sem emissão de evento individual por pacote no buffer `perf`.

| Sonda em `src/probes/base_trace.c` | Tipo de gancho | Código do evento | Dados extraídos e finalidade forense |
| --- | --- | :---: | --- |
| `syscall__execve` | syscall kprobe | argumentos | Até 4 argumentos via `args_events`, lidos quando o programa pede a execução. Valem para o pedido recusado e quando a leitura feita depois da troca de programa não chega. O pedido é juntado à execução confirmada pelo kernel (`sched_process_exec`) por processo, thread e instante; o pedido que fica 10 segundos sem execução é contado como tentativa e não muda a linha de comando. |
| `TRACEPOINT_PROBE(sched, sched_process_exec)` | tracepoint | `E` | PID, PPID, UID, `comm` e caminho do binário de um programa que o kernel de fato executou, com o caminho copiado pelo kernel; captura execuções efêmeras que terminam antes da varredura do `/proc`. Lê também até 8 argumentos na memória do programa novo, onde o kernel já os copiou (4 no BCC em kernel anterior ao 5.2). Num script, o interpretador e o caminho ficam de fora da lista. |
| `si_kp_nome_copiado`, `si_kp_memfd_copiado`, `si_kp_bind_copiado`, `si_kp_clone_copiado` | kprobe de `filename_lookup` (e das funções que abrem e criam arquivos), `shmem_file_setup`, `security_socket_bind` e `kernel_clone` | da chamada | Texto que a sonda da entrada não conseguiu ler, porque a página do programa não estava na memória: é lido da cópia feita pelo kernel. |
| `syscall__openat` | syscall kprobe | `O` | Caminho aberto pelo processo; dentro da janela alimenta arquivos ativos e, em modo contínuo, soma caminhos distintos por PID (teto 50). |
| `TRACEPOINT_PROBE(sched, sched_process_exit)` | tracepoint | `X` (interno) | Encerramento de processo, quando termina a última thread dele (`signal->live` em zero), com o código de saída que o `wait()` devolve; preserva contexto de processos efêmeros na árvore da captura. |
| `syscall__memfd_create` | syscall kprobe | `G` | Criação de descritor anônimo em memória (base para execução sem arquivo em disco). |
| `syscall__mprotect`, `syscall__pkey_mprotect` | syscall kprobe | `Z` | Concessão de permissão executável (`PROT_EXEC`) a páginas de memória em tempo de execução, com ou sem chave de proteção. |
| `syscall__ptrace` | syscall kprobe | `P` | Depuração ou acesso à memória de outro PID (injeção de código ou leitura de credenciais). Quem chama de dentro de um contêiner indica o alvo pelo número do espaço de PID dele: a sonda acha o número no host, e o relatório mostra os dois. Sem a tradução (alvo que não existe, ou kernel anterior ao 5.2 no BCC), o texto diz de que espaço é o número. |
| `syscall__process_vm_readv` | syscall kprobe | `P` | Leitura direta de memória de outro processo sem `ptrace`. |
| `syscall__bpf` | syscall kprobe | `B` | Invocação de `bpf()` por processo distinto do próprio agente (sinal de programa eBPF de terceiro). |
| `si_kp_commit_creds` | kprobe | `S` | Troca do UID ou do UID efetivo, ou só do UID salvo ou do UID usado para arquivos (`setfsuid`) de um usuário comum para 0, com os valores anterior e novo e com o que o kernel sabe de quem chamou: se já era root, se roda um programa setuid do root e a identidade desse programa (dispositivo, inode e geração); insumo da regra `root_sem_trocador`. Mudança só de capabilities ou de grupo não gera o evento. |
| `syscall__init_module` | syscall kprobe | `M` | Carregamento de módulo de kernel a partir de buffer em memória. |
| `syscall__finit_module` | syscall kprobe | `M` | Carregamento de módulo de kernel a partir de descritor de arquivo. |
| `TRACEPOINT_PROBE(module, module_load)` | tracepoint | `M` | Módulo que o kernel aceitou, antes de o código dele rodar, com o nome e as marcas de módulo sem assinatura válida, fora da árvore ou forçado. Vê também o módulo que se retira de `/proc/modules` ao iniciar. |
| `syscall__kexec_load` | syscall kprobe | `K` | Carregamento de nova imagem de kernel sem reinicialização completa (severidade `Critical`). |
| `syscall__setns` | syscall kprobe | `C` | Associação a outro namespace (indicador primário de saída de isolamento de contêiner). |
| `syscall__unshare` | syscall kprobe | `C` | Desassociação de namespaces de execução. |
| `syscall__clone`, `syscall__clone3` | syscall kprobe | `C` | Processo criado já dentro de namespace novo. Só as chamadas com marca `CLONE_NEW*` geram evento; a criação comum de processo e de thread não gera. Tem sinal próprio, `ns_child`, porque quem chama não muda de namespace. |
| `syscall__mount` | syscall kprobe | `T` | Operação de montagem de sistema de arquivos (incluindo `MS_BIND` após troca de namespace). |
| `syscall__move_mount` | syscall kprobe | `T` | Montagem pelas chamadas novas do kernel (`fsopen`, `fsmount`, `open_tree`), com o destino. O comando `mount` do util-linux 2.40 em diante usa só estas. |
| `syscall__mount_setattr`, `syscall__fsconfig` | syscall kprobe | `T` | Opções de uma montagem alteradas e remontagem de sistema de arquivos. No `fsconfig`, só o pedido de remontagem gera evento, com o ponto de montagem achado pelo dispositivo. |
| `syscall__pivot_root` | syscall kprobe | `T` | Troca da raiz do sistema de arquivos (complementa `setns`/`unshare` em fuga de contêiner). |
| `si_kp_vfs_read` / `si_kr_vfs_read` | kprobe / kretprobe | `R` (agregado) | Mede bytes lidos e duração via `io_start` e agrega em `io_soma` (evita saturação do perf buffer). |
| `si_kp_vfs_write` / `si_kr_vfs_write` | kprobe / kretprobe | `W` (agregado) | Mede bytes gravados e duração via `io_start` e agrega em `io_soma`. |
| `si_kp_vfs_unlink` | kprobe | `U` | Remoção de arquivo, com o caminho no host (sinal de apagamento anti-forense). A sonda lê o nome, até 4 pastas e o dispositivo, e o agente acrescenta o ponto de montagem. A leitura termina na raiz do host, também quando ela é uma pasta dentro do sistema de arquivos (`btrfs` com snapshots). O caminho com mais pastas, ou num sistema de arquivos que não está montado no host, começa com `...`; nome acima de 127 bytes, ou pasta acima de 31, termina com ele. |
| `si_kp_vfs_rename` | kprobe | `U` | Renomeação de arquivo, com o caminho que ele tinha, lido como na remoção. |
| `syscall__utimensat`, `syscall__utimes`, `syscall__utime`, `syscall__futimesat` | syscall kprobe | `H` | Alteração de datas de acesso ou modificação (`timestomping`, ATT&CK `T1070.006`). Quando a chamada não tem nome (`futimens`, usada pelo `touch`), a sonda lê o caminho pelo descritor, até 8 pastas, com `...` no início quando ele é cortado; a sonda CO-RE atravessa pontos de montagem (um `/home` separado mantém o `/home`), e a sonda BCC para na raiz do sistema de arquivos montado e marca o caminho como cortado. |
| `syscall__truncate` / `syscall__ftruncate` | syscall kprobe | `J` | Zeramento ou corte de arquivo preservando inode (comum em limpeza de logs, ATT&CK `T1070.002`). O `ftruncate` age por descritor, e o caminho é lido dele como no `futimens`. |
| `si_kp_do_truncate` | kprobe | `J` | Arquivo com conteúdo zerado pela própria abertura (`O_TRUNC`, usada por `> arquivo` e pelo `cp`), com o caminho no host, lido como na remoção, e o tamanho que ele tinha. Arquivo já vazio ou novo não gera evento. |
| `syscall__mknodat` / `syscall__mknod` | syscall kprobe | `V` | Criação de arquivo especial (dispositivo de bloco/caractere, FIFO ou socket). |
| `si_kp_tcp_v4_connect` / `si_kp_tcp_v6_connect` | kprobe | `N` | Conexão TCP de saída (IPv4 e IPv6, com guarda `IS_ENABLED(CONFIG_IPV6)`). A sonda só vê a conexão feita durante a captura; as que já estavam abertas são lidas de `/proc/<pid>/net/tcp` e `tcp6` no fim dela (`src/collectors/conexoes_abertas.py`), aparecem à parte no detalhe do processo e não entram na linha do tempo. |
| `syscall__bind` | syscall kprobe | `L` | Associação de socket a porta local (leitura segura de ponteiro de espaço de usuário). |
| `si_kr_inet_csk_accept` | kretprobe | `A` | Conexão TCP de entrada aceita (IPv4 e IPv6). |
| `si_kp_udp_sendmsg` | kprobe | `Q` | Captura consultas DNS em pacotes destinados à porta `UDP/53` (filtro `dport != 53` no kernel) via canal dedicado `dns_events`. São lidos os primeiros 127 bytes, em até 6 buffers, cada um só até o tamanho dele. Com `UDP_SEGMENT`, em que uma chamada envia vários datagramas, são lidos os nomes que cabem nesses bytes, e as outras consultas são contadas. A consulta que não pôde ser lida inteira e ficou sem nome é contada por usuário. |
| `si_kp_udpv6_sendmsg` | kprobe | `Q` | A mesma consulta enviada a servidor IPv6. Destino IPv4 em socket IPv6 (`::ffff:a.b.c.d`) fica com a `si_kp_udp_sendmsg`, por onde o kernel também passa, e cada consulta é registrada uma vez. Opcional: ausente em kernel sem IPv6. |
| `si_kp_tcp_sendmsg` | kprobe | `Y` | Extrai o campo SNI (Server Name Indication) do ClientHello TLS em conexões destinadas à porta `TCP/443` (filtro `dport != 443` no kernel) via `tls_rascunho` e `tls_events`. São lidos os primeiros 2.044 bytes da conexão, em partes com a posição de cada uma, e o agente as junta: o nome é lido também quando o programa o envia em várias gravações ou depois de uma chave grande. Se a última parte se perde, o nome é lido do que chegou, e a conexão sem nome é contada por usuário. |
| `TRACEPOINT_PROBE(net, net_dev_xmit)` | tracepoint | agregado | Contabiliza bytes transmitidos por PID em `net_bytes_sent`. |
| `TRACEPOINT_PROBE(net, netif_receive_skb)` | tracepoint | agregado | Contabiliza bytes recebidos por PID em `net_bytes_recv`. |
| `TRACEPOINT_PROBE(tcp, tcp_retransmit_skb)` | tracepoint | agregado | Contabiliza retransmissões TCP por PID em `tcp_retrans_map`. |
| `TRACEPOINT_PROBE(skb, kfree_skb)` | tracepoint | `D` / agregado | Contabiliza descartes de pacotes por PID em `tcp_drop_map` e emite evento `D` com validação de cabeçalho IPv4 (`version == 4`, `ihl >= 5`). |
| `syscall__execveat` | syscall kprobe | argumentos | Pedido de execução de programa a partir de descritor de arquivo aberto (base para execução sem arquivo via `memfd_create` + `AT_EMPTY_PATH`, ATT&CK `T1620`). |
| `syscall__process_vm_writev` | syscall kprobe | `P` | Escrita direta na memória de outro processo sem `ptrace` (injeção de código entre processos). |
| `syscall__kexec_file_load` | syscall kprobe | `K` | Carga de nova imagem de kernel a partir de descritor de arquivo aberto (complemento a `kexec_load`). |
| `syscall__chmod` / `syscall__fchmodat` | syscall kprobe | `F` | Alteração de permissões de arquivo com monitoramento de ativação dos bits `setuid`/`setgid` (ATT&CK `T1548.001`). |
| `syscall__io_uring_setup` | syscall kprobe | `I` | Criação de anel assíncrono `io_uring` (pode realizar E/S fora das syscalls síncronas tradicionais e é vetor recorrente em exploits de kernel). |
| `syscall__userfaultfd` | syscall kprobe | `I` | Registro de manipulador de falha de página em espaço de usuário (primitiva usada em condições de corrida de exploits de kernel). |
| `si_kp_vfs_readv` / `si_kr_vfs_readv`, `si_kp_vfs_writev` / `si_kr_vfs_writev` | kprobe / kretprobe | `R`, `W` (agregado) | Leituras e gravações em vetor (`readv`, `preadv`, `writev`, `pwritev`), usadas por bancos de dados; não passam por `vfs_read` nem `vfs_write`. |
| `si_kp_aio_read`, `si_kp_aio_write`, `si_kp_aio_complete_rw` | kprobe | `R`, `W` (agregado) | Operações AIO (`io_submit`): o início e o fim são ligados pelo endereço do pedido no mapa `io_async`, porque o fim acontece fora do processo. |
| `si_kp_io_read`, `si_kp_io_write`, `si_kp_io_complete_rw`, `si_tp_io_uring_complete` | kprobe / tracepoint | `R`, `W` (agregado) | Operações `io_uring`, ligadas do mesmo modo. Antes do kernel 5.19 o tracepoint não traz o endereço do pedido, e o fim é achado pelo anel e pelo identificador escolhido pelo programa (`io_uring_nome`). |
| `syscall__open`, `syscall__creat`, `syscall__openat2` | syscall kprobe | `O` | As outras três formas de abrir um arquivo. |
| `si_kp_io_openat` | kprobe | `O` | Arquivo aberto pelo `io_uring`, que não faz chamada de sistema para abri-lo. A sonda fica em `__io_openat_prep`, que o kernel chama uma vez por pedido, também quando ele vai para a fila. |
| `syscall__fchmod`, `syscall__fchmodat2` | syscall kprobe | `F` | Ativação de `setuid` ou `setgid` por descritor ou pela chamada do kernel 6.6. |

**Muitas operações ao mesmo tempo.** Uma sonda de retorno (`kretprobe`) acompanha um número limitado de chamadas simultâneas. Medido no kernel 6.4 com 64 threads lendo ao mesmo tempo, só 679 de 4.352 retornos eram contados. Com `fexit`, ou com o limite de 4.096 que os dois motores pedem, todas entram. O que o kernel não conseguiu acompanhar é contado por função na captura (`medidas_perdidas`), e o relatório cita as funções que ficaram com o limite do kernel (`retornos_no_limite`). O fim de uma operação AIO ou `io_uring` chega por interrupção, em que o kernel pode pular um `kprobe`; as alternativas `fexit` também cobrem esse caso.

**Passagens puladas pelo kernel.** O kernel não roda um `kprobe` nem um tracepoint numa CPU enquanto um processo lê ali um mapa eBPF, ou enquanto outra sonda roda. Um kernel preemptível pode dar essa CPU a outro processo no meio da leitura, e as execuções e os arquivos desse turno inteiro não são vistos. Medido no kernel 7.3 com carga, em 6 segundos: 6.751 passagens puladas com uma thread lendo um mapa sem parar, e nenhuma sem ela. O agente lê as próprias contagens de perda quatro vezes por segundo, e não a cada volta; os outros leitores do host continuam. O kernel conta as passagens puladas de cada sonda desde o 6.7: a captura traz a contagem (`passagens_puladas`) e o relatório a mostra. Um kernel anterior pula sem contar, e o relatório diz que não se sabe (`puladas_sem_contagem`).

**Outra ferramenta eBPF no mesmo host.** Cada vez que um programa liga ou desliga um `fexit` numa função do kernel, o kernel troca o trampolim dessa função, e as chamadas que estavam paradas dentro dela naquele instante voltam sem passar pela sonda. Medido no kernel 6.4 com outro processo ligando e desligando um `fexit` em `vfs_read` em laço: as 100 leituras à espera de um pipe faltaram na soma de latência em 10 de 10 rodadas, e nenhuma faltou sem a troca. A perda se limita às leituras em andamento no instante da troca, na captura daquele instante.

### 2.2 Compatibilidade por versão de kernel

O código em `src/probes/base_trace.c` utiliza diretivas de compilação condicional (`#if LINUX_VERSION_CODE`) validadas em kernels da linha `5.3.18` até `6.4+` para lidar com mudanças de assinatura interna do kernel Linux sem quebrar a carga do BCC:

- **Kernels `< 5.5` vs `>= 5.5`:** alterna macros seguras de leitura entre espaço de usuário e espaço de kernel (`bpf_probe_read_user*` e `bpf_probe_read_kernel*` disponíveis a partir da `5.5`).
- **Kernels `>= 5.2` e `>= 5.8`:** adapta assinaturas de funções de rede e cabeçalhos internos.
- **Kernels `>= 5.12`:** ajusta a assinatura de `vfs_unlink`, `vfs_rename` e `do_truncate` (introdução de `struct user_namespace` / `struct mnt_idmap`).
- **Kernels `< 6.0` vs `>= 6.0` (`SI_SO_VETOR`) e `>= 6.4`:** trata a evolução da estrutura `struct iov_iter` usada na extração de DNS (`udp_sendmsg` e `udpv6_sendmsg`) e TLS SNI (`tcp_sendmsg`).
- **`#if IS_ENABLED(CONFIG_IPV6)`:** protege o acesso a estruturas IPv6 em kernels compilados sem suporte IPv6.

### 2.3 Arquitetura dos mapas BPF e contabilidade de perdas

Os mapas BPF, 25 no BCC e 28 no CO-RE, separam transporte de eventos, contadores agregados e controle de filtragem dentro do próprio kernel:

- **7 buffers `BPF_PERF_OUTPUT`:** `events`, `events_raros`, `events_de_root`, `args_events`, `args_de_root`, `dns_events` e `tls_events`. O `events_de_root` e o `args_de_root` recebem as execuções, os fins de processo e os pedidos de execução do root, e os eventos dos outros usuários não chegam a eles. O `events_raros` recebe a carga de módulo e o `kexec` com permissão, o módulo aceito pelo kernel, a troca para root e os eventos pouco frequentes do root, com limite para os que ele repete (seção 2.5): uma rajada não tira o lugar deles. Os sete canais registram o callback `_evento_perdido` (`lost_cb` em `src/core/engine.py`) protegido por trava de concorrência para contabilizar qualquer evento descartado pelo kernel em rajadas. O motor retorna o contador temporariamente no dicionário de vigilância e `src/controllers/daemon_controller.py` transfere-o (`bloco.pop("eventos_perdidos", 0)`) para o campo raiz `eventos_perdidos` do payload da captura seguinte, zerando o acumulador após o recolhimento. Quando `eventos_perdidos > 0`, o analista sabe que houve saturação pontual do buffer `perf` e que a ausência de um evento específico naquele intervalo não pode ser interpretada como inatividade.
- **9 tabelas `BPF_HASH`:** `io_start` e `io_start_root` (operações em andamento, com chave `u64 pid_tgid`; as de root ficam à parte), `io_async` (operações que terminam fora do processo), `io_soma` (leitura e gravação por processo), `net_bytes_sent`, `net_bytes_recv`, `tcp_retrans_map`, `tcp_drop_map` e `si_lugares` (posições que cada usuário ocupa nas outras). As somas são guardadas por PID e início do processo: um PID reutilizado não recebe o que outro processo fez. Cada mapa tem 32.768 posições; um usuário comum ocupa até um quarto, e todos eles juntos até três quartos. O que ficou sem posição é contado por usuário em `medidas_perdidas`.
- **1 tabela LRU:** `si_cota`, a contagem de eventos de cada usuário no segundo corrente (seção 2.5).
- **4 mapas `BPF_PERCPU_ARRAY`:** `args_rascunho`, `dns_rascunho`, `tls_rascunho` e `evento_rascunho`, usados como áreas de trabalho por CPU para respeitar o limite de pilha de 512 bytes do verificador eBPF.
- **4 mapas `BPF_ARRAY`:** `si_raros_de_root`, a contagem por tipo dos eventos de root no canal reservado (seção 2.5); `si_nivel` (posições `u32`), que define no kernel quais eventos podem ser emitidos fora da janela de captura; `si_sem_lugar`, a contagem do que não teve posição nenhuma; e `si_raiz`, a pasta raiz do host, que o agente mostra às sondas ao iniciar.
- **Só no CO-RE:** `accept_scratch`, área por CPU da conexão aceita; `io_uring_nome`, para kernels anteriores ao 5.19; e `si_perdidos`, os eventos perdidos de cada canal.

### 2.4 Modos de operação das sondas e escalada por gatilho

Para eliminar a perda silenciosa de eventos voláteis entre janelas periódicas sem gerar volume excessivo em hosts ociosos, `src/core/vigilancia.py` implementa três modos configuráveis em `daemon.probe_mode`:

| Modo (`daemon.probe_mode`) | Nível em `si_nivel` fora da janela | Eventos registrados fora da janela | Custo e visibilidade |
| --- | :---: | --- | --- |
| `captura` | `0` (`NIVEL_NADA`) | Nenhum evento emitido fora da janela. | Menor custo; o relatório declara explicitamente que o intervalo entre capturas não foi observado. |
| `hibrido` (padrão) | `1` (`NIVEL_SEGURANCA`) | 17 tipos de baixa frequência (`ESMPGZBCTKLUHJVFI`): execução, troca de credencial, módulo de kernel, leitura de memória alheia, `memfd`, memória executável, `bpf()`, namespace, `mount`/`pivot_root`, `kexec_load`, socket em escuta, remoção/renomeação, alteração de data, `truncate`, `mknod`, bit `setuid` e `io_uring`/`userfaultfd`. | Equilibra baixo volume com observação contínua de ações críticas de segurança e disparo de escalada. |
| `continuo` | `2` (`NIVEL_TUDO`) | Os 17 tipos do modo híbrido mais 4 tipos de rede (`NAQY`: conexão de saída, conexão aceita, DNS e TLS SNI), além de I/O de disco e arquivos abertos (`RWO`) somados por processo. | Maior cobertura contínua; I/O e arquivos abertos nunca são gravados evento a evento, sendo agregados por PID. |

O acumulador `Vigilancia` aplica tetos rígidos com contabilidade de descarte: `MAX_REGISTROS = 5000` registros individuais entre duas capturas, `MAX_PROCESSOS_SOMADOS = 2000` processos agregados no modo contínuo e `MAX_ARQUIVOS_POR_PROCESSO = 50`. Qualquer excedente incrementa `descartados` ou `somados_descartados` e aparece no bloco recolhido pela captura seguinte.

![Diagrama de atividades UML dos modos das sondas eBPF, filtragem em si_nivel e escalada por gatilho](../assets/diagrams/pt-BR/02_uml_ativ_sondas_vigilancia.svg)

No modo `hibrido` ou `continuo`, cada evento registrado passa pelas regras de gatilho (`REGRAS` em `src/core/vigilancia.py`). Seis são escolhidas em `daemon.escalation.rules`, e as outras seguem uma delas. O nome do processo nunca o isenta: o que decide vem do kernel.

1. `modulo_de_kernel`: carga de módulo (`init_module` ou `finit_module`) por quem tem permissão no kernel. Outras situações têm capturas próprias, para uma não gastar as da outra: `modulo_automatico`, a carga pedida pelo próprio kernel (um usuário comum pode provocá-la ao usar um protocolo que ainda não está em memória); `modulo_sem_procedencia`, o módulo aceito pelo kernel sem assinatura válida, fora da árvore ou forçado; e `tentativa_de_modulo`, a chamada sem permissão. Se um módulo novo aparece em `/proc/modules` até 10 segundos depois de uma tentativa, a carga passa a ser dada como confirmada e pede captura pela regra de root.
2. `kexec`: chamada a `kexec_load` ou `kexec_file_load` com permissão no kernel; sem ela, `tentativa_de_kexec`, confirmada por `/sys/kernel/kexec_loaded`.
3. `memoria_alheia`: `ptrace` ou `process_vm_readv` sobre outro processo.
4. `root_sem_trocador`: um processo que não era root passa a ter UID ou UID efetivo 0, sem rodar um programa setuid do sistema. Os programas setuid do sistema são os encontrados na partida do agente em `/usr/bin` e `/usr/sbin`, e em `/usr/lib`, `/usr/lib64` e `/usr/libexec` com dois níveis de pastas dentro delas, sem as pastas em que outro usuário pode gravar, comparados por dispositivo, inode e geração. A isenção dos filhos do systemd fica em `daemon.escalation.systemd_exemption`. Quando um usuário passa da cota de trocas para root por programa setuid (seção 2.5), `setuid_acima_da_cota` pede uma captura, porque as trocas cortadas não foram examinadas.
5. `executavel_inseguro`: execução de binário a partir de `/tmp/`, `/dev/shm/`, `/var/tmp/` ou `/run/user/`, ou de um script de pasta temporária entregue a um interpretador (`bash /tmp/x.sh`). Os scripts de instalação iniciados pelo gerenciador de pacotes do sistema não pedem captura.
6. `conta_alterada`: execução de ferramenta de gestão de contas (`useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`, `groupdel`, `chpasswd`, `adduser`, `deluser`, `newusers`, `vipw`, `vigr`).

Ao disparar uma regra, o controlador `Escalada` agenda uma captura completa de duração padrão de `30` segundos, sujeita a três travas contra tempestades de coleta: intervalo mínimo entre escaladas (`min_interval = 120` s), teto de capturas da mesma regra na cadeia (`max_chain = 3`, com o dobro para a cadeia inteira e a primeira captura de cada regra sempre garantida) e janela máxima da cadeia (`chain_window = 3600` s). Se uma captura de escalada revelar ao menos um achado novo de severidade `Medium` ou superior, a cadeia avança até o teto; sem achado novo, `encerrar_cadeia()` reinicia o contador. Regras que esperam juntas são atendidas por uma captura só, que cita todas. Quando o teto é atingido, o campo `teto_atingido` registra a recusa na captura. A partir daí, cada gatilho recusado é contado por regra: o log do agente traz uma linha ao atingir o teto e outra com os totais no fim da cadeia, e o mesmo vale para os gatilhos ignorados durante um cenário de teste.

**Exemplo numérico de linha do tempo da escalada:** em `t = 0 s`, uma execução em `/tmp/dropper` dispara `executavel_inseguro`; o agente executa a escalada `1 de 3` (`30 s`) e encontra um achado novo `High`, mantendo a cadeia aberta. Em `t = 60 s`, um novo gatilho fica retido até completar `min_interval` (`120 s`). Em `t = 120 s`, roda a escalada `2 de 3`; se nenhum achado novo `Medium+` aparecer, `encerrar_cadeia()` zera o contador para `0`. Se novos achados `Medium+` continuarem surgindo até a escalada `3 de 3` (em `t = 240 s`), uma 4ª solicitação da mesma regra dentro da mesma janela de `3600 s` é recusada, registrada em `teto_atingido` e contada para o total do log.

### 2.5 Cota de eventos por usuário e limites conhecidos das sondas

Até a 2.0.3, um usuário comum que repetisse uma chamada centenas de milhares de vezes por segundo enchia o canal das sondas, e os eventos dos outros se perdiam. Agora cada usuário comum tem um número de eventos por segundo, contado no kernel antes de o evento ser montado. O root do host, e quem troca de usuário mantendo os privilégios dele, tem só o limite das chamadas raras, descrito depois da tabela. Num espaço de nomes de usuário, quem responde é o usuário que o criou, também quando há outros dentro dele. O motor BCC percorre até 8 níveis, e quem está mais fundo divide uma cota só.

| Classe | Eventos por segundo e por usuário | O que o corte gera |
| --- | :---: | --- |
| Troca para root sem programa setuid e sem privilégio antes, também quando só o UID salvo ou o UID usado para arquivos vira 0; módulo aceito pelo kernel | sem cota | nada é cortado |
| `credencial` (outras trocas de credencial) e `setuid` (trocas para root por programa setuid, com 2.000 para todos os usuários juntos) | 200 cada | achado `Medium` |
| `rara` (memfd, `bpf`, namespaces, montagens, arquivos especiais, bit setuid, `io_uring`, módulo e `kexec` recusados, `PTRACE_ATTACH`, `PTRACE_SEIZE` e `process_vm_writev`) | 500 | achado `Medium` |
| `execucao` (programas executados) | 1.000 | achado `Info` |
| `ptrace` (outros pedidos de `ptrace` e `process_vm_readv`) | 2.000 | achado `Info` |
| `escuta` (portas abertas) | 500 | achado `Info` |
| `data` (datas de arquivo alteradas e arquivos cortados) | 2.000 | achado `Info` |
| Pedidos de execução, e nomes de DNS e TLS (o nome TLS em partes conta cada parte) | 500 cada | contagem |
| Fim de processo | 1.000 | contagem |
| Pacotes descartados com endereço e porta, no host inteiro | 200 | contagem; a soma por processo continua |
| Arquivos abertos, remoções, conexões e as demais chamadas | 2.000 | contagem |

**Chamadas raras do root.** Root também repete à vontade uma chamada, mesmo recusada pelo kernel, e enchia o canal reservado: a carga de um módulo se perdia (medido em 2026-12-30, de 26 a 39 cargas vistas de 40). Cada tipo de evento raro do root tem 100 por segundo no canal reservado. O que passa vai para o canal comum, até 2.000 por segundo e por classe, para não tirar o lugar das execuções dos outros usuários, e o resto é contado no nome do root (achado `Info`). O limite segue o privilégio, e não o UID: um root que troca de UID e mantém as capacidades não ganha uma cota nova a cada um. A troca feita por programa setuid, que um usuário comum também provoca, tem contagem própria. Nenhuma cota corta o módulo aceito pelo kernel nem a troca para root sem privilégio anterior. Se quem troca tem `CAP_SETUID` e repete, o que passa de 100 por segundo vai para o canal comum, e ali ainda pode se perder, com a perda contada: num laço sem pausa, medido em 2026-12-30, até 63.683 eventos em 7 segundos.

**Execuções do root.** Dentro das cotas, um usuário comum ainda enchia o canal comum quando os processadores estavam ocupados e o agente lia com atraso: medido em 2026-12-31, 213 de 219 execuções do root ficaram sem os argumentos. Com os canais do root à parte, nenhuma se perdeu no mesmo teste, nos dois motores. Um pedido de execução sem resposta só é listado como recusado quando nenhuma execução pode ter se perdido: um corte da cota deixa em dúvida os pedidos daquele usuário, uma execução que ficou sem o pedido, os daquele processo, e uma perda no canal comum, os dos usuários comuns, nunca os do root.

O corte aparece na captura com o usuário, a classe e o número de eventos (`cortados_por_usuario`). As classes informativas são as que o uso comum alcança: um laço no shell executa de 2.400 a 3.400 programas por segundo, e um depurador faz mais de 170.000 chamadas `ptrace`.

O que estas sondas não provam, ou não veem:

- **Um usuário pode esconder os próprios eventos do mesmo segundo** atrás de uma rajada da mesma classe. O corte fica no nome dele, sem o detalhe de cada chamada.
- **O root só é limitado nas chamadas raras.** Um processo de root em laço de outras chamadas, como a abertura de arquivos, ainda pode encher o canal comum; a perda é contada por canal na captura. O mesmo vale para o root de um contêiner sem espaço de nomes de usuário.
- **O nome do processo (`comm`) e os argumentos são escolhidos por quem executa o programa.** Nenhum dos dois é usado sozinho como prova.
- **Texto que não está na memória no instante da chamada.** Uma sonda não pode carregar uma página do disco. O agente usa a cópia que o kernel faz logo depois, para os argumentos do programa executado, os caminhos de arquivo, o nome de `memfd`, o endereço de `bind` e as opções de `clone3`. Onde não há essa cópia, ou quando o kernel recusa a chamada antes de copiar, o relatório diz que o texto não pôde ser lido (`[?]`, `(caminho ilegivel)`), e nunca mostra um texto vazio no lugar. É o caso dos parâmetros de `finit_module`, da linha de comando de `kexec_file_load`, dos atributos de `mount_setattr` e dos argumentos de um pedido de execução recusado.
- **Caminho relativo não é resolvido na sonda.** O agente o resolve enquanto o processo está vivo. De um programa que terminou antes que a pasta atual dele fosse lida, vale a pasta do processo pai, só quando o arquivo existe ali, e o achado diz isso; sem o arquivo, o caminho fica sem resolver.
- **Os argumentos de um programa iniciado durante a captura podem chegar cortados.** A sonda guarda até oito argumentos de 47 caracteres cada (quatro no BCC em kernel anterior ao 5.2), e `...` marca o que ficou de fora. Antes de a captura terminar, o agente lê no `/proc` a linha inteira dos processos que continuam vivos, se for o mesmo processo, rodando o mesmo programa, e se a linha ainda tiver o que o kernel entregou na execução. Quando um interpretador terminou antes disso, o script dele é o primeiro arquivo que ele abriu depois de começar, fora as bibliotecas e configurações dele mesmo, e o achado diz que a linha foi cortada. Esse arquivo pode ser um dado, quando havia um `-c` na parte não vista: esse achado continua Médio mesmo com o arquivo apagado, e só sobe para Alto com conexões de saída. Do `awk`, só conta o arquivo depois de um `-f` visto na linha: um `awk` já encerrado, com o `-f` na parte não vista (quatro `-v` antes dele, por exemplo), não gera achado, porque o arquivo que ele abre quase sempre é um dado.
- **O arquivo que uma opção manda o interpretador executar antes do programa também conta** (`bash --rcfile`, `node --require`, `ruby -r`, `awk -i`, `php -d auto_prepend_file=`, `java -javaagent:` e um `.jar` em `java -cp`), nas formas separada, junta e com `=`.
- **O exame de linhas de comando longas tem limite por usuário.** Os primeiros 4 KiB e 64 argumentos de toda linha são sempre lidos. Acima disso, cada usuário tem 16 MiB e 60.000 argumentos por captura, ou por minuto entre as capturas (o root, e todos os usuários comuns juntos, o dobro). A linha que passa do limite é examinada só no começo; o relatório diz em quantos processos, e de quais usuários.
- **Script que isso não encontra:** o módulo procurado numa pasta (`perl -I/tmp -Mx`, `ruby -I/tmp -r x`, `lua -l x`, `python3 -m x`) e a classe de Java numa pasta, em `pasta/*` ou num arquivo de opções (`java -cp /tmp X`, `java @arquivo`), porque a linha não diz qual arquivo é executado; o iniciado por `busybox sh` ou pelo carregador `ld.so`, com a linha cortada; o que o interpretador abre depois de outro arquivo que o mandaram ler primeiro (`BASH_ENV`, por exemplo), com a linha cortada; o citado dentro de um texto cortado de `sh -c`; o entregue por um descritor aberto (`bash < arquivo`, `/dev/fd/3`); o que precisa de mais de 255 caracteres para escrever o caminho, num processo já encerrado; e o alcançado por um link simbólico de fora das pastas temporárias, porque os caminhos são comparados pelo texto. Entre as capturas, um programa que já terminou só tem os argumentos que chegaram.
- **Credencial escrita direto na memória do kernel**, sem `commit_creds`, não gera o evento `S`.
- **Programa setuid dentro de contêiner** tem outro inode, e pede captura por `root_sem_trocador`.
- **Programa setuid de fora das pastas do sistema** pede captura cada vez que assume o root, mesmo quando já tinha o UID efetivo de root e só o largou por um momento.
- **Kernel compilado sem assinatura de módulos** não marca o módulo sem assinatura. A marca de módulo fora da árvore continua valendo.
- **Módulo assinado que o root carrega por um programa iniciado pelo próprio kernel** conta nas capturas da carga automática. Ele continua registrado.

## 3. Coletores estáticos, mecanismos internos e correlação

Durante cada janela de captura, o agente combina os dados de kernel com coletores estáticos executados em modo somente leitura a partir de `src/collectors/manager.py` (`collect_findings()`).

### 3.1 Árvore de processos (`src/collectors/process_tree.py`)

Constrói a hierarquia completa por `PPID`, unificando processos observados em `/proc` com processos curtos registrados pelas sondas eBPF. Para cada nó, registra `exe_path`, linha de comando (`cmd`), hash MD5 do executável lido via `/proc/<pid>/exe` (usado apenas como identificador rápido legado na árvore de processos; toda verificação criptográfica de custódia e aquisição dirigida usa exclusivamente SHA-256; lido uma vez por arquivo e com limite por captura, conforme [Limites contra exaustão de recursos (DoS) e fila fechada de comandos](seguranca-e-auditoria.md#53-limites-contra-exaustão-de-recursos-dos-e-fila-fechada-de-comandos), e, quando não é calculado, o relatório traz o motivo e o tamanho), contexto de origem SSH, usuário `sudo`, sessão `tmux`, identidade de contêiner por `cgroup` (Docker/Podman) e métricas de CPU/I/O/rede. Ao final, executa agregação recursiva em profundidade (`aggregate_stats`), propagando alertas e descartes de rede dos filhos para os ancestrais (`tree_max_score` e `tree_has_alert`) para que nenhum sinal em processo filho passe despercebido com a árvore recolhida. O início de um processo é o `starttime` de `/proc/<pid>/stat`, em ticks desde o boot (`start_ticks`): com o PID e o `boot_id`, ele identifica o processo entre capturas. `start_epoch` é o mesmo instante em forma de data, para a linha do tempo; a data da pasta `/proc/<pid>` nunca é usada, porque o kernel a refaz quando libera o cache.

### 3.2 Persistência (`src/collectors/persistence.py`) e procedência de pacotes (`src/collectors/integrity.py`)

O coletor de persistência enumera onze frentes independentes: `_collect_systemd_units`, `_collect_cron`, `_collect_startup_scripts`, `_collect_user_shell_init`, `_collect_sudoers`, `_collect_ld_preload`, `_collect_kernel_modules`, `_collect_udev_rules`, `_collect_pam_modules`, `_collect_authorized_keys` e `_collect_immutable_files`. Itens pertencentes à linha de base permanecem em severidade `Info`; a severidade sobe somente diante de indicadores concretos (execução a partir de diretórios graváveis, permissão gravável por todos, nome oculto, modificação recente ou adulteração frente ao pacote).

A procedência e integridade de cada arquivo são verificadas por `src/collectors/integrity.py` com cache por captura (`clear_cache()`) e timeout de `10` segundos por consulta:

- **Identificação do dono (`package_owner`):** resolve symlinks via `os.path.realpath()` (necessário para units em `/etc/systemd/system` que apontam para `/usr/lib/systemd/system`), consulta primeiro `rpm -qf` e, na ausência de dono no RPM, tenta `dpkg -S` testando automaticamente variantes de `usrmerge` (`/bin/` contra `/usr/bin/`, `/sbin/`, `/lib/`, `/lib64/`).
- **Verificação de adulteração (`verify_file` e `parse_verify_line`):** executa `rpm -Vf` exclusivamente quando o arquivo pertence ao banco RPM (evitando falsos resultados positivos em hosts Debian/Ubuntu). O parser trata corretamente o formato `SM5DLUGTP <tipo> <caminho>`, incluindo arquivos marcados com `%config` (`c`), `%doc` (`d`), `%ghost` (`g`), `%license` (`l`), `%readme` (`r`) e o estado `missing` (arquivo removido do disco). Quando não há gerenciador verificável, retorna `verified: None` sem rebaixar severidade.

### 3.3 Processos e threads ocultos (`src/collectors/hidden.py`)

O método compara fontes independentes em vez de confiar em uma única listagem:

- **Faixa adaptativa de PIDs (`limite_da_faixa`):** lê `/proc/sys/kernel/pid_max` e `/proc/sys/kernel/ns_last_pid`, ajustando o limite superior para o maior valor entre `65536`, `ns_last_pid + 4096` e `maior_visivel + 4096` (limitado a `pid_max`). O piso por `maior_visivel` garante cobertura mesmo após o `wraparound` de PIDs.
- **Inventário completo de tarefas (`_tarefas_conhecidas`):** lê os PIDs de `/proc` e todas as threads em `/proc/<pid>/task/`. Se `/proc` estiver ilegível, retorna `None` e aborta a comparação sem emitir falsos positivos.
- **Sondagem direta ao kernel (`_pid_existe`):** chama `os.kill(pid, 0)` para cada PID fora de `_tarefas_conhecidas`. Tanto sucesso quanto `errno.EPERM` confirmam que o processo existe no escalonador do kernel; apenas `ESRCH` indica inexistência.
- **Confirmação em duas rodadas (`CONFIRMACOES = 2`):** tanto `find_hidden_pids()` quanto `find_hidden_threads()` (que compara o campo `Threads:` de `/proc/<pid>/status` contra `len(os.listdir("/proc/<pid>/task"))`) exigem que a divergência persista em duas leituras sucessivas, filtrando processos ou threads criados ou encerrados durante a varredura. Para PIDs ocultos confirmados, `_detalhe(pid)` tenta leitura direta de `cmdline`, `comm`, `status` e `exe` (frequentemente ainda acessíveis quando a ocultação atua apenas na listagem do diretório `/proc`).

### 3.4 Indicadores de rootkit em cinco camadas (`src/collectors/rootkit.py`)

Em vez de depender de assinaturas estáticas, o coletor organiza a análise em cinco camadas independentes, identificadas internamente no código de `src/collectors/rootkit.py` como **`S1` a `S5`** (numeração própria do Sys-Inspector para os cinco sinais de detecção, não se tratando de sinais POSIX nem códigos externos do kernel; todas as funções aceitam o parâmetro `raiz` para testes unitários sobre árvores sintéticas):

- **Camada `S1` (carga de módulo fora do boot):** compara os módulos carregados com os da captura anterior. Um módulo ausente nela e presente agora, no mesmo `boot_id`, entrou no kernel entre as duas, e o achado (`Low`) traz os dois instantes. A primeira captura, um boot novo e uma captura anterior feita dentro da folga de inicialização de `300` segundos (`FOLGA_DE_BOOT_S`) são só ponto de partida, sem achado. A sonda de carga diz que programa carregou um módulo e quando, mas não qual módulo: com um só módulo novo no intervalo, a ligação é provável; com vários, o achado lista os candidatos. A data de `/sys/module/<nome>` não prova nada: o kernel a refaz quando libera o cache, e o `root` pode gravar qualquer uma. Perto do boot, o relatório diz apenas que a data é compatível com ele.
- **Camada `S2` (módulo sem pacote dono):** localiza o arquivo `.ko` correspondente ao módulo carregado (usando índice normalizado `-`/`_` por captura e conferência de `srcversion` entre `/sys/module/<nome>/srcversion` e `modinfo`) e consulta o gerenciador de pacotes para distinguir módulos oficiais da distribuição de módulos avulsos ou DKMS. Todo módulo carregado é conferido, qualquer que seja a data: aquele cujo arquivo nenhum pacote possui, que não tem arquivo em `/lib/modules` ou que difere do próprio arquivo ganha um achado próprio (`Medium`). Quando muitos estão na mesma situação, um achado agrupado traz a contagem e a causa provável de cada uma: pacote do kernel em uso removido, pacote atualizado ou kernel compilado no host; um módulo em outra situação mantém o achado próprio. Arquivo já conferido e intocado não é perguntado de novo. O agente em contêiner não pergunta, porque os pacotes da imagem não são os do kernel.
- **Camada `S3` (sequestro em espaço de usuário via `/etc/ld.so.preload`):** lê `/etc/ld.so.preload`, avalia a procedência de pacote de cada biblioteca listada (incluindo bibliotecas ausentes de pacotes ou adulteradas) e aciona `Acquirer` para preservação dirigida da amostra quando habilitado.
- **Camada `S4` (flags de `taint` do kernel):** lê a máscara global em `/proc/sys/kernel/tainted` e o marcador individual de cada módulo em `/sys/module/<nome>/taint`, decodificando os bits conforme `Documentation/admin-guide/tainted-kernels.rst` (`O` fora da árvore, `E` não assinado, `P` proprietário e correlatos), acompanhados de `srcversion` e do SHA-256 do arquivo `.ko` em disco.
- **Camada `S5` (divergência entre listas de módulos do kernel):** cruza três fontes independentes do kernel: `/proc/modules` (listagem usada por `lsmod`), `/sys/module` (considerando apenas módulos com `initstate`, excluindo módulos embutidos no kernel) e `/proc/kallsyms` (símbolos anotados com `[nome]`). Filtra anotações pertencentes a trampolins `ftrace` e programas eBPF em `/proc/kallsyms` para evitar falsos positivos gerados pelo próprio agente. Divergência entre `/sys/module` e `/proc/modules` recebe confiança `confirmed`; divergência vinda apenas de `/proc/kallsyms` recebe `probable`. É a única camada capaz de apontar um módulo de kernel ativamente escondido.

### 3.5 Forense de memória (`src/collectors/memory_forensics.py`)

Opera em modo estritamente somente leitura sobre `/proc/<pid>/maps` e `/proc/<pid>/exe`, sem pausar o processo:

- **Regiões graváveis e executáveis (`find_wx_regions`):** identifica mapeamentos com `w` e `x` simultâneos (`rwxp`). Para processos que geram código dinamicamente por natureza (`GERADORES_DE_CODIGO`: `java`, `python`, `node`, `chrome`, `firefox`, `mono`, `dotnet`, `ruby`, `perl`, `php`, `wine`, `qemu`), o achado não é descartado, mas tem a severidade reduzida com o motivo declarado.
- **Substituição ou remoção de binário (`check_executable_backing`):** compara o alvo de `/proc/<pid>/exe` (incluindo o sufixo ` (deleted)`) e o `inode` mapeado em `/proc/<pid>/maps` contra `os.stat(caminho).st_ino` no disco. Quando o caminho traz ` (deleted)` e existe um novo arquivo no mesmo caminho, o achado distingue substituição ativa (`replaced: True`) de simples remoção.
- **Bibliotecas fora de diretórios padrão (`find_foreign_libraries`):** sinaliza bibliotecas carregadas fora de `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/usr/local/lib` e `/opt`, registrando dono, permissões e integração com `Acquirer`.

### 3.6 Contas locais, postura de kernel e segurança de processo (`host_posture.py` e `process_security.py`)

- **Contas locais (`host_posture.py`):** analisa `/etc/passwd` e `/etc/shadow` com teto de `16 MiB` (`MAX_BASE_DE_CONTAS`), descartando eventual linha parcial cortada e marcando `truncated`. Sinaliza UID `0` duplicado, conta de sistema (`UID < 1000`, exceto `root`, `sync`, `shutdown`, `halt`) com shell interativo e conta com senha vazia. Por privacidade, de `/etc/shadow` extrai apenas o estado da conta (com senha, bloqueada, sem senha); nenhum hash de senha entra na captura.
- **Postura de endurecimento do kernel (`host_posture.py`):** lê 10 parâmetros `sysctl` (`kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.yama.ptrace_scope`, `kernel.unprivileged_bpf_disabled`, `kernel.modules_disabled`, `kernel.kexec_load_disabled`, `kernel.randomize_va_space`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `crypto.fips_enabled`), além de Kernel Lockdown, LSMs ativos (`AppArmor`/`SELinux`) e `/proc/cmdline`.
- **Segurança por processo (`process_security.py`):** lê `/proc/<pid>/environ` (teto `64 KiB`, valores truncados em `300` caracteres) retendo **exclusivamente** 8 variáveis de risco (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONPATH`, `PROMPT_COMMAND`, `BASH_ENV`, `HISTFILE`, `HISTSIZE`) e descartando qualquer outra variável (evitando vazamento de segredos de aplicação). Decodifica `CapEff`, `CapBnd` (conjunto limite, para o contêiner privilegiado), `NoNewPrivs` e `Seccomp` de `/proc/<pid>/status` para 9 capabilities de alto impacto (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_BPF`), atribuindo `High` às equivalentes a root e `Low` quando apenas capabilities de rede estão presentes. O processo de um usuário comum que chegou a root é um achado `High` próprio (`T1068`) quando o programa que fez a troca não é um dos programas setuid do sistema: o motor julga na hora em que o kernel registra a troca, e por isso o achado fica mesmo que o processo termine ou execute outro programa. Limites: um programa setuid em outra pasta, como `/opt`, e um `sudo` executado dentro de um contêiner também dão o achado. O poder que vem do bit setuid não é achado quando o programa já estava nas pastas do sistema ao iniciar o agente, pertence a um pacote e tem root como usuário efetivo. O programa do processo que terminou antes da leitura de `/proc/<pid>/exe` é o programa setuid do sistema cuja identidade (dispositivo, inode e geração) o kernel deu na troca de usuário; o caminho pedido não prova nada. O filho que terminou antes da leitura do programa dele, e não executou nenhum, vale pelo pai, quando nasceu depois da última execução do pai. Quando o pai já terminou, o achado é de informação, e só se um programa setuid do mesmo usuário, provado pelo kernel, estava em execução quando o filho nasceu. Compara os 6 namespaces (`user`, `mnt`, `net`, `pid`, `ipc`, `uts`) contra o PID 1 em cache de `30` segundos.

### 3.7 Inventário de pacotes, sistema e rede (`packages.py` e `system_inventory.py`)

- **`packages.py`:** coleta o inventário de pacotes RPM ou DPKG (com invalidação de cache pelo `mtime` do banco de pacotes e registro da chave de assinatura), mapeia quais arquivos de pacotes estão abertos ou mapeados por processos ativos (`arquivos_em_uso`) e cruza com sockets em escuta (`ler_sockets_em_escuta`) para priorização de vulnerabilidades no servidor.
- **`system_inventory.py`:** coleta sistema operacional, modelo de CPU (x86_64, ARM64, s390x, POWER), memória, topologia hierárquica de discos/partições/LVM/montagens, todos os FQDNs e endereços IP (incluindo túneis PtP/VPN), tabela completa de rotas IPv4 e IPv6 (`/proc/net/route`, `/proc/net/ipv6_route`), cache ARP (`/proc/net/arp`) e interfaces em modo promíscuo (`/sys/class/net/*/flags`, bit `IFF_PROMISC`).

### 3.8 Desfecho por coletor e correlação de achados

Cada coletor registra seu resultado na lista `desfecho` com um de quatro estados ([decisão D-038, conferência ativa e desfecho por coletor](decisoes-de-arquitetura.md#13-d-038-conferência-ativa-de-custódia-e-desfecho-por-coletor)): `concluido`, `incompleto` (terminou, mas alguma pasta não pôde ser listada, ou um limite declarado cortou a leitura; `nao_lidas` lista cada pasta; acima de 100 pastas, ou com um limite, não há lista, e o motivo diz isso; o arquivo acima do teto do coletor entra na mesma lista, e só o que foi encontrado nesse arquivo fica sem resposta), `falhou` (com motivo truncado em 200 caracteres) ou `nao executado` (por exemplo, quando a captura não contém árvore de processos). Pasta sem permissão não interrompe o coletor, que segue com as outras. Os coletores leem o arquivo inteiro, até tetos muito acima do que um host comum tem (2 MB por arquivo de persistência, 64 MB do `/etc/passwd`), e a evidência guarda os primeiros 8 KB e a linha do achado, quando ela vem depois (`matched_line`). Onde um teto corta, o que é do root é lido primeiro. O corte que só encurta uma lista de inventário (rotas, vizinhos, conexões por processo) é dito no próprio bloco, com o total.

Na composição final, `correlate_findings_with_processes()` associa achados aos processos capturados por três vias: PID declarado em `target` (`pid:NNNN`) ou `evidence["pid"]`, caminho citado em `evidence["reference"]` correspondendo a `exe_path` ou `cmd`, e igualdade exata entre `target` e `exe_path`.

No servidor, `src/core/correlation.py` combina eventos normalizados (ordenados por `corrected_ts`) por meio de quatro regras determinísticas:

- `rule_active_c2`: processo em diretório gravável ou interpretador com conexão de saída e sinal de risco `High` ou superior.
- `rule_persistence_after_activity`: criação de mecanismo de persistência dentro da janela de `300` segundos (`JANELA_RELACAO`) após execução suspeita no mesmo host.
- `rule_fleet_campaign`: dispara achado `High` quando o mesmo caminho em diretório gravável (`_e_caminho_gravavel`) aparece em eventos `EV_PROCESS_START` ou `EV_FINDING` de **2 ou mais** `agent_uuid` distintos. Exemplo: se `/tmp/.kworker` aparece nos agentes `uuid-A` e `uuid-B`, a regra emite `"Mesmo artefato observado em 2 hosts"`, mudando a resposta de contenção local para busca de vetor comum.
- `rule_attack_chain`: progressão envolvendo ao menos `3` táticas distintas (`MIN_TATICAS_CADEIA`) ordenadas pela sequência canônica de 12 táticas do MITRE ATT&CK.

### 3.9 Módulos de detecção plugáveis (`src/detections/`, conjunto `2026.12.8`)

Seguindo o princípio de detecção modular desacoplada do motor central ([decisão D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)), o pacote `src/detections/__init__.py` descobre e executa módulos independentes com contrato explícito (`META` com `nome`, `versao`, `descricao`, `custo` em `("captura", "ocioso")`, `precisa`, `motor_minimo` e `emite`, mais `detectar(contexto)`). Cada módulo tem versão própria, é registrado em `collector_outcome` (como `concluido`, `incompleto`, `nao executado`, `recusado` ou `falhou`) e nunca derruba os demais em caso de erro. A tabela abaixo cataloga os **18 módulos ativos** no conjunto `VERSAO_DOS_MECANISMOS = "2026.12.8"`.

| Módulo (`src/detections/`) | Custo | Técnicas ATT&CK emitidas | O que detecta |
| --- | :---: | --- | --- |
| `bit_setid.py` | `captura` | `T1548.001` | Ativação do bit `setuid` ou `setgid` (`SETID_BIT`) por processo que não seja um gerenciador de pacotes instalado em diretório do sistema. Sem permissão para mudar o modo do arquivo, o achado é uma tentativa, Low. |
| `contas_e_chaves.py` | `ocioso` | `T1136.001`, `T1098.004` | Conta criada, UID alterado ou chave pública SSH acrescentada em `authorized_keys` desde a captura anterior, comparada por arquivo, para que uma conta nova sobre uma pasta que já existia não seja acusada de chave nova (leve o suficiente para rodar no heartbeat ocioso). Até 4 MB e 20.000 chaves de cada arquivo; as chaves que a captura anterior não leu por causa desse limite aparecem dizendo isso. |
| `conteiner_privilegiado.py` | `captura` | `T1611` (só no médio) | Contêiner iniciado com `--privileged`: processo do contêiner com o `CapBnd` igual ao do PID 1 do host e Seccomp desligado, o que vale também quando o contêiner roda com usuário comum e o `CapEff` fica zerado. Um achado médio por contêiner, com o id e o runtime; o contêiner do próprio agente aparece identificado. Poder parcial (uma capability alta a mais no conjunto limite, ou só o Seccomp desligado) é informação. |
| `setid_fora_de_pacote.py` | `captura` | `T1548.001` | Arquivo com bit setuid ou setgid já presente no host e sem pacote dono. A varredura percorre as pastas de programas e as temporárias sem atravessar outros sistemas de arquivos, deixa de fora as camadas de contêiner, para em 120 segundos (resultado parcial tentado de novo em 10 minutos) e roda uma vez por dia em cada host; o arquivo já conhecido que uma varredura parcial não alcançou continua no relatório enquanto existir com o bit, com a data da varredura que o viu por último, e o desfecho fica `incompleto`, com o limite no motivo, até uma varredura terminar; mais de 500 arquivos guardados ou de 50 achados também o deixam `incompleto`, e então ficam os arquivos com os poderes do root; as pastas em que só o root grava são lidas antes das outras, e estas são lidas em rodízio, um dono por vez; no máximo 5.000 arquivos com o bit ficam guardados durante a leitura do disco (os do root primeiro), e o resto é contado no desfecho, assim como as pastas de um usuário comum acima do limite da fila; um arquivo já presente no relatório que um limite deixou de fora continua enquanto existir com o bit; a lista encontrada aparece em toda captura até a varredura seguinte. Alto em pasta que usuário comum grava (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`), médio nas demais. Medido em nove máquinas: de 5 a 39 segundos com o cache de disco frio (a mais demorada com 283 mil arquivos) e de 0,3 a 2,2 segundos depois. |
| `namespace_e_packet.py` | `captura` | `T1068` (só no alto) | Processo num namespace de usuário diferente do host com socket de pacotes bruto (`AF_PACKET`), primeiro passo das escaladas pelo código de sockets de pacote do kernel. Sem sonda nova: o módulo lê uma vez a lista de cada namespace de rede em `/proc/<pid>/net/packet` e casa os inodes com `/proc/<pid>/fd`. Alto quando o processo tem UID de usuário comum no host ou trocou de namespace durante a captura; médio nos demais casos. Processos no namespace de usuário do host (`dhclient`, `tcpdump`) ficam de fora. Medido num Leap 15.6 com `unshare -Urn` rodado por usuário comum: um achado alto, 3 milissegundos para 166 processos. |
| `credenciais.py` | `captura` | `T1552.004`, `T1555`, `T1555.003` | Abertura de chave privada, chaveiro ou banco de senhas por executável alheio ao programa dono da credencial. `scp`, `sftp`, `rsync` e `git` não são donos da chave SSH: eles iniciam o `ssh`, que a lê. Pedido sem permissão de leitura no arquivo é uma tentativa, no máximo Medium, assim como um arquivo com esse nome fora da pasta pessoal de uma conta. |
| `fuga_de_conteiner.py` | `captura` | `T1611` | Processo originado em contêiner executando troca de namespace (`setns`/`unshare`), montagem (`mount`), substituição de raiz (`pivot_root`) ou carga de módulo de kernel. |
| `pasta_temporaria.py` | `captura` | `T1059.004` (script entregue a um shell) | Programa executado de `/tmp`, `/dev/shm`, `/var/tmp` ou `/run/shm`: o executável está na pasta, ou um interpretador recebeu um programa que está nela. Gravidade média sozinho e alta com conexão para fora do host, feita durante a captura ou já aberta antes dela, ou com o arquivo já apagado; vale também para processo encerrado durante a captura. Um achado por programa: os comandos que o iniciaram (`runuser`, `timeout`, `sh -c`) ficam na evidência. Scripts de instalação iniciados pelo gerenciador de pacotes ficam de fora. |
| `primeira_execucao.py` | `captura` | Dinâmico (heurístico) | Executável observado pela primeira vez na série histórica local do host (estado persistido em `estado_dir`). |
| `root_sem_mediador.py` | `captura` | `T1068` (só no alto) | Processo root (UID real ou efetivo) com o `loginuid` de um usuário comum e sem `sudo`, `su`, `pkexec` ou outro programa setuid de pacote entre ele e o login. O `pkexec` e os outros que executam um comando como root também o explicam quando o comando roda no próprio processo deles, pela troca que o kernel registrou; uma falha num deles que entregue um shell de root por esse caminho não se distingue do uso normal. `sg` e `newgrp` trocam só o grupo, e não explicam um processo root abaixo deles. Alto quando a cadeia chega ao serviço de login (`sshd`, `lightdm` e semelhantes), menos para o que o próprio serviço executa como root antes da sessão (mensagens de `/etc/update-motd.d`, script do PAM): quando todos os processos até o serviço nasceram como root durante a captura, sem troca de usuário, eles viram um único achado de informação, com a lista; informação quando o pai original sumiu, porque o órfão de um `sudo` legítimo é igual ao de uma escalada. Quando o kernel registrou a troca para root por um programa que não é um dos programas setuid do sistema, é alto nos dois casos, e também no filho de um `sudo`. O ataque que começa num serviço sem usuário de login não é desta regra: quem o aponta é `process_security.py`. |
| `shell_reverso.py` | `captura` | `T1059.004` | Interpretador de comandos (`sh`, `bash`, `dash`, `zsh`, `python`, `perl` e equivalentes) com entrada padrão (`fd 0`) ou saída padrão (`fd 1`/`fd 2`) associada a socket de rede. |
| `utilitario_renomeado.py` | `captura` | `T1036.003` | Binário do sistema copiado com outro nome e executado fora dos diretórios padrão de programas, identificado por tamanho e `SHA-256` (com abertura sem bloqueio, verificação de arquivo regular no descritor, arquivos de até 1 GB e 30 segundos no total). |
| `yara_arquivos.py` | `captura` | Conforme regras YARA | Desligado por padrão (`forensics.yara.enabled: false`); aplica regras `.yar`/`.yara` depositadas localmente no host (`forensics.yara.rules_dir`, sem upload pelo painel web, exigindo `yara-python`) apenas sobre executáveis de processos com sinal ou em diretórios graváveis, sob tetos `max_files = 500`, `max_mb = 100`, `timeout_s = 10` e 120 segundos no total. |
| `nome_de_thread_do_kernel.py` | `captura` | `T1036` | Programa que se mostra com o nome de uma thread do kernel (`[kworker/u8:3]`), mas tem executável. Alto, ou Médio quando o executável está numa pasta de programa instalado. Entre colchetes, só conta nome que o kernel usa: alguns serviços também escrevem o título assim. |
| `execucao_na_memoria.py` | `captura` | `T1620` | Programa cujo executável é um arquivo anônimo na memória (`memfd`), sem nada em disco. Alto, com o `SHA-256` lido de `/proc/<pid>/exe`. A cópia que o `runc` e o `crun` fazem de si mesmos fica de fora, pelo conteúdo. |
| `espera_por_inspetor.py` | `captura` | sem técnica (desempenho) | Processos parados à espera de um programa que inspeciona os arquivos abertos (`fanotify` em modo que bloqueia). Uma leitura das threads por segundo durante a captura, só quando há um inspetor desses. Médio quando a espera aparece em 30% das leituras ou em leituras seguidas. Um agente que inspeciona por módulo do kernel ou eBPF não deixa esse sinal. |
| `disco_lento.py` | `captura` | sem técnica (desempenho) | Disco com tempo médio de resposta de pelo menos 20 ms e cinco vezes a mediana dos outros do mesmo tipo, com 20 operações ou mais na captura. A evidência traz WWID, LUN e modelo. O defeito dentro do storage não é visível pelo host. |
| `memoria_crescente.py` | `captura` | sem técnica (desempenho) | Memória de um programa que cresce entre capturas e cai a cada processo novo, duas vezes em 24 horas; ou que cresce por uma hora ou mais sem parar, com o prazo até acabar a memória livre. Só acompanha programa com um único processo. |

Em complemento à cadeia de custódia do agente, o servidor mantém ainda o registro nominal de acessos encadeado por `SHA-256` (`src/core/acessos.py`), registrando instante, usuário autenticado, origem, rota e ação a cada decifragem de captura, e os registros de eventos carregam **dois tempos por fato** (instante em que o evento ocorreu e instante em que foi observado na captura, reduzindo ambiguidade cronológica em investigações).

### 3.10 Conferência com os registros do kernel e eventos entre capturas

**Processo sem registro de execução (`src/core/reconciliacao.py`).** Cada processo vivo que começou entre a captura anterior e a atual deve ter o registro de execução que as sondas guardam fora da janela. Sem registro e sem perda de eventos no kernel, é achado baixo. Com perda, a conferência informa que não pode concluir. A margem é de 5 segundos no instante de início, e filhos criados por `fork` contam como explicados. Processo que nasceu e terminou entre duas capturas não entra nesta conferência.

**Eventos inferidos.** O servidor compara cada captura com a anterior do mesmo agente e acrescenta à linha do tempo o que só essa comparação mostra. O evento diz que é inferido e traz o intervalo entre as duas capturas, porque o instante não foi medido.

**Tarefas do `at`.** As filas são lidas em `/var/spool/atjobs` (SUSE), `/var/spool/at` (Red Hat e Fedora) e `/var/spool/cron/atjobs` (Debian e Ubuntu).

## 4. Sistema de sinais e pontuação de risco

O campo `anomaly_score` gravado em cada processo **não é uma nota nem uma soma de gravidade**: trata-se de um **campo de bits (bitmask)** interpretado exclusivamente por `src/core/risk.py`. Como esse número frequentemente gera dúvidas quando lido como pontuação convencional, a explicação abaixo progride do conceito intuitivo até a regra exata de computação:

1. **Analogia do painel de interruptores (nível introdutório):** imagine uma régua com 32 interruptores numerados em ordem de instalação. Cada interruptor liga ou desliga uma lâmpada independente (uma pergunta de sim ou não, como "executou de `/tmp`?" ou "processo é defunto?"). O número do interruptor (`1`, `2`, `4`, `8`, ..., `128`, ..., `2147483648`) é **apenas a posição dele na régua**, refletindo a ordem histórica em que o sinal entrou no projeto, e **nunca** o peso ou a gravidade do alerta.
2. **Representação binária e operadores bit a bit (nível técnico):** em computação, cada interruptor ocupa uma posição binária (`2^n`). Quando dois sinais disparam juntos, o agente combina suas posições com o operador `OR` bit a bit (`|`), produzindo um único inteiro compacto para armazenamento e indexação no banco. Para saber quais sinais estão ativos, `risk.decode(score)` testa cada bit com `AND` bit a bit (`score & bit`). Assim, `2 | 8 = 10` (`00001010` em binário) codifica sem ambiguidade os sinais das posições `2^1` (`unsafe_exec`) e `2^3` (`deleted_exe`).
3. **Regra determinística de classificação (`risk.level` em `src/core/risk.py`):**
   - Inteiros negativos são convertidos para `0` (evitando falsa leitura de múltiplos bits em complemento de dois).
   - A severidade base é a **maior severidade isolada** entre os sinais ativos.
   - **Regra de elevação por coincidência:** quando **dois ou mais sinais** de severidade `Medium` ou superior (`NIVEL_MINIMO_PARA_ESCALAR`) coincidem no mesmo processo, a severidade sobe um degrau (limitada a `Critical`). Sinais `Info` ou `Low` (como `cred_change`, `zombie` ou `net_error`) nunca disparam elevação.
   - **Bits desconhecidos (`unknown_bits`):** qualquer bit ligado ausente da tabela `SINAIS` é preservado e exibido na interface como sinal não reconhecido em vez de descartado em silêncio.

![Guia visual do campo de bits de risco: por que anomaly_score 10 é Critical enquanto 128 é Info](../assets/diagrams/pt-BR/07_vis_bitmask_risco.svg)

**De onde vêm números como `16777216` (`pivot_root`) e por que eles são fixos:** cada valor decimal da tabela é o resultado matemático de `2` elevado à posição do bit (`1 << n` em deslocamento binário). Por exemplo, `16777216` é exatamente `2^24` (`1 << 24`, ou `0x01000000` em hexadecimal). Ele não foi escolhido por ser "grande" nem por representar gravidade; `pivot_root` recebeu a posição `2^24` exclusivamente porque os bits `2^0` a `2^8` já pertenciam aos primeiros sinais do projeto (`unsafe_lib` a `immutable`), `2^9` a `2^21` foram ocupados pelo lote inicial de sondas eBPF (`cred_change` a `dns_query`) e `2^22` a `2^24` entraram no lote seguinte (`tls_sni`, `mount_op`, `pivot_root`), seguidos por `2^25` a `2^27` (`time_change`, `file_truncated`, `special_file`). **Cada constante é fixa e imutável por decisão arquitetônica:** como capturas históricas armazenam o inteiro bruto no banco de dados, alterar ou reutilizar a posição de um bit quebraria a decodificação retroativa de evidências já coletadas.

A tabela abaixo lista todos os **32 bits de risco** definidos em `src/core/risk.py` (expoentes `2^0` a `2^31`, inclusive), **ordenados por severidade isolada decrescente** (`Critical` até `Info`, e não por expoente crescente), com sua expressão binária (`1 << n`), valor decimal correspondente e significado:

| Posição (`1 << n`) | Valor decimal | Chave | Severidade isolada | O que o sinal indica |
| :---: | ---: | --- | :---: | --- |
| `2^20` | `1048576` | `kexec_load` | `Critical` | Troca do kernel em execução via `kexec_load` sem reinicialização completa. |
| `2^1` | `2` | `unsafe_exec` | `High` | Execução a partir de `/tmp`, `/dev/shm` ou `/var/tmp`: o próprio programa ou o script entregue a um interpretador. Caminho que é só argumento (`rm -rf /tmp/x`) não conta. |
| `2^3` | `8` | `deleted_exe` | `High` | Binário executável apagado do disco com processo ainda ativo (`T1070.004`). |
| `2^10` | `1024` | `kmod_load` | `High` | Carregamento de módulo de kernel (`init_module` / `finit_module`). |
| `2^13` | `8192` | `mem_access` | `High` | Leitura ou acesso à memória de outro processo (`ptrace` / `process_vm_readv`). |
| `2^15` | `32768` | `exec_mem_grant` | `High` | `mprotect` concedeu permissão de execução a página de memória. |
| `2^16` | `65536` | `bpf_use` | `High` | Uso de `bpf()` por processo distinto do próprio agente. |
| `2^19` | `524288` | `ns_change` | `High` | Troca de namespace (`setns` / `unshare`). |
| `2^24` | `16777216` | `pivot_root` | `High` | Substituição da raiz do sistema de arquivos (`pivot_root`). |
| `2^0` | `1` | `unsafe_lib` | `Medium` | Biblioteca carregada fora dos diretórios padrão do sistema. |
| `2^5` | `32` | `gpu_miner` | `Medium` | Padrão de mineração ou uso anômalo de dispositivo GPU. |
| `2^8` | `256` | `immutable` | `Medium` | Arquivo com atributo imutável (`+i`). |
| `2^28` | `268435456` | `execveat` | `Medium` | Execução a partir de descritor de arquivo aberto (`execveat`, ATT&CK `T1620`). |
| `2^29` | `536870912` | `setid_bit` | `Medium` | Ativação de bit `setuid` ou `setgid` via `chmod`/`fchmodat` (ATT&CK `T1548.001`). |
| `2^2` | `4` | `net_tool` | `Low` | Utilitário de transferência ou túnel de rede (`netcat` e equivalentes). |
| `2^30` | `1073741824` | `kernel_primitive` | `Low` | Criação de `io_uring` ou `userfaultfd` pelo processo. |
| `2^6` | `64` | `net_error` | `Low` | Retransmissões ou descartes TCP no processo ou na subárvore. |
| `2^11` | `2048` | `new_listener` | `Low` | Socket associado a porta de escuta via `bind()`. |
| `2^12` | `4096` | `accepted_conn` | `Low` | Conexão TCP de entrada aceita via `inet_csk_accept`. |
| `2^14` | `16384` | `memfd_create` | `Low` | Criação de descritor de arquivo anônimo em memória. |
| `2^17` | `131072` | `file_deleted` | `Low` | Remoção de arquivo (`vfs_unlink`). |
| `2^18` | `262144` | `file_renamed` | `Low` | Renomeação de arquivo (`vfs_rename`). |
| `2^23` | `8388608` | `mount_op` | `Low` | Operação `mount()` executada pelo processo. |
| `2^25` | `33554432` | `time_change` | `Low` | Alteração de data de arquivo (`utimensat`, `T1070.006`). |
| `2^26` | `67108864` | `file_truncated` | `Low` | Zeramento ou corte de arquivo (`truncate`/`ftruncate`, `T1070.002`). |
| `2^27` | `134217728` | `special_file` | `Low` | Criação de arquivo especial (`mknod`/`mknodat`). |
| `2^31` | `2147483648` | `ns_child` | `Low` | Processo criado em namespace novo (`clone` / `clone3`). Quem chama continua onde estava; `systemd`, runtimes de contêiner e navegadores fazem isso na rotina. |
| `2^4` | `16` | `inspector` | `Info` | Processo identificado como ferramenta EDR/AV presente no host. |
| `2^7` | `128` | `zombie` | `Info` | Processo encerrado aguardando coleta do status pelo processo pai. |
| `2^9` | `512` | `cred_change` | `Info` | Troca de UID via `commit_creds` (comum em `sudo`/`su`/serviços). |
| `2^21` | `2097152` | `dns_query` | `Info` | Consulta DNS capturada no pacote UDP. |
| `2^22` | `4194304` | `tls_sni` | `Info` | Nome do servidor (SNI) observado no ClientHello TLS. |

## 5. Aquisição dirigida de evidências

O módulo `src/core/acquisition.py` implementa a aquisição dirigida (`Acquirer`), instanciada uma vez por captura em `collect_findings()` para que o orçamento de bytes nunca acumule entre execuções ([decisão D-015, prevenção de emudecimento do agente](decisoes-de-arquitetura.md#2-d-015-o-agente-que-emudece-é-pior-que-o-agente-que-encerra) e [decisão D-032, aquisição dirigida](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)). A aquisição vem **desligada por padrão** (`forensics.acquisition.enabled: false`), pois habilitá-la passa a gravar amostras no host inspecionado.

Todos os limites da tabela abaixo são **padrões arquitetônicos configuráveis** em `conf/config.yaml` (dicionário `PADRAO` em `src/core/acquisition.py`), não sendo limites impostos pelo kernel Linux nem por normas externas:

| Parâmetro (`forensics.acquisition`) | Valor padrão | Origem do limite | Finalidade |
| --- | ---: | --- | --- |
| `enabled` | `false` | Decisão arquitetônica de segurança operacional | Evita que uma atualização do agente passe a gravar arquivos no host inspecionado sem autorização explícita do operador. |
| `excerpt_bytes` | `4.096` B (`4 KiB`) | Decisão arquitetônica de payload | Dimensionado para capturar cabeçalho ELF (64 bytes), início de shellcode e primeiras strings legíveis em Base64 sem inflar o transporte store-and-forward. |
| `hash_max_bytes` | `16.777.216` B (`16 MiB`) | Decisão arquitetônica de proteção de I/O | Impede que o agente leia arquivos de gigabytes no disco do alvo apenas para calcular SHA-256; acima desse teto, declara `hash_scope = "excerpt"`. |
| `copy_max_bytes` | `262.144` B (`256 KiB`) | Decisão arquitetônica ([D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)) | Permite preservar cópia integral (`CUSTODY_FULL`) de scripts, bibliotecas pequenas e binários enxutos sem copiar artefatos grandes no host. |
| `capture_max_bytes` | `4.194.304` B (`4 MiB`) | Decisão arquitetônica de contenção ([D-015](decisoes-de-arquitetura.md#2-d-015-o-agente-que-emudece-é-pior-que-o-agente-que-encerra)) | Impede que um host com centenas de achados multiplique o teto individual e sature disco ou rede; renovado a cada captura. |
| `read_max_bytes` | `268.435.456` B (`256 MiB`) | Decisão arquitetônica de proteção de I/O | Conta o que é lido na captura inteira para calcular os hashes; acima dele, o hash cobre só o recorte e a custódia diz `excerpt`. Deste orçamento e do `capture_max_bytes`, um usuário comum usa no máximo um quarto, e todos os comuns juntos, três quartos: o resto fica para objetos de root. |
| `dir` | `/var/lib/sys-inspector/acquired` | Convenção FHS do projeto | Separa amostras preservadas em diretório de estado com permissão restrita (`0700`; cópias em `0400`). |

![Diagrama de atividades UML da aquisição dirigida de evidências, guardas TOCTOU, orçamento e escopos de hash](../assets/diagrams/pt-BR/03_uml_ativ_aquisicao_dirigida.svg)

Para impedir que um atacante explore o próprio coletor para travar o agente (por exemplo, inserindo um FIFO em `/etc/ld.so.preload` ou em caminho mapeado), a abertura de arquivos combina duas camadas de proteção: primeiro, `acquire_file()` faz uma recusa antecipada via `os.stat()` e `stat.S_ISREG` antes de abrir o caminho; em seguida, `_abre_regular()` fecha a condição de corrida TOCTOU abrindo o arquivo com `os.open(..., os.O_RDONLY | os.O_NONBLOCK)` (impedindo bloqueio indefinido caso o alvo tenha sido trocado por um FIFO) e revalidando `stat.S_ISREG` via `os.fstat(fd)` sobre o descritor já aberto (repetido na reabertura para cópia).

A função `_digere()` calcula o SHA-256 e extrai o recorte em passada única, declarando sempre o escopo exato do hash em `hash_scope`:

- `full`: o objeto inteiro foi lido dentro de `hash_max_bytes` e o SHA-256 identifica o objeto completo.
- `excerpt`: o objeto excedeu `hash_max_bytes`; o SHA-256 cobre apenas o recorte de `excerpt_bytes`.
- `prefix`: o objeto tinha tamanho desconhecido (`0`, como em entradas de `/proc`) e a leitura foi interrompida no teto.

Quando um arquivo regular cabe em `copy_max_bytes` e no orçamento restante, `acquire_file()` reabre o arquivo com as mesmas guardas de `_abre_regular()`, grava a cópia com nome `<sha256[:16]>-<basename>` em modo `0400` e calcula `copy_sha256` sobre os bytes efetivamente gravados. Se o arquivo mudou no disco entre o cálculo do hash inicial e a cópia, o registro marca `copy_mismatch: true`.

Para regiões de memória sinalizadas (como regiões `rwxp`), `acquire_memory_region()` lê diretamente `/proc/<pid>/mem` a partir do endereço inicial até o final, sem injetar módulo de kernel nem interromper a execução do processo, retornando nível `CUSTODY_HASH` (sem cópia integral em disco).

## 6. Cadeia de custódia, criptografia, relógio, retenção e auditoria offline

A confidencialidade da captura protege o conteúdo em trânsito e em repouso, mas não comprova por si só integridade, origem nem completude da série histórica. O Sys-Inspector trata esses requisitos em quatro camadas coordenadas (`src/core/custody.py`, `src/core/crypto.py`, `src/core/clock.py` e `src/core/retention.py`).

### 6.1 Registro de custódia e identidade persistente do agente

Antes da cifragem, `build_for_capture()` normaliza o payload em JSON canônico (`canonical_bytes`: passagem por `json.loads(json.dumps(payload, default=str))` seguida de `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`) para garantir que chaves inteiras de PID produzam exatamente os mesmos bytes antes da cifragem e após a decifragem. Em seguida, gera o `CustodyRecord`:

```json
{
  "digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "previous_digest": "0000000000000000000000000000000000000000000000000000000000000000",
  "algorithm": "sha256",
  "agent_uuid": "8c5d0b41-4c72-4a91-9f3a-1b8f2b1c9d01",
  "collector_version": "2.1.0",
  "captured_at": 1764496800.123,
  "captured_at_utc": "2026-11-30T10:00:00Z",
  "boot_id": "2c8a9ee1-71ba-4fe1-9df0-828b2c08c6b0",
  "machine_id": "4f3e2d1c0b9a8f7e6d5c4b3a29181716",
  "hostname": "srv-linux-01",
  "case_id": "INC-2026-041",
  "operator": "equipe-dfir",
  "agent_key_fingerprint": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "agent_key_event": "existing",
  "timestamp_authority": null,
  "signature": "<base64-rsa-pss-sha256>",
  "signature_algorithm": "rsa-pss-sha256"
}
```

A identidade de assinatura do agente (par **RSA-3072**, chave privada criada com `os.open(..., 0o600)` desde o primeiro byte via `grava_privado()`) reside no diretório de estado, ao lado do banco local e do `.agent_id`, para sobreviver a reimplantação do pacote ou recriação de `/etc/sys-inspector`. Caso exista um par legado no diretório de configuração, `ensure_agent_identity()` copia o par preservando a mesma impressão digital (`IDENTITY_MIGRATED`). A criação de chave nova (`IDENTITY_CREATED`) emite alerta em log e fica explicitamente registrada na captura. A versão `collector_version` provém exclusivamente de `src/version.py` ([decisão D-018, fonte única de versão](decisoes-de-arquitetura.md#3-d-018-fonte-única-de-versão)).

### 6.2 Cifragem híbrida e limite de descompressão

Em `src/core/crypto.py`, `encrypt_data()` aplica compressão `zlib` (nível 6, prefixo `SIZ1` quando reduz o tamanho) antes da cifragem autenticada com chave efêmera aleatória de 256 bits em **AES-256-GCM** (IV de 12 bytes). A chave de sessão é envelopada com a chave pública **RSA-4096** do analista usando **OAEP com MGF1-SHA256**. O envelope armazenado tem quatro campos em Base64:

```json
{
  "enc_session_key": "<base64-rsa-4096-oaep-sha256(aes256_key)>",
  "iv": "<base64-12-bytes-nonce>",
  "ciphertext": "<base64-aes-256-gcm(SIZ1 + zlib(payload))>",
  "tag": "<base64-16-bytes-gcm-auth-tag>"
}
```

O agente nunca precisa da chave privada do analista, garantindo armazenamento local sem capacidade de leitura das capturas no host inspecionado. Na decifragem no servidor (`decrypt_data()`), `descomprime_com_teto()` limita a descompressão `zlib` a `MAX_DESCOMPRIMIDO = 512 MiB` (`536.870.912` bytes), impedindo que um agente comprometido explore bombas de descompressão contra a memória do servidor.

### 6.3 Conferência na ingestão, conferência de série e retenção por lápide

![Diagrama de estados UML da identidade de assinatura do agente, conferência na ingestão e retenção por lápide](../assets/diagrams/pt-BR/04_uml_estados_cadeia_custodia.svg)

Ao gravar cada captura, o servidor executa `conferir_na_ingestao()`, avaliando quatro dimensões independentes sem jamais descartar silenciosamente uma captura com problema:

- **Conteúdo:** `ok`, `divergente` (SHA-256 recalculado difere de `digest`), `falha ao decifrar` (o servidor possui a chave privada, mas o envelope falhou na decifragem ou autenticação GCM) ou `nao conferido (sem a chave do analista)`.
- **Elo da cadeia:** `primeira captura` (`GENESIS` sem captura anterior no servidor), `ok` (`previous_digest` coincide com o `digest` anterior), `cadeia reiniciada` (`GENESIS` recebido quando o servidor já guarda capturas anteriores), `anterior nao guardada aqui` ou `quebrado`.
- **Continuidade da chave:** `ok`, `chave nova declarada` (troca acompanhada de `agent_key_event == "created"`), `trocada, com a troca assinada pela chave anterior` (`agent_key_event == "changed"`, com a declaração em `agent_key_change`), `trocada sem declaracao` (troca silenciosa registrada como problema) ou `sem impressao digital`.
- **Assinatura RSA-PSS verificada no servidor (`src/core/chaves_agentes.py`):** a partir da `v2.0.0`, o servidor mantém o registro de chaves públicas de assinatura dos agentes na tabela `agent_signing_keys` (rejeitando chaves RSA abaixo de `2048` bits ou arquivos PEM maiores que `16 KiB`) e verifica criptograficamente a assinatura `rsa-pss-sha256` na ingestão. O cadastro ocorre de forma explícita (`sys-inspector --mode server --register-agent-key <UUID> <PEM>`), pelo `init-agent`, antes da primeira captura (`provisionamento`), ou por confiança no primeiro uso (`tofu`), que exige simultaneamente a impressão digital no registro de custódia e prova de posse (assinatura válida com a chave enviada). Uma chave divergente da cadastrada **nunca substitui a anterior**: a captura é sinalizada como `key_mismatch`, a nova chave fica pendente e somente o administrador pode aprovar a troca (`--approve-agent-key <UUID>`, consultável por `--list-agent-keys`). A exceção é a troca assinada pela chave cadastrada, quando esta ficava em arquivo: o servidor a aceita, registra e guarda a chave anterior para conferir as capturas antigas. Com a chave no TPM 2.0 (`security.agent_key_store: "tpm"`), a assinatura é `ecdsa-p256-sha256`, e o campo `signature_algorithm` do registro diz qual foi usada.
- **Carimbo de tempo externo RFC 3161 opcional (`src/core/carimbo_tempo.py`):** desligado por padrão (`custody.tsa.enabled: false`) para não depender de rede externa em ambientes isolados. Quando habilitado, o servidor carimba em fila assíncrona o `SHA-256` do registro de custódia já assinado pelo agente (cobrindo `digest`, cadeia `previous_digest` e assinatura). O pedido `TimeStampReq` é montado em DER sem novas dependências, não segue redirecionamento (TLS `1.2+` quando o endereço é `https`; `http` também é aceito, porque o pedido leva só o resumo), exige correspondência estrita do `nonce` no `TSTInfo` (recusando `TSTInfo` malformado com `ErroDeCarimbo`), grava o token em modo `0600` e permite verificação offline do `digest` e da assinatura da TSA via `openssl ts -verify`. O estado completo aparece na aba **Coleta e Custódia**, na tela `/custodia`, na certidão de custódia (`src/reports/`) e na exportação **CASE/UCO** (`DigitalSignatureInfoFacet`).

Para validar a série histórica completa, `conferir_serie()` combina `verify_chain()` com o rastreamento da última impressão digital conhecida, detectando trocas de chave mesmo quando há registros intermediários sem impressão digital.

**Perda declarada.** Quando a fila local do agente passa do limite em disco (`storage.max_pending_mb`), a captura mais antiga perde o conteúdo, primeiro entre as já entregues que o servidor ainda não confirmou ter gravado, mas o registro de custódia, já assinado, segue para o servidor com o motivo. A tela `/custodia` mostra a captura como perdida no agente, com o resumo dos achados, e a série continua conferível. Uma falta sem declaração continua sendo ruptura. O servidor recusa a declaração de perda de uma captura que ele já guarda. A captura que o servidor recebe e não consegue gravar continua na fila dele, com o conteúdo, e é tentada de novo por cerca de um dia; gravada depois das seguintes, ela volta ao seu lugar na série.

A política de retenção (`src/core/retention.py`) opera em dois modos declarados no relatório:

- **`forensic`:** nenhum payload é removido (`RetentionPolicy.apply()` retorna `purged: 0`).
- **`security` (padrão):** aplica tetos combinados por tipo de captura (completa: `max_age_days = 90`, `max_total_mb = 10240`, `max_per_agent = 500`; escalada: 365, 4096, 200; cenário: 30, 2048, 100; batimentos ociosos: 7 dias). A remoção automática vem ligada só para os batimentos ociosos; os demais tipos dependem de `auto: true` ou da tela `/retencao`. Nunca executa `DELETE` bruto sobre a tabela `snapshots`. O conteúdo cifrado é substituído pelo marcador `TOMBSTONE` com registro de `purged_at`, preservando `digest`, `previous_digest`, `signature`, `agent_key_fingerprint` e carimbos para que a cadeia continue verificável ponta a ponta.

Os eventos da Linha do tempo não fazem parte da cadeia: são tirados das capturas quando elas chegam. No modo `security`, os recebidos há mais de `retention.events_max_age_days` (365 dias de fábrica) são apagados; o prazo conta do recebimento, pelo relógio do servidor, e não da data que o host escreveu; no modo `forensic`, nenhum. Quem precisa da linha do tempo por mais tempo aumenta o prazo ou usa `0`, que guarda todos.

### 6.4 Medição de desvio de relógio

O módulo `src/core/clock.py` implementa a [decisão D-019 (tempo comparável como requisito pericial)](decisoes-de-arquitetura.md#4-d-019-tempo-comparável-é-requisito-pericial): consulta `chronyc tracking` (timeout de `3` segundos) e registra o desvio em segundos (`offset > 0` indica relógio do host adiantado; `offset < 0`, atrasado). O instante corrigido usado em linhas do tempo e correlação é `corrected_ts = ts - offset`. A medição distingue explicitamente três estados: medido com valor diferente de zero, medido igual a `0.0` (`measured: true`) e não medido por ausência do `chrony` (`measured: false`, `source: "unavailable"`).

As datas dos eventos vêm do host. Um desvio impossível é recusado e declarado, e a entrega atrasada mantém a data. Limite conhecido: um host que escreve data antiga sem declarar desvio continua com o evento na data que escreveu. A retenção da linha do tempo não usa essa data, e sim o instante em que o servidor recebeu a captura, então o evento não é apagado antes da hora.

### 6.5 Procedimento reproduzível de verificação independente (auditoria offline)

Para validar a evidência sem confiar na interface do servidor, o auditor reúne três insumos:

- **`payload.json`:** conteúdo decifrado do snapshot, obtido no servidor via `sys-inspector --decrypt-snapshot <ID>` (usando a chave privada do analista configurada no servidor; detalhes de operação de CLI constam no Manual de Instalação, Configuração e Operação, Documento 2).
- **`custody.json`:** registro `CustodyRecord` extraído da coluna de custódia do mesmo snapshot no banco do servidor (`SQLite` ou `PostgreSQL`).
- **`agent_public_key.pem`:** chave pública RSA-3072 do agente, obtida por canal separado a partir do diretório de estado do host inspecionado (por padrão `/var/lib/sys-inspector/agent_public_key.pem`, ao lado do banco local e do `.agent_id`).

Com os três insumos em mãos, quatro verificações independentes validam integralmente a peça:

1. **Conferir a impressão digital da chave pública:** exportar `agent_public_key.pem` para DER (`SubjectPublicKeyInfo`), calcular o SHA-256 e confirmar igualdade com `agent_key_fingerprint`.

```python
import hashlib
from cryptography.hazmat.primitives import serialization

with open("agent_public_key.pem", "rb") as fh:
    pub = serialization.load_pem_public_key(fh.read())
der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
fingerprint = "sha256:" + hashlib.sha256(der).hexdigest()
assert fingerprint == custody["agent_key_fingerprint"]
```

2. **Recalcular o digest canônico do payload:** aplicar a normalização JSON (`json.loads(json.dumps(payload, default=str))`) e serializar com `sort_keys=True`, `separators=(",", ":")` e `ensure_ascii=False` em UTF-8; confirmar igualdade com `custody["digest"]`.

```python
import hashlib, json

def canonical_bytes(obj):
    normalized = json.loads(json.dumps(obj, default=str))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

assert hashlib.sha256(canonical_bytes(payload)).hexdigest() == custody["digest"]
```

3. **Validar a assinatura RSA-PSS do registro de custódia:** remover exclusivamente `"signature"` e `"signature_algorithm"` do `CustodyRecord`, serializar o dicionário restante com `canonical_bytes()` e verificar a assinatura decodificada de Base64 usando **RSA-PSS** com `MGF1(SHA-256)` e `salt_length = PSS.MAX_LENGTH`.

```python
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

unsigned = {k: v for k, v in custody.items() if k not in ("signature", "signature_algorithm")}
sig = base64.b64decode(custody["signature"])
pub.verify(
    sig,
    canonical_bytes(unsigned),
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256(),
)
```

4. **Auditar a completude da série histórica (incluindo lápides):** ordenar os registros cronologicamente por agente e conferir o encadeamento a partir de `GENESIS` (`64` zeros) e a continuidade da chave de assinatura.

```python
GENESIS = "0" * 64
last_fp = None
for i, rec in enumerate(records):
    expected_prev = GENESIS if i == 0 else records[i - 1]["digest"]
    assert rec["previous_digest"] == expected_prev, f"chain break at index {i}"
    fp = rec.get("agent_key_fingerprint")
    if fp and last_fp and fp != last_fp:
        assert rec.get("agent_key_event") == "created", f"undeclared key change at index {i}"
    if fp:
        last_fp = fp
```

## 7. Contrato de resposta do achado e modelo de domínio

Todos os coletores do Sys-Inspector emitem ocorrências normalizadas segundo a classe `Finding` (`src/core/findings.py`), impedindo que heurísticas sejam apresentadas no mesmo plano que fatos verificados. Os sete módulos emissores de `Finding` na versão `2.1.0` são:

| Módulo emissor | Origem (`source`) | Exemplos concretos de achados emitidos |
| --- | --- | --- |
| `src/collectors/persistence.py` | `persistence` | Unit systemd executando de `/tmp`, entrada `cron` gravável por todos, regra `sudoers` com `NOPASSWD`, linha suspeita em `authorized_keys`. |
| `src/collectors/hidden.py` | `heuristic` | `Processo ativo ausente da listagem de /proc (PID N)` (`High`, `probable`) e `Contagem de threads divergente no PID N` (`Medium`, `heuristic`). |
| `src/collectors/rootkit.py` | `heuristic` | Módulo em `/sys/module` ausente de `/proc/modules` (`S5`, `confirmed`), biblioteca em `/etc/ld.so.preload` fora de pacote (`S3`), `Kernel tainted por modulo de procedencia irregular` (`S4`). |
| `src/collectors/memory_forensics.py` | `heuristic` | Região `rwxp` em binário compilado (`High`, `probable`), executável substituído em disco (`High`, `probable`), biblioteca carregada fora dos diretórios do sistema (`Medium`). |
| `src/collectors/host_posture.py` | `heuristic` | Conta com UID `0` duplicado (`High`, `confirmed`), conta de sistema com shell interativo (`Medium`, `confirmed`), `sysctl` de endurecimento relaxado (`Low`/`Medium`). |
| `src/collectors/process_security.py` | `heuristic` | `LD_PRELOAD` ou `LD_AUDIT` no ambiente do processo (`High`, `confirmed`), conta não root com `CAP_SYS_ADMIN` (`High`, `confirmed`), divergência de namespace frente ao PID 1. |
| `src/core/correlation.py` | `heuristic` | `rule_active_c2`, `rule_persistence_after_activity`, `rule_fleet_campaign` e `rule_attack_chain` (conclusões derivadas no servidor sobre eventos normalizados). |

![Diagrama de classes UML do modelo de domínio forense e contrato de resposta](../assets/diagrams/pt-BR/05_uml_classes_modelo_evidencia.svg)

### 7.1 Escala única de severidade (`SEVERITY_ORDER`)

Todo achado e todo processo decodificado por `risk.py` usam a mesma escala de cinco níveis, definindo tanto a priorização na fila do analista quanto quais achados disparam escalada e marcas nos calendários:

| Nível (`rank`) | Critério técnico de enquadramento | Exemplos concretos nos coletores | Comportamento no sistema e ação esperada |
| --- | --- | --- | --- |
| **`Critical` (`4`)** | Evidência forte de comprometimento ativo, alteração direta de kernel ou combinação de múltiplos sinais graves (`High` + coincidência). | `kexec_load`, divergência grave de módulo de kernel oculto, correlação de cadeia de ataque (`3+` táticas), binário apagado rodando de `/dev/shm` (`2 + 8`). | Topo da fila, acende alerta crítico, entra na escalada e nos calendários. Exige triagem imediata e preservação antes de contenção. |
| **`High` (`3`)** | Indicador direto de técnica ofensiva sem explicação rotineira comum ou privilégio equivalente a root sem mediação esperada. | Processo oculto em `/proc`, região `rwxp` em binário compilado, binário substituído no disco, `LD_PRELOAD` fora de pacote, UID `0` duplicado, `CAP_SYS_ADMIN` em conta não root. | Acende atenção imediata (`NIVEL_ATENCAO = High`), entra na escalada e nos calendários. Exige validação urgente pelo analista. |
| **`Medium` (`2`)** | Indicador relevante que pode ter explicação operacional legítima, exigindo cruzamento de contexto. | Biblioteca fora dos diretórios padrão, arquivo imutável (`+i`) em diretório gravável, divergência de contagem de threads, parâmetro de endurecimento desativado. | Piso para marcas de mudança nos calendários (`Δ`, `≠`, `⚠`), para continuação da cadeia de escalada e para a regra de coincidência em `risk.py`. |
| **`Low` (`1`)** | Atividade comum em administração que também participa de fases iniciais de ataque ou anti-forense. | Módulo carregado após 300 s do boot, `rwxp` em processo JIT (`java`/`python`), utilitário de rede (`netcat`), porta nova em escuta, `utimensat`, `truncate`, falhas TCP. | Visível na captura e nos filtros; excluído das marcas de desvio dos calendários e da escalada para evitar ruído operacional. |
| **`Info` (`0`)** | Inventário, linha de base legítima ou metadado contextual sem indício isolado de anomalia. | Units systemd e cron de pacotes íntegros, consultas DNS/SNI registradas, `cred_change` isolado, processo `zombie`, EDR/AV identificado (`inspector`). | Serve como linha de base e contexto de investigação; omitido das faixas de alerta dos calendários. |

### 7.2 Escalas de confiança (`confidence`), custódia (`custody`) e encaminhamento (`referral`)

Em uma triagem forense distribuída, a severidade sozinha não basta para orientar a decisão: um achado `High` gerado por uma regra comportamental exige abordagem distinta de um achado `High` comprovado por divergência direta no kernel, assim como um artefato cuja cópia integral foi preservada dispensa retorno imediato ao host. As quatro dimensões complementares da tabela abaixo separam explicitamente o grau de certeza (`confidence`), o que foi preservado (`custody`), qual análise externa encerra a investigação (`referral`) e como o achado é identificado ao longo do tempo (`fingerprint`):

| Dimensão | Valores possíveis | Significado técnico e critério de atribuição |
| --- | --- | --- |
| **`confidence`** | `confirmed`, `probable`, `heuristic` | `confirmed`: fato diretamente verificado em disco, `/proc` ou `/sys` (ex.: divergência `/sys/module` vs `/proc/modules`, conta UID `0` duplicada). `probable`: forte indício coerente confirmado em múltiplas leituras, ainda dependente de confirmação externa (ex.: PID oculto em duas rodadas, região `rwxp` anônima). `heuristic`: regra comportamental com falsos positivos conhecidos (ex.: divergência de threads, utilitário de rede). |
| **`custody`** | `none`, `metadata`, `hash`, `full` | `none`: nada preservado do objeto (ex.: evento puramente volátil ou aquisição desligada). `metadata`: apenas metadados observados (caminho, permissões, dono, `mtime`, PID). `hash`: metadados + SHA-256 com `hash_scope` declarado + recorte Base64 (`<= 4 KiB`). `full`: metadados + SHA-256 + recorte + cópia integral em `/var/lib/sys-inspector/acquired/` (`<= 256 KiB`, modo `0400`, com `copy_sha256`). |
| **`referral`** | `analysis`, `reason`, `object` (ou vazio `{}`) | Os três campos são obrigatórios juntos via `make_referral()`. Presente quando a prova definitiva exige análise fora do escopo do agente (ex.: dump de memória de um PID específico); vazio quando o achado se conclui no alcance da triagem. |
| **`fingerprint`** | SHA-256 truncado em 16 caracteres hex | Calculado sobre `source\|category\|title\|target`, estável entre capturas para deduplicação e correlação entre hosts. |

Exemplo estrutural de um `Finding` completo com aquisição dirigida e encaminhamento:

```json
{
  "fingerprint": "a4f91c2e7b08d311",
  "title": "Regiao de memoria gravavel e executavel (PID 4182)",
  "severity": "High",
  "rank": 3,
  "source": "heuristic",
  "category": "memory",
  "target": "pid:4182",
  "description": "Processo compilado possui regiao rwxp anonima em memoria.",
  "evidence": {
    "pid": 4182,
    "region": "7f9a1c000000-7f9a1c020000",
    "perms": "rwxp",
    "size": 131072
  },
  "technique": "T1055",
  "references": [],
  "recommendation": "Preservar a memoria do processo antes de qualquer contencao.",
  "confidence": "probable",
  "custody": {
    "level": "hash",
    "acquired": true,
    "pid": 4182,
    "region": "7f9a1c000000-7f9a1c020000",
    "size": 131072,
    "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "hash_scope": "full",
    "hash_bytes": 131072,
    "excerpt_b64": "<base64-4096-bytes>",
    "excerpt_bytes": 4096,
    "truncated": true,
    "acquired_at": 1764496800
  },
  "referral": {
    "analysis": "Aquisicao e analise de imagem de memoria",
    "reason": "Regiao rwxp anonima pode conter codigo injetado que desaparece ao encerrar o processo.",
    "object": "pid:4182 regiao 7f9a1c000000-7f9a1c020000"
  }
}
```

## 8. Ordem de volatilidade (RFC 3227), falsos positivos e vetores de evasão

A RFC 3227 estabelece que evidências digitais devem ser coletadas da camada mais volátil (que desaparece em milissegundos ou ao encerrar o processo) para a mais persistente (disco e armazenamento remoto). O diagrama abaixo apresenta lado a lado o alcance do Sys-Inspector em cada camada da RFC 3227 e as cinco camadas aninhadas que protegem o envelope de cada captura até o servidor.

![Anatomia visual da cobertura por camada de volatilidade RFC 3227 e do envelope criptográfico de custódia](../assets/diagrams/pt-BR/06_vis_volatilidade_envelope.svg)

### 8.1 Posicionamento frente às camadas da RFC 3227

A cobertura do Sys-Inspector equilibra dois objetivos concorrentes: capturar o máximo de contexto volátil de processos e rede em tempo de execução (via 85 sondas eBPF e coletores em `/proc`) sem exigir módulos invasivos de dump integral de memória nem gerar tráfego massivo. A tabela abaixo detalha o que é coberto e qual limitação permanece em cada camada:

| Camada da RFC 3227 | Cobertura atual (`v2.1.0`) | Limitação técnica conhecida |
| --- | --- | --- |
| Registradores, cache e memória RAM | Aponta regiões `rwxp` e processos ocultos; aquisição dirigida opcional de região específica (`/proc/<pid>/mem`) e encaminhamento estruturado (`referral`). | Captura integral de RAM (LiME) e análise de imagem de memória (Volatility) estão deliberadamente fora de escopo ([decisão D-027](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [decisão D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)). |
| Tabela de processos, rede volátil, rotas e ARP | 85 sondas eBPF, árvore de processos, rotas IPv4/IPv6, cache ARP, interfaces promíscuas e sockets em escuta associados a pacotes. | Em modo `captura`, eventos fora da janela não são observados; em tracepoints de rede (`SoftIRQ`), o PID atribuído pode não corresponder ao processo originador. |
| Sistemas de arquivos temporários | Detecta execução em `/tmp`, `/dev/shm`, `/var/tmp` e `/run/user` e preserva recorte ou cópia pequena via `Acquirer`. | Não gera imagem nem cópia integral desses sistemas de arquivos. |
| Disco e integridade de pacotes | Verificação `rpm -qf`/`rpm -Vf`, inventário RPM/DPKG e aquisição dirigida sob orçamento. | Verificação completa de integridade por arquivo em `dpkg` e captura de imagem de disco não estão implementadas nesta versão. |
| Relógio e cadeia de custódia | Desvio via `chronyc`, digest canônico SHA-256, assinatura RSA-3072 PSS verificada no servidor (`chaves_agentes.py`), encadeamento com lápide e carimbo RFC 3161 opcional (`carimbo_tempo.py`). | Carimbo de tempo externo RFC 3161 (`custody.tsa`) vem desligado por padrão para preservar operação offline; sem `chrony`, o desvio permanece `measured: false`. |

### 8.2 Matriz de falsos positivos conhecidos (ISO/IEC 27042)

A ISO/IEC 27042 exige que métodos de exame e análise declarem explicitamente suas fontes conhecidas de erro ou ambiguidade. Em ambientes Linux legítimos, diversos mecanismos operacionais produzem sinais idênticos aos observados em incidentes (como módulos DKMS fora de pacote ou compiladores JIT usando memória `rwxp`). Em vez de ocultar esses casos, o Sys-Inspector preserva a observação com severidade calibrada e contexto explicativo:

| Módulo / Sinal | Comportamento legítimo que dispara o sinal | Tratamento implementado na ferramenta |
| --- | --- | --- |
| `rootkit.py` (S1: carga fora do boot) | Automontagem USB, sistemas de arquivos sob demanda e drivers carregados após 300 s do boot. | Severidade `Low` com nome do módulo e contexto, sem acusar comprometimento. |
| `rootkit.py` (S2: módulo sem pacote / S4: `taint`) | Módulos DKMS, VirtualBox, drivers NVIDIA ou módulos compilados localmente. | Declara `srcversion`, SHA-256 e flag de `taint` (`P` proprietário em `Info`) para validação contra o inventário. |
| `memory_forensics.py` (W+X) | Compiladores JIT de Java, Python, Node.js, navegadores, .NET e QEMU. | Severidade reduzida com explicação do gerador de código, preservando o achado na captura. |
| `risk.py` (`cred_change`, `memfd_create`, `mount_op`, `file_deleted`, `time_change`, `file_truncated`) | Rotina normal de `sudo`, `systemd`, `logrotate` (`copytruncate`), `tar`, `cp -p` e gerenciadores de pacotes. | Classificados em `Info` ou `Low`, fora da regra de elevação por coincidência (`NIVEL_MINIMO_PARA_ESCALAR = Medium`). |
| `hidden.py` (`find_hidden_threads`) | Criação ou término concorrente de threads durante leitura de `/proc/<pid>/status` e `/proc/<pid>/task/`. | Confirmação em duas rodadas (`CONFIRMACOES = 2`) e confiança `heuristic`. |

### 8.3 Vetores de evasão conhecidos (`v2.1.0`)

Documentar vetores de evasão conhecidos delimita com precisão o alcance de uma captura sem achados: ausência de alerta no Sys-Inspector comprova que os mecanismos monitorados não dispararam, mas não exclui técnicas fora da superfície instrumentada nesta versão. Os vetores abaixo delimitam o escopo não coberto pela versão `2.1.0`:

| Superfície | Vetor de evasão conhecido | Impacto na análise |
| --- | --- | --- |
| `src/probes/core/base_trace.bpf.c` / `base_trace.c` | Programa da ABI x32, `mmap(PROT_EXEC)`, TLS fora da porta TCP `443` e DNS fora de `UDP/53` (como TCP, DoT ou DoH). | Eventos dessa classe não disparam sonda dedicada (enquanto `execveat`, `process_vm_writev` e `kexec_file_load` já integram as 85 sondas); podem ainda ser percebidos indiretamente por coletores estáticos (`memory_forensics.py`, `rootkit.py`). |
| `src/collectors/memory_forensics.py` | Regiões anônimas que transitam de `rw-p` para `r-xp` (sem permanecerem simultaneamente `w` e `x`) e bibliotecas sem extensão `.so`. | Escapam da verificação estática de `rwxp`; a transição via `mprotect(PROT_EXEC)` continua observável pela sonda `syscall__mprotect` se ocorrer durante monitoramento. |
| `src/collectors/persistence.py` | `.timer`, `.socket`, generators, diretivas `install`/`remove` em `modprobe.d` e `PROGRAM=` em udev. | Mecanismos de persistência restritos a esses caminhos não são enumerados nesta versão. |
| `src/collectors/rootkit.py` e `hidden.py` | Rootkits sem LKM (exclusivamente via programas eBPF ou hooks `ftrace` de terceiros) ou rootkit de kernel que intercepta simultaneamente `/proc` e `kill(pid, 0)`. | A ausência de achado em `rootkit.py` ou `hidden.py` não descarta comprometimento de kernel capaz de mentir para todas as interfaces consultadas. |
| Nome do processo e linha de comando | O processo escolhe os dois (`prctl`, `argv[0]`). | Aparecem no relatório como o processo os escreveu. Nenhuma regra isenta nem acusa só por eles: decidem o executável, o dono e o pacote dele. |
| Entrada da chamada de sistema | A sonda lê os argumentos quando a chamada começa; outra thread pode trocá-los antes de o kernel os ler, e o kernel pode recusar o pedido. | Os argumentos do programa executado são os que o kernel entregou a ele. Pedido sem permissão aparece como tentativa. Os demais argumentos são o que o programa pediu, não a prova do que o kernel fez. |
| Caminho relativo e atalhos | A sonda não resolve `./x` nem atalhos no caminho. | Com o processo vivo, `/proc/<pid>/exe` e `/proc/<pid>/cwd` dão o arquivo. Do processo já encerrado fica o caminho que ele pediu. |
| `utilitario_renomeado.py` | Cópia com um byte a mais ou compilada de novo a partir do fonte. | A comparação é por `SHA-256`, então a cópia alterada não casa. `primeira_execucao.py` e `pasta_temporaria.py` ainda a mostram. |
| `shell_reverso.py` | Cópia do shell com outro nome, ou shell que fala com a rede por outro processo (um pipe). | A regra procura os interpretadores conhecidos com os descritores padrão num socket de rede. A cópia renomeada aparece em `utilitario_renomeado.py`; com o pipe, a conexão aparece no processo que a mantém. |

## 9. Referências

- [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md)
- IETF **RFC 3227**, *Guidelines for Evidence Collection and Archiving*: https://www.rfc-editor.org/rfc/rfc3227
- **ISO/IEC 27037:2012**, *Information technology, Security techniques, Guidelines for identification, collection, acquisition and preservation of digital evidence*: https://www.iso.org/standard/44381.html
- **ISO/IEC 27042:2015**, *Guidelines for the analysis and interpretation of digital evidence*: https://www.iso.org/standard/44406.html
- **ISO/IEC 27043:2015**, *Incident investigation principles and processes*: https://www.iso.org/standard/44407.html
- NIST **SP 800-86**, *Guide to Integrating Forensic Techniques into Incident Response*: https://csrc.nist.gov/pubs/sp/800/86/final
- NIST **SP 800-92**, *Guide to Computer Security Log Management*: https://csrc.nist.gov/pubs/sp/800/92/final
- Brasil, **Código de Processo Penal (Decreto-Lei nº 3.689/1941, arts. 158-A a 158-F, Lei nº 13.964/2019)**: https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689compilado.htm
- Linux Kernel Documentation, *Tainted kernels*: https://docs.kernel.org/admin-guide/tainted-kernels.html
- Linux Kernel Documentation, *Documentation for `/proc/sys/kernel/`*: https://docs.kernel.org/admin-guide/sysctl/kernel.html
