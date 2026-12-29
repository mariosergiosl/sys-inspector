# Manual do Operador: Guia Visual das Telas e Playbooks de Ataque

**Language / Idioma:** [English](../en/operator-manual.md) | Português

| Campo | Valor |
| --- | --- |
| Documento | Doc 12: Manual do Operador e Playbooks de Cenários de Ataque |
| Versão do documento | `2.6` |
| Versão do produto | `2.1.0` (`src/version.py`) |
| Autor | Mario Luz |
| Data | 2026-12-29 |
| Público | Operadores de SOC, analistas de resposta a incidentes (DFIR), administradores Linux e equipes de segurança |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Criação do guia visual tela a tela da `v2.0.0` (14 telas com espaços numerados para capturas definitivas) e catálogo de 10 playbooks operacionais correlacionando `tools/chaos_maker.sh` e `src/detections/` a cenários de invasão, MITRE ATT&CK, MITRE D3FEND e preservação de evidências. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-22 | Mario Luz | Seção 5.1: por que cada módulo do cenário aciona um EDR ou um antivírus e o aviso de combinar a execução com a equipe de segurança. |
| 2.4 | 2026-12-23 | Mario Luz | Telas Custódia de todos os hosts, Configurações e Máquina de referência; recusa de chave; contagem dos módulos de detecção. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.5 | 2026-12-24 | Mario Luz | Endereço das telas de um host que faltavam; o registro de acessos fica em `/admin/acessos`, não em `/log`. Seção 5: etapas novas do `--atomic`, uma por técnica que o agente detecta num processo. |
| 2.6 | 2026-12-29 | Mario Luz | Seção 2.4: capturas `FAILED` e `EXHAUSTED` na fila. |

## Documentos relacionados

- [Manual do Analista e da Interface Web](interface-do-relatorio.md)
- [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md)
- [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md)
- [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md)
- [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md)

## Índice

1. [Objetivo e rotina diária do operador](#1-objetivo-e-rotina-diária-do-operador)
2. [Guia visual das telas do painel (v2.1.0)](#2-guia-visual-das-telas-do-painel-v210)
3. [Como interpretar selos, severidades e confiança](#3-como-interpretar-selos-severidades-e-confiança)
4. [Playbooks de cenários de ataque (do laboratório à resposta operacional)](#4-playbooks-de-cenários-de-ataque-do-laboratório-à-resposta-operacional)
5. [Matriz rápida de calibração com `chaos_maker.sh`](#5-matriz-rápida-de-calibração-com-chaos_makersh)
6. [O que o operador não deve fazer durante uma triagem](#6-o-que-o-operador-não-deve-fazer-durante-uma-triagem)
7. [Referências](#7-referências)

---

## 1. Objetivo e rotina diária do operador

Este manual orienta a operação cotidiana do painel web do **Sys-Inspector** (`v2.1.0`). Enquanto o [Manual de Instalação](manual-instalacao-configuracao.md) trata de implantação e o [Dossiê de Segurança](seguranca-e-auditoria.md) detalha arquitetura e ameaças, este documento responde a duas perguntas práticas de turno: **onde clicar em cada tela** e **o que significa cada achado quando comparado a uma tentativa concreta de invasão**.

Uma rotina diária enxuta segue cinco passos em ordem:

1. Abrir a tela **Hosts** (`/`) para verificar agentes ativos, desvios de versão, alertas de severidade `Medium` ou superior e status da fila.
2. Consultar a **Linha do Tempo** (`/timeline`) filtrando a janela das últimas 24 horas para enxergar eventos correlacionados entre máquinas.
3. Inspecionar cada host com alerta abrindo o **Relatório Técnico** (`/agent/<uuid>`) nas abas **Achados**, **Processos**, **Vulnerabilidades** e **Coleta e Custódia**.
4. Usar o **Relatório Executivo** (`/executivo/<uuid>`) ou o catálogo **Relatórios** (`/relatorios`) para comunicar prioridades à gestão e aos times de sistema.
5. Conferir **Custódia** (`/custodia/<uuid>`), **Saúde** (`/saude`) e **Retenção** (`/retencao`) antes de encerrar o turno ou arquivar evidências de um incidente.

---

## 2. Guia visual das telas do painel (v2.1.0)

Cada subseção abaixo descreve a finalidade da tela, os elementos clicáveis e o que conferir primeiro, acompanhada das capturas definitivas da `v2.1.0` (`1280x800`, dados de laboratório).

### 2.1 Acesso, troca de idioma e barra superior

O painel exige autenticação em todos os endereços (inclusive `127.0.0.1`). Na primeira entrada com o usuário `admin` (senha gravada em `/etc/sys-inspector/dashboard-password`, modo `0600`), o servidor obriga a definição de uma nova senha antes de liberar a navegação. A barra superior oferece alternância instantânea entre **PT** e **EN** (traduzindo rótulos e títulos de interface sem alterar os dados brutos coletados), perfil ativo (`admin`, `analista` ou `auditor`) e acesso rápido a todas as telas operacionais.

> **Certificado HTTPS e HSTS:** como o servidor envia `Strict-Transport-Security` (HSTS), o navegador bloqueia o acesso sem opção de contorno se o certificado (ou a CA interna) não estiver na loja de confiança do sistema operacional. O passo a passo para importar o certificado no Windows, Linux e macOS, emitir certificados por CA própria ou PKI corporativa e redistribuir `daemon.ca_cert` após uma rotação no modo autoassinado está em [Manual de Instalação e Configuração, Seção 4.1](manual-instalacao-configuracao.md#41-certificado-tls-do-servidor).

![Tela de login v2.1.0](../Capturas/v2.1.0/pt-BR/00_login_cartao.png)

### 2.2 Tela Hosts (`/`)

A tela inicial consolida todos os agentes cadastrados em uma tabela ordenável por qualquer coluna. O operador acompanha status de conectividade (ícone verde/vermelho), distribuição Linux do agente, endereço IP, FQDN, tempo ligado do host e do agente, próxima captura agendada, último alerta (`Medium` ou superior) e coluna de ações rápidas (disparar captura sob demanda, abrir histórico, abrir relatório técnico, abrir executivo ou executar cenário de teste em ambiente descartável).

![Tela Hosts v2.1.0 (agentes parados e alerta de contato)](../Capturas/v2.1.0/pt-BR/01_hosts.png)

### 2.3 Linha do Tempo (`/timeline`) e Capturas / Coletas (`/calendario?agent=<uuid>`)

Os dois calendários compartilham escala de cores e faixa horária de 24 horas dentro de cada dia. A **Linha do Tempo** cruza achados e eventos de todos os hosts em ordem cronológica, corrigindo desvios de relógio medidos via `chronyc` (`clock_offset`) e exibindo aviso explícito quando o relógio de um host não pôde ser medido. A tela **Capturas / Coletas** detalha o histórico individual de um host, agrupando capturas ociosas idênticas e distinguindo capturas completas, ociosas e rodadas de cenário de teste.

![Linha do Tempo v2.1.0](../Capturas/v2.1.0/pt-BR/02_timeline.png)

![Calendário de Capturas e Coletas v2.1.0](../Capturas/v2.1.0/pt-BR/03_calendario.png)

![Dia da linha do tempo, com a faixa de horas v2.1.0](../Capturas/v2.1.0/pt-BR/03b_timeline_dia.png)

### 2.4 Fila (`/queue`), Comandos (`/log`) e Capacidades (`/capabilities`)

A fila mostra a ingestão priorizada no servidor e eventuais descartes por pressão de carga. Uma captura que o servidor não conseguiu gravar fica em `FAILED` e é tentada de novo, com espera crescente, por cerca de um dia. Esgotadas as tentativas, passa a `EXHAUSTED`: o conteúdo continua guardado, a tela **Saúde** e o alerta dizem se ela não foi gravada ou se foi gravada com etapa pendente (alertas, saídas, eventos), e ela volta à fila quando o servidor reinicia ou o agente a reenvia. Corrija antes a causa, que está no registro do servidor (`journalctl -u sys-inspector-server`): disco cheio, permissão, banco. A tela **Comandos** registra toda ação enviada aos agentes em fila fechada e auditável (`enqueued`, `on agent`, `done` ou `failed`), com cronômetro ao vivo. A tela **Capacidades** informa o motor eBPF ativo no host (`CO-RE` ou `BCC`), versão do kernel, presença de `/sys/kernel/btf/vmlinux`, versão da `libbpf` e coletores habilitados, permitindo distinguir imediatamente "nada encontrado" de "não medido por falta de recurso no host".

**Plano de coleta (`/planos`).** Agenda capturas de um ou mais hosts, marcados um a um ou por etiqueta: agora, por um tempo (a cada 20 segundos por 2 horas, por exemplo), ou uma vez por dia, por alguns dias. O botão **Calcular** mostra as capturas, o espaço e a carga antes de criar. O plano sempre tem fim, pode ser cancelado e registra quem pediu. O servidor manda os pedidos em rajadas de até 3 minutos: se o agente ou o servidor reinicia, perde-se no máximo a rajada em curso e as que venceriam durante a parada. O que não saiu na hora aparece como captura perdida e não é refeito depois. O agente pula a captura quando a carga do host passa do teto. Com intervalo menor que 1 minuto, o host captura quase o tempo todo; se a captura demora mais que o intervalo, o agente observa por menos tempo (no mínimo 5 segundos) e a tela diz quanto cada captura leva naquele host.

![Plano de coleta v2.1.0](../Capturas/v2.1.0/pt-BR/27_planos.png)

**Exportação (`/exportacao`).** Reúne todos os formatos para baixar, de um host ou de todos, e mostra o estado de cada saída automática.

![Exportação v2.1.0](../Capturas/v2.1.0/pt-BR/26_exportacao.png)

![Fila de ingestão v2.1.0](../Capturas/v2.1.0/pt-BR/04_fila.png)

![Registro de comandos v2.1.0](../Capturas/v2.1.0/pt-BR/05_comandos.png)

![Capacidades dos agentes v2.1.0](../Capturas/v2.1.0/pt-BR/06_capabilities.png)

### 2.5 Relatório Técnico (`/agent/<uuid>`): aba Achados e acoplamento ATT&CK / D3FEND

A aba **Achados** reúne todos os desvios detectados na captura, ordenados por severidade (`Critical`, `High`, `Medium`, `Low`, `Info`), exibindo fonte do achado, nível de confiança (`confirmed`, `probable` ou `heuristic`), nível de custódia, bloco **Encaminhamento para análise** e salto direto para o processo correspondente na árvore. Ao clicar em uma técnica **MITRE ATT&CK**, o painel filtra os achados ligados a ela e mostra as contramedidas **MITRE D3FEND** (`Detectar (Detect)`, `Isolar (Isolate)`, `Endurecer (Harden)`, `Remover (Evict)`) junto aos controles de NIST SP 800-53, CIS, ISO 27001, PCI DSS, LGPD e GDPR.

![Relatório técnico: aba Achados v2.1.0](../Capturas/v2.1.0/pt-BR/07_relatorio_achados.png)

![Relatório técnico: aba MITRE ATT&CK v2.1.0](../Capturas/v2.1.0/pt-BR/12_relatorio_attack.png)

![Relatório técnico: inventário com discos e rede v2.1.0](../Capturas/v2.1.0/pt-BR/28_relatorio_rede.png)

### 2.6 Relatório Técnico: aba Árvore de Processos

A árvore hierárquica de processos exibe PID, PPID, usuário efetivo, origem SSH ou `sudo`, executável, argumentos, uso de memória (`RSS` vs `VSZ`), atividade de rede/disco e selos de risco propagados dos processos filhos até a raiz. Campos sem valor mostram explicitamente o estado (`nada encontrado` ou `não coletado`), nunca um traço solto.

![Relatório técnico: aba Árvore de Processos v2.1.0](../Capturas/v2.1.0/pt-BR/08_relatorio_processos.png)

### 2.7 Relatório Técnico: abas Vulnerabilidades, Pacotes e SBOM

A aba **Vulnerabilidades** cruza o inventário de pacotes do host com bases **OVAL** multi-distribuição, **CISA KEV**, **EPSS** e **SSVC aproximado**, separando pacotes apenas instalados em disco de bibliotecas e binários efetivamente carregados em memória (`em_uso`) ou expostos em portas de escuta. A página **Pacotes** (`/pacotes/<uuid>`) permite navegar por todo o inventário e baixar o SBOM em **CycloneDX 1.5** ou **SPDX 2.3**.

![Relatório técnico: aba Vulnerabilidades v2.1.0](../Capturas/v2.1.0/pt-BR/09_relatorio_vulnerabilidades.png)

![Pacotes e SBOM v2.1.0](../Capturas/v2.1.0/pt-BR/16_pacotes_sbom.png)

### 2.8 Relatório Técnico: aba Coleta e Custódia e tela `/custodia/<uuid>`

Exibe o resumo da captura frente a **RFC 3227**, **ISO/IEC 27037** e **NIST SP 800-86**: `boot_id`, `machine_id`, digest canônico `SHA-256`, encadeamento `previous_digest`, estado da assinatura `rsa-pss-sha256` verificada no servidor contra `agent_signing_keys`, impressão digital da chave do agente e status do carimbo de tempo externo **RFC 3161** (`desligado`, `carimbado` ou `recusado`). Quando o agente aparece com outra chave de assinatura, a tela mostra as duas impressões digitais, onde cada chave fica e o botão **Aprovar a chave nova**, só para administradores; a aprovação entra no registro de acessos com o nome de quem aprovou. A tela dedicada `/custodia/<uuid>` permite auditar a série inteira e emitir a certidão de custódia ou exportação **CASE/UCO**.

![Relatório técnico: aba Coleta e Custódia v2.1.0](../Capturas/v2.1.0/pt-BR/10_relatorio_custodia.png)

![Cadeia de Custódia do host v2.1.0](../Capturas/v2.1.0/pt-BR/17_custodia_host.png)

![Aprovação da chave nova de um agente v2.1.0](../Capturas/v2.1.0/pt-BR/29_custodia_chave_nova.png)

**Todos os hosts de uma vez (menu Custódia).** A tela lista um agente por linha, com os que esperam decisão no topo. O item do menu mostra quantos são, e o Manager avisa. Em cada linha, o administrador aprova ou recusa a chave nova sem abrir o host.

![Custódia de todos os hosts v2.1.0](../Capturas/v2.1.0/pt-BR/30_custodia_hosts.png)

### 2.9 Relatório Executivo (`/executivo/<uuid>`) e Comparação (`/diff/<uuid>`)

O **Relatório Executivo** resume a situação do host em linguagem direta para gestão, destacando apenas os achados que exigem ação, o que cada ação pode destruir de evidência volátil, se o host pede aquisição externa de memória e o estado da integridade da captura, com layout pronto para impressão em fundo branco. A tela **Comparação** confronta duas capturas do mesmo host, com os processos que apareceram, sumiram ou mudaram de executável, dono, processo pai ou linha de comando e os achados novos e os que deixaram de aparecer; cada linha abre o processo ou o achado na captura em que ele existe.

Um processo é o mesmo nas duas capturas quando o PID, o início registrado pelo kernel e o boot são os mesmos. Uma captura feita antes da 2.1.0 não tem esse início: decidem o PID e o programa, e a tela diz quantos processos foram comparados assim. Na Linha do Tempo, um processo sem esse início leva a data em que foi visto, e o evento diz que o início não é conhecido.

Quando o coletor de um achado falhou, não rodou ou não conseguiu ler tudo, a Comparação e a Linha do tempo dizem que ele não pôde ser conferido, com o motivo, em vez de dá-lo como sumido ou novo. Se só algumas pastas não puderam ser lidas, isso vale apenas para o achado que está dentro de uma delas; os outros continuam como novos ou sumidos. O achado que espera uma leitura completa fica só na memória do servidor: se o servidor reiniciar nesse intervalo, o desaparecimento desse achado não vira evento na linha do tempo. A comparação de duas capturas completas, uma de antes e outra de depois, continua mostrando que ele sumiu.

![Relatório Executivo v2.1.0](../Capturas/v2.1.0/pt-BR/13_executivo.png)

![Comparação de capturas v2.1.0](../Capturas/v2.1.0/pt-BR/25_host_diff.png)

**Máquina de referência (`/referencia/<uuid>`).** O botão **maquina de referencia**, no relatório do host, escolhe a captura de outra máquina como padrão e mostra o que este host tem a mais, a menos ou diferente: pacotes, portas em escuta, serviços habilitados, contas e tarefas agendadas.

**Outras telas de um host.** Os botões da tela Hosts e do relatório abrem também: **etiquetas** (`/etiquetas/<uuid>`), que registra ambiente, dono e criticidade do host; **cadência** (`/cadencia/<uuid>`), que muda o intervalo das capturas sem entrar no host; **modo ocioso** (`/ocioso/<uuid>`), com os sinais vitais, os alarmes e as sugestões de captura; **visão em 3 camadas** (`/normas/<uuid>`); e **pacotes** (`/pacotes/<uuid>`), com o SBOM.

### 2.10 Catálogo de 28 Relatórios (`/relatorios`) e Visão em 3 Camadas

O portal `/relatorios` centraliza os 28 geradores multi-host e por host (`src/reports/catalogo.py`) com filtros por etiqueta, host e janela temporal, e saída em **HTML**, **CSV** ou **JSON** (também acessível via CLI `--report`). A **Visão em 3 Camadas** liga na mesma página o fato técnico observado no host, a resposta sugerida (D3FEND) e os controles de governança impactados.

![Portal de 28 Relatórios v2.1.0](../Capturas/v2.1.0/pt-BR/14_relatorios_portal.png)

![Visão em 3 Camadas v2.1.0](../Capturas/v2.1.0/pt-BR/15_visao_tres_camadas.png)

### 2.11 Conformidade OpenSCAP (`/conformidade/<uuid>`) e Fontes (`/fontes`)

A tela **Conformidade** dispara avaliações `oscap` (ARF) sob demanda, registra a deriva entre rodadas e oferece scripts de remediação gerados pelo conteúdo SCAP da distribuição. A tela **Fontes** lista todas as bases externas carregadas no servidor (OVAL por produto, EPSS, KEV e catálogos de controles) com data, origem e hash `SHA-256`.

![Conformidade OpenSCAP v2.1.0](../Capturas/v2.1.0/pt-BR/18_conformidade_geral.png)

![Conformidade OpenSCAP do host v2.1.0](../Capturas/v2.1.0/pt-BR/19_conformidade_host.png)

![Bases externas e Fontes v2.1.0](../Capturas/v2.1.0/pt-BR/20_fontes.png)

### 2.12 Administração: Usuários (`/admin/usuarios`), Certificados (`/admin/certificados`), Acessos (`/admin/acessos`), Retenção (`/retencao`), Saúde (`/saude`) e Configurações (`/configuracoes`)

Estas telas concentram a governança operacional do servidor. Em **Usuários** gerenciam-se contas, papéis RBAC e TOTP; em **Certificados** controla-se a emissão de tokens de registro mTLS e a revogação de agentes; em **Retenção** acompanha-se o consumo por tipo de captura e a alternância entre modo `forensic` e `security`; em **Acessos** consulta-se a trilha encadeada de acessos às evidências (`acessos.py`); e em **Saúde** acompanham-se métricas do servidor e filas internas (`/metrics`).

![Retenção de capturas v2.1.0](../Capturas/v2.1.0/pt-BR/21_retencao.png)

![Saúde do servidor v2.1.0](../Capturas/v2.1.0/pt-BR/22_saude.png)

**Conta (`/conta`).** Cada pessoa troca a própria senha, liga o segundo fator e encerra a sessão.

![Conta e autenticação v2.1.0](../Capturas/v2.1.0/pt-BR/23_conta.png)

**Configurações (menu Configurações, só administrador).** Carimbo RFC 3161, retenção, destinos de exportação e alertas. Cada quadro explica o que é, o que preencher, onde conseguir cada valor e como confirmar que funcionou, com o link para o manual. Para alterar: preencha, clique em **Conferir**, leia o que muda e o efeito, digite a sua senha (e o código do segundo fator, se usar) e clique em **Aplicar**. O serviço não reinicia. O histórico no fim da tela permite voltar a uma alteração anterior ou ao arquivo do servidor. O prazo dos eventos da Linha do tempo também fica ali. Uma retenção menor só vale 24 horas depois e pode ser cancelada até lá; o conteúdo que a limpeza apagar não volta. O que a tela não altera aparece com o motivo e o caminho no servidor.

![Configurações v2.1.0](../Capturas/v2.1.0/pt-BR/31_configuracoes.png)

---

## 3. Como interpretar selos, severidades e confiança

Antes de acionar isolamento ou reinício de um servidor, o operador deve ler juntos os três eixos do contrato de resposta de todo achado (`src/core/findings.py`), resumidos na tabela abaixo.

| Eixo | Valores possíveis | Como o operador deve interpretar |
| --- | --- | --- |
| **Severidade** | `Critical`, `High`, `Medium`, `Low`, `Info` | Mede o impacto potencial do desvio observado. Apenas `Medium` ou superior liga o indicador de alerta do host na tela Hosts. |
| **Confiança** | `confirmed`, `probable`, `heuristic` | Indica o peso da prova local: `confirmed` resulta de medição direta de kernel ou divergência determinística; `probable` combina dois ou mais sinais consistentes; `heuristic` aponta padrão suspeito que exige confirmação humana no contexto do host. |
| **Custódia** | `full`, `hash`, `metadata`, `none` | Diz quanto do artefato foi preservado (metadados, hash `SHA-256` ou cópia dirigida limitada), orientando se ainda é necessário coletar artefatos externos antes de remediar. |

---

## 4. Playbooks de cenários de ataque (do laboratório à resposta operacional)

Os playbooks abaixo traduzem cada cenário exercitado por `tools/chaos_maker.sh` e pelos 18 detectores modulares em `src/detections/` para o comportamento de invasão equivalente observado em incidentes Linux, indicando exatamente o que aparece no painel e como o operador deve conduzir a triagem.

### Playbook 1: Tentativa de captura de credenciais e chaves privadas (`credenciais.py`)

- **Cenário de invasão equivalente:** um atacante com acesso inicial tenta ler chaves SSH privadas (`~/.ssh/id_*`), cofres de senha, bancos de navegadores ou arquivos de credenciais de nuvem para movimentação lateral (*credential harvesting*).
- **Módulo e técnica:** `src/detections/credenciais.py` (`T1552.004`, `T1555`, `T1555.003`), exercitado no laboratório via `chaos_maker.sh --atomic` / `--all`.
- **O que o operador vê no Sys-Inspector:** achado `Credential file opened by <programa>: <arquivo>` na aba **Achados**, associado ao PID e ao usuário efetivo na árvore de processos (incluindo origem SSH ou `sudo`).
- **Ação do operador:** verificar se o binário que abriu o arquivo pertence ao pacote esperado (`rpm -qf` / `dpkg -S`) e se o usuário tinha atividade administrativa prevista na janela. Se não autorizado, preservar a captura e os logs de sessão (`auditd`/`journald`), revogar as chaves expostas (D3FEND *Credential Revocation*) e rotacionar tokens acessíveis por aquela conta.

### Playbook 2: Shell reverso interativo (`shell_reverso.py`)

- **Cenário de invasão equivalente:** após explorar uma vulnerabilidade ou executar um script malicioso, o invasor abre um canal de comando e controle redirecionando `stdin`/`stdout` de `/bin/sh`, `bash` ou interpretador para um socket TCP externo.
- **Módulo e técnica:** `src/detections/shell_reverso.py` (`T1059.004`), correlacionado com `rule_active_c2` quando combinado a conexão externa ativa.
- **O que o operador vê no Sys-Inspector:** achado `Reverse shell: <programa> with standard input and output on a socket`, acompanhado de endereço IP e porta remota na aba **Processos** e selo de rede propagado até o processo pai (por exemplo, um serviço web ou agendador).
- **Ação do operador:** identificar o processo pai para localizar o vetor de entrada, registrar os endpoints remotos e hashes dos binários envolvidos, solicitar isolamento de rede do host (D3FEND *Network Traffic Filtering* / *Isolate*) **sem matar imediatamente o processo antes de coletar evidência de memória** caso a investigação forense exija o estado em RAM.

### Playbook 3: Escalada de privilégio por bit `setuid`/`setgid` (`bit_setid.py`)

- **Cenário de invasão equivalente:** um invasor ou script pós-exploração executa `chmod u+s` ou `fchmodat` sobre uma cópia de shell ou utilitário fora do gerenciador de pacotes para garantir retorno imediato como `root`.
- **Módulo e técnica:** sonda eBPF `chmod`/`fchmodat` (`SETID_BIT`) + `src/detections/bit_setid.py` (`T1548.001`), exercitado via `chaos_maker.sh --sondas-novas`. Gerenciadores instalados em diretório de sistema (`/usr/bin/rpm`, `dpkg`, `zypper`) ficam fora; cópias falsas como `/tmp/rpm` ou `/dev/shm/dpkg` continuam gerando achado.
- **O que o operador vê no Sys-Inspector:** achado `Setuid or setgid bit set by <programa>` na aba **Achados** e selo `SETID_BIT` no processo responsável, listando o caminho do arquivo alterado e o modo octal (`4755` / `2755`).
- **Ação do operador:** inspecionar o arquivo indicado, verificar seu dono e hash `SHA-256`, confirmar que não houve janela de manutenção legítima e remover o bit ou o binário malicioso após preservar o hash e a linha do tempo do processo pai.

### Playbook 4: Camuflagem de binário do sistema renomeado (`utilitario_renomeado.py`)

- **Cenário de invasão equivalente:** para contornar regras simples baseadas em nome de processo, o invasor copia um utilitário legítimo do sistema (como `curl`, `nc`, `python3` ou `sh`) para `/tmp` ou `/dev/shm` com nome inofensivo (*masquerading*).
- **Módulo e técnica:** `src/detections/utilitario_renomeado.py` (`T1036.003`), que compara tamanho e hash `SHA-256` contra os binários dos diretórios do sistema com leitura protegida (`O_NONBLOCK`, `S_ISREG` e teto de tamanho).
- **O que o operador vê no Sys-Inspector:** achado `System utility <original> running renamed as <disfarce>` com o caminho original do sistema e o executável observado.
- **Ação do operador:** examinar linha de comando completa, diretório de trabalho, variáveis de ambiente e conexões abertas pelo PID disfarçado; buscar no histórico (`/diff/<uuid>`) se o mesmo hash apareceu em outros hosts (regra de correlação multi-host).

### Playbook 5: Execução em memória sem arquivo em disco (`execveat` / `memfd_create` e memória `W+X`)

- **Cenário de invasão equivalente:** carregadores *fileless* criam um descritor anônimo via `memfd_create`, gravam um binário ELF na RAM e o executam com `execveat`, ou alocam páginas de memória simultaneamente graváveis e executáveis (`W+X`) para injetar código sem tocar o sistema de arquivos.
- **Módulo e técnica:** sondas eBPF `execveat` e inspeção de mapas de memória (`T1620`), exercitadas via `chaos_maker.sh --sondas-novas` e `--proc`.
- **O que o operador vê no Sys-Inspector:** marcas `EXECVEAT` e `MEM_WX` na árvore de processos, achado de severidade `High`/`Critical` e aviso no **Relatório Executivo** indicando que o host pede aquisição externa de memória (`LiME` / `AVML`) para o PID e região listados.
- **Ação do operador:** **não reiniciar o host** (o artefato existe apenas na RAM); acionar a equipe DFIR para aquisição de memória do PID apontado e isolar a conectividade de rede do servidor.

### Playbook 6: Escrita em memória de outro processo e primitivas de exploração de kernel (`process_vm_writev`, `io_uring_setup`, `userfaultfd`, `kexec_file_load`)

- **Cenário de invasão equivalente:** injeção de código em processo legítimo (`process_vm_writev`), contorno de monitoramento clássico de syscalls (`io_uring_setup`), exploração de condição de corrida no kernel (`userfaultfd`) ou tentativa de carregar outro kernel (`kexec_file_load`).
- **Módulo e técnica:** sondas eBPF de segurança (`T1055`, primitivas de kernel), exercitadas via `chaos_maker.sh --sondas-novas`.
- **O que o operador vê no Sys-Inspector:** selo `KERNEL_PRIMITIVE` na árvore de processos e achado associado ao processo emissor, com PID alvo quando aplicável.
- **Ação do operador:** validar se o processo é uma ferramenta legítima que usa a primitiva (por exemplo, banco de dados moderno usando `io_uring` ou `qemu`/`criu` usando `userfaultfd`). Fora de software esperado e assinado pelo pacote da distro, tratar como tentativa de injeção ou exploração de privilégio e acionar resposta imediata.

### Playbook 7: Persistência silenciosa em contas locais e chaves SSH (`contas_e_chaves.py`)

- **Cenário de invasão equivalente:** após obter privilégio administrativo, o atacante cria uma conta local de reserva, altera o UID de uma conta comum para `0` ou injeta sua chave pública em `authorized_keys` para retornar mesmo após a correção da falha inicial.
- **Módulo e técnica:** `src/detections/contas_e_chaves.py` (`T1136.001`, `T1098.004`), que atua inclusive no modo ocioso comparando a linha de base do host entre capturas.
- **O que o operador vê no Sys-Inspector:** achados `Account created since the previous capture`, `Account turned into UID 0` ou acréscimo de chave SSH, correlacionados na **Linha do Tempo** com eventos de processo anteriores (`rule_persistence_after_activity`).
- **Ação do operador:** cruzar o instante da criação da conta/chave com a tabela de sessões SSH e comandos executados na mesma janela; bloquear a conta e remover a chave não autorizada (D3FEND *Account Locking* / *Credential Eviction*) somente após registrar a evidência de quem a inseriu.

### Playbook 8: Tentativa de fuga de contêiner (`fuga_de_conteiner.py`)

- **Cenário de invasão equivalente:** um processo dentro de um contêiner tenta trocar de namespace (`setns`/`unshare`), montar o sistema de arquivos do host (`mount`), trocar a raiz (`pivot_root`) ou carregar módulo de kernel para alcançar o hospedeiro.
- **Módulo e técnica:** `src/detections/fuga_de_conteiner.py` (`T1611`), exercitado via `chaos_maker.sh --container`.
- **O que o operador vê no Sys-Inspector:** achado `Possible container escape: <processo>` com identificação do contêiner/namespace e a chamada de sistema suspeita.
- **Ação do operador:** verificar se o contêiner foi iniciado com capacidades excessivas (`CAP_SYS_ADMIN`, `--privileged` ou socket do daemon montado), isolar o pod/contêiner, inspecionar processos recém-criados no host fora do namespace do contêiner e revisar a imagem de origem.

### Playbook 9: Processo oculto, biblioteca injetada (`LD_PRELOAD`) e sinais de rootkit

- **Cenário de invasão equivalente:** um rootkit de espaço de usuário (via `/etc/ld.so.preload`) ou módulo de kernel oculta PIDs da listagem de `/proc`, mascara conexões ou carrega módulo fora de pacote após o boot (`taint_flags`).
- **Módulo e técnica:** `src/collectors/rootkit.py` (5 camadas S1 a S5) + verificação cruzada `/proc` vs sinal de kernel (`T1014`, `T1574.006`), exercitados via `chaos_maker.sh --rootkit` e `--proc`.
- **O que o operador vê no Sys-Inspector:** achados de severidade `Critical` detalhando o PID oculto, os módulos do kernel suspeitos, seus hashes, ausência de dono em pacote RPM/`dpkg` e presença de `/etc/ld.so.preload` ou variáveis `LD_PRELOAD`/`LD_AUDIT`.
- **Ação do operador:** considerar o host comprometido no nível do sistema operacional; não confiar em comandos locais comuns (`ps`, `ls`, `ss`) executados dentro da própria máquina, preservar a captura assinada e acionar aquisição externa e reinstalação limpa do servidor.

### Playbook 10: Novo executável desconhecido e correspondência YARA (`primeira_execucao.py` e `yara_arquivos.py`)

- **Cenário de invasão equivalente:** primeira aparição de um binário nunca observado no histórico daquele host (ferramenta de pós-exploração, minerador ou *webshell* compilado) ou correspondência positiva contra uma regra YARA mantida pela equipe de inteligência de ameaças.
- **Módulo e técnica:** `src/detections/primeira_execucao.py` e `src/detections/yara_arquivos.py` (regras entregues em `forensics.yara.rules_dir` pelo gerenciador de configuração da organização).
- **O que o operador vê no Sys-Inspector:** achado listando os executáveis inéditos da janela ou `YARA rule <regra> matched <arquivo>`, com hash `SHA-256`, proveniência de pacote e árvore de invocação.
- **Ação do operador:** conferir se o binário pertence a uma implantação recente autorizada; caso contrário, pesquisar o hash `SHA-256` em toda a base pelo relatório de correlação multi-host (`/relatorios`), exportar indicadores em **STIX 2.1** e bloquear o artefato nos demais controles da organização.

---

## 5. Matriz rápida de calibração com `chaos_maker.sh`

Rode o cenário de teste pelo menos uma vez em cada agente depois da instalação: ele mede o que a coleta enxerga naquele host (kernel, distribuição e sondas). O `chaos_maker.sh` é instalado com o pacote do agente em `/usr/bin/chaos_maker.sh` e é acionado pelo painel (botão de cenário do host) ou diretamente no host. Ele cria arquivos, processos e tráfego de rede no próprio host e os remove ao terminar; o módulo `--rootkit` carrega um módulo de kernel de demonstração, que deixa o kernel marcado até o próximo reinício. Em servidor de negócio, rode numa janela de manutenção. `daemon.allow_scenarios: false` bloqueia o cenário num host. A tabela abaixo resume os módulos principais e o que esperar na conferência do painel.

A tela **Cenários** (`/cenarios`) mostra o que cada passo do cenário produz e o que a ferramenta deve apontar.

![Cenários de teste chaos_maker v2.1.0](../Capturas/v2.1.0/pt-BR/24_cenarios.png)

| Flag de `chaos_maker.sh` | Comportamento simulado | O que conferir no painel |
| --- | --- | --- |
| `--proc` | Execução fora de diretório padrão, `LD_PRELOAD`, memória `W+X`, binário substituído | Marcas na árvore de processos e achados `High`/`Critical` |
| `--net` | Tráfego de rede anômalo e conexões de teste | Coluna de rede, sockets e eventos TCP/UDP |
| `--disk` | Leitura/escrita intensa e arquivos temporários/apagados | I/O por processo e marca `DELETED` |
| `--sondas-novas` | `execveat`, `process_vm_writev`, `chmod` SUID/SGID, `io_uring_setup`, `userfaultfd`, `kexec_file_load` | Selos `EXECVEAT`, `SETID_BIT`, `KERNEL_PRIMITIVE` e achado `bit_setid` |
| `--atomic` | Uma etapa para cada técnica do MITRE ATT&CK que o agente detecta num processo (credenciais, camuflagem, memória, privilégio, contêiner) | Uma linha por etapa na conferência do cenário, com a técnica esperada; a tela **Cobertura ATT&CK** (`/cobertura`) mostra quais técnicas têm etapa |
| `--container` | Atividade em namespace/contêiner | Achados em `fuga_de_conteiner.py` |
| `--rootkit` | Módulo de kernel de demonstração que se esconde da lista, em VM descartável (o `/etc/ld.so.preload` vem do `--lote2`) | Achados `Critical` de `rootkit.py` |
| `--all` | Conjunto completo de calibração | Quadro de conferência do cenário com todos os módulos previstos como detectados |

As etapas do `--atomic` só mexem no que elas mesmas criam: arquivos na pasta do cenário, a própria memória, namespaces e grupo de controle próprios. O arquivo de senhas, a chave, o chaveiro e as senhas de navegador que elas leem são falsos; o `/etc/shadow` do host não é aberto. Etapa que o host não permite (sem namespaces de usuário ou sem cgroup v2, por exemplo) aparece como não gerada, com o motivo no resumo do script. As técnicas que exigiriam mudar contas, serviços, tarefas agendadas ou configuração do host não têm etapa: a detecção delas é provada com dados simulados, nos testes automáticos.

Sem outra opção, a tela mostra a linha de cada módulo, os avisos, os erros e o resumo final. Com `--verbose` (ou `-v`), mostra também cada passo, processo e arquivo. O cenário disparado pelo painel roda com `--verbose`.

### 5.1 Antes de rodar num host com EDR ou antivírus

O cenário reproduz de propósito os comportamentos que as regras de um EDR ou de um antivírus procuram. Num host protegido por um desses produtos, o resultado esperado é alerta, bloqueio ou quarentena dos arquivos do cenário, e às vezes isolamento do host pela console da equipe de segurança. Combine a execução com essa equipe antes, com o nome do host, o horário e os módulos que vão rodar, e prefira as VMs do laboratório.

| Módulo | O que ele faz no host | Por que a defesa reage |
| --- | --- | --- |
| `--proc` | Programas executados fora das pastas do sistema, `LD_PRELOAD`, memória gravável e executável ao mesmo tempo, binário substituído | São sinais de injeção de código e de execução de carga baixada |
| `--atomic` | Shell reverso para uma porta local, cópia com bit `setuid`, histórico do shell zerado, data de arquivo alterada, texto em base64 entregue ao shell, leitura de uma chave SSH falsa, utilitário do sistema copiado com outro nome, leitura de arquivo de senhas, chaveiro e senhas de navegador falsos, programa com nome de thread do kernel, página de memória gravável e executável, socket de pacotes em namespace próprio, arquivo imutável em pasta temporária, processo sem root com `CAP_NET_RAW`, `LD_PRELOAD` no ambiente de um processo, processo com cara de contêiner que monta e troca de namespace e programa executado só da memória | Cada um é uma técnica do MITRE ATT&CK que esses produtos têm regra para detectar (`T1059.004`, `T1548.001`, `T1070.003`, `T1070.006`, `T1140`, `T1552.004`, `T1036.003`, `T1003.008`, `T1555`, `T1555.003`, `T1036`, `T1055`, `T1068`, `T1222.002`, `T1548`, `T1574.006`, `T1611` e `T1620`) |
| `--sondas-novas` | `execveat` a partir de memória, `process_vm_writev` no próprio processo, `kexec_file_load` com descritores inválidos, bit `setuid` num arquivo do cenário, `io_uring_setup` e `userfaultfd` | São as chamadas usadas em injeção de código e em exploração do kernel, mesmo quando não têm efeito |
| `--lote2` | Conexão TLS para a porta 443 local, montagem e `pivot_root` em namespace próprio e `/etc/ld.so.preload` com uma biblioteca do cenário | Pré-carga global de biblioteca e troca de raiz são sinais de rootkit e de fuga de contêiner |
| `--rootkit` | Carrega um módulo de kernel de demonstração, sem assinatura, que se esconde da lista de módulos | Módulo sem assinatura que se esconde é sinal de rootkit; o kernel fica marcado até o próximo reinício |
| `--container` | Contêiner com troca de namespace e montagem | Parecem tentativa de fuga de contêiner |
| `--gpu` | Processo de nome `kryptominer` com uso contínuo de CPU | O nome e o padrão de uso imitam um minerador |
| `--fanotify` | Programa que segura eventos de permissão do `fanotify` e congela outro processo à espera da resposta | Disputa os mesmos eventos com o antivírus que já usa `fanotify` no host e pode atrasar a abertura de arquivos enquanto roda |
| `--net` e `--firewall` | Atraso e perda de pacotes na interface de rede e regra de bloqueio de porta | Mudam o tráfego do host inteiro enquanto rodam, não só o do cenário |

Se a defesa bloquear ou apagar um arquivo, o quadro de conferência do cenário mostra o módulo como não detectado: a falha é da execução do cenário, não da coleta. O resultado a ler, nesse caso, é o registro da própria defesa.

---

## 6. O que o operador não deve fazer durante uma triagem

O **Sys-Inspector** é estritamente passivo: ele observa e preserva fatos sem alterar o host inspecionado. Para não comprometer uma investigação técnica ou pericial, o operador deve observar quatro cuidados práticos:

1. **Não reiniciar o host antes de avaliar o aviso de aquisição de memória:** reinicializações apagam processos `execveat` *fileless*, regiões `W+X`, chaves em RAM e conexões ativas.
2. **Não executar `chaos_maker.sh` em hosts de negócio:** o gerador de cenários cria arquivos, processos e tráfego de teste e só deve rodar em máquinas de laboratório descartáveis (como `examples/lab-vagrant/`).
3. **Não alterar arquivos de custódia nem apagar capturas manualmente no banco:** toda remoção planejada deve ocorrer pela política de retenção (`retention.py`), que preserva a cadeia criptográfica via lápide (`TOMBSTONE`), ou por arquivamento frio (`--archive-cold`).
4. **Não aprovar troca de chave de assinatura (no menu Custódia ou com `--approve-agent-key`) sem confirmar reinstalação legítima:** um alerta `key_mismatch` pode indicar clonagem indevida ou tentativa de substituição de um agente. A troca mostrada como assinada pela chave anterior já foi conferida pelo servidor; confira se ela foi pedida. Se a troca não for legítima, use **Recusar** na mesma tela (ou `--refuse-agent-key`).

![Controles e Resposta e integridade de custódia v2.1.0](../Capturas/v2.1.0/pt-BR/11_relatorio_controles.png)

---

## 7. Referências

- **MITRE ATT&CK Enterprise Matrix:** <https://attack.mitre.org/>
- **MITRE D3FEND Knowledge Graph:** <https://d3fend.mitre.org/>
- **RFC 3227 (Guidelines for Evidence Collection and Archiving):** <https://datatracker.ietf.org/doc/html/rfc3227>
- **NIST SP 800-86 (Guide to Integrating Forensic Techniques into Incident Response):** <https://csrc.nist.gov/pubs/sp/800/86/final>
- **NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity Risk Management):** <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- **ISO/IEC 27037 (Guidelines for identification, collection, acquisition and preservation of digital evidence):** <https://www.iso.org/standard/44381.html>
