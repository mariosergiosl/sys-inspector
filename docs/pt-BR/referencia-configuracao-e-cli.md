# Referência Completa de Configuração e Comandos CLI

**Language / Idioma:** [English](../en/configuration-and-cli-reference.md) | Português

| Campo | Valor |
| --- | --- |
| Documento | Doc 13: Referência Completa de Configuração (`config.yaml`, `config-agent.yaml`, `config-server.yaml`) e CLI |
| Versão do documento | `2.6` |
| Versão do produto | `2.1.0` (`src/version.py`) |
| Autor | Mario Luz |
| Data | 2026-12-29 |
| Público | Administradores Linux, engenheiros de plataforma, analistas DFIR e operadores de automação |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-09 | Mario Luz | Criação da referência exaustiva dos arquivos de configuração por papel (`config.yaml`, `config-agent.yaml`, `config-server.yaml`), limites de units `systemd` e catálogo integral de comandos e flags da CLI (`main.py` e `src/core/provisionamento.py`). |
| 2.1 | 2026-12-15 | Mario Luz | Opção `-V`, `--version`. |
| 2.2 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.4 | 2026-12-23 | Mario Luz | Chaves `settings_screen` e comando `--refuse-agent-key`. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. Chave `daemon.escalation.systemd_exemption`. |
| 2.5 | 2026-12-24 | Mario Luz | Incluídas as chaves que o programa lê e faltavam (`notify`, `detections`, `exports`, YARA, OpenSCAP, entrega e chave do agente). Retiradas `security.crypto_backend` e o bloco `features`, que não tinham efeito. Chave `retention.events_max_age_days`. |
| 2.6 | 2026-12-29 | Mario Luz | Limites de conexões e de tentativas de login por endereço; restauração recusa banco em uso. |

## Documentos relacionados

- [Manual de Instalação, Configuração e Operação](manual-instalacao-configuracao.md)
- [Manual do Operador e Playbooks de Ataque](manual-do-operador.md)
- [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md)
- [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md)

## Índice

1. [Arquitetura dos arquivos de configuração por papel](#1-arquitetura-dos-arquivos-de-configuração-por-papel)
2. [Seções comuns (`general`, `security`, `storage`)](#2-seções-comuns-general-security-storage)
3. [Configuração do Agente (`config-agent.yaml`)](#3-configuração-do-agente-config-agentyaml)
4. [Configuração do Servidor (`config-server.yaml`)](#4-configuração-do-servidor-config-serveryaml)
5. [Referência completa de comandos CLI (`sys-inspector`)](#5-referência-completa-de-comandos-cli-sys-inspector)
6. [Exemplos mínimos prontos por papel](#6-exemplos-mínimos-prontos-por-papel)
7. [Referências](#7-referências)

---

## 1. Arquitetura dos arquivos de configuração por papel

O **Sys-Inspector** compartilha um único esquema YAML (`conf/config.yaml`, a partir do qual o pacote gera `/etc/sys-inspector/config-agent.yaml` e `/etc/sys-inspector/config-server.yaml`), mas as duas units `systemd` separam explicitamente os arquivos de configuração do agente e do servidor para evitar conflitos quando os dois papéis convivem na mesma máquina e para impedir que credenciais exclusivas do servidor entrem no arquivo do agente.

A tabela abaixo resume os arquivos de configuração e as units associadas.

| Arquivo | Serviço / Uso | Papel | Observação operacional |
| --- | --- | --- | --- |
| `conf/config.yaml` | Modelo completo da árvore de fontes e padrão de `--config` quando a CLI roda a partir dela | Referência | Contém todas as 15 seções comentadas. Desde a `v2.0.0` o pacote não instala mais `/etc/sys-inspector/config.yaml`; gera os dois arquivos abaixo a partir deste modelo. |
| `/etc/sys-inspector/config-agent.yaml` | `sys-inspector.service` (`--mode daemon --config /etc/sys-inspector/config-agent.yaml`) | Agente | Limitado pela unit `systemd` a `CPUQuota=50%`, `MemoryHigh=512M`, `MemoryMax=768M`, `Nice=5`, `LimitMEMLOCK=infinity`, `LimitNOFILE=65536` e `RestartPreventExitStatus=78`. **Nunca** deve conter `private_key_path`. |
| `/etc/sys-inspector/config-server.yaml` | `sys-inspector-server.service` (`--mode server --config /etc/sys-inspector/config-server.yaml`) | Servidor | Não carrega eBPF nem `LimitMEMLOCK`. Recusa iniciar se TLS não puder ser ativado. |
| `containers/server/config.yaml.template` | Contêiner OCI do servidor (`containers/server/docker-compose.yml`) | Servidor (OCI) | Modelo preenchido na subida do contêiner com PostgreSQL 16 e porta `8443`. |

---

## 2. Seções comuns (`general`, `security`, `storage`)

Estas três seções estruturam o modo de execução, a cifra híbrida zero-knowledge e a persistência local ou central.

### 2.1 Bloco `general`

Controla o modo de operação, o nível de registro no log e o idioma padrão da interface.

| Chave | Tipo | Padrão | Papel | Descrição |
| --- | --- | --- | --- | --- |
| `general.mode` | string | `"daemon"` | Comum | Modo de execução: `daemon` (agente) ou `server` (servidor central). Sobrescrito por `--mode`. |
| `general.log_level` | string | `"INFO"` | Comum | Verbosidade do log: `DEBUG`, `INFO`, `WARN` ou `ERROR`. |
| `general.language` | string | `"pt-BR"` | Servidor | Idioma padrão das telas e do relatório executivo (`pt-BR` ou `en`). A escolha no menu (`si_lang`) e `?lang=` têm prioridade. |

### 2.2 Bloco `security`

Define o par de chaves assimétricas RSA-4096 do analista usado na cifra híbrida das capturas.

| Chave | Tipo | Padrão | Papel | Descrição |
| --- | --- | --- | --- | --- |
| `security.public_key_path` | string | `"/etc/sys-inspector/public_key.pem"` | Comum | Chave pública do analista obrigatória no agente para cifrar cada captura antes de tocar o disco. |
| `security.private_key_path` | string | `"/etc/sys-inspector/private_key.pem"` | Servidor | Chave privada do analista usada apenas no servidor para decifrar capturas e gerar relatórios. **Nunca copiar para agentes.** |
| `security.agent_private_key_path` / `agent_public_key_path` | string | *(ao lado do banco do agente)* | Agente | Par que assina as capturas (`agent_private_key.pem` e `agent_public_key.pem`). Declarar só um dos dois define a pasta dos dois. |
| `security.agent_key_store` | string | `"file"` | Agente | Onde fica a chave que assina as capturas: `file` (arquivo do `root`) ou `tpm` (TPM 2.0 do host, exige `/dev/tpmrm0` e `tpm2-tools`; sem eles o agente não inicia). Ver a seção 5.3 do manual de instalação. |

### 2.3 Bloco `storage`

Controla o banco de dados local (obrigatório SQLite no agente) ou central (SQLite ou PostgreSQL 16 no servidor).

| Chave | Tipo | Padrão | Papel | Descrição |
| --- | --- | --- | --- | --- |
| `storage.type` | string | `"sqlite"` | Comum | `sqlite` (padrão) ou `postgresql` (exclusivo do servidor; o agente recusa iniciar com `postgresql`). |
| `storage.postgresql_dsn` | string | *(comentado)* | Servidor | DSN PostgreSQL (`postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass`). A senha nunca entra neste arquivo: usar `passfile=` (`0600`), `PGPASSWORD` ou `~/.pgpass`. |
| `storage.sqlite_path` | string | `"/var/lib/sys-inspector/sys_inspector.db"` | Comum | Caminho do banco SQLite. A pasta também armazena o estado local `.agent_id` mesmo quando o servidor usa PostgreSQL. |
| `storage.max_snapshots` | int | `100` | Agente | Quantidade de capturas mantidas com conteúdo no banco local de um agente sem servidor; as mais antigas perdem o conteúdo. Com servidor configurado, a captura sai quando o servidor confirma que a gravou, e este valor só vale com pouco disco livre (`storage.min_free_mb`). |
| `storage.max_pending_mb` | int | `1024` | Agente | Limite em disco para as capturas que esperam a entrega ou a confirmação do servidor (fora do ar, lento ou sem conseguir gravar). Passando dele, saem primeiro as já entregues e depois as outras, sempre da mais antiga: ela perde o conteúdo e o registro de custódia assinado vai ao servidor como perda declarada. |
| `storage.min_free_mb` | int | `512` | Agente | Com menos que isso livre no disco, a fila local guarda no máximo `max_snapshots` capturas. |

---

## 3. Configuração do Agente (`config-agent.yaml`)

As seções abaixo atuam no host monitorado (`mode: daemon`). O agente nunca abre porta de escuta e nunca acessa a internet.

### 3.1 Bloco `daemon`: ciclo, modo ocioso, motor eBPF e conexão ao servidor

Esta tabela reúne as chaves principais de coleta, batimento (*heartbeat*), seleção de motor eBPF e entrega HTTPS.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `daemon.capture_duration` | int | `15` | Duração da janela ativa de captura eBPF em segundos. |
| `daemon.interval` | int | `15` | Intervalo de pausa em segundos entre ciclos no modo contínuo. |
| `daemon.idle_mode` | bool | `false` | Quando `true`, o agente envia apenas batimentos leves e executa captura pesada na cadência `capture_every`, por escalada ou sob comando do analista. |
| `daemon.capture_every` | int | `3600` | Segundos entre capturas completas agendadas com `idle_mode: true` (`0` desliga a cadência automática). |
| `daemon.capabilities_refresh` | int | `21600` | Intervalo em segundos para renovar o cache de capacidades do host. |
| `daemon.clock_refresh` | int | `600` | Intervalo em segundos para medir o desvio de relógio (`chronyc`). |
| `daemon.heartbeat.enabled` | bool | `true` | Ativa o envio de vitais do host, saúde do agente, `/proc/net/sockstat` e alarmes de arquivo em todo check-in. |
| `daemon.heartbeat.tripwires` | lista | 10 caminhos críticos | Lista de arquivos/diretórios monitorados via `stat` (`/etc/ld.so.preload`, `/etc/crontab`, `/etc/cron.d`, `/etc/passwd`, `/etc/shadow`, `/etc/ssh/sshd_config`, `/etc/sudoers`, `/etc/sudoers.d`, `/root/.ssh/authorized_keys`, `/etc/systemd/system`). |
| `daemon.probe_mode` | string | `"hibrido"` | Comportamento das sondas eBPF entre janelas: `captura` (só na janela), `hibrido` (eventos de segurança de baixa frequência fora da janela) ou `continuo` (todas as sondas contínuas). |
| `daemon.probe_engine` | string | `"auto"` | Seleção de motor eBPF: `auto` (`CO-RE` primeiro com fallback `BCC`), `core`, `bcc` ou `comparar` (validação paralela em SLE/openSUSE). |
| `daemon.probe_compare_captures` | int | `3` | Quantidade inicial de capturas no modo `comparar`. |
| `daemon.allow_scenarios` | bool | `true` | Executa o cenário de teste (`chaos_maker.sh`, instalado com o agente) quando o painel pede. Rode-o pelo menos uma vez em cada host para medir o que a coleta enxerga. Com `false`, o agente recusa a ordem com o motivo. O módulo de kernel de demonstração é procurado em `SI_ROOTKIT_KO` e em `/usr/share/sys-inspector/rootkit_demo/`. |
| `daemon.plan_max_load_per_cpu` | float | `2.0` | Carga média por CPU acima da qual o agente pula a captura de um plano de coleta. `0` desliga a conferência. |
| `daemon.chaos_capture_min` | int | `20` | Duração mínima em segundos de uma captura durante cenário de teste. |
| `daemon.chaos_next_capture_after` | int | `90` | Intervalo de espera (60 a 600 s) após o fim do cenário antes da próxima captura comum. |
| `daemon.server_ip` | string | `"10.0.0.1"` | IP ou FQDN do servidor central. |
| `daemon.server_port` | int | `443` | Porta HTTPS do servidor (`8080` no pacote padrão; porta `server.agent_port` quando mTLS estiver ligado). |
| `daemon.auth_token` | string | `"CHANGE_ME"` | Token compartilhado em texto (evitar; preferir `auth_token_file`). |
| `daemon.auth_token_file` | string | `""` | Caminho de arquivo `0600` contendo o token compartilhado (tem prioridade sobre `auth_token`). |
| `daemon.client_cert` / `daemon.client_key` | string | `""` | Par de certificado e chave do agente para mTLS (`hibrido`/`mtls`). A chave privada nunca sai do host. |
| `daemon.enroll_token_file` | string | `""` | Arquivo `0600` com o token de uso único emitido em `/admin/certificados`; esvaziado após o registro. |
| `daemon.cert_renew_days` | int | `30` | Antecedência em dias para renovação automática do certificado mTLS do agente. |
| `daemon.verify_tls` | bool | `true` | Valida a cadeia TLS do servidor. Manter `true`; desligar apenas em laboratório com certificado autoassinado sem `ca_cert`. |
| `daemon.ca_cert` | string | `""` | Certificado do servidor ou da CA confiável pelo agente sem alterar a store do sistema. |
| `daemon.batch_size` | int | `10` | Número máximo de capturas guardadas no host que o agente envia em cada tentativa de entrega. |
| `daemon.timeout` | int | `15` | Tempo máximo, em segundos, de cada pedido do agente ao servidor. |

### 3.2 Blocos `daemon.escalation` e `daemon.scap`

Controlam a auto-escalada de capturas a partir de gatilhos de segurança e a execução sob demanda de avaliações OpenSCAP.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `daemon.escalation.enabled` | bool | `true` | Dispara captura completa imediata quando uma regra de gatilho ou limiar de batimento é atingido. |
| `daemon.escalation.min_interval` | int | `120` | Tempo mínimo de resfriamento em segundos entre capturas por escalada. |
| `daemon.escalation.max_chain` | int | `3` | Máximo de capturas da mesma regra dentro de `chain_window`. A cadeia inteira tem o dobro, e a primeira captura de cada regra é sempre garantida. Até a 2.0.3 era o total da cadeia: um host com `max_chain: 3` pode ter agora até 6 capturas numa cadeia, mais a primeira de uma regra que não teve nenhuma. |
| `daemon.escalation.chain_window` | int | `3600` | Janela em segundos da cadeia de escalada. |
| `daemon.escalation.capture_duration` | int | `30` | Duração em segundos de cada captura iniciada por escalada. |
| `daemon.escalation.rules` | lista | 6 regras | Regras ativas: `modulo_de_kernel`, `root_sem_trocador`, `memoria_alheia`, `executavel_inseguro`, `conta_alterada`, `kexec`. Outras regras seguem uma destas: `modulo_automatico`, `modulo_sem_procedencia` e `tentativa_de_modulo` seguem `modulo_de_kernel`; `tentativa_de_kexec` segue `kexec`; `setuid_acima_da_cota` segue `root_sem_trocador`. |
| `daemon.escalation.load_per_cpu` | float | `4.0` | Gatilho de carga de 5 minutos por CPU no batimento. |
| `daemon.escalation.disk_percent` | int | `95` | Gatilho de uso percentual de `/var` no batimento. |
| `daemon.escalation.mode` | string | `"auto"` | `auto` (inicia captura) ou `suggest` (registra sugestão na tela `/ocioso/<agente>`). |
| `daemon.escalation.recipe` | string | `"agora"` | `agora` (1 captura de `capture_duration`) ou `rajada` (10 capturas de 20 s). |
| `daemon.escalation.systemd_exemption` | string | `"pid1"` | Como a regra `root_sem_trocador` trata o filho do systemd com nome `(serviço)`, filho do PID 1 e com conta de serviço. `pid1`: isenta só enquanto o kernel diz que ele roda o programa do PID 1 e pode trocar de usuário; parte dos filhos legítimos já iniciou o serviço e pede uma captura de escalada. `name`: isenta pelo nome, pelo pai e pela conta, sem captura extra, mas uma conta de serviço comprometida pode imitá-lo; o agente registra um aviso no log enquanto ela vale. `none`: sem isenção, todo filho assim pede captura. A mesma escolha vale para o achado de troca para root dentro da janela de captura. Ajustável por agente na tela do servidor. |
| `daemon.scap.profile` | string | `"standard"` | Perfil OpenSCAP padrão quando não especificado no pedido do painel. |
| `daemon.scap.timeout` | int | `1800` | Tempo limite em segundos da execução de `oscap`. |
| `daemon.scap.keep_arf` | int | `3` | Quantidade de arquivos ARF comprimidos mantidos localmente (`0` não mantém). |
| `daemon.scap.fix_types` | lista | `[bash, ansible]` | Formatos de scripts de remediação gerados pelo `oscap` para download (nunca executados automaticamente). |
| `daemon.scap.datastream` | string | *(o da distribuição)* | Arquivo de conteúdo SCAP a usar no lugar do encontrado em `/usr/share/xml/scap/ssg/content`. |
| `daemon.scap.oval_file` | string | *(vazio)* | Arquivo local de definições OVAL, avaliado junto com o perfil. |

### 3.3 Blocos `packages`, `forensics` e `detections`

Definem recursos opcionais de coleta no agente, inventário de pacotes, logs locais e aquisição dirigida.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `packages.enabled` | bool | `true` | Inclui inventário de pacotes (`rpm`/`dpkg`), uso em memória e sockets em escuta para OVAL e SBOM. |
| `forensics.host_logs.enabled` | bool | `true` | Lê entradas de `journald` e `auditd` da janela com mascaramento de senhas e tokens. |
| `forensics.host_logs.max_entries` | int | `500` | Limite de entradas por fonte em cada captura. |
| `forensics.host_logs.max_lookback` | int | `3600` | Alcance máximo retrospectivo em segundos. |
| `forensics.host_logs.journald_priority` | int | `6` | Prioridade máxima lida do `journald` (`0` emerg a `7` debug; `6` = info). |
| `forensics.acquisition.enabled` | bool | `false` | Desligada por padrão (`D-032`). Quando `true`, preserva metadados, hash e trecho/cópia limitada de artefatos com achado. |
| `forensics.acquisition.excerpt_bytes` | int | `4096` | Tamanho do trecho capturado por artefato em bytes. |
| `forensics.acquisition.hash_max_bytes` | int | `16777216` | Limite (16 MiB) para cálculo de hash integral do arquivo. |
| `forensics.acquisition.copy_max_bytes` | int | `262144` | Limite (256 KiB) para cópia completa do artefato. |
| `forensics.acquisition.capture_max_bytes` | int | `4194304` | Orçamento total (4 MiB) de aquisição por captura. |
| `forensics.acquisition.read_max_bytes` | int | `268435456` | Bytes lidos por captura para calcular os hashes (256 MiB). Acima dele, o hash cobre só o recorte. |
| `forensics.acquisition.dir` | string | `"/var/lib/sys-inspector/acquired"` | Diretório local das cópias preservadas (pasta `0700`, arquivos `0400`). |
| `forensics.yara.rules_dir` | string | *(opcional)* | Diretório local de regras `.yar`/`.yara` entregues pelo gerenciador de configuração para `yara_arquivos.py`. |
| `forensics.yara.enabled` | bool | `false` | Liga a detecção por regras YARA. A pasta sozinha não basta. |
| `forensics.yara.max_files` / `max_mb` / `timeout_s` | int | `500` / `100` / `10` | Tetos por captura: número de executáveis, tamanho lido de cada um (MB) e tempo de cada conferência (segundos). Os executáveis do root vêm primeiro, todas as conferências juntas param em 120 segundos, e o que um teto deixa de fora aparece no desfecho do coletor. |
| `forensics.case_id` / `operator` | string | `""` | Identificação do caso e do responsável, gravada no registro de custódia de cada captura. |
| `detections.setid_scan_interval_s` / `setid_scan_timeout_s` | float | `86400` / `120` | Intervalo entre duas varreduras de arquivos `setuid`/`setgid` fora de pacote e tempo máximo de cada uma, em segundos. |

---

## 4. Configuração do Servidor (`config-server.yaml`)

As seções abaixo aplicam-se exclusivamente ao servidor central (`mode: server`).

### 4.1 Bloco `network` (painel HTTPS, RBAC, TOTP e OIDC)

Controla escuta web, autenticação obrigatória, bloqueio por tentativas e integração com provedores OIDC.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `network.bind_address` | string | `"0.0.0.0"` | Endereço IP de escuta do painel HTTPS e da API. |
| `network.bind_port` | int | `8080` | Porta HTTPS do painel (`8080` no pacote; `8443` no contêiner/Vagrant). |
| `network.max_connections` | int | `512` | Conexões simultâneas de cada porta; acima disso a conexão é recusada na hora. `0`: sem limite. |
| `network.max_connections_per_address` | int | `64` | Conexões simultâneas do mesmo endereço em cada porta. Com muitos agentes atrás do mesmo NAT ou proxy, aumentar. `0`: sem limite. |
| `network.public_url` | string | *(comentado)* | URL externa usada em links de alertas (ex.: Telegram). |
| `network.ssl_cert` / `network.ssl_key` | string | `/etc/sys-inspector/server_*.pem` | Fallback do par TLS caso `server.ssl_cert`/`server.ssl_key` não estejam definidos. |
| `network.auth.username` / `password_hash` | string | `"admin"` / `""` | Conta de emergência local; se `password_hash` estiver vazio, cria `admin` com senha aleatória em `initial_password_file` (`0600`). |
| `network.auth.initial_password_file` | string | `""` | Caminho da senha inicial (`dashboard-password` ao lado do certificado por padrão). |
| `network.auth.secret_key_path` | string | `""` | Chave AES (`0600`) que cifra os segredos TOTP no banco (`auth-secret.key` por padrão). |
| `network.auth.session_idle_minutes` / `session_max_hours` | int | `30` / `8` | Tempo máximo de inatividade (minutos) e duração absoluta da sessão (horas). |
| `network.auth.max_attempts` / `lockout_minutes` | int | `5` / `15` | Tentativas falhas de senha ou TOTP vindas de um endereço antes de travar a conta para esse endereço, por esse tempo. De outro endereço a pessoa continua entrando. Quando os erros de todos os endereços chegam a quatro vezes `max_attempts` dentro de `lockout_minutes`, todo login daquele nome de usuário, inclusive o certo, espera `1 s`, `2 s`, `4 s` e no máximo `5 s` antes da resposta; essa contagem fica em memória e recomeça quando o servidor reinicia. Atrás de proxy reverso, todos os usuários têm o endereço do proxy. |
| `network.auth.max_attempts_per_address` | int | `20` | Conferências de senha que cada endereço pode pedir por minuto, com qualquer nome de usuário. Acima disso o servidor responde `HTTP 429` sem calcular a senha. O login certo não conta. `0` desliga. Atrás de um proxy reverso, todos os usuários têm o endereço do proxy. |
| `network.auth.min_password_length` | int | `12` | Comprimento mínimo exigido na definição e troca de senhas. |
| `network.auth.analyst_can_run_destructive` | bool | `false` | Se `true`, libera ao perfil `analista` disparar cenário de teste e reinício de agente. |
| `network.auth.oidc.*` | mapa | `enabled: false` | Integração OIDC com PKCE: `issuer`, `client_id`, `client_secret_file` (`0600`), `redirect_uri`, `scopes`, `groups_claim`, `role_map` (`admin`/`analista`/`auditor`), `default_role` e `ca_cert`. |

### 4.2 Bloco `server` (TLS, controle de agentes, rotação de token e mTLS)

Define o certificado do servidor, a lista de agentes aceitos e o modelo de autenticação dos agentes.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `server.ssl_cert` / `server.ssl_key` | string | `/etc/sys-inspector/server_*.pem` | Par TLS principal do servidor (autoassinado de 398 dias criado na primeira subida se ausente). |
| `server.tls_san` | lista | `[]` | Nomes DNS ou IPs NAT adicionais incluídos no SAN por `--regen-tls-cert`. |
| `server.allowed_agents` | lista | `[]` | Lista fechada de UUIDs permitidos na API dos agentes (vazia aceita todos; UUID fora da lista recebe HTTP `403`). |
| `server.auth_token_file` | string | `""` | Arquivo `0600` com o token compartilhado aceito dos agentes. |
| `server.auth_token` | string | `""` | Token compartilhado escrito no próprio arquivo (evite; prefira `auth_token_file`, que prevalece). Sem nenhum dos dois, a entrega dos agentes fica aberta. |
| `server.auth_token_previous` / `auth_token_previous_file` / `auth_token_previous_until` | string | `""` | Rotação sem parada: mantém o token anterior válido até a data/hora UTC definida em `auth_token_previous_until`. |
| `server.agent_auth_mode` | string | `"token"` | Modo de autenticação dos agentes: `token`, `hibrido` (migração: o token compartilhado é recusado para o agente que já tem certificado válido) ou `mtls` (somente certificado). |
| `server.agent_port` | int | `0` | Porta dedicada para a API dos agentes, em qualquer modo. Em `hibrido`/`mtls`, evita que o navegador peça certificado de cliente; também em `token`, dá aos agentes uma contagem de conexões própria, separada da porta do painel. |
| `server.agent_cert_days` / `agent_cert_transition_hours` | int | `90` / `24` | Validade do certificado do agente (dias) e janela de convivência do certificado substituído (horas). |
| `server.agent_ca_cert` / `server.agent_ca_key` | string | `""` | CA própria dos agentes (`agent_ca_cert.pem` / `agent_ca_key.pem` `0600` criados por padrão). |
| `server.chaos_duration` / `chaos_duration_per_agent` | int / mapa | `90` / `{}` | Duração (30 a 3600 s) do cenário de teste disparado pelo painel, global ou por UUID. |

### 4.3 Blocos `custody.tsa`, `retention`, `vulnerability.priority`, `exports`, `notify` e `siem`

Controlam carimbo de tempo externo, política de retenção, limiares de priorização de vulnerabilidades, saídas, alertas e envio Syslog CEF.

| Chave | Tipo | Padrão | Descrição |
| --- | --- | --- | --- |
| `custody.tsa.enabled` | bool | `false` | Ativa carimbo de tempo externo RFC 3161 em fila assíncrona dedicada. |
| `custody.tsa.url` | string | `""` | Endpoint `http` ou `https` da TSA (redirecionamentos são recusados). |
| `custody.tsa.ca_cert` | string | `""` | CA PEM da TSA para verificação offline via `openssl ts -verify`. |
| `custody.tsa.timeout` / `verify_tls` | int / bool | `5` / `true` | Timeout em segundos e verificação TLS da TSA. |
| `retention.mode` | string | `"security"` | `security` (remove payload mantendo lápide `TOMBSTONE` e cadeia intacta) ou `forensic` (nada é removido). |
| `retention.by_type.full` / `escalation` / `chaos` / `idle` | mapa | `auto: false` (`full`/`escalation`/`chaos`), `auto: true` (`idle`, 7 dias) | Limites por tipo (`auto`, `max_age_days`, `max_total_mb`, `max_per_agent`). A limpeza automática escolhida em `/retencao` e os limites alterados em `/configuracoes` prevalecem sobre o arquivo. Acima de `max_total_mb`, sai primeiro a captura mais antiga do agente que mais ocupa. |
| `retention.max_age_days` / `max_total_mb` / `max_per_agent` | int | *(formato anterior)* | Valem para todos os tipos, menos `idle`, só quando não há `by_type`. Prefira `by_type`. |
| `retention.events_max_age_days` | int | `365` | Prazo, em dias, dos eventos da Linha do tempo, contado do recebimento pelo servidor; os mais antigos saem sozinhos, aos poucos. `0` guarda todos. No modo `forensic` nenhum sai. As capturas de onde os eventos vieram seguem os limites de cada tipo. |
| `retention.vacuum_every` | int | `500` | Número de remoções depois do qual o servidor olha o espaço livre do banco. No SQLite, ele devolve o espaço ao sistema quando pelo menos metade do arquivo, e 64 MB, está livre; até lá, as próximas capturas usam esse espaço. Durante a operação, o servidor não grava sinais de vida. A operação precisa de espaço livre em disco de até o dobro dos dados em uso; sem ele, o servidor só registra no log quanto falta, e as próximas capturas usam o espaço livre do arquivo. |
| `vulnerability.priority.epss_probable` | float | `0.1` | Probabilidade EPSS (0 a 1) a partir da qual a exploração conta como provável. |
| `vulnerability.priority.cvss_high` | float | `7.0` | Nota CVSS (v4 ou v3) mínima para classificar pacote em uso como prioridade `alta`. |
| `exports.destinations` | lista | `[]` | Saídas com fila no banco (webhook assinado, Splunk, Elasticsearch, OpenTelemetry, e-mail, syslog, Graylog, TAXII). Ver a seção 2.1 de `api-e-integracoes.md`. |
| `exports.repeat_window` / `max_age_hours` | int | `86400` / `72` | Intervalo em que o mesmo achado do mesmo host não é enviado de novo (segundos) e prazo para desistir do que não foi entregue (horas). |
| `notify.enabled` | bool | `false` | Liga os alertas por Telegram ou webhook. |
| `notify.min_severity` / `repeat_window` | string / int | `"High"` / `3600` | Severidade mínima do alerta e intervalo, em segundos, em que o mesmo achado do mesmo host não é avisado de novo. |
| `notify.max_per_round` / `quiet` | int / bool | `3` / `false` | Número máximo de achados citados por captura e envio sem som no Telegram. |
| `notify.telegram_token_file` / `telegram_chat_file` | string | `""` | Arquivos `0600` com o token do robô e o identificador da conversa. Prevalecem sobre `telegram_token` e `telegram_chat`. |
| `notify.telegram_token` / `telegram_chat` | string | `""` | Os mesmos valores escritos neste arquivo (evite). |
| `notify.webhook_url` / `verify_tls` | string / bool | `""` / `true` | Endereço que recebe o alerta em JSON e conferência do certificado dele. |
| `collection_plan.max_hosts` / `max_captures_per_minute` | int / float | `20` / `200` | Tetos do plano de coleta: hosts por plano e capturas por minuto somando os planos em curso. |
| `collection_plan.max_mb` / `min_free_mb` | float | `2048` / `2048` | Espaço máximo de um plano e espaço livre que precisa sobrar no disco do servidor (SQLite). O plano para sozinho ao passar deles. |
| `settings_screen.enabled` | bool | `true` | Tela Configurações do painel. Com `false`, ela não altera nada e o que tinha sido mudado por ela é ignorado. |
| `settings_screen.allowed_hosts` | lista | `[]` | Endereços que a tela aceita para a TSA e os destinos (`siem.exemplo.org`, `*.exemplo.org`). Vazia, aceita qualquer um, menos a própria máquina e enlace local. |
| `siem.enabled` | bool | `false` | Habilita envio assíncrono de achados em Syslog CEF (RFC 5424, fila de 1000 eventos com backoff de 5 a 300 s). |
| `siem.host` / `port` / `protocol` | string / int | `"siem.example"` / `514` / `"udp"` | Destino e transporte (`udp`, `tcp` ou `tls`). Com `udp`, a mensagem acima de 8.192 bytes é cortada, e o último campo dela, `siCutBytes`, diz quantos bytes ficaram fora; `tcp` e `tls` enviam a mensagem inteira. |
| `siem.min_severity` / `repeat_window` / `facility` | string / int | `"Medium"` / `3600` / `"local4"` | Severidade mínima enviada, janela de deduplicação em segundos e facility syslog. |
| `siem.ca_file` / `verify_tls` | string / bool | *(opcional)* / `true` | CA e validação TLS quando `siem.protocol: "tls"`. |

---

## 5. Referência completa de comandos CLI (`sys-inspector`)

Todos os comandos abaixo são executados via `/usr/bin/sys-inspector` (ou `python3 main.py` no código-fonte).

### 5.1 Execução principal e inspeção local

Estes parâmetros controlam o papel executado, o arquivo de configuração e a coleta pontual.

| Comando / Flag | Papel | Função |
| --- | --- | --- |
| `-V`, `--version` | Comum | Mostra a versão (`sys-inspector 2.1.0`) e encerra; responde antes até da checagem de dependências. |
| `--mode {daemon,server}` | Comum | Seleciona agente (`daemon`) ou servidor (`server`), sobrescrevendo `general.mode`. |
| `--config ARQUIVO` | Comum | Caminho do arquivo YAML (padrão: `conf/config.yaml`; nas units: `config-agent.yaml` e `config-server.yaml`). |
| `--once` | Agente | Executa um único ciclo de captura local e encerra (não precisa de servidor). |
| `--interval SEGUNDOS` | Agente | Sobrescreve a duração/intervalo da coleta em segundos. |
| `--decrypt-snapshot ID` | Servidor | Decifra e exibe o conteúdo de uma captura específica pelo ID numérico. |

### 5.2 Provisionamento por papel (`init-server` e `init-agent`)

Subcomandos idempotentes definidos em `src/core/provisionamento.py` para inicializar servidor e agentes com permissões `0600` em todos os segredos.

| Subcomando e flags | Função |
| --- | --- |
| `sys-inspector init-server [--db {postgresql,sqlite}] [--pg-host HOST] [--pg-port 5432] [--pg-db sysinspector] [--pg-user sysinspector] [--pg-password-file ARQ] [--server-name NOME] [--server-port 8443] [--ca ARQ] [--bundle-out ARQ.tar.gz] [--force]` | Configura o servidor (PostgreSQL local por padrão), gera par RSA do analista, `agent_token` (`0600`), `painel-senha` (`0600`), par TLS e opcionalmente o pacote `agent-onboarding.tar.gz` (`0600`). |
| `sys-inspector init-agent --bundle ARQ.tar.gz [--enable] [--force]` | Configura o agente a partir do pacote exportado pelo servidor, testa a conexão HTTPS, cria a chave de assinatura do agente e cadastra a pública no servidor, e opcionalmente ativa `sys-inspector.service`. |
| `sys-inspector init-agent --server URL [--port PORTA] [--token-file ARQ] [--ca ARQ] [--public-key ARQ \| --fetch-pubkey --pubkey-sha256 HASH] [--enable] [--force]` | Configura o agente apontando diretamente para o servidor, aceitando chave pública local ou obtida via `/api/v1/pubkey` validada por `SHA-256`. |

### 5.3 Gestão de chaves de assinatura de agentes e TLS (servidor)

Comandos administrativos para custódia externa e regeneração de certificado TLS.

| Comando | Função |
| --- | --- |
| `sys-inspector --mode server --register-agent-key UUID PEM [--force]` | Cadastra a chave pública (RSA >= 2048 bits ou P-256, arquivo <= 16 KB) de assinatura de um agente; `--force` substitui uma chave já cadastrada. |
| `sys-inspector --mode server --approve-agent-key UUID` | Aprova a troca de chave pendente de um agente após confirmar reinstalação legítima. |
| `sys-inspector --mode server --refuse-agent-key UUID` | Recusa a troca de chave pendente de um agente. A chave recusada não volta a ficar pendente; para cadastrá-la depois, `--register-agent-key` pede `--force`. |
| `sys-inspector --mode server --list-agent-keys` | Lista todas as chaves cadastradas, suas impressões `sha256:` e eventuais trocas pendentes. |
| `sys-inspector --new-agent-key --config ARQUIVO` | No agente: cria outra chave de assinatura, no lugar definido por `security.agent_key_store`. A chave atual assina a troca, se ainda funcionar; senão, o servidor espera `--approve-agent-key`. |
| `sys-inspector --mode server --regen-tls-cert` | Regenera o par TLS autoassinado incluindo os SANs de `server.tls_san`, preservando o par anterior com sufixo de data. |

### 5.4 Bases de vulnerabilidades e catálogos de controles (servidor)

O agente nunca acessa a internet; todo download ou importação offline ocorre no servidor.

| Comando | Função |
| --- | --- |
| `sys-inspector --mode server --vuln-baixar [PRODUTO ...]` | Baixa EPSS, CISA KEV e os arquivos OVAL dos produtos informados (ex.: `opensuse.leap.15.6`). |
| `sys-inspector --mode server --vuln-importar ARQUIVO --vuln-tipo {oval,epss,kev} [--vuln-produto PRODUTO]` | Importa base de vulnerabilidades manualmente (ambientes isolados *air-gapped*). |
| `sys-inspector --mode server --vuln-situacao` | Lista todas as bases de vulnerabilidades armazenadas, com data e `SHA-256`. |
| `sys-inspector --mode server --controles-baixar` | Baixa catálogos de mapeamento de controles (MITRE CTID 800-53/CIS, NIST OLIR e D3FEND). |
| `sys-inspector --mode server --controles-importar ARQUIVO --controles-tipo {ctid_80053,ctid_cis,olir,d3fend}` | Importa catálogo de controles manualmente em ambientes sem internet. |
| `sys-inspector --mode server --controles-situacao` | Lista os catálogos de controles carregados no servidor. |

### 5.5 Relatórios, backup, restauração e arquivamento frio (servidor)

Comandos de operação contínua, auditoria e ciclo de vida das evidências.

| Comando | Função |
| --- | --- |
| `sys-inspector --mode server --report-list` | Lista os 28 relatórios disponíveis no catálogo. |
| `sys-inspector --mode server --report CHAVE [--report-format {html,csv,json,stix,ocsf,case_uco}] [--report-output ARQ] [--report-filter CAMPO=VALOR]` | Gera relatório do catálogo com filtros opcionais (`agente`, `ambiente`, `criticidade`, `dono`, `periodo`); `--report-output` grava em modo `0600`. |
| `sys-inspector --mode server --report-index` | Indexa contagens de vulnerabilidades de capturas ainda não indexadas. |
| `sys-inspector --mode server --backup PASTA` | Gera backup `.tar.gz` (`0600`) com manifesto `SHA-256`. |
| `sys-inspector --mode server --backup-check ARQUIVO` | Confere todos os hashes `SHA-256` de um backup sem gravar nada em disco. |
| `sys-inspector --mode server --restore ARQUIVO [--restore-root PASTA] [--force]` | Restaura backup (parar o servidor antes: banco em uso é recusado); `--restore-root` testa em pasta alternativa; `--force` substitui guardando cópia com data. |
| `sys-inspector --mode server --archive-cold PASTA --archive-older-than DIAS [--archive-agent UUID]` | Move payloads cifrados antigos para `.tar.gz` (`0600`) preservando lápide e cadeia de custódia no banco. |
| `sys-inspector --mode server --archive-check ARQUIVO` | Verifica integridade de um arquivo frio contra o banco e a cadeia de custódia. |
| `sys-inspector --mode server --archive-restore ARQUIVO` | Restaura o conteúdo de um arquivo frio validado de volta ao banco operacional. |

---

## 6. Exemplos mínimos prontos por papel

Os dois modelos abaixo mostram a configuração enxuta para separar agente e servidor nas respectivas units `systemd`.

### 6.1 `/etc/sys-inspector/config-agent.yaml` (mínimo para agente)

```yaml
general:
  mode: "daemon"
  log_level: "INFO"

security:
  public_key_path: "/etc/sys-inspector/public_key.pem"

storage:
  type: "sqlite"
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"

daemon:
  server_ip: "192.168.56.161"
  server_port: 8080
  auth_token_file: "/etc/sys-inspector/agent_token"
  verify_tls: true
  ca_cert: "/etc/sys-inspector/server_cert.pem"
  probe_engine: auto
  probe_mode: hibrido
  idle_mode: false
```

### 6.2 `/etc/sys-inspector/config-server.yaml` (mínimo para servidor)

```yaml
general:
  mode: "server"
  log_level: "INFO"
  language: "pt-BR"

network:
  bind_address: "0.0.0.0"
  bind_port: 8080

security:
  public_key_path: "/etc/sys-inspector/public_key.pem"
  private_key_path: "/etc/sys-inspector/private_key.pem"

storage:
  type: "sqlite"
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"

server:
  ssl_cert: "/etc/sys-inspector/server_cert.pem"
  ssl_key: "/etc/sys-inspector/server_key.pem"
  auth_token_file: "/etc/sys-inspector/agent_token"
  agent_auth_mode: token

custody:
  tsa:
    enabled: false
```

---

## 7. Referências

- **Esquema completo comentado no repositório:** `conf/config.yaml`
- **Units `systemd` por papel:** `systemd/sys-inspector.service` e `systemd/sys-inspector-server.service`
- **Provisionamento automatizado:** `src/core/provisionamento.py`
- **RFC 3161 (Time-Stamp Protocol):** <https://datatracker.ietf.org/doc/html/rfc3161>
- **RFC 5424 (The Syslog Protocol):** <https://datatracker.ietf.org/doc/html/rfc5424>
- **systemd Resource Control (`CPUQuota`, `MemoryHigh`, `MemoryMax`):** <https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html>
