# sys-inspector - Inspetor de Sistema e Ferramenta de Auditoria baseada em eBPF

**Language / Idioma:** [English](README.md) | Português

[![OBS Build Status](https://build.opensuse.org/projects/home:mariosergiosl:sys-inspector/packages/sys-inspector/badge.svg)](https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector)
[![PyPI version](https://img.shields.io/pypi/v/sys-inspector.svg)](https://pypi.org/project/sys-inspector/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-green.svg?logo=linux&logoColor=white)](https://www.kernel.org/)
[![GitHub Release](https://img.shields.io/github/v/release/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/releases)

O **Sys-Inspector** é uma ferramenta avançada de observabilidade e forense movida por **eBPF** (Extended Berkeley Packet Filter).

Diferente das ferramentas tradicionais que consultam o `/proc` periodicamente, o Sys-Inspector se conecta diretamente ao Kernel do Linux para capturar eventos (execução de processos, I/O de arquivos, conexões de rede) em tempo real.

## Funcionalidades (v2.0.0)

* **Novo na v2.0.0 - Interface em português e em inglês:** Todas as telas, o login, a página Pacotes, a Visão em 3 camadas e o relatório do agente usam os rótulos de um catálogo único, inclusive frases com valor no meio. Dado coletado nunca é traduzido, e CSV e JSON ficam no texto base.
* **Novo na v2.0.0 - Manual de instalação por papel e mapa de arquitetura:** [docs/pt-BR/instalacao.md](docs/pt-BR/instalacao.md) e [docs/pt-BR/arquitetura.md](docs/pt-BR/arquitetura.md).
* **Novo na v2.0.0: Dois motores de sondas, CO-RE primeiro:** Em kernel com BTF (5.8 ou mais novo) o agente carrega um objeto CO-RE já compilado pela libbpf, sem compilador e sem cabeçalhos do kernel no host; em kernel mais antigo, ou quando o CO-RE não carrega, usa o BCC. O relatório diz com qual motor cada captura foi feita e por quê. Um modo de comparação roda os dois motores na mesma janela e conta os eventos de cada um, para validação em laboratório. Sete sondas novas nos dois motores: execveat, process_vm_writev, kexec_file_load, bit setuid ou setgid (chmod), io_uring_setup e userfaultfd. O agente ocioso envia um heartbeat de tamanho fixo (vitais do host, saúde do agente, alarmes de arquivos vigiados, contadores de socket) que pode disparar uma captura, com ajustes da escalada por agente e retenção por tipo de captura.
* **Novo na v2.0.0: Vulnerabilidades pelo que está em execução:** O servidor cruza o inventário de pacotes de cada captura com o OVAL da SUSE do produto do host, o EPSS e o KEV da CISA, e prioriza pelo que está em uso e exposto. Abas novas mostram a coleta e a custódia frente à RFC 3227, à ISO/IEC 27037 e ao NIST SP 800-86, e a resposta do D3FEND e os controles do NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001 e PCI DSS de cada técnica ATT&CK. Uma página em três camadas liga fato, resposta e governança; uma página de pacotes mostra o inventário completo e baixa o SBOM (CycloneDX 1.5, SPDX 2.3); a tela Fontes lista os dados guardados. O certificado autoassinado passou a levar os nomes e endereços da máquina.
* **Alterado na v1.4.1 - Todo campo vazio diz o que é:** Nenhuma tela mostra mais um traço sozinho. O estado "olhou e não havia" do relatório diz "nada encontrado", e as demais células vazias dizem o que aconteceu no contexto delas, como "sem captura" numa hora sem capturas. O bloco de encaminhamento de cada achado passou a se chamar "Encaminhamento para análise".
* **Corrigido na v1.4.0 - A identidade que assina sobrevive ao deploy no agente bem configurado:** Três defeitos achados no laboratório dentro da correção da 1.3.0: a herança falhava no agente que tem só a chave pública do analista, declarar metade do par regerava a outra metade, e o agente sem a chave privada do analista era recusado na partida. A opção `verify_tls` passou a estar documentada no `conf/config.yaml`.
* **Novo na v1.4.0 - Achar a captura que importa:** A barra de navegação mostra o tipo de cada captura, e a captura feita com o cenário de teste rodando sai marcada como tal, venha de onde vier. Os badges de SSH e de contêiner deixaram de acender em processos do host, e a interface passou a dizer Hosts e Relatório, com captura (agente) distinta de coleta (servidor).
* **Novo na v1.3.0 - A identidade que assina sobrevive ao deploy:** A chave que assina as capturas passou a morar onde mora o estado, ao lado do banco, e é herdada do lugar antigo em vez de regerada. Toda captura carrega a impressão digital da chave que a assinou e diz como aquela chave chegou ali. Chave nova é legítima; nascer calada não é, porque o mesmo agente assinando com duas chaves sem nada explicando é exatamente o que a parte contrária procura.
* **Novo na v1.3.0 - Um agente que pode de fato ficar ocioso:** Desligado por padrão. Ligado, a captura pesada deixa de rodar em todo ciclo e passa a acontecer por motivo: a cadência declarada, um comando do analista, ou o primeiro ciclo do agente. Um ciclo que não captura escreve por quê, com o tempo que falta, para que agente ocioso nunca se pareça com agente travado.
* **Novo na v1.2.0 - O relatório como peça:** Baixa como arquivo nomeado pelo host e pelo instante da CAPTURA, sempre completo, montado pelo mesmo código que desenha a tela, e sem a barra de navegação, porque botão morto num documento pericial é pior que botão nenhum. A própria barra passou a andar entre as capturas (anterior, próxima, mais recente, "captura N de M"), e uma seta sem destino fica visível e apagada em vez de sumir: o limite da coleção é informação.
* **Novo na v1.2.0 - Ausência responde, na tela:** Um filtro que não casa nada diz quantos processos examinou, em vez de apenas esvaziar a árvore, e o salto para o processo passou a aparecer em todo achado que diz respeito a um, e não só naqueles cujo caminho denunciado por acaso está rodando. Quando o processo já saiu da captura, a tela diz isso.
* **Novo na v1.1.0 - Aquisição dirigida e encaminhamento:** Um arquivo ou região de memória suspeita é hasheada, recortada e, quando cabe no orçamento de bytes declarado, copiada - sempre registrando o ESCOPO do hash, para que um hash parcial nunca seja lido como identificação do objeto inteiro. Todo achado pode ainda dizer qual análise aprofundada conclui o que ele não conclui, por quê e sobre qual objeto: a ferramenta captura o suficiente para identificar e direcionar, nunca a massa que prova, e isso só é honesto quando ela diz quem termina o serviço.
* **Novo na v1.1.0 - Caça a rootkit e fuga de contêiner:** Cruza as três listas de módulos do kernel com o taint, julga cada biblioteca do `/etc/ld.so.preload` pela procedência de pacote, e acompanha `mount` e `pivot_root` - o passo que transforma isolamento quebrado em acesso ao host. O SNI do TLS completa o "com quem" onde o DNS não alcança (cache, IP fixo, DoH).
* **Novo na v1.1.0 - Um caminho de execução só:** Agente e servidor, nada além. Para uma máquina, instale os dois no mesmo host. HTTPS é o único transporte; o caminho em texto claro foi removido do código, e não desligado.
* **Novo na v1.1.0 - Um relatório feito para a árvore:** O bloco de inventário recolhe para dar a tela à árvore de processos, as colunas se redimensionam arrastando a divisa no cabeçalho, e a árvore rola nos dois eixos com o cabeçalho fixo. Todo bloco de detalhe está sempre presente, em um de três estados: um valor, "olhou e não havia", ou "não capturado por esta captura".
* **Novo na v1.0.0 - Contrato de resposta do achado:** Todo achado declara sua **confiança** (confirmado / provável / heurístico), para uma heurística nunca aparecer como fato, e sua **custódia** (o que foi preservado do artefato). O relatório se lê como uma investigação: faixa "como ler" (Findings -> Processes -> ATT&CK), legenda de severidade com a ação do operador, tooltips em cada campo da evidência e pivôs clicáveis nos dois sentidos entre um achado e sua técnica ATT&CK.
* **Novo na v1.0.0 - Hosts distribuídos:** Agentes em modelo pull encaminham capturas cifradas a um servidor central (outbox store-and-forward, fila de ingestão priorizada, fila de comandos auditada, capacidades por agente, HTTPS). A Manager mostra o progresso de cada comando como um stepper ao vivo.
* **Novo na v1.0.0 - Detecção de runtime e anti-forense:** Processos ocultos, divergência de contagem de threads, memória W+X, binário substituído no disco, bibliotecas não confiáveis e arquivos imutáveis em diretórios graváveis.
* **Achados forenses (Findings):** Todo coletor emite achados normalizados numa escala única de severidade (Info a Crítico), cada um informando a fonte que o produziu, a técnica MITRE ATT&CK, a evidência bruta e a ação recomendada.
* **Enumeração de persistência:** Responde à primeira pergunta diante de suspeita de comprometimento, como um invasor sobreviveria a um reboot: units systemd, tarefas cron/at, scripts de inicialização e de perfil, `/etc/ld.so.preload`, autoload de módulos de kernel, regras udev, pilhas PAM e `authorized_keys` por usuário. Itens de baseline permanecem informativos; a severidade só sobe diante de indicadores reais, como execução a partir de diretórios graváveis por usuário, arquivos graváveis por todos, nomes ocultos ou alteração recente.
* **Painel de Hosts (Manager):** Monitora vários nós da infraestrutura a partir de uma interface web centralizada.
* **Time Machine Forense:** Pausa a execução ao vivo e volta no tempo para inspecionar snapshots históricos armazenados em SQLite.
* **Visibilidade em Nível de Kernel:** Usa kprobes/tracepoints do eBPF para monitoramento sem pontos cegos.
* **Forense Profunda:**

  * **Hashes MD5 em tempo real:** Calcula o hash dos binários executados na hora.
  * **Consciência de Contexto:** Detecta IPs de origem SSH, usuários Sudo e sessões Tmux.
  * **Propagação Recursiva de Alertas:** Anomalias em processos filhos (libs inseguras, erros de rede) sobem como aviso até o processo pai na árvore.
* **Topologia e Infraestrutura:**

  * **Topologia de Armazenamento:** Visão hierárquica de Discos -> Partições -> LVM -> Pontos de Montagem, com HCTL.
  * **Topologia de Rede:** Autodetecção de Gateway, servidores DNS e interfaces.
* **Relatórios Corporativos:**

  * Gera **Dashboards HTML** interativos e autocontidos.
  * **Suporte a Logo:** Embute o logo da sua organização automaticamente.
  * **Badges Visuais:** Identificação instantânea de `[SSH]`, `[SUDO]`, `[UNSAFE]`, `[NET ERR]`.
  * **Barra com Estado Ativo:** A barra do relatório destaca a ordenação e o filtro aplicados no momento.
* **Segurança do Dashboard:**

  * **HTTPS sempre:** É o único transporte do servidor (D-033). Sem PKI manual, um par autoassinado é gerado na primeira subida; certificados próprios são respeitados. Se o TLS não puder ser ativado, o servidor não sobe.
  * **Login do painel, sempre ligado:** vários usuários, três perfis, sessão guardada no servidor, segundo fator opcional e login corporativo (OIDC).
  * Detalhes na seção "Segurança do Dashboard" abaixo.

## Requisitos

* Kernel Linux 4.15+.
* Privilégios de root (`sudo`).
* Python 3.6+.
* Motor de sondas, um dos dois (o agente escolhe na subida, CO-RE primeiro):
  * CO-RE: kernel com BTF (`/sys/kernel/btf/vmlinux`, 5.8 ou mais novo) e `libbpf1` (1.0 ou mais nova). Sem compilador e sem cabeçalhos do kernel no host.
  * BCC: `python3-bcc` mais os cabeçalhos do kernel em uso (`kernel-devel` no SLE e no openSUSE).
* `iproute2` (para o comando `tc`, necessário apenas para o Chaos Maker).
* Bibliotecas Python adicionais: `werkzeug` (servidor), `cryptography`, `pyyaml`.

## Instalação (PyPI)

Passo a passo por papel (pacotes, chaves do analista, certificado do servidor, agente):
[docs/pt-BR/instalacao.md](docs/pt-BR/instalacao.md). Mapa de módulos: [docs/pt-BR/arquitetura.md](docs/pt-BR/arquitetura.md).

Funciona em qualquer distribuição Linux com Python 3.6+.

```bash
    pip install sys-inspector
```

## Instalação (RPM / openSUSE)

Você pode instalar o **Sys-Inspector** diretamente via `zypper` usando o repositório do openSUSE Build Service.

1. **Adicione o repositório:**

```bash
    zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/15.6/home:mariosergiosl:sys-inspector.repo
```

2. **Atualize e aceite a chave GPG:**
   Durante a atualização, será solicitada a confiança na chave GPG do repositório.

**Fingerprint:** 7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC

```bash
    zypper refresh
    # Digite 'a' para confiar sempre quando solicitado.
```

3. **Instale o pacote:**

```bash
    zypper install sys-inspector
```

4. **Execute:**
   Uma vez instalado, o comando fica disponível globalmente:

```bash
    sys-inspector
```

## Telas

![Tela de Hosts](docs/Capturas/01_hosts/hosts.jpg)

![Calendário de Capturas / Coletas, um dia](docs/Capturas/03_capturas_coletas/dia_horas_e_lista.jpg)

![Relatório, achado com o encaminhamento para análise](docs/Capturas/07_relatorio/achado_encaminhamento_para_analise.jpg)

Todas as telas, com o texto de cada tooltip, estão em [docs/Capturas](docs/Capturas/README.md).

## Uso

O Sys-Inspector é orquestrado pelo ponto de entrada `main.py` (ou globalmente como `sys-inspector`). Ele suporta vários modos de execução.

A ferramenta tem um caminho só: um **agente** que captura e um **servidor** que
coleta e renderiza. Para uma máquina só, instale os dois no mesmo host.

### 1. Servidor (dashboard)

Recebe as capturas dos agentes e serve o dashboard dos hosts.

```bash
    sudo sys-inspector --mode server
    # Acesse o dashboard em https://localhost:8080
    # TLS vem ligado; um par autoassinado e gerado na primeira subida,
    # entao o navegador avisa do emissor desconhecido.
```

### 2. Agente (coletor)

Captura, cifra, guarda e entrega ao servidor configurado em `daemon.server_ip`.

```bash
    sudo sys-inspector --mode daemon
```

### 3. Execução pontual (sem servidor)

Um único ciclo de captura, guardado localmente. É a forma mais curta de
experimentar a ferramenta: sem troca de chaves, sem token, sem segundo processo.

```bash
    sudo sys-inspector --mode daemon --once
```

### 4. Logo Personalizado

Para incluir o logo da sua empresa no cabeçalho do relatório, basta colocar um arquivo PNG no caminho:

```bash
    /etc/sys-inspector/logo.png
```

A aplicação detecta, redimensiona (altura máxima de 40px), codifica em Base64 e embute no HTML automaticamente.

### 5. Banco do servidor: SQLite ou PostgreSQL

O servidor guarda as capturas, a fila de ingestão, os pedidos e a linha do
tempo em SQLite por padrão. O PostgreSQL é opção só do servidor, escolhida em
`storage`; o agente guarda a fila local sempre em SQLite.

```yaml
storage:
  type: "postgresql"
  postgresql_dsn: "postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass"
  # A pasta do sqlite_path guarda o estado local (.agent_id).
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"
```

- A senha nunca vai no `config.yaml`: vem do arquivo do `passfile=` (formato
  `.pgpass`, modo 0600), de `PGPASSWORD` ou de `~/.pgpass`.
- O driver é o `psycopg2` (`python3-psycopg2` no openSUSE e no SLES). Sem ele, o
  armazenamento `postgresql` é recusado na subida, com mensagem clara.
- O esquema é criado na primeira subida, como no SQLite.
- Para levar um servidor existente, ou ter os mesmos dados nos dois motores,
  copie o arquivo SQLite com `tools/copiar_sqlite_para_postgres.py`. A cópia
  mantém os ids originais, compara a contagem e o SHA-256 de cada tabela nos
  dois lados e só sai com 0 quando todas batem. Ela recusa destino que já tem
  dados, salvo com `--substituir`.

```bash
    sudo python3 tools/copiar_sqlite_para_postgres.py \
        --origem /var/lib/sys-inspector/sys_inspector.db \
        --destino 'postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass'
```

- Uma diferença entre os motores: no PostgreSQL a inserção recusada por
  duplicidade consome um número da sequência de ids, e os ids podem pular. A
  cadeia de custódia liga as capturas pelo digest, não pelo id.
- O `containers/server/docker-compose.yml` sobe o servidor com um contêiner de
  PostgreSQL (ver `containers/server/README.pt-BR.md`).

### 6. Vulnerabilidades, controles e SBOM (servidor)

O servidor cruza cada captura com dados que ele guarda; o agente só manda o
inventário de pacotes (`packages.enabled` no `config.yaml`) e nunca acessa a
internet. Os dados são baixados ou importados no servidor, pelo comando, com o
mesmo `--config` do servidor em execução, e não vêm no pacote:

```bash
    # EPSS, KEV e o OVAL da SUSE de cada produto que os agentes rodam
    sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6 suse.linux.enterprise.15-sp6
    # Sem internet: importar um arquivo (oval pede --vuln-produto)
    sudo sys-inspector --mode server --vuln-importar opensuse.leap.15.6.xml.gz --vuln-tipo oval --vuln-produto opensuse.leap.15.6
    # Mapeamentos de controles: CTID (ATT&CK para NIST SP 800-53 e CIS), NIST OLIR (CSF 2.0), MITRE D3FEND
    sudo sys-inspector --mode server --controles-baixar
    # O que está guardado
    sudo sys-inspector --mode server --vuln-situacao --controles-situacao
```

- A regra de prioridade (`imediata`, `alta`, `planejar`, `conferir`) e os dois
  limites dela ficam na seção `vulnerability` do `config.yaml`.
- No relatório: as abas Vulnerabilidades, Coleta e Custódia e Controles e
  Resposta; na barra do relatório, **Visão em 3 camadas** (fato, resposta e
  governança ligados pela técnica, pelo processo e pela CVE) e **Pacotes / SBOM**
  (inventário completo, downloads CycloneDX e SPDX). A tela **Fontes** do
  dashboard lista cada base guardada, com data, SHA-256, origem e atribuição.
- O que não foi avaliado aparece escrito na tela ("não avaliado"), nunca em
  branco.

### 7. Integrações e operação (servidor)

- **API somente leitura** em `/api/pub/v1` (`/hosts`, `/captures`,
  `/captures/<id>`, `/findings`), em JSON, autenticada só por token enviado em
  `Authorization: Bearer <token>`. Cada usuário cria e revoga os tokens na tela
  **Conta**; o admin revoga todos os tokens de um usuário, e desativar o usuário
  ou exigir troca de senha também suspende os tokens. Mais de 20 recusas em
  60 s vindas do mesmo endereço recebem 429.
- **Métricas do Prometheus** em `/metrics`, com o mesmo token; a tela **Saúde**
  mostra os mesmos números em tabela.
- **SIEM**: achados enviados em CEF por syslog (UDP, TCP ou TLS), seção `siem`
  do `config.yaml`, desligada por padrão. O envio corre numa fila em segundo
  plano e não segura a ingestão.
- **STIX 2.1**: a barra do relatório baixa os achados de uma captura como
  pacote STIX (`/stix/<uuid>?capture=<id>`).
- **Etiquetas** por host (ambiente, criticidade, dono), editadas pelo ícone de
  etiqueta na linha do host (admin e analista) e usadas como filtro na tela
  Hosts.
- **Logs do host na linha do tempo**: entradas do journald e do auditd da
  janela da captura, com senhas e tokens mascarados (`forensics.host_logs`).
- **Links dos alertas** usam `network.public_url`; preencher com o nome pelo
  qual o dashboard é acessado.
- **Cópia de segurança e restauração**, com o servidor no ar para a cópia:

```bash
    sudo sys-inspector --mode server --backup /var/backups/sys-inspector
    sudo sys-inspector --mode server --backup-check ARQUIVO.tar.gz
    # Teste de restauração que não toca no servidor
    sudo sys-inspector --mode server --restore ARQUIVO.tar.gz --restore-root /var/tmp/teste
```

  O arquivo (0600) leva a configuração, o banco SQLite, chaves, certificados e
  arquivos de segredo, cada um com o SHA-256; a restauração confere todos antes
  de gravar, nunca sobrescreve sem `--force` e guarda o arquivo substituído ao
  lado, com sufixo de data. O PostgreSQL tem cópia pelo `pg_dump`.

- **Arquivamento frio**: o conteúdo cifrado das capturas antigas sai do banco
  para um `.tar.gz`, e o banco guarda o registro de custódia, de modo que a
  cadeia continua conferível:

```bash
    sudo sys-inspector --mode server --archive-cold /srv/arquivo --archive-older-than 180
    sudo sys-inspector --mode server --archive-check ARQUIVO.tar.gz
    sudo sys-inspector --mode server --archive-restore ARQUIVO.tar.gz
```

- **Assinatura do agente e carimbo de tempo externo**: o servidor guarda a
  chave pública de assinatura de cada agente e confere a assinatura de cada
  registro de custódia; captura assinada com outra chave é acusada e nunca
  substitui a chave cadastrada. O carimbo RFC 3161 é opcional (`custody.tsa`
  no `config.yaml`, desligado por padrão) e é conferido sem rede contra o
  certificado da TSA:

```bash
    sudo sys-inspector --mode server --register-agent-key UUID agent_public_key.pem
    sudo sys-inspector --mode server --list-agent-keys
    sudo sys-inspector --mode server --approve-agent-key UUID
```

### 8. Conformidade (OpenSCAP) e coletas que dependem de pacote

O agente avalia o host com o OpenSCAP só quando pedido, pelo ícone da coluna
Action na tela de Hosts ou pela tela **Conformidade** do host (o pedido pede
confirmação). Precisa do `oscap` e do conteúdo SCAP da distribuição no host:

| Família                                  | Comando de instalação                                  |
| ----------------------------------------- | -------------------------------------------------------- |
| SUSE                                      | `zypper install openscap-utils scap-security-guide`    |
| RHEL, Rocky, Alma, Oracle, Fedora, Amazon | `dnf install openscap-scanner scap-security-guide`     |
| Debian                                    | `apt install openscap-scanner ssg-base ssg-debian`     |
| Ubuntu                                    | `apt install openscap-scanner ssg-base ssg-debderived` |

A tela **Capabilities** mostra, por host, se o `oscap`, o conteúdo SCAP e o
módulo do YARA (`python3-yara`) estão presentes e, faltando, o comando para
aquele host. O pacote de conteúdo pode estar instalado sem o arquivo da versão
da distribuição (medido no Debian 13 e na Ubuntu 24.04); a tela diz isso e
lista os arquivos presentes. Nesse caso, `daemon.scap.datastream` no
`config.yaml` do agente aponta para o arquivo da versão mais próxima, com
regras de outra versão e resultado aproximado.

### 9. Relatórios (servidor)

A tela **Relatórios** do dashboard (`/relatorios`) lista 26 relatórios e dois
formatos de intercâmbio em sete divisões (diretoria e gestão, auditoria e GRC,
SOC, vulnerabilidades, operações, perícia, intercâmbio). Cada cartão diz para
que o relatório serve, as normas que ele apoia e os times que o usam (Blue, Red
e Gray Team, mais o público da divisão); o filtro **Time** mostra só os cartões
de um time, e cada divisão se recolhe, com o estado guardado no navegador. Os
filtros do topo (host, ambiente, criticidade, dono, perfil OpenSCAP, período em
UTC) valem para o relatório do botão clicado; cada relatório diz quais filtros
usou e quais não se aplicam.

- Saídas: HTML (layout único, com escopo, data, versão e SHA-256; o PDF sai da
  impressão do navegador), CSV (UTF-8 com BOM, protegido contra fórmulas) e
  JSON; STIX 2.1, OCSF (`.jsonl`) e CASE/UCO (`.jsonld`) para intercâmbio.
- As tabelas do HTML param em 200 linhas, com os links para o CSV e o JSON
  completos.
- Os relatórios que decifram capturas registram cada acesso no registro de
  acesso à evidência.
- As contagens de vulnerabilidade de cada captura ficam num índice (contagens
  em claro, detalhe cifrado com a chave pública do analista). Captura purgada
  ou arquivada mantém as contagens e perde o detalhe.

```bash
    # Lista o catálogo
    sudo sys-inspector --mode server --report-list
    # Gera um relatório pela linha de comando
    sudo sys-inspector --mode server --report vulnerabilidades --report-format csv --report-output /root/vuln.csv
    # Preenche o índice de vulnerabilidades com as capturas ainda fora dele
    sudo sys-inspector --mode server --report-index
```

## Segurança do Dashboard (Autenticação e HTTPS)

O HTTPS é obrigatório: o servidor não tem caminho em texto claro e recusa subir se o TLS falhar. Respostas saem com TLS 1.2 no mínimo e com os cabeçalhos `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control: no-store, no-cache, must-revalidate`, `Strict-Transport-Security`, `Permissions-Policy` e os de isolamento entre origens. O login do painel é sempre ligado, inclusive em 127.0.0.1; o par de certificado e chave é lido de `server.ssl_cert` e `server.ssl_key` e, na falta deles, de `network.ssl_cert` e `network.ssl_key`.

### Login do painel

O login é sempre ligado e não tem chave para desligar. Na primeira subida, o `network.auth` (`username` e
`password_hash`, gerado por `python3 tools/gen_password.py`) vira o administrador local de emergência; sem ele, o
`admin` nasce com senha aleatória gravada num arquivo 0600 (`network.auth.initial_password_file`, por padrão
`dashboard-password` ao lado do certificado do servidor). `network.auth.enabled: false` é ignorado e registrado no
log. As rotas dos agentes continuam com a credencial do agente. Ver
[docs/pt-BR/seguranca_dashboard.md](docs/pt-BR/seguranca_dashboard.md).

### HTTPS (TLS)

O TLS está sempre ligado; não há chave para desligar. O par é lido de
`server.ssl_cert` e `server.ssl_key`. Sem os arquivos, um par autoassinado é
gerado na primeira execução, emitido para o FQDN da máquina, com o nome curto,
`localhost`, `127.0.0.1`, `::1`, os endereços da máquina e os nomes de
`server.tls_san` no SAN, válido por 398 dias (o navegador avisa sobre o emissor
desconhecido, o que é esperado):

```yaml
    server:
      ssl_cert: "/etc/sys-inspector/server_cert.pem"
      ssl_key: "/etc/sys-inspector/server_key.pem"
      tls_san: ["sys-inspector.exemplo.lab"]   # nomes que a máquina não conhece
```

Para emitir outro par autoassinado (endereço novo, nome acrescentado,
vencimento), rode `sudo sys-inspector --mode server --regen-tls-cert` e reinicie
o servidor; o par anterior fica guardado com sufixo de data e volta ao lugar se o
novo não puder ser emitido.

**Certificado assinado pela sua CA (recomendado).** Coloque o certificado e a
chave nos caminhos configurados e eles são usados no lugar de gerar um novo. O
caminho validado em laboratório: gerar a chave e o pedido no próprio servidor (a
chave não sai dele), a CA assinar com o nome do servidor, o nome da máquina e o
endereço no SAN e o uso estendido `serverAuth`, instalar o par e reiniciar.

```bash
    openssl req -new -newkey rsa:3072 -sha256 -nodes \
        -keyout server_key.pem -out server.csr -subj "/CN=sys-inspector.exemplo.lab" \
        -addext "subjectAltName=DNS:sys-inspector.exemplo.lab,IP:192.0.2.10"
```

Em cada agente, confiar na CA no repositório do sistema (no SLE e no openSUSE:
`/etc/pki/trust/anchors/` e `update-ca-certificates`), apontar
`daemon.server_ip` para o nome do certificado e ligar `daemon.verify_tls: true`.
Com `verify_tls: false` o agente continua cifrando, mas não confere com quem
fala, e diz isso no log.

Veja [docs/pt-BR/seguranca_dashboard.md](docs/pt-BR/seguranca_dashboard.md) para detalhes.

## Chaos Engineering (Ferramenta de Teste)

Incluído em `tools/chaos_maker.sh` há uma ferramenta de teste de estresse feita para validar as capacidades de detecção do inspetor.

**AVISO: NÃO EXECUTE EM SISTEMAS DE PRODUÇÃO.**
Este script usa `tc` (Traffic Control) para degradar propositalmente a qualidade da rede (perda de pacotes/latência) e consome recursos de CPU/Disco.

### Capacidades

* **Degradação de Rede:** Injeta latência e perda de pacotes para disparar alertas `[NET ERR]` no relatório.
* **Anomalias de Processo:** Esconde processos em `/dev/shm` para disparar alertas `[WARN]`.
* **Carga de Bibliotecas Inseguras:** Força o carregamento de bibliotecas de `/tmp` para disparar alertas `[UNSAFE]`.
* **Estresse de Disco:** Gera alto throughput de I/O para testar a contabilização.

### Como Executar

```bash
    sudo ./tools/chaos_maker.sh
```

Para parar: pressione Ctrl+C. O script captura o sinal e limpa automaticamente as regras de rede (tc qdisc del) e os arquivos temporários.

### Estrutura do Projeto

```bash
    ├── conf/                  # Configuração e Chaves Criptográficas
    ├── data/                  # Persistência SQLite e IDs de Agente
    ├── docs/                  # Documentação narrativa (docs/en, docs/pt-BR)
    ├── scripts/               # Auxiliares de desenvolvimento (formatação, venv, testes)
    ├── src/
    │   ├── collectors/        # Engine eBPF e Construtores da Árvore de Processos
    │   ├── controllers/       # Agente (daemon) e servidor
    │   ├── core/              # Lógica de Banco de Dados e Criptografia
    │   ├── exporters/         # HTML e Web Assets
    │   ├── probes/            # Código-fonte C do eBPF
    │   ├── storage/           # Interface e handlers de armazenamento
    │   └── utils/             # Carregadores de configuração
    ├── tests/                 # Suíte de testes automatizados (pytest)
    ├── tools/                 # Ferramentas operacionais (chaos_maker, setup_env, geração de chaves/senha)
    └── main.py                # Ponto de Entrada Unificado
```

## Licença

O Sys-Inspector é software livre distribuído sob a **GNU Affero General Public
License v3.0 only (AGPL-3.0-only)**. O texto completo está em [LICENSE.md](LICENSE.md).

A AGPL foi escolhida porque o Sys-Inspector pode ser operado como serviço de rede
(servidor multiagente e painel web). Quem executar uma versão modificada e
disponibilizá-la a usuários pela rede precisa oferecer a esses usuários o código
correspondente da versão modificada.

A licença cobre apenas o código-fonte. **"Sys-Inspector" e seu logotipo são
marcas** e não são licenciados junto com o código; veja [TRADEMARK.md](TRADEMARK.md)
e [NOTICE](NOTICE).

## Licenciamento Comercial, Suporte e Serviços

O núcleo do Sys-Inspector v2.0.0 é código aberto sob a AGPL-3.0-only: o uso é
livre, inclusive em ambientes internos e auditorias.

- **Licença comercial (duplo licenciamento):** para empresas, integradores e
  MSSPs que precisem embutir ou oferecer o Sys-Inspector sem as obrigações da
  AGPL-3.0-only.
- **Serviços opcionais:** implantação assistida, suporte com SLA, customização de
  relatórios e normas, e treinamento.

Contato: [sys-inspector@nordico.club](mailto:sys-inspector@nordico.club).
