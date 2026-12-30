# Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento

> Referência técnica para equipes de Redes, Firewall, Segurança, SRE e Armazenamento planejarem e aprovarem a implantação do Sys-Inspector: regra de entrega exclusiva de arquivos personalizados via gerenciador de configuração, matriz de portas e fluxos, URLs oficiais consultadas pelo servidor, mapa completo de diretórios e permissões, pacotes por papel e previsão de espaço em disco.

**Language / Idioma:** [English](../en/infrastructure-requirements-and-sizing.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.7` |
| Data | 2026-12-29 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 1.0 | 2026-12-04 | Mario Luz | Criação do guia de infraestrutura, rede, endereços web externos, mapeamento de diretórios (incluindo arquivos personalizados via gerenciador de configuração), pacotes por papel e dimensionamento de disco sincronizado ao commit `72f3364`, com 2 diagramas vetoriais em `pt-BR`. |
| 1.1 | 2026-12-04 | Mario Luz | Inclusão da Seção 7 com 3 diagramas ilustrados de topologia por cenário (Laboratório/Pequeno Porte, Corporativo Multi-Distribuição e Ambiente Isolado Air-Gapped) e matriz das distribuições Linux validadas no laboratório (SLES 15 SP6/16.1, openSUSE Leap 15.6, Oracle Linux 9.5, Rocky Linux 9.9, AlmaLinux 10.3, Fedora 45, Amazon Linux 2023, Ubuntu 24.04.3 e Debian 13.8.0). |
| 2.0 | 2026-12-08 | Mario Luz | Sincronização para `v2.0.0` (`a887d8a`): matriz completa das **13 distribuições-alvo** da v2.0.0 (incluindo openSUSE Leap `15.3` com BCC, SLES `15 SP7` e SLES `16.0`), empacotamento `.spec` multi-distro (RPM) e `packaging/obs` (`.deb`) com assinatura GPG no OBS, saída opcional HTTPS/443 para TSA RFC 3161 (`custody.tsa`) com tokens em `0600` e registro de chaves públicas de assinatura (`agent_signing_keys`, PEM até `16 KiB`). |
| 2.1 | 2026-12-12 | Mario Luz | Seção 6.3 com o consumo medido no laboratório por agente e no servidor, e estimativas por dia; retenção do tipo `escalation`; dependências do servidor (`python3-Werkzeug`). |
| 2.2 | 2026-12-15 | Mario Luz | Matriz de distribuições: o `chaos_maker.sh` vem no pacote `agent`; o antigo pacote `scenarios` não existe mais. SLES `16.0` e `16.1`: pacotes do OBS instalados e medidos. SLES `15 SP7`: repositório próprio `15.7`. |
| 2.3 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.4 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.5 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.6 | 2026-12-24 | Mario Luz | Prazo de 365 dias dos eventos da Linha do tempo e o espaço que eles ocupam. |
| 2.7 | 2026-12-29 | Mario Luz | Fontes de vulnerabilidades do AlmaLinux 10, Fedora e Amazon Linux 2023; limites de conexões do servidor; medição das 44 sondas marcada com a data. |

## Documentos relacionados

A tabela abaixo orienta a navegação entre esta referência de infraestrutura e os demais documentos técnicos da suíte do Sys-Inspector.

| Documento | Relação com este guia |
| --- | --- |
| [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) | Detalha as fronteiras de confiança, TLS, mTLS, RBAC/TOTP/OIDC, trilha nominal de acessos e modelo STRIDE que justificam o isolamento de rede e permissões descritos aqui. |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Descreve as 80 sondas eBPF (CO-RE e BCC), os 18 módulos de detecção (`src/detections/`), a aquisição dirigida (`4 MiB`/captura) e a cadeia criptográfica. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Explica como o servidor utiliza as bases OVAL, EPSS, KEV, CTID, NIST OLIR, MITRE D3FEND e OpenSCAP/ARF cujos endereços e diretórios estão mapeados neste documento. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Mapeia como SRE (Gray Team), DevSecOps (Green Team), SOC, Blue Team, DFIR e Auditores consomem a plataforma e dividem responsabilidades operacionais. |
| [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md) | Registra as decisões que delimitam o escopo passivo (`D-024`), HTTPS obrigatório (`D-033`), isolamento de downloads no servidor (`D-041`), ausência de bases no pacote (`D-042`) e CO-RE como motor padrão (`D-051`). |

---

## Índice

1. [Regra de entrega de arquivos personalizados (sem envio pelo servidor)](#1-regra-de-entrega-de-arquivos-personalizados-sem-envio-pelo-servidor)
2. [Matriz de portas, protocolos e fluxos de rede](#2-matriz-de-portas-protocolos-e-fluxos-de-rede)
3. [Endereços web oficiais consultados pelo servidor (proxy/firewall e modo offline)](#3-endereços-web-oficiais-consultados-pelo-servidor-proxyfirewall-e-modo-offline)
4. [Mapa completo de diretórios, arquivos personalizados e permissões](#4-mapa-completo-de-diretórios-arquivos-personalizados-e-permissões)
5. [Pacotes obrigatórios, recomendados e opcionais por papel](#5-pacotes-obrigatórios-recomendados-e-opcionais-por-papel)
6. [Previsão de espaço em disco, retenção e banco de dados](#6-previsão-de-espaço-em-disco-retenção-e-banco-de-dados)
7. [Topologias ilustradas por cenário de implantação](#7-topologias-ilustradas-por-cenário-de-implantação)
8. [Referências](#8-referências)

---

## 1. Regra de entrega de arquivos personalizados (sem envio pelo servidor)

O Sys-Inspector adota uma separação estrita entre **observação forense** e **gerenciamento de configuração**:

> **Padrão obrigatório:** nenhum arquivo personalizado (regras YARA locais, datastreams SCAP/XCCDF, arquivos OVAL locais, `config.yaml`, chaves públicas, certificados ou tokens) é entregue pelo servidor central aos agentes. Toda entrega de arquivo para os hosts monitorados deve ocorrer exclusivamente pelo gerenciador de configuração da organização (**RPM/DEB**, **Ansible**, **Salt** ou **Uyuni**), nunca pelo painel do servidor.

Essa delimitação decorre de três exigências arquiteturais:

- **Contenção do raio de impacto:** o servidor central nunca escreve arquivos arbitrários nos hosts monitorados; a comunicação parte sempre do agente (*pull-only*) e aceita apenas cinco comandos fechados (`collect`, `chaos`, `restart`, `cadence`, `scap`). Um eventual comprometimento do painel não se converte em mecanismo de distribuição de arquivos para os servidores Linux.
- **Governança de mudanças já existente:** gerenciadores de configuração e repositórios de pacotes já oferecem versionamento, revisão por pares, assinatura criptográfica de pacotes e trilha formal de aprovação antes de alterar qualquer host.
- **Determinismo em ambientes desconectados:** com os arquivos depositados localmente no host em caminhos conhecidos (mapeados na Seção 4), o agente continua operando de maneira previsível mesmo durante perda de conectividade com o servidor.

---

## 2. Matriz de portas, protocolos e fluxos de rede

O agente não abre nenhuma porta de escuta nos hosts Linux monitorados. Todas as conexões de coleta são iniciadas pelo agente em direção ao servidor central sobre HTTPS (TLS obrigatório, conforme [D-033](decisoes-de-arquitetura.md)). A Figura 1 sintetiza os fluxos internos e externos da arquitetura.

![Matriz Visual de Portas, Fluxos de Rede e Fontes Externas](../assets/diagrams/pt-BR/24_vis_topologia_rede_portas_urls.svg)

*Figura 1: Fluxos de rede, portas configuráveis e isolamento de acessos externos HTTPS/443 exclusivamente no servidor central.*

A tabela abaixo lista todas as regras de firewall necessárias para implantação completa, diferenciando fluxos obrigatórios de integrações opcionais.

| Origem | Destino | Porta padrão (chave de configuração) | Protocolo | Obrigatório | Finalidade |
| --- | --- | --- | :---: | :---: | --- |
| Agente (host monitorado) | Servidor central | `443` ou `8080`/`8443` (`daemon.server_port` -> `server.agent_port` ou `network.bind_port`) | TCP / HTTPS (TLS `>= 1.2`) | Sim | Registro/renovação de certificado mTLS, check-in *pull-only*, entrega de capturas cifradas e retorno de comandos. |
| Navegador do operador / API pública / Prometheus | Servidor central | `8080` (`network.bind_port`; `8443` no `docker-compose.yml`) | TCP / HTTPS (TLS `>= 1.2`) | Sim | Acesso autenticado ao painel web (RBAC + TOTP/OIDC), API pública somente leitura, exportação STIX 2.1/SBOM e raspagem de `/metrics`. |
| Servidor central | Banco PostgreSQL | `5432` (`storage.postgresql_dsn`) | TCP (rede interna / loopback) | Opcional | Persistência relacional quando `storage.type: postgresql`; não publicar porta externa (no Compose permanece restrita à rede interna). |
| Servidor central | Provedor de identidade (OIDC) | `443` (`network.auth.oidc.issuer`) | TCP / HTTPS | Opcional | Autenticação corporativa OIDC com PKCE (Keycloak, Dex, Microsoft Entra ID). |
| Servidor central | SIEM corporativo | `514` (`siem.port`, `siem.host`) | UDP, TCP ou TLS (`siem.protocol`) | Opcional | Envio assíncrono de achados em formato Syslog CEF (RFC 5424), desligado por padrão (`siem.enabled: false`). |
| Servidor central | Telegram / Webhook | `443` (`notify.*`) | TCP / HTTPS | Opcional | Envio de alertas higienizados (sem linha de comando, variáveis de ambiente nem payloads). |
| Servidor central | Autoridade de Carimbo de Tempo (TSA RFC 3161) | `443` (`custody.tsa.url`) | TCP / HTTPS (TLS `>= 1.2`, sem redirecionamento) | Opcional | Carimbo de tempo externo assíncrono sobre o registro de custódia assinado (`custody.tsa.enabled: false` por padrão; tokens gravados em `0600`). |
| Servidor central (CLI) | Fontes oficiais externas | `443` (somente sob comando `--vuln-baixar` e `--controles-baixar`) | TCP / HTTPS | Opcional | Download manual de feeds OVAL, EPSS, KEV, CTID, NIST OLIR e MITRE D3FEND; dispensável em operação 100% offline. |
| Qualquer origem | Agente (host monitorado) | Nenhuma (`0` portas abertas) | Nenhum | Não | O agente não escuta em nenhuma porta de rede. |

**Nota sobre separação de portas para mTLS:** ao habilitar `server.agent_auth_mode` em `hibrido` ou `mtls`, o servidor exige a definição de `server.agent_port` distinta de `network.bind_port`. Assim, a porta do painel humano nunca solicita certificado de cliente ao navegador, enquanto a porta dedicada exige ou aceita o certificado mTLS do agente.

---

## 3. Endereços web oficiais consultados pelo servidor (proxy/firewall e modo offline)

Os agentes **nunca acessam a internet** ([D-041](decisoes-de-arquitetura.md)). No servidor central, o pacote `sys-inspector-server` instala e ativa o temporizador diário `sys-inspector-feeds.timer` (`sys-inspector-feeds.service`), que executa `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar` uma vez por dia (com atraso aleatório e recusa estrita a qualquer URL fora de `https://`, prazo limite de `300 s` e teto de `512 MiB` por arquivo). Em redes isoladas (*air-gapped*), basta desativar o temporizador (`sudo systemctl disable --now sys-inspector-feeds.timer`) e usar a importação offline.

A tabela abaixo lista todos os domínios e URLs oficiais definidos em `src/core/vulndb.py` e `src/core/controls.py` para liberação em proxy corporativo ou firewall de saída.

| Base oficial | Comando CLI | Domínio (saída `HTTPS/443`) | URL exata configurada no servidor |
| --- | --- | --- | --- |
| **SUSE / openSUSE OVAL** | `--vuln-baixar` | `ftp.suse.com` | `https://ftp.suse.com/pub/projects/security/oval/{produto}.xml.gz` |
| **Red Hat OVAL v2** (RHEL 5 a 9, Rocky 9, AlmaLinux até 9) | `--vuln-baixar` | `security.access.redhat.com` | `https://security.access.redhat.com/data/oval/v2/RHEL{versao}/rhel-{versao}.oval.xml.bz2` |
| **Red Hat CSAF VEX** (RHEL, Rocky e AlmaLinux 10) | `--vuln-baixar` | `security.access.redhat.com` | `https://security.access.redhat.com/data/csaf/v2/vex/csaf_vex_{data}.tar.zst`, com o nome em `archive_latest.txt` e a soma em `.sha256`: cerca de 500 MB por download, lidos sem gravar; ficam guardados cerca de 10 MB |
| **Fedora** (`updateinfo`) | `--vuln-baixar` | `dl.fedoraproject.org` | `https://dl.fedoraproject.org/pub/fedora/linux/updates/{versao}/Everything/x86_64/repodata/` |
| **Amazon Linux 2023** (`updateinfo`) | `--vuln-baixar` | `cdn.amazonlinux.com` | `https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list` e o repositório que ele indica |
| **Oracle Linux OVAL** | `--vuln-baixar` | `linux.oracle.com` | `https://linux.oracle.com/security/oval/com.oracle.elsa-{versao}.xml.bz2` |
| **Ubuntu OVAL** | `--vuln-baixar` | `security-metadata.canonical.com` | `https://security-metadata.canonical.com/oval/com.ubuntu.{codinome}.cve.oval.xml.bz2` |
| **Debian OVAL** | `--vuln-baixar` | `www.debian.org` | `https://www.debian.org/security/oval/oval-definitions-{codinome}.xml.bz2` |
| **FIRST EPSS** | `--vuln-baixar` | `epss.cyentia.com` | `https://epss.cyentia.com/epss_scores-current.csv.gz` |
| **CISA KEV** | `--vuln-baixar` | `www.cisa.gov` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| **CTID Mappings Explorer (SP 800-53r5)** | `--controles-baixar` | `raw.githubusercontent.com` | `https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json` |
| **CTID Mappings Explorer (CIS v8.1.2)** | `--controles-baixar` | `raw.githubusercontent.com` | `https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/cis/attack-19.1/cis-8.1.2/enterprise/cis-8.1.2_attack-19.1-enterprise.json` |
| **NIST OLIR (CSF 2.0 Reference Tool)** | `--controles-baixar` | `csrc.nist.gov` | `https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all` |
| **MITRE D3FEND API** | `--controles-baixar` | `d3fend.mitre.org` | `https://d3fend.mitre.org/api/offensive-technique/attack/{tecnica}.json` |

> **Fedora e RHEL 10 pedem o programa `zstd` no servidor** (pacote `zstd`), usado para abrir os arquivos `.zst`. Num servidor sem internet, o arquivo `oval-rhel-10.raw` guardado por outro servidor, já reduzido, ou o acervo `.tar.zst` da Red Hat podem ser importados com `--vuln-importar`.

### Operação 100% offline (*air-gapped*)

Em ambientes onde o servidor central não possui acesso de saída à internet, desative o temporizador diário (`sudo systemctl disable --now sys-inspector-feeds.timer`); nenhuma regra de proxy externo é necessária. Os arquivos acima são baixados em uma estação externa, transferidos por mídia ou repositório interno aprovado e importados no servidor com validação integral de formato e bloqueio de `DOCTYPE`/`ENTITY`:

- Vulnerabilidades: `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-importar <arquivo> --vuln-tipo <oval|epss|kev> [--vuln-produto <produto>]`
- Controles: `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --controles-importar <arquivo> --controles-tipo <ctid_80053|ctid_cis|olir|d3fend>`

**Nota sobre imagens de contêiner:** quando a implantação utiliza os `Containerfile` oficiais (build do agente ou servidor com PostgreSQL), o host de construção ou o registro interno espelhado consulta `registry.opensuse.org` (`opensuse/leap:15.6` e `opensuse/postgres:16`).

---

## 4. Mapa completo de diretórios, arquivos personalizados e permissões

A Figura 2 apresenta a divisão de diretórios entre host monitorado (agente) e servidor central, destacando quais pastas recebem arquivos personalizados exclusivamente pelo gerenciador de configuração da organização.

![Mapa de Diretórios e Regra de Entrega de Arquivos Personalizados](../assets/diagrams/pt-BR/25_vis_mapa_diretorios_entrega_config.svg)

*Figura 2: Separação entre diretórios do agente e do servidor, evidenciando o canal único de entrega de arquivos personalizados (RPM/DEB, Ansible, Salt ou Uyuni) e a ausência de envio de arquivos pelo servidor.*

### 4.1 Diretórios e arquivos no host monitorado (Agente)

A tabela abaixo mapeia todos os caminhos utilizados pelo agente no host Linux, indicando quem entrega cada arquivo e quais permissões devem ser mantidas.

| Caminho no host (Agente) | Origem / Quem entrega | Permissões | Finalidade e observações |
| --- | --- | :---: | --- |
| `/etc/sys-inspector/config-agent.yaml` | Gerenciador de configuração / `init-agent` | `0640` (`root:root`) | Configuração do agente (`mode: daemon`, `server_ip`, `server_port`, `probe_engine`, `forensics.*`, `scap.*`). |
| `/etc/sys-inspector/public_key.pem` | Gerenciador de configuração / `init-agent` | `0644` | Chave pública RSA-4096 do servidor usada para cifrar capturas antes de gravar em disco. **Nunca** colocar `private_key.pem` no agente. |
| `daemon.ca_cert` (ex.: `/etc/sys-inspector/server_ca.pem`) | Gerenciador de configuração / `init-agent` | `0644` | Certificado do servidor ou CA confiável para `verify_tls: true` sem alterar o repositório global de CAs do sistema. |
| `daemon.auth_token_file` / `daemon.enroll_token_file` | Gerenciador de configuração | `0600` | Arquivo de token compartilhado ou token de uso único para registro mTLS (esvaziado automaticamente após o registro). |
| `daemon.client_cert` / `daemon.client_key` | Gerado localmente no agente (mTLS) | `0644` / `0600` | Par de certificado de cliente mTLS (validade `90` dias, renovação automática com `30` dias de antecedência); a chave privada nunca sai do host. |
| Pasta configurada em `forensics.yara.rules_dir` | **Gerenciador de configuração (personalizado)** | `0750` (arquivos `0640`) | Diretório local onde o time de segurança deposita regras `.yar` / `.yara` para o módulo `yara_arquivos` (desligado por padrão em `forensics.yara.enabled: false`; exige `yara-python`). |
| `/usr/share/xml/scap/ssg/content/` | Pacote `scap-security-guide` ou **Gerenciador de configuração (personalizado)** | `0755` (arquivos `0644`) | Datastreams SCAP/XCCDF lidos sob demanda pelo `oscap` quando o comando `scap` é requisitado. Datastreams personalizados da organização são depositados aqui pelo gerenciador de configuração. |
| Caminho definido em `daemon.scap.oval_file` | **Gerenciador de configuração (personalizado, opcional)** | `0644` | Arquivo OVAL local opcional para avaliação complementar pelo `oscap` sem acesso externo (`--fetch-remote-resources` não é usado). |
| `/usr/lib/sys-inspector/base_trace.bpf.o` | Pacote `sys-inspector-agent` (ou imagem de contêiner) | `0644` | Objeto eBPF CO-RE pré-compilado para a arquitetura do host. |
| `/var/lib/sys-inspector/sys_inspector.db` | Criado pelo agente | `0750` (pasta) | Fila local SQLite (*outbox*) com capturas já cifradas aguardando envio ao servidor e arquivo de identidade `.agent_id`. |
| `/var/lib/sys-inspector/acquired/` (`forensics.acquisition.dir`) | Criado pelo agente (quando habilitado) | `0700` (cópias `0400`) | Cópias preservadas pela aquisição dirigida (desligada por padrão em `forensics.acquisition.enabled: false`; teto `4 MiB` por captura). |
| `/var/lib/sys-inspector/scap/` | Criado pelo agente (sob comando `scap`) | `0700` | Relatórios ARF completos compactados em `.xz` com `SHA-256` registrado (mantém os `keep_arf: 3` mais recentes; `0` desativa retenção local). |
| `/var/log/sys-inspector/reports/` | Pacote base (`sys-inspector`) | `0750` | Saída local opcional para execuções pontuais (`--mode daemon --once`). |

**Volumes no agente em contêiner (`containers/agent/Containerfile`):** quando executado em contêiner privilegiado com namespaces `pid=host` e `net=host`, os diretórios do host ficam montados em modo somente leitura, enquanto o estado próprio do agente reside exclusivamente nos dois volumes dedicados `/config` (`0700`) e `/var/lib/sys-inspector` (`0700`).

### 4.2 Diretórios e arquivos no Servidor Central

A tabela abaixo detalha os arquivos de configuração, segredos, estado, bases externas, backup e arquivamento frio no servidor central.

| Caminho no Servidor | Origem / Quem cria | Permissões | Finalidade e observações |
| --- | --- | :---: | --- |
| `/etc/sys-inspector/config-server.yaml` | Gerenciador de configuração / `init-server` | `0640` | Configuração do servidor (`mode: server`, `network.*`, `storage.*`, `retention.*`, `server.*`, `siem.*`, `vulnerability.*`). |
| `/etc/sys-inspector/private_key.pem` | `init-server` / `generate_keys.py` | `0600` | Chave privada RSA-4096 usada exclusivamente no servidor para decifrar capturas e gerar relatórios. |
| `/etc/sys-inspector/server_cert.pem` e `server_key.pem` | Gerenciador de configuração / autoassinado `398` dias | `0644` / `0600` | Par TLS obrigatório do painel e API (regenerável com `--regen-tls-cert`, mantendo o par anterior com sufixo de data). |
| `/etc/sys-inspector/agent_ca_cert.pem` e `agent_ca_key.pem` | Criado pelo servidor ou fornecido em `server.agent_ca_*` | `0644` / `0600` | Autoridade Certificadora interna para emissão/renovação de certificados mTLS de agentes (`hibrido`/`mtls`). |
| `/etc/sys-inspector/auth-secret.key` (`network.auth.secret_key_path`) | Criado pelo servidor | `0600` | Chave AES-GCM que cifra os segredos TOTP (RFC 6238) no banco de dados. |
| `/etc/sys-inspector/dashboard-password` (`initial_password_file`) | Criado pelo servidor na primeira subida | `0600` | Senha inicial aleatória da conta `admin` de emergência quando `password_hash` não foi informado (exige troca no primeiro login). |
| `/etc/sys-inspector/pgpass` (ou `segredo/pg_password.txt` no Compose) | Gerenciador de configuração / operador | `0600` (`0700` na pasta `segredo/`) | Credencial do PostgreSQL fora do `config.yaml` e de variáveis de ambiente. |
| `oidc.client_secret_file`, `siem.ca_file`, `notify.telegram_token_file`, `notify.telegram_chat_file`, `server.auth_token_file` | Gerenciador de configuração | `0600` | Segredos e CAs de integrações opcionais (OIDC, SIEM TLS, Telegram, rotação de token de agente com `auth_token_previous_file`). |
| `/var/lib/sys-inspector/sys_inspector.db` | Criado pelo servidor (modo SQLite) | `0750` (pasta) | Banco SQLite com capturas cifradas, cadeia de custódia, usuários RBAC, trilha nominal `acessos.py` e rodadas `ScapStore`. |
| `/var/lib/pgsql/data` (volume `si-pg` no Compose) | PostgreSQL 16 (`uid 499` na imagem openSUSE) | `0700` | Armazenamento relacional quando `storage.type: postgresql`. |
| `/var/lib/sys-inspector/vuln/` | `--vuln-baixar` ou `--vuln-importar` | `0750` | Índices compactados (`.idx.json.gz`) e manifesto com `sha256` das bases OVAL, EPSS e CISA KEV. |
| `/var/lib/sys-inspector/controles/` | `--controles-baixar` ou `--controles-importar` | `0750` | Índices e manifesto com `sha256` das bases CTID (800-53r5, CIS v8.1.2), NIST OLIR e MITRE D3FEND. |
| Pasta externa para `--backup <PASTA>` | Operador / rotina agendada (CLI) | `0600` (arquivo `.tar.gz`) | Cópia íntegra do banco SQLite (consistente com o servidor ativo), chaves, certificados, segredos e `config.yaml` + `MANIFESTO.json` com `SHA-256` (para PostgreSQL, combinar com `pg_dump`). |
| Pasta externa para `--archive-cold <PASTA>` | Operador / rotina agendada (CLI) | `0600` (arquivo `.tar.gz`) | Arquivamento frio de capturas antigas cifradas: o banco mantém a lápide (`TOMBSTONE`) com a cadeia de custódia intacta e o `SHA-256` do arquivo frio (verificável com `--archive-check` e restaurável com `--archive-restore`). |

---

## 5. Pacotes obrigatórios, recomendados e opcionais por papel

O empacotamento (`sys-inspector.spec`) separa dependências estritamente por papel para evitar instalar servidor web em hosts monitorados ou compiladores e cabeçalhos de kernel no servidor central.

### 5.1 Pacotes no host monitorado (Agente)

A tabela abaixo lista os pacotes necessários conforme o motor eBPF e os módulos opcionais habilitados no host.

| Categoria | Pacotes (SUSE/openSUSE e equivalentes RPM/DEB) | Quando instalar | Observações técnicas |
| --- | --- | --- | --- |
| **Base obrigatória** | `sys-inspector`, `sys-inspector-agent`, `python3` (`3.6` a `3.14`), `python3-cryptography`, `python3-PyYAML`, `libbpf1`, `binutils` | Sempre no agente | Motor padrão **CO-RE** ([D-051](decisoes-de-arquitetura.md)): exige kernel `>= 5.8` com BTF em `/sys/kernel/btf/vmlinux`. **Dispensa** `kernel-devel`, `clang` e `llvm` no host monitorado. |
| **Reserva BCC (fallback)** | `python3-bcc`, `kernel-devel` (ou `linux-headers`) | Apenas em kernels sem BTF ou quando `probe_engine: bcc` | Recomendados no RPM para compatibilidade com kernels mais antigos; compilam `base_trace.c` na carga. |
| **Relógio forense** | `chrony` (`chronyc`) | Recomendado em todo host | Necessário para medir `clock_offset` e `corrected_ts`; sem `chronyc`, o campo registra `measured: false`. |
| **Logs na linha do tempo** | `systemd` (`journalctl`) e `audit` (`ausearch`/logs auditd) | Opcional (`forensics.host_logs.enabled: true`) | Coleta entradas da janela da captura (até `500` por fonte, `3600 s` de recuo máximo) com mascaramento de senhas e tokens. |
| **Auditoria OpenSCAP** | `openscap-utils` (ou `openscap-scanner`) e `scap-security-guide` | Opcional (somente se usar comando `scap`) | Sem esses pacotes no host, o comando `scap` retorna estado explícito informando o pacote ausente. |
| **Regras YARA locais** | `yara-python` (ou `python3-yara`) | Opcional (somente se `forensics.yara.enabled: true`) | Sem o módulo ou sem arquivos `.yar`/`.yara` em `forensics.yara.rules_dir`, o módulo `yara_arquivos` registra `nao_executado` com o motivo. |
| **Inventário e integridade** | `rpm` (SUSE/RHEL/Oracle) ou `dpkg` (Debian/Ubuntu), `iproute2`, `procps` | Padrão da distribuição | Usados em modo somente leitura (`rpm -qa`/`-Vf`, `dpkg-query`/`dpkg --verify`). |
| **Cenário de teste** | `sys-inspector-agent` (`/usr/bin/chaos_maker.sh`) | Todo agente | Rodar pelo menos uma vez em cada host para medir o que a coleta enxerga; `daemon.allow_scenarios: false` bloqueia num host. |

### 5.2 Pacotes no Servidor Central

A tabela abaixo lista os componentes do papel servidor em instalação RPM ou contêiner.

| Categoria | Pacotes / Imagens | Quando instalar | Observações técnicas |
| --- | --- | --- | --- |
| **Base obrigatória** | `sys-inspector`, `sys-inspector-server`, `python3` (`3.6` a `3.14`), `python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug` | Sempre no servidor | Não instala `libbpf1`, `bcc`, `clang` nem `kernel-devel` no servidor. |
| **Banco PostgreSQL (opcional)** | `registry.opensuse.org/opensuse/postgres:16` (ou PostgreSQL 16 local) + driver Python `psycopg` (`psycopg2` ou `psycopg3`) | Quando `storage.type: postgresql` | Recomendado para ambientes acima de ~20 agentes ou retenção extensa. Em SQLite, usa o módulo `sqlite3` da biblioteca padrão Python. |

---

## 6. Previsão de espaço em disco, retenção e banco de dados

O dimensionamento de armazenamento divide-se entre **disco local do agente** (pequeno e limitado por tetos rígidos) e **disco do servidor central** (governado pelo número de hosts, cadência de captura, bases baixadas e política de retenção).

### 6.1 Consumo medido e limites configuráveis por componente

A tabela abaixo reúne os tamanhos medidos e os tetos aplicados diretamente pelo código (`conf/config.yaml`, `vulndb.py`, `controls.py`, `scap.py`, `acquisition.py`).

| Componente | Onde fica | Consumo típico / Teto em código | Controle operacional |
| --- | --- | --- | --- |
| **Objeto CO-RE + código do agente** | Agente (`/usr/lib/sys-inspector`, `/usr/lib/python*`) | `< 15 MB` | Fixo pelo pacote RPM ou imagem de contêiner. |
| **Fila local SQLite (*outbox*)** | Agente (`/var/lib/sys-inspector/sys_inspector.db`) | `~10 MB` a `200 MB` com o servidor respondendo; até `1 GB` com o servidor fora do ar | A captura sai quando o servidor confirma que a gravou. `storage.max_pending_mb: 1024` e `storage.min_free_mb: 512` limitam as que ainda esperam a entrega ou a confirmação; `storage.max_snapshots: 100` limita o agente sem servidor. |
| **Aquisição dirigida (`acquired/`)** | Agente (`/var/lib/sys-inspector/acquired/`) | `0 MB` por padrão (desligada); teto de `4 MiB` por captura quando ligada | `forensics.acquisition.capture_max_bytes: 4194304`, `copy_max_bytes: 262144`. |
| **ARFs OpenSCAP locais (`scap/`)** | Agente (`/var/lib/sys-inspector/scap/`) | `7 MB` a `23 MB` por rodada (ARF `.xz`, medido em SLE 15) × `keep_arf: 3` = `~21` a `70 MB` | `daemon.scap.keep_arf: 3` (`0` não retém ARF no host). |
| **Bases de vulnerabilidades (`vuln/`)** | Servidor (`/var/lib/sys-inspector/vuln/`) | `~50 MB` a `300 MB` compactado em `.idx.json.gz` (depende do número de distribuições); descompressão em streaming com teto `2 GiB` (SLE 15 SP6 ~240 MB bruto) | Atualizado sob demanda com `--vuln-baixar` / `--vuln-importar`. |
| **Bases de controles (`controles/`)** | Servidor (`/var/lib/sys-inspector/controles/`) | `< 30 MB` (CTID JSON + NIST OLIR `.xlsx` ~1,3 MB XML + D3FEND consolidado) | Atualizado sob demanda com `--controles-baixar` / `--controles-importar`. |
| **Capturas no banco (retenção padrão)** | Servidor (`sys_inspector.db` ou PostgreSQL) | Política padrão em `config.yaml`: `full` até `10 GiB` (`90` dias, `500`/agente, `auto: false`); `escalation` até `4 GiB` (`365` dias, `200`/agente, `auto: false`); `chaos` até `2 GiB` (`30` dias, `100`/agente, `auto: false`); `idle` `7` dias (`auto: true`) | Ajustável na tela `/retencao` (prevalece sobre o arquivo) e complementado por `--archive-cold`. |

### 6.2 Faixas de dimensionamento recomendadas

Para planejamento inicial de disco e escolha do banco de dados no servidor central (considerando `idle_mode: true` com `capture_every: 3600`, retenção de `90` dias e margem de segurança de `2x` para índices, WAL, backups locais e bases OVAL de múltiplas distribuições), a tabela abaixo apresenta três perfis de referência. Valores de tamanho por captura variam conforme a quantidade de processos e pacotes instalados em cada host; recomenda-se validar o consumo medido após os primeiros 7 dias na tela `/retencao`.

| Porte do ambiente | Hosts monitorados | Banco recomendado | Disco no Servidor (`/var/lib/sys-inspector` ou PG) | Disco adicional para `--backup` e `--archive-cold` |
| --- | :---: | --- | --- | --- |
| **Pequeno / Laboratório** | Até 20 hosts | SQLite (`storage.type: sqlite`) | `10 GiB` a `20 GiB` | `10 GiB` (volume separado ou storage externo) |
| **Médio** | 20 a 100 hosts | SQLite ou PostgreSQL 16 (`storage.type: postgresql`) | `40 GiB` a `100 GiB` | `50 GiB` a `100 GiB` (ou repositório WORM/S3 interno) |
| **Grande** | 100 a 500+ hosts | PostgreSQL 16 dedicado (com `pg_dump` e `--archive-cold` semanal) | `150 GiB` a `500 GiB+` | Dimensionar conforme janela legal de retenção (1 a 5 anos em arquivo frio `.tar.gz`) |

**Recomendação para retenção forense longa (`retention.mode: forensic`):** em vez de manter anos de payloads cifrados dentro do banco operacional, agendar `sys-inspector --mode server --archive-cold <PASTA> --archive-older-than 90` para mover o conteúdo cifrado antigo para arquivos `.tar.gz` (`0600`) em armazenamento frio ou WORM. O banco mantém apenas a lápide com o registro de custódia (`digest`, `previous_digest`, assinatura e `archive_sha256`), mantendo o banco rápido sem quebrar a verificabilidade ponta a ponta da cadeia.

**O que muda entre os dois bancos.** Pela velocidade, os dois atendem 500 hosts num servidor só (seção 6.4). O PostgreSQL é indicado acima de 100 hosts porque recebe consulta e gravação ao mesmo tempo sem uma esperar a outra, permite cópia de segurança pelas ferramentas do próprio banco e pode ficar em outra máquina.

### 6.3 Consumo medido no laboratório (agente e servidor)

Medido em 12/12/2026, com a versão `2.0.0`, em 12 máquinas virtuais VirtualBox numa única estação, todas enviando ao mesmo servidor. Condições: agentes em VMs de 2 vCPU, a maioria com cerca de 1 GB de memória; média desde o início do processo (cerca de 9 h 40 min de execução) e amostra de 10 s; cadência de captura do laboratório, de 60 a 80 capturas por agente e por hora, bem acima do padrão (`capture_every: 3600`); o pico de memória inclui um cenário de teste e capturas de escalada. Os números servem de ordem de grandeza, não de garantia: dependem da quantidade de processos, pacotes e eventos de cada host.

| Host | Distribuição | vCPU / memória (MB) | Processos no host | RSS do agente (MB) | Pico de RSS do agente (MB) | CPU média do agente (% de um núcleo) | `/var/lib/sys-inspector` (MB) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `ol95.lab` | Oracle Linux 9.5 | 2 / 951 | 103 | 73 | 103 | 1,5 | 12,7 |
| `debian138` | Debian 13.8 | 2 / 967 | 108 | 149 | 149 | 1,0 | 11,7 |
| `ubuntu2404` | Ubuntu 24.04 | 2 / 961 | 115 | 123 | 142 | 1,1 | 11,6 |
| `sles156efiboot1` | SLES 15 SP6 | 2 / 1.628 | 116 | 133 | 144 | 1,3 | 16,5 |
| `al2023.lab` | Amazon Linux 2023 | 2 / 964 | 116 | 128 | 131 | 1,2 | 13,4 |
| `sles161.lab` | SLES 16.1 | 2 / 962 | 116 | 149 | 154 | 1,2 | 9,8 |
| `rocky99.lab` | Rocky Linux 9.9 | 2 / 764 | 119 | 129 | 134 | 1,5 | 13,5 |
| `sle16tpm.lab` | SLES 16.0 | 2 / 5.908 | 124 | 186 | 186 | 1,2 | 10,9 |
| `alma103.lab` | AlmaLinux 10.3 | 2 / 955 | 128 | 123 | 126 | 1,2 | 12,6 |
| `obsworker` | openSUSE Leap 15.6 | 2 / 2.982 | 131 | 198 | 215 | 1,3 | 14,0 |
| `fedora45.lab` | Fedora 45 | 2 / 944 | 154 | 132 | 148 | 1,3 | 15,3 |

O agente roda com 2 threads; na amostra de 10 s a CPU ficou entre 0 % e 8 % de um núcleo. A pasta `/var/lib/sys-inspector` do agente ficou entre 9,8 e 16,5 MB com a fila entregue ao servidor.

**Servidor** (banco SQLite, agente local na mesma VM de 6 vCPU e 7.943 MB): RSS de 2.198 MB em repouso depois do uso do painel, pico de 2.346 MB; CPU média de 33,7 % de um núcleo com uso intenso do painel e 13,7 % na amostra de 10 s. Com 4 GB na VM, a linha do tempo sem filtro chegou a 1,8 GB e os relatórios de vulnerabilidades a 2,2 GB; o processo não devolve ao sistema a memória dos picos. Com 4 GB na VM o servidor chegou a ser encerrado por falta de memória (3,4 GB de memória anônima); com 8 GB isso não se repetiu.

**Banco do servidor** (SQLite, 29.673 capturas e 2.955.361 eventos de 13 agentes): 3,18 GB, dos quais capturas 1.695 MB, eventos 891 MB, índices de eventos cerca de 350 MB, fila de ingestão 46 MB, SCAP 20 MB e batimentos 20 MB. Tamanho de cada captura cifrada: completa de 31 a 118 KB por host, escalada de 55 a 174 KB, cenário de teste de 116 a 270 KB. Cada evento ocupa cerca de 420 bytes, contando os índices.

**Prazo dos eventos:** `retention.events_max_age_days` (365 dias de fábrica) limita o crescimento da Linha do tempo. O espaço dos eventos no regime permanente é o número de eventos por dia, vezes o prazo, vezes 420 bytes: 100 mil eventos por dia dão cerca de 15 GB em 365 dias e 3,8 GB em 90. A primeira limpeza de um banco antigo anda aos poucos, no máximo 5 segundos por rodada, para não atrasar as capturas que chegam. O espaço liberado é reutilizado pelo banco.

**Estimativas** (calculadas a partir das medidas acima, não medidas por dia inteiro): na cadência do laboratório, cerca de 80 MB de capturas e 50 MB de eventos por agente e por dia. Na cadência padrão (`capture_every: 3600`, 24 capturas completas por dia), de 0,7 a 2,8 MB de capturas por agente e por dia, pela faixa de tamanho medida; o volume de eventos depende da atividade do host, não da cadência. Conferir o consumo de cada ambiente na tela `/retencao` depois dos primeiros 7 dias.

### 6.4 Capacidade medida de um servidor

Medida em 22/12/2026 com `tools/simulate_agents.py`, que envia capturas sintéticas, cifradas e assinadas, de 45 KB e 130 processos cada uma. O simulador rodou em outra máquina. O servidor ficou numa VM de 6 vCPU e 8 GB, com o agente e um servidor em uso ao lado, e o PostgreSQL 16 na mesma VM. Cada medida durou 60 segundos. O ciclo de 37 segundos é o do agente no modo contínuo (`idle_mode: false`), o mais pesado: 1,6 captura por minuto e por host.

| Hosts | Banco | Capturas por minuto | Entregues e gravadas | Maior fila | CPU do servidor (% de um núcleo) | CPU do PostgreSQL (% de um núcleo) | Memória do servidor (MB) |
| :---: | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| 100 | SQLite | 156 | todas | 12 | 12 | | 60 |
| 100 | PostgreSQL | 167 | todas | 12 | 10 | 4 | 56 |
| 250 | SQLite | 396 | todas | 29 | 40 | | 83 |
| 250 | PostgreSQL | 417 | todas | 31 | 42 | 16 | 124 |
| 500 | SQLite | 788 | todas | 51 | 63 | | 119 |
| 500 | PostgreSQL | 790 | todas | 57 | 53 | 19 | 117 |

- **Limite:** com 500 hosts enviando a cada 12 segundos (2.490 por minuto), o servidor com PostgreSQL gravou 1.062 capturas em um minuto, com 81 % de um núcleo. O que passa disso espera no agente, que tenta de novo em 15 a 30 segundos; nenhuma captura foi perdida.
- **Modo agendado** (`idle_mode: true`, `capture_every: 3600`): 500 hosts enviam cerca de 8 capturas por minuto, 1 % da carga acima.
- **Histórico:** a gravação no SQLite fica mais lenta com o tempo. Os eventos de uma captura levaram 11 ms num banco vazio e 25 ms num banco com 690 mil eventos.
- **Fora destas medidas:** uso do painel por várias pessoas durante a carga, bancos com meses de histórico e PostgreSQL em outra máquina.

**Host com 10 mil processos.** O agente levou 151 segundos para montar a captura, limitado a meio núcleo pelo `CPUQuota` do serviço, e chegou a 380 MB de memória, dentro do `MemoryMax` de 768 MB. A captura cifrada tem 1,2 MB. No servidor, dez desses hosts enviando a cada 37 segundos usaram de 52 % a 54 % de um núcleo e até 400 MB, e o relatório da captura abriu em 2 segundos. Nesse tipo de host, prefira o modo agendado.

Para medir o seu servidor, prepare um banco de teste e rode, de outra máquina, com o token e a chave pública dele:

```bash
python3 tools/simulate_agents.py --host servidor.example --port 8080 --token-file token --public-key public_key.pem --agents 100 --cycle 37 --duration 60
```

---

## 7. Topologias ilustradas por cenário de implantação

Os três cenários abaixo ilustram a disposição física e lógica dos servidores, estações de trabalho, bancos de dados, barreiras de rede e gerenciadores de configuração para os portes de implantação mais comuns, incorporando as distribuições Linux validadas com o motor eBPF CO-RE (`80` sondas sem necessidade de compilador ou cabeçalhos de kernel nos hosts).

### 7.1 Cenário 1: Laboratório e pequeno porte (até 20 hosts)

Indicada para provas de conceito, laboratórios de validação e parques pequenos, esta topologia concentra o servidor central em **openSUSE Leap 15.6** ou **SLES 15 SP6 / 16.1** utilizando o banco **SQLite** embutido e TLS autoassinado (`398` dias). Todo agente traz o cenário de teste (`chaos_maker.sh`); rode-o pelo menos uma vez em cada host para medir o que a coleta enxerga, e uma máquina virtual dedicada pode repeti-lo periodicamente como teste de detecção. A Figura 3 ilustra os componentes e fluxos desse cenário.

![Topologia Ilustrada: Laboratório e Pequeno Porte](../assets/diagrams/pt-BR/26_vis_topologia_cenario_lab_pequeno.svg)

*Figura 3: Topologia de pequeno porte com servidor único (openSUSE / SLE + SQLite), agentes CO-RE/BCC, VM dedicada para cenários de validação, estação de analista e backup local via CLI.*

### 7.2 Cenário 2: Ambiente corporativo multi-distribuição (médio e grande porte)

Em ambientes heterogêneos acima de 20 hosts, o servidor central (**openSUSE / SLE**, nativo ou em contêiner OCI) separa a persistência para o **PostgreSQL 16** (`TCP/5432` em rede privada) e habilita **mTLS** na porta dedicada `server.agent_port`. Os agentes executam o mesmo objeto CO-RE (`base_trace.bpf.o`) nas famílias RPM e DEB validadas no laboratório, enquanto o gerenciador de configuração da organização (**Ansible**, **Salt**, **Uyuni** ou repositórios **RPM/DEB**) entrega pacotes, `config.yaml`, regras YARA locais e datastreams SCAP. A Figura 4 apresenta a topologia completa, seguida pela matriz das distribuições Linux validadas.

![Topologia Ilustrada: Ambiente Corporativo Multi-Distribuição](../assets/diagrams/pt-BR/27_vis_topologia_cenario_corporativo_multidistro.svg)

*Figura 4: Topologia corporativa multi-distribuição com agentes CO-RE nativos ou em contêiner, porta dedicada mTLS, PostgreSQL 16, OIDC, Prometheus `/metrics`, SIEM Syslog CEF e armazenamento frio (`--archive-cold`).*

A tabela abaixo resume as **13 distribuições Linux em que o agente rodou no laboratório** (os 15 repositórios do OBS publicam também openSUSE Leap `15.5` e `16.0` e openSUSE Tumbleweed; o que foi testado em cada uma está na [Matriz de Testes](matriz-de-testes.md); `sys-inspector.spec` multi-distro para RPM e `packaging/obs/` para `.deb`, com pacotes assinados por GPG no openSUSE Build Service), destacando o papel suportado, o motor eBPF padrão, o módulo LSM e o feed OVAL no servidor. O projeto de publicação tem 15 repositórios: além dessas distribuições, o openSUSE Leap `15.5` e `16.0` e o openSUSE Tumbleweed têm repositório próprio, com os pacotes instalados em contêineres; o repositório de cada alvo está no [Manual de Instalação, Configuração e Operação](manual-instalacao-configuracao.md), seção 2.

| # | Distribuição Linux | Versão | Pacotes publicados no OBS | Motor eBPF padrão | LSM padrão | Feed OVAL no servidor (`vulndb.py`) |
| :---: | --- | --- | --- | :---: | :---: | --- |
| 1 | **openSUSE Leap** | `15.6` | `base`, `agent`, `server` (RPM, repositório `15.6`) + Contêiner OCI | CO-RE (fallback BCC) | AppArmor | openSUSE OVAL (`ftp.suse.com`) |
| 2 | **openSUSE Leap** | `15.3` | `base`, `agent`, `server` (RPM, repositório `15.3`) | BCC (`python3-bcc`, kernel sem BTF) | AppArmor | openSUSE OVAL (`ftp.suse.com`) |
| 3 | **SUSE Linux Enterprise Server** | `15 SP6` | `base`, `agent`, `server` (RPM, repositório `SLE_15_SP6`) | CO-RE (fallback BCC) | AppArmor | SUSE OVAL (`ftp.suse.com`) |
| 4 | **SUSE Linux Enterprise Server** | `15 SP7` | `base`, `agent`, `server` (RPM, repo `15.7`) | CO-RE (fallback BCC) | AppArmor | SUSE OVAL (`ftp.suse.com`) |
| 5 | **SUSE Linux Enterprise Server** | `16.0` | `base`, `agent`, `server` (RPM, repo `SLES_16.0`; pacote `agent` do OBS instalado e medido em 2026-12-14) | CO-RE (medição histórica de 2026-12-14: `44/44` sondas da versão 2.0.0) | SELinux Enforcing | SUSE OVAL (`ftp.suse.com`) |
| 6 | **SUSE Linux Enterprise Server** | `16.1` | `base`, `agent`, `server` (RPM, repo `SLES_16.1`; pacotes `agent` e `server` do OBS instalados e agente medido em 2026-12-14) | CO-RE (medição histórica de 2026-12-14: `44/44` sondas da versão 2.0.0, kernel `6.12`) | SELinux Enforcing | SUSE OVAL (`ftp.suse.com`) |
| 7 | **Debian** | `13.8` (Trixie) | `base`, `agent` (DEB `Debian_13`; instalar `curl gpg` antes no Debian mínimo) | CO-RE (`dpkg --verify`) | AppArmor | Debian OVAL (`www.debian.org`) |
| 8 | **Ubuntu LTS** | `24.04.3` (Noble) | `base`, `agent` (DEB `xUbuntu_24.04`) | CO-RE (`dpkg --verify`) | AppArmor | Ubuntu OVAL (`security-metadata.canonical.com`) |
| 9 | **Rocky Linux** | `9.9` | `base`, `agent` (RPM `RockyLinux_9`; requer `--enablerepo=crb`) | CO-RE | SELinux | Red Hat OVAL v2 (`rhel-9`) |
| 10 | **Oracle Linux** | `9.5` (UEK7) | `base`, `agent` (RPM `RockyLinux_9`; requer `--enablerepo=ol9_codeready_builder`) | CO-RE (dispensa `kernel-uek-devel`) | SELinux | Oracle Linux OVAL (`linux.oracle.com`) |
| 11 | **AlmaLinux** | `10.3` | `base`, `agent` (RPM `AlmaLinux_10`; requer `--enablerepo=crb`) | CO-RE | SELinux | CSAF VEX da Red Hat, reduzido ao RHEL 10 (`security.access.redhat.com`) |
| 12 | **Fedora** | `45` | `base`, `agent` (RPM `Fedora_45`) | CO-RE | SELinux | Avisos do repositório de atualizações (`updateinfo.xml`) |
| 13 | **Amazon Linux** | `2023` | `base`, `agent` (RPM `AmazonLinux_2023`) | CO-RE | SELinux | Avisos do repositório da distribuição (`updateinfo.xml`) |

### 7.3 Cenário 3: Ambiente isolado sem acesso à internet (*Air-Gapped*)

Em redes classificadas, industriais ou de alta restrição onde nenhum servidor interno possui rota para a internet, o Sys-Inspector opera integralmente offline. Uma estação externa baixa os feeds oficiais, valida seus resumos `SHA-256` e os transfere por mídia ou repositório interno aprovado para importação via `--vuln-importar` e `--controles-importar`. O catálogo embarcado de `35` técnicas MITRE ATT&CK, a cadeia de custódia `SHA-256` / `RSA-PSS` e os relatórios HTML autônomos funcionam sem qualquer dependência externa, conforme ilustrado na Figura 5.

![Topologia Ilustrada: Rede Isolada Air-Gapped](../assets/diagrams/pt-BR/28_vis_topologia_cenario_airgapped.svg)

*Figura 5: Operação em ambiente isolado (air-gapped) com importação offline validada, gestor interno de configuração (Uyuni / Ansible / Salt) e estação de perito/auditor analisando relatórios HTML autônomos.*

---

## 8. Referências

1. **SUSE Security OVAL Data**: [https://www.suse.com/support/security/oval/](https://www.suse.com/support/security/oval/)
2. **Red Hat Security Data (OVAL v2)**: [https://security.access.redhat.com/data/oval/v2/](https://security.access.redhat.com/data/oval/v2/)
3. **Oracle Linux Security OVAL**: [https://linux.oracle.com/security/oval/](https://linux.oracle.com/security/oval/)
4. **Ubuntu Security OVAL (Canonical)**: [https://security-metadata.canonical.com/oval/](https://security-metadata.canonical.com/oval/)
5. **Debian Security OVAL**: [https://www.debian.org/security/oval/](https://www.debian.org/security/oval/)
6. **FIRST EPSS**: [https://www.first.org/epss/](https://www.first.org/epss/)
7. **CISA KEV Catalog**: [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
8. **CTID Mappings Explorer**: [https://ctid.mitre.org/mappings/](https://ctid.mitre.org/mappings/)
9. **NIST CSF 2.0 Informative References (OLIR)**: [https://www.nist.gov/cyberframework/informative-references](https://www.nist.gov/cyberframework/informative-references)
10. **MITRE D3FEND**: [https://d3fend.mitre.org/](https://d3fend.mitre.org/)
11. **OpenSCAP / ComplianceAsCode**: [https://www.open-scap.org/](https://www.open-scap.org/)
12. **IETF RFC 5424** (The Syslog Protocol): [https://www.rfc-editor.org/rfc/rfc5424](https://www.rfc-editor.org/rfc/rfc5424)
13. **Filesystem Hierarchy Standard (FHS 3.0)**: [https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html)
