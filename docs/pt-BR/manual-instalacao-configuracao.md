# Manual de Instalação, Configuração e Operação

> Guia completo de implantação, configuração por papel, provisionamento de chaves e certificados (TLS, mTLS e assinatura de agentes), carimbo de tempo RFC 3161, atualização de bases externas, backup, arquivamento frio e manutenção do Sys-Inspector `v2.1.0`.

**Language / Idioma:** [English](../en/installation-configuration-guide.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.8` |
| Data | 2026-12-31 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Criação do Manual de Instalação, Configuração e Operação para a `v2.0.0` (`a887d8a`), cobrindo empacotamento multi-distro nas 13 distribuições da v2.0.0 (RPM/OBS, DEB/`packaging/obs`, PyPI e OCI), `init-server`/`init-agent`, RBAC/TOTP/OIDC, mTLS, `chaves_agentes.py`, `carimbo_tempo.py` (RFC 3161), bases OVAL/controles, `--backup`/`--restore` e `--archive-cold`. |
| 2.1 | 2026-12-08 | Mario Luz | Incorporação dos comandos exatos validados no teste de instalação OBS (`4e113d7`): repositórios Debian/Ubuntu (`curl`, `gpg`, `Release.key`, `Debian_13`/`xUbuntu_24.04`), repositórios RPM (`RockyLinux_9`, `AlmaLinux_10`, `Fedora_45`, `AmazonLinux_2023`, `--enablerepo=crb`, `--enablerepo=ol9_codeready_builder`), conferência GPG do pacote instalado (`rpm -q --qf`), nota do SLES 15 SP7 (pacote do SP6 devido a `libexpat1`), porta padrão `8080` do pacote, senha inicial em `/etc/sys-inspector/dashboard-password` e configuração direta em `/etc/sys-inspector/config.yaml`. |
| 2.2 | 2026-12-15 | Mario Luz | O SLES 15 SP7 instala pelo repositório próprio `15.7` do OBS. |
| 2.3 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS com o teste de cada um, as imagens de contêiner e os arquivos da release; cadastro de agentes com o contêiner do servidor (`SI_TLS_SAN`, `--bundle-out`) na seção 2.4. |
| 2.4 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.5 | 2026-12-23 | Mario Luz | Seção 5.4, tela Configurações; passo a passo do carimbo RFC 3161, com roteiros da FreeTSA e da DigiCert, e correção: o endereço da TSA também pode ser `http`; recusa de chave de agente. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.6 | 2026-12-24 | Mario Luz | Seção 8.1: prazo dos eventos da Linha do tempo. |
| 2.7 | 2026-12-29 | Mario Luz | Seção 4.3: mTLS recomendado, renovação, revogação e CA dos agentes. Seção 8: restauração com banco em uso recusada e arquivo frio gravado no disco antes do banco. |
| 2.8 | 2026-12-31 | Mario Luz | Seção 3: criação dos índices na primeira partida do servidor depois da atualização. |

## Documentos relacionados

A tabela abaixo conecta este manual operacional às referências especializadas da suíte.

| Documento | Relação com este manual |
| --- | --- |
| [Guia de Início Rápido](inicio-rapido.md) | Versão condensada para subir o primeiro ambiente em poucos minutos. |
| [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md) | Matriz de portas, 11 URLs oficiais externas, mapa de diretórios/permissões, topologias ilustradas e previsão de espaço em disco. |
| [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) | Modelo C4, fronteiras de confiança, STRIDE, controles HTTP e governança de licença/segurança. |
| [Manual do Analista e da Interface Web](interface-do-relatorio.md) | Operação diária das telas do painel após a implantação. |
| [Referência de API Pública e Integrações SIEM/SOAR](api-e-integracoes.md) | Configuração de tokens `/api/pub/v1/`, Syslog CEF, Prometheus `/metrics` e exportadores. |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Uso operacional dos 28 relatórios em `/relatorios` e via `--report`. |

---

## Índice

1. [Separação de papéis e canais de instalação](#1-separação-de-papéis-e-canais-de-instalação)
2. [Instalação nos 15 alvos do OBS (RPM, DEB, OCI e PyPI)](#2-instalação-nos-15-alvos-do-obs-rpm-deb-oci-e-pypi)
3. [Provisionamento inicial (`init-server` e `init-agent`)](#3-provisionamento-inicial-init-server-init-agent-e-configuração-direta)
4. [Configuração de segurança: TLS, RBAC, TOTP, OIDC e mTLS](#4-configuração-de-segurança-tls-rbac-totp-oidc-e-mtls)
5. [Gestão de chaves de assinatura de agentes e carimbo RFC 3161](#5-gestão-de-chaves-de-assinatura-de-agentes-e-carimbo-rfc-3161)
6. [Entrega de arquivos personalizados (YARA e OpenSCAP)](#6-entrega-de-arquivos-personalizados-yara-e-openscap)
7. [Gestão de bases externas (OVAL, EPSS, KEV e Controles)](#7-gestão-de-bases-externas-oval-epss-kev-e-controles)
8. [Rotinas de operação: retenção, backup, restauração e arquivamento frio](#8-rotinas-de-operação-retenção-backup-restauração-e-arquivamento-frio)
9. [Diagnóstico de falhas comuns](#9-diagnóstico-de-falhas-comuns)
10. [Referência de chaves de `conf/config.yaml`](#10-referência-de-chaves-de-confconfigyaml)
11. [Referências](#11-referências)

---

## 1. Separação de papéis e canais de instalação

O Sys-Inspector divide suas dependências em três subpacotes (`sys-inspector.spec` e `packaging/obs/`) para manter a menor superfície de ataque possível em cada máquina:

| Subpacote | Onde instalar | Dependências exclusivas |
| --- | --- | --- |
| `sys-inspector` (base) | Todos os hosts | `python3` (`3.6` a `3.14`), `python3-cryptography`, `python3-PyYAML`, diretórios `/etc/sys-inspector`, `/var/lib/sys-inspector`, `/var/log/sys-inspector`. |
| `sys-inspector-agent` | Hosts Linux monitorados | Objeto eBPF CO-RE (`base_trace.bpf.o`), `libbpf1`, `binutils` (e `python3-bcc` em kernels sem BTF), e o cenário de teste `chaos_maker.sh`; nenhum servidor web instalado. |
| `sys-inspector-server` | Servidor central (SLES / openSUSE) | `python3-Werkzeug` e unit `sys-inspector-server.service`; nenhum componente eBPF nem cabeçalhos de kernel. |

Depois de instalar um agente, rode o cenário de teste uma vez nele (manual do operador, seção 5) para medir o que a coleta enxerga naquele host.

O papel **servidor** é empacotado nativamente em **SLES e openSUSE** e distribuído universalmente via **contêiner OCI** (`containers/server/Containerfile` + `docker-compose.yml` com PostgreSQL 16). O papel **agente** é empacotado em RPM e DEB para os 15 alvos do OBS da seção 2 e também disponível em contêiner CO-RE (`containers/agent/Containerfile`).

---

## 2. Instalação nos 15 alvos do OBS (RPM, DEB, OCI e PyPI)

Todos os pacotes RPM e DEB publicados no **openSUSE Build Service (OBS)** são assinados com chave GPG do projeto (`7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC`, `Key ID 9f8d1ac9e2beeabc`). O pacote RPM do servidor sobe o painel HTTPS na **porta padrão `8080`** (`network.bind_port`), enquanto o `docker-compose.yml` publica na porta **`8443`**. O projeto de publicação tem 15 repositórios, um por alvo; o Oracle Linux 9 usa o repositório `RockyLinux_9`, e o SLES 15 SP7 usa o `15.7`. Papéis, motor eBPF e fonte OVAL de cada distribuição estão no [Guia de Infraestrutura](infraestrutura-requisitos-e-dimensionamento.md#72-cenário-2-ambiente-corporativo-multi-distribuição-médio-e-grande-porte), e as medições na [Matriz de Testes](matriz-de-testes.md).

| Repositório | Distribuição | Gerenciador | Arquiteturas | Testado |
| --- | --- | --- | --- | --- |
| `15.3` | openSUSE Leap 15.3 | zypper | x86_64 | instalação do pacote; agente em VM (motor BCC) |
| `15.5` | openSUSE Leap 15.5 | zypper | x86_64 | instalação do pacote |
| `15.6` | openSUSE Leap 15.6 | zypper | x86_64 | instalação do pacote; agente (CO-RE e BCC) e servidor em VM |
| `15.7` | SLES 15 SP7 | zypper | x86_64, aarch64 | instalação do pacote; agente em VM |
| `16.0` | openSUSE Leap 16.0 | zypper | x86_64, aarch64 | instalação do pacote |
| `openSUSE_Tumbleweed` | openSUSE Tumbleweed | zypper | x86_64 | instalação do pacote |
| `SLE_15_SP6` | SLES 15 SP6 | zypper | x86_64 | instalação do pacote |
| `SLES_16.0` | SLES 16.0 | zypper | x86_64 | instalação do pacote; agente em VM |
| `SLES_16.1` | SLES 16.1 | zypper | x86_64 | instalação do pacote; agente em VM |
| `Debian_13` | Debian 13 (trixie) | apt | x86_64 | instalação do pacote; agente em VM |
| `xUbuntu_24.04` | Ubuntu 24.04 LTS | apt | x86_64 | instalação do pacote; agente em VM |
| `RockyLinux_9` | Rocky Linux 9, Oracle Linux 9 | dnf | x86_64 | instalação do pacote; agente em VM (as duas) |
| `AlmaLinux_10` | AlmaLinux 10 | dnf | x86_64 | instalação do pacote; agente em VM |
| `Fedora_45` | Fedora 45 | dnf | x86_64 | instalação do pacote; agente em VM |
| `AmazonLinux_2023` | Amazon Linux 2023 | dnf | x86_64 | instalação do pacote; agente em VM |

"Instalação do pacote" são os pacotes do repositório instalados num contêiner da distribuição com os comandos abaixo (agente e servidor nos repositórios do zypper, agente nos demais), com `sys-inspector --version` executado depois; a assinatura dos RPM foi conferida contra a chave do projeto, e no Debian e no Ubuntu o apt conferiu a assinatura do repositório (18/12/2026, pacotes 2.1.0). As linhas "em VM" são as execuções da [Matriz de Testes](matriz-de-testes.md).

### 2.1 SUSE / openSUSE (zypper)

Use o repositório OBS correspondente à sua versão (`15.3`, `15.5`, `15.6`, `15.7` para o SLES 15 SP7, `16.0` para o openSUSE Leap 16.0, `openSUSE_Tumbleweed`, `SLE_15_SP6`, `SLES_16.0` ou `SLES_16.1`; não reutilize o repositório `15.6` em versões diferentes).

```bash
# Substitua <REPO> por 15.3, 15.5, 15.6, 15.7, 16.0, openSUSE_Tumbleweed, SLE_15_SP6, SLES_16.0 ou SLES_16.1
sudo zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/<REPO>/home:mariosergiosl:sys-inspector.repo
sudo zypper refresh

# No servidor central:
sudo zypper install sys-inspector-server

# Nos hosts monitorados (agente):
sudo zypper install sys-inspector-agent
```

Em sistemas com kernel sem BTF (como openSUSE Leap `15.3`), o pacote `sys-inspector-agent` requer automaticamente `python3-bcc` e cabeçalhos do kernel.

### 2.2 Família Red Hat, Oracle Linux, Fedora e Amazon Linux 2023 (dnf)

Nos sistemas RPM fora da SUSE, crie `/etc/yum.repos.d/sys-inspector.repo` com `baseurl`, `gpgcheck=1` e `gpgkey` apontando para o repositório da distribuição (`RockyLinux_9` para o Rocky Linux 9 e o Oracle Linux 9, `AlmaLinux_10`, `Fedora_45` ou `AmazonLinux_2023`):

```ini
[sys-inspector]
name=Sys-Inspector OBS Repository
baseurl=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/
enabled=1
gpgcheck=1
gpgkey=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/repodata/repomd.xml.key
```

Instale o agente habilitando o repositório de dependências adicionais quando exigido pela distribuição:

```bash
# Rocky Linux 9 e AlmaLinux 10 (exigem CRB para dependencias):
sudo dnf --enablerepo=crb install -y sys-inspector-agent

# Oracle Linux 9 (repositorio RockyLinux_9; exige ol9_codeready_builder):
sudo dnf --enablerepo=ol9_codeready_builder install -y sys-inspector-agent

# Fedora 45 e Amazon Linux 2023:
sudo dnf install -y sys-inspector-agent
```

Com o motor **CO-RE** padrão (`base_trace.bpf.o` + `libbpf1`), não é necessário instalar `kernel-devel`, `kernel-uek-devel` nem `clang`.

**Verificação da assinatura GPG no pacote RPM instalado:** como o `dnf` remove o arquivo `.rpm` do cache após a instalação, não valide por `/var/cache/dnf/...`; confira diretamente no banco RPM se consta `Key ID 9f8d1ac9e2beeabc`:

```bash
rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\n' sys-inspector-agent
```

### 2.3 Debian 13 e Ubuntu 24.04 (apt / DEB)

Os pacotes `.deb` gerados por `packaging/obs/` publicam `sys-inspector` e `sys-inspector-agent` (com o cenário de teste). No Debian mínimo (que não traz `curl` nem `gpg` por padrão), instale ambos antes de importar a chave GPG:

```bash
# Pre-requisito em Debian minimo:
sudo apt-get update && sudo apt-get install -y curl gpg

# Substitua <DISTRO> por Debian_13 (Debian 13) ou xUbuntu_24.04 (Ubuntu 24.04):
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/Release.key \
  | sudo gpg --dearmor -o /etc/apt/keyrings/sys-inspector.gpg

echo "deb [signed-by=/etc/apt/keyrings/sys-inspector.gpg] https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/ /" \
  | sudo tee /etc/apt/sources.list.d/sys-inspector.list

sudo apt-get update && sudo apt-get install -y sys-inspector-agent
```

A instalação nova deixa o agente desligado: preencha o `/etc/sys-inspector/config-agent.yaml` (endereço do servidor e token) e rode `sudo systemctl enable --now sys-inspector`. A atualização religa o agente onde o serviço estava habilitado ou rodando. Quando o `config-agent.yaml` foi alterado localmente e o pacote novo traz outra versão dele, o `dpkg` pergunta qual manter; numa atualização sem terminal (automação), acrescente `-o Dpkg::Options::=--force-confold` ao `apt-get` para manter o arquivo local, e a versão do pacote fica ao lado, como `config-agent.yaml.dpkg-dist`.

### 2.4 Contêiner OCI (Servidor com PostgreSQL 16 e Agente CO-RE)

Cada release publica as imagens do servidor e do agente no **GHCR** e no **Docker Hub**, para `linux/amd64`, com a etiqueta da versão e a `latest`:

| Imagem | GHCR | Docker Hub |
| --- | --- | --- |
| Servidor | `ghcr.io/mariosergiosl/sys-inspector-server:2.1.0` | `docker.io/mariosergiosl/sys-inspector-server:2.1.0` |
| Agente | `ghcr.io/mariosergiosl/sys-inspector-agent:2.1.0` | `docker.io/mariosergiosl/sys-inspector-agent:2.1.0` |

As duas imagens são construídas a partir de `containers/server/Containerfile` e `containers/agent/Containerfile` (base `opensuse/leap:15.6`) e podem ser construídas localmente a partir do repositório, em vez de baixadas. Rodam com **`podman`** ou **`docker`**.

- **Servidor + PostgreSQL 16:** o `containers/server/docker-compose.yml` sobe o servidor e o `registry.opensuse.org/opensuse/postgres:16`, com a senha do banco como segredo do compose em `segredo/pg_password.txt` (pasta `0700`, arquivo `0644` para leitura pelos UIDs `499` do PostgreSQL openSUSE e `990` do `siserver`). O servidor sobe em `https://127.0.0.1:8443` com volumes `si-config` (`/etc/sys-inspector`), `si-data` (`/var/lib/sys-inspector`) e `si-pg` (`/var/lib/pgsql/data`). O compose dá à imagem do servidor o nome `sys-inspector-server` e só a constrói quando não existe imagem com esse nome:

```bash
cd containers/server
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt

# Imagem publicada:
podman pull ghcr.io/mariosergiosl/sys-inspector-server:2.1.0
podman tag ghcr.io/mariosergiosl/sys-inspector-server:2.1.0 sys-inspector-server
podman compose up -d

# Ou construção local a partir do repositório:
podman compose up -d --build
```

- **Cadastro de agentes com o contêiner do servidor:** defina `SI_TLS_SAN` (nomes e IPs que os agentes usam, separados por vírgula) na primeira inicialização, para o certificado do servidor trazê-los; para aceitar agentes de outros hosts, publique a porta `8443` numa interface que eles alcancem, depois do primeiro login no painel. O pacote de entrada dos agentes é gerado dentro do contêiner e copiado para fora:

```bash
SI_TLS_SAN=192.0.2.10,inspector.example.org podman compose up -d
C=$(podman ps --filter label=com.docker.compose.service=server --format '{{.Names}}')
podman exec "$C" sys-inspector-server-entrypoint \
    --bundle-out /var/lib/sys-inspector/agent-bundle.tar.gz --server-name 192.0.2.10
podman cp "$C":/var/lib/sys-inspector/agent-bundle.tar.gz /root/agent-bundle.tar.gz
```

  `--server-port` informa outra porta publicada e `--ca` outro arquivo de CA; o pacote (`0600`) leva o token dos agentes. Detalhes em `containers/server/README.pt-BR.md`, seção "Cadastro de agentes".

- **Agente CO-RE em contêiner:** o `containers/agent/run-agent.sh` roda a imagem do agente com `--pid=host`, `--network=host`, os caminhos do host montados somente leitura e dois volumes de escrita (`/config` e `/var/lib/sys-inspector`). Por padrão ele acrescenta as capacidades `BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_RESOURCE` e `DAC_READ_SEARCH`, com `seccomp=unconfined`, `label=disable` e `apparmor=unconfined`; `-P` usa `--privileged` no lugar delas. A imagem traz só o motor CO-RE: host sem BTF ou com kernel anterior ao 5.8 precisa do pacote do agente.

```bash
# Imagem publicada:
containers/agent/run-agent.sh -i ghcr.io/mariosergiosl/sys-inspector-agent:2.1.0 -b /root/agent-bundle.tar.gz

# Ou construção local, na raiz do repositório, e execução com o nome padrão da imagem:
podman build -f containers/agent/Containerfile -t sys-inspector-agent .
containers/agent/run-agent.sh -b /root/agent-bundle.tar.gz
```

### 2.5 Instalação via PyPI e GitHub Releases (`SHA256SUMS`)

Para testes ou ambientes com Python `3.6+`:

```bash
pip install sys-inspector
```

O `pip` instala só o programa: nenhum arquivo de configuração nem unit do systemd chega ao `/etc`. Baixe o
`conf/config.yaml` da tag da versão instalada e informe-o com `--config`. Para agente ou servidor permanente, use os
pacotes das seções 2.1 a 2.4.

```bash
sys-inspector --config /root/sys-inspector/config.yaml --mode daemon --once
```

Cada **GitHub Release** traz estes arquivos:

| Arquivo | Conteúdo |
| --- | --- |
| `sys_inspector-2.1.0.tar.gz` | Distribuição de código-fonte, o mesmo arquivo publicado no PyPI |
| `sys_inspector-2.1.0-py3-none-any.whl` | Pacote wheel do Python, o mesmo arquivo publicado no PyPI |
| `sys-inspector-2.1.0-sbom.cdx.json` | SBOM CycloneDX gerado pelo fluxo de segurança da tag da release |
| `sys-inspector-2.1.0-manuals-en.zip`, `sys-inspector-2.1.0-manuals-pt-BR.zip` | Os manuais em PDF |
| `sys-inspector-release-signing-key.asc` | Chave pública que assina o `SHA256SUMS` |
| `SHA256SUMS`, `SHA256SUMS.asc` | SHA-256 de cada arquivo acima e a assinatura GPG separada |

A chave de assinatura das releases é `Sys-Inspector Release Signing <sys-inspector@nordico.club>`, impressão digital `2CB9 39E5 E354 EDE2 CF37 705D 8E6C 7A7E 7A51 75B8`, válida até `2028-12-16`. É uma chave diferente da chave dos pacotes do OBS. Confira a impressão digital antes de confiar na assinatura:

```bash
gpg --import sys-inspector-release-signing-key.asc
gpg --fingerprint sys-inspector@nordico.club
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```

---

## 3. Provisionamento inicial (`init-server`, `init-agent` e configuração direta)

Os subcomandos `init-server` e `init-agent` automatizam a geração segura de chaves e configuração inicial (preferir `sys-inspector init-server` para gerar o par RSA do analista diretamente em `/etc/sys-inspector/`; evitar invocar `/usr/bin/generate_keys.py` diretamente enquanto a correção de diretório de saída estiver em fechamento de pacote):

1. **No servidor central (`src/core/provisionamento.py`):**

```bash
# Padrao: PostgreSQL local (D-049); use --db sqlite para SQLite ou --db postgresql-remoto
sudo sys-inspector init-server --bundle-out /etc/sys-inspector/agent-onboarding.tar.gz
sudo systemctl enable --now sys-inspector-server
```

O subcomando `init-server` é idempotente (mantém arquivos existentes; `--force` regenera guardando cópia com sufixo de data). Gera `/etc/sys-inspector/private_key.pem` (`0600`), `/etc/sys-inspector/public_key.pem` (`0644`), o token compartilhado dos agentes em `/etc/sys-inspector/agent_token` (`0600`), a senha inicial do operador em `/etc/sys-inspector/painel-senha` (`0600`), o par TLS (`server_cert.pem`/`server_key.pem`) e `/etc/sys-inspector/config-server.yaml` (`mode: server`, porta padrão **`8080`**). Quando o servidor sobe pela primeira vez sem `password_hash` pré-configurado pelo `init-server`, cria o usuário `admin` gravando a senha em `/etc/sys-inspector/dashboard-password` (`0600`, nunca escrita em log) e exige troca no primeiro login. Com `--bundle-out`, exporta `agent-onboarding.tar.gz` (`0600`) contendo `public_key.pem`, `server_ca.pem` e configuração de entrada.

2. **Distribuição em escala aos agentes:** copie exclusivamente `public_key.pem`, o certificado do servidor ou da CA (`ca_cert`) e o arquivo de token (`auth_token_file` ou `enroll_token_file` em `0600`) ou o `agent-onboarding.tar.gz` para os hosts monitorados via gerenciador de configuração (**RPM/DEB, Ansible, Salt, Uyuni ou BigFix**). **Nunca** copie `private_key.pem` para agentes.
3. **No host monitorado (opção A: configuração direta em `/etc/sys-inspector/config-agent.yaml`, validada nos testes OBS):**

```yaml
general:
  mode: "daemon"
daemon:
  server_ip: "<IP_OU_FQDN_DO_SERVIDOR>"
  server_port: 8080
  auth_token_file: "/etc/sys-inspector/auth_token"
  verify_tls: true
  ca_cert: "/etc/sys-inspector/server_cert.pem"
```

Ative o serviço após salvar o arquivo:

```bash
sudo systemctl enable --now sys-inspector
```

4. **No host monitorado (opção B: assistente `init-agent` via pacote de entrada ou busca autenticada da chave pública):**

```bash
# Via pacote exportado pelo init-server --bundle-out:
sudo sys-inspector init-agent --bundle /caminho/para/agent-onboarding.tar.gz --enable

# Ou buscando a chave publica em /api/v1/pubkey com validacao por SHA-256:
sudo sys-inspector init-agent --server https://<SERVIDOR>:8080 --fetch-pubkey --pubkey-sha256 <SHA256> --enable
```

5. **Bases de dados do servidor (OVAL, EPSS, KEV e controles):** o cruzamento acontece exclusivamente no servidor (os agentes não precisam de nenhuma instalação adicional). O pacote `sys-inspector-server` ativa o temporizador diário `sys-inspector-feeds.timer` (`--vuln-baixar hosts --controles-baixar`) só em instalação nova; na atualização o temporizador fica como o administrador o deixou, então um servidor atualizado de versão sem o temporizador precisa de `sudo systemctl enable --now sys-inspector-feeds.timer`. A tela Fontes mostra se o temporizador está ligado. Para atualizar imediatamente sob demanda:

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar
```

Em servidores sem acesso à internet (*air-gapped*), desative o temporizador (`sudo systemctl disable --now sys-inspector-feeds.timer`) e importe os arquivos offline conforme [Infraestrutura, Requisitos e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md).

> **Migração a partir da `v1.4.1`:** na `v2.0.0`, agente e servidor passaram a ler arquivos e bancos separados (`/etc/sys-inspector/config-agent.yaml` com `agent.db` e `/etc/sys-inspector/config-server.yaml` com `server.db`). Ao atualizar um pacote `1.4.1`, o `/etc/sys-inspector/config.yaml` anterior é preservado pelo gerenciador de pacotes (`.rpmsave` ou `.dpkg-old`) e deve ter seus parâmetros personalizados transferidos para o arquivo do papel correspondente.

> **Primeira partida do servidor depois da atualização para a `v2.1.0`:** o servidor cria em segundo plano os índices que faltam no banco. Num banco SQLite de 22 GB, com 116 mil capturas, a criação levou 3 minutos e 28 segundos, perto de 10 segundos por GB. Nesse período o banco não aceita gravação. O login no painel e a página aberta depois de 30 segundos sem uso gravam a sessão: podem demorar até 30 segundos e terminar em erro; entre de novo quando a criação acabar. A captura que o agente não consegue entregar fica guardada nele e segue na tentativa seguinte. Reiniciar o servidor no meio não perde dados; ele recomeça pelo índice que faltou. Outro comando que grave no mesmo banco durante a criação pode terminar com `database is locked`; repita-o depois.

---

## 4. Configuração de segurança: TLS, RBAC, TOTP, OIDC e mTLS

### 4.1 Certificado TLS do servidor

HTTPS é obrigatório ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)). O servidor suporta três modos de emissão do certificado TLS em `/etc/sys-inspector/config-server.yaml` (`server.ssl_cert` e `server.ssl_key`):

1. **Autoassinado (padrão na primeira subida):** gerado automaticamente com validade de `398` dias, incluindo nome curto, FQDN, `localhost`, `127.0.0.1`, `::1` e os endereços locais do host no SAN (nomes com mais de `64` caracteres têm o CN truncado no limite RFC mantendo o nome integral no SAN). Para incluir aliases DNS ou endereços NAT, preencha `server.tls_san` em `/etc/sys-inspector/config-server.yaml` e regenere o par sem perder o anterior (guardado com sufixo de data):

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --regen-tls-cert
sudo systemctl restart sys-inspector-server
```

2. **CA própria (recomendado para ambientes internos e laboratórios):** a CA raiz é criada e distribuída uma única vez aos agentes e navegadores. Quando o certificado do servidor vencer ou precisar de novos SANs, apenas o par do servidor é reemitido, sem alterar agentes nem estações:

```bash
# 1. Criar a CA raiz (guardar ca-key.pem em cofre, fora dos agentes)
openssl genrsa -out ca-key.pem 4096
openssl req -x509 -new -nodes -key ca-key.pem -sha256 -days 3650 \
  -subj "/CN=Sys-Inspector Internal CA" -out ca.pem

# 2. Gerar chave e CSR do servidor
openssl genrsa -out server-key.pem 2048
openssl req -new -key server-key.pem -subj "/CN=sys-inspector.exemplo.local" -out server.csr

# 3. Emitir o certificado do servidor com SAN (ajuste DNS e IP)
cat > server-ext.cnf <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:sys-inspector.exemplo.local,IP:192.168.56.161
EOF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out server-cert.pem -days 398 -sha256 -extfile server-ext.cnf
```

Instale `server-cert.pem` (`0644`) e `server-key.pem` (`0600`) em `/etc/sys-inspector/`, aponte `server.ssl_cert` e `server.ssl_key` em `/etc/sys-inspector/config-server.yaml`, reinicie `sys-inspector-server` e distribua **somente `ca.pem`** aos agentes (`daemon.ca_cert` em `/etc/sys-inspector/config-agent.yaml`) e aos navegadores.

3. **PKI corporativa:** gere a chave e o CSR com o SAN do servidor, solicite a emissão à CA corporativa e substitua `server.ssl_cert` (incluindo cadeia intermediária, se houver) e `server.ssl_key` em `/etc/sys-inspector/config-server.yaml`. Nos agentes, aponte `daemon.ca_cert` para a raiz da PKI corporativa (ou para o bundle de CAs do sistema).

#### Troca de certificado em uso

- **No modo autoassinado:** após rodar `--regen-tls-cert`, o certificado antigo deixa de casar com o novo. Copie o novo `/etc/sys-inspector/server_cert.pem` (nome padrão do par gerado) para o caminho `daemon.ca_cert` de cada agente (ex.: `/etc/sys-inspector/server-ca.pem`), reinicie o serviço do agente (`sudo systemctl restart sys-inspector`) e confirme a linha `Delivered N capture(s)` em `journalctl -u sys-inspector`.
- **Nos modos CA própria e PKI corporativa:** nenhuma alteração é necessária nos agentes ou navegadores ao substituir o certificado do servidor, desde que a CA raiz permaneça a mesma.

#### Confiança no navegador e bloqueio HSTS

O servidor envia o cabeçalho `Strict-Transport-Security` (HSTS) com `max-age=31536000`. Sem o certificado do servidor (ou a CA que o emitiu) na loja de confiança do sistema operacional, o navegador mostra o aviso de certificado desconhecido, com opção de prosseguir, e ignora o cabeçalho (RFC 6797, seção 8.1). Depois de um acesso com certificado confiável, o navegador guarda o HSTS daquele nome por um ano; se o certificado deixar de ser confiável (por exemplo, depois de `--regen-tls-cert` sem atualizar a estação), o acesso passa a ser bloqueado sem opção de prosseguir (RFC 6797, seção 12.1). Instale o arquivo `ca.pem` (modo CA/PKI) ou `server_cert.pem` (modo autoassinado) conforme o sistema da estação:

- **Windows (PowerShell como Administrador):**

```powershell
Import-Certificate -FilePath C:\caminho\ca.pem -CertStoreLocation Cert:\LocalMachine\Root
```

- **Linux (Debian e Ubuntu):**

```bash
sudo cp /caminho/ca.pem /usr/local/share/ca-certificates/sys-inspector-ca.crt
sudo update-ca-certificates
```

- **Linux (openSUSE e SLES):**

```bash
sudo cp /caminho/ca.pem /etc/pki/trust/anchors/sys-inspector-ca.crt
sudo update-ca-certificates
```

- **Linux (RHEL, Rocky, AlmaLinux, Oracle Linux, Fedora e Amazon Linux):**

```bash
sudo cp /caminho/ca.pem /etc/pki/ca-trust/source/anchors/sys-inspector-ca.crt
sudo update-ca-trust extract
```

- **macOS:**

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /caminho/ca.pem
```

### 4.2 Login obrigatório, RBAC, TOTP e OIDC

O painel exige autenticação em todos os endereços (inclusive `127.0.0.1`). Os três perfis (`admin`, `analista` e `auditor`) são gerenciados em `/admin/usuarios`, e o segundo fator **TOTP** (RFC 6238, com QR code SVG e segredo cifrado por AES-GCM usando `network.auth.secret_key_path`) é ativado por cada usuário em `/conta`.

Para integrar um provedor corporativo (**Keycloak**, **Dex** ou **Microsoft Entra ID**), configure `network.auth.oidc` em `/etc/sys-inspector/config-server.yaml` definindo `issuer`, `client_id`, `client_secret_file` (`0600`), `redirect_uri` (`https://<servidor>:<porta>/auth/oidc/callback`), `groups_claim` e `role_map` (`admin`, `analista`, `auditor`). Usuários sem grupo mapeado são recusados por padrão (falha fechada).

### 4.3 Autenticação mútua de agentes (mTLS)

Recomendado sempre que um host monitorado não confia no outro. O token é o mesmo em todos os agentes e o servidor não tem como ligar o `agent_uuid` a quem envia: quem lê o token em um host pode entregar capturas e retirar comandos em nome de outro. Com mTLS, o servidor confere o `agent_uuid` com o certificado de cada agente.

Para migrar do token compartilhado para certificados individuais por agente (`90` dias, renovação automática `30` dias antes de vencer):

1. No servidor, defina `server.agent_auth_mode: hibrido` (durante a migração) e `server.agent_port` (porta dedicada distinta de `network.bind_port`, para não pedir certificado de cliente aos navegadores).
2. Emita um token de registro de uso único na tela `/admin/certificados` e deposite-o no agente no caminho `daemon.enroll_token_file` (`0600`). Recomenda-se amarrar o token ao UUID do agente: o token sem amarração é aceito para qualquer UUID novo enquanto for válido, e um agente que já tem certificado ativo só é registrado de novo com token amarrado ao próprio UUID.
3. Após todos os agentes registrarem seus certificados (`SAN URI urn:sys-inspector:agent:<uuid>`), altere `server.agent_auth_mode` para `mtls`.

**Renovação:** o certificado anterior só passa a contar o prazo de transição (`server.agent_cert_transition_hours`, `24` horas) no primeiro uso do novo. Se a resposta da renovação se perder, o agente continua com o anterior e pede de novo. Renovação recusada aparece no registro do agente como `Certificate renewal refused by the server`.

**Token durante a migração:** em `hibrido`, o host sem certificado continua entrando com o token compartilhado. Depois que ele tem certificado válido, o servidor recusa o token em nome dele (`HTTP 403`, `certificate_required`), e quem tem o token não fala por um host já migrado. O host reinstalado, ou que perdeu o certificado, avisa no registro do agente e guarda as capturas na fila: revogue o certificado antigo ou emita um token de registro amarrado ao UUID dele.

**Revogação:** revogar um certificado em `/admin/certificados` revoga também os outros certificados do mesmo agente ainda dentro da validade, e a tela mostra quantos foram.

**CA dos agentes:** se só um dos arquivos `agent_ca_cert.pem` e `agent_ca_key.pem` existir, o servidor não inicia e diz qual falta. Restaure-o da cópia de segurança: outra CA invalidaria os certificados de todos os agentes.

---

## 5. Gestão de chaves de assinatura de agentes e carimbo RFC 3161

### 5.1 Verificação da assinatura dos agentes (`src/core/chaves_agentes.py`)

O servidor mantém as chaves públicas de assinatura dos agentes na tabela `agent_signing_keys` (rejeitando chaves RSA menores que `2048` bits ou arquivos PEM maiores que `16 KiB`). O `init-agent` cria a chave do agente e cadastra a pública no servidor antes da primeira captura (`provisionamento`), com prova de posse, e mostra o UUID e a impressão digital para conferência com `--list-agent-keys`. Se o servidor não responder nesse momento, ou for anterior à `2.1.0`, a chave segue com a primeira captura: sem cadastro prévio, o servidor aceita a chave por confiança no primeiro uso (`tofu`) exigindo prova de posse (assinatura válida com a chave enviada e impressão digital correspondente no registro). Se um agente apresentar chave divergente, ela não substitui a anterior: a captura é marcada como `key_mismatch` até revisão administrativa. A única exceção é a troca assinada pela própria chave cadastrada, descrita na seção 5.3.

A tabela abaixo lista os comandos de linha de comando para administrar chaves de assinatura de agentes no servidor.

| Comando CLI | Finalidade |
| --- | --- |
| `sudo sys-inspector --mode server --register-agent-key <UUID> <caminho.pem>` | Cadastra previamente a chave pública do agente (RSA ou P-256) (evita TOFU). |
| `sudo sys-inspector --mode server --list-agent-keys` | Lista agentes cadastrados, impressões digitais `sha256:...`, origem (`cadastro`, `provisionamento`, `tofu`, `troca aprovada`, `troca assinada pela chave anterior`) e trocas pendentes. |
| `sudo sys-inspector --mode server --approve-agent-key <UUID>` | Aprova formalmente uma chave pendente após confirmar troca legítima no host. |
| `sudo sys-inspector --mode server --refuse-agent-key <UUID>` | Recusa a chave pendente. Ela não volta a pedir aprovação, e as capturas dela continuam marcadas. |
| `sudo sys-inspector --new-agent-key --config /etc/sys-inspector/config-agent.yaml` | No agente: cria outra chave de assinatura (seção 5.3). |

O mesmo se faz no painel, no menu **Custódia**: uma linha por agente, com os botões **Aprovar** e **Recusar**. Para cadastrar depois uma chave que tinha sido recusada, o `--register-agent-key` pede `--force`.

### 5.2 Carimbo de tempo externo RFC 3161 (`src/core/carimbo_tempo.py`)

Desligado por padrão (`custody.tsa.enabled: false`) para não criar dependência de rede externa em ambientes isolados. O carimbo prova, por uma autoridade de fora, que a captura já existia naquele instante. Só o resumo SHA-256 sai do servidor, nunca o conteúdo.

Uma TSA é um serviço que assina data e hora, em geral de outra organização. O sys-inspector pede e confere o carimbo, mas não traz uma TSA nem dá suporte ao serviço dela.

Para uso contínuo, a organização deve contratar uma TSA ou manter a própria. Os roteiros com a FreeTSA e a DigiCert, no fim desta seção, servem para testar: são serviços de terceiros, que podem mudar, limitar ou interromper o acesso sem aviso.

Passo a passo para qualquer TSA:

1. Escolha a TSA (interna ou pública) e anote o endereço dela.
2. Baixe o certificado da CA dessa TSA e confira a impressão digital com a publicada por ela, por outro caminho (`openssl x509 -in tsa-ca.pem -noout -fingerprint -sha256`). É esse certificado que permite conferir se a resposta foi assinada pela TSA; um certificado trocado faria uma assinatura falsa parecer boa.
3. Copie o arquivo para `/etc/sys-inspector/tsa-ca.pem`, no servidor.
4. Ligue pelo menu **Configurações**, seção **Carimbo de tempo RFC 3161**: marque a opção, informe o endereço, escolha o certificado na lista, clique em **Conferir**, digite a senha e clique em **Aplicar**. Não é preciso reiniciar.
5. Confira na próxima captura: menu **Custódia**, nome do host, coluna do carimbo. As capturas anteriores continuam sem carimbo.

O carimbo é do servidor: ligado, vale para todos os hosts. Para ligar pelo arquivo, em vez da tela, edite `/etc/sys-inspector/config-server.yaml` e reinicie o serviço:

```yaml
custody:
  tsa:
    enabled: true
    url: "https://tsa.exemplo.org/tsr"
    ca_cert: "/etc/sys-inspector/tsa-ca.pem"
    timeout: 15
```

O servidor solicita o carimbo de forma assíncrona em fila própria, sem seguir redirecionamento, valida estritamente o `nonce` e o `TSTInfo` da resposta, grava o token em modo `0600` e expõe o estado na tela `/custodia`, na aba **Coleta e Custódia**, na certidão de custódia e na exportação **CASE/UCO** (`DigitalSignatureInfoFacet`). A conferência offline independente do token e da assinatura da TSA é executada com `openssl ts -verify`.

Com endereço `https`, o pedido usa TLS `1.2+`. O endereço `http`, comum em TSA pública, também é aceito: ele leva só o resumo, e a resposta continua conferida pela assinatura da TSA.

#### Roteiro com a FreeTSA

Serviço público, sem cadastro. Pela política de uso, aceita uso comercial e um pedido por segundo de cada endereço IP, e não garante disponibilidade. Cada captura faz um pedido: 40 hosts que capturam a cada 40 segundos já chegam ao limite.

1. No servidor, baixe o certificado da autoridade e veja a impressão digital:

   ```bash
   sudo mkdir -p /etc/sys-inspector/freetsa
   sudo curl -sS -o /etc/sys-inspector/freetsa/cacert.pem https://freetsa.org/files/cacert.pem
   openssl x509 -in /etc/sys-inspector/freetsa/cacert.pem -noout -fingerprint -sha256
   ```

2. Compare o resultado com a impressão digital da "FreeTSA Root CA" na [política de uso da FreeTSA](https://freetsa.org/freetsa.html). Em 2026-12-23 ela era `A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC`. Se for diferente, não use o arquivo.
3. Faça um pedido de teste, antes de ligar:

   ```bash
   cd "$(mktemp -d)" && date > teste.txt
   openssl ts -query -data teste.txt -sha256 -cert -out teste.tsq
   curl -sS -H "Content-Type: application/timestamp-query" --data-binary @teste.tsq -o teste.tsr https://freetsa.org/tsr
   openssl ts -verify -data teste.txt -in teste.tsr -CAfile /etc/sys-inspector/freetsa/cacert.pem
   ```

   O resultado esperado é `Verification: OK`.
4. No menu **Configurações**, quadro **Carimbo de tempo RFC 3161**, marque a opção, informe `https://freetsa.org/tsr`, escolha `freetsa/cacert.pem` na lista, clique em **Conferir**, digite a senha e clique em **Aplicar**.

#### Roteiro com a DigiCert

Serviço público de uma autoridade certificadora comercial, sem cadastro. A [página do serviço](https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server) o apresenta para assinatura de arquivos e não informa limite de pedidos: consulte a DigiCert antes de usar com muitos hosts.

1. No servidor, copie o certificado da autoridade, o DigiCert Trusted Root G4. No openSUSE e no SLES ele já vem com o sistema:

   ```bash
   sudo mkdir -p /etc/sys-inspector/digicert
   sudo cp -L /etc/ssl/certs/DigiCert_Trusted_Root_G4.pem /etc/sys-inspector/digicert/
   ```

   Nas outras distribuições, se o arquivo não existir nesse caminho, baixe o `DigiCertTrustedRootG4` pela página do serviço, em formato PEM.
2. Faça o pedido de teste do roteiro anterior com `http://timestamp.digicert.com` no `curl` e `/etc/sys-inspector/digicert/DigiCert_Trusted_Root_G4.pem` no `-CAfile`.
3. No menu **Configurações**, informe `http://timestamp.digicert.com` e escolha `digicert/DigiCert_Trusted_Root_G4.pem` na lista. O endereço é `http`: o pedido leva só o resumo, e a assinatura da resposta é conferida com esse certificado.

A DigiCert troca o certificado que assina os carimbos pelo menos a cada 15 meses. Isso não pede mudança aqui, porque o servidor confere pela autoridade.

#### Se a captura ficar sem carimbo

| O que aparece | O que conferir |
| --- | --- |
| Assinatura não conferida | Nenhum certificado foi escolhido na tela. |
| Carimbo inválido | O certificado é de outra TSA, ou é o da própria TSA no lugar do da autoridade. |
| Erro de conexão ou tempo esgotado | O pedido de teste acima, feito neste servidor, mostra se o firewall ou o serviço está recusando. |
| `TSA recusou o pedido (PKIStatus 2)` | A TSA respondeu que não faria o carimbo. Pode ser o limite de pedidos dela ou uma falha do próprio serviço. |
| Pendente, muito depois da captura | O servidor foi reiniciado com o pedido na fila, ou a fila, de 1.000 pedidos, estava cheia. |

O motivo fica no registro de custódia da captura e no diário do serviço (`journalctl -u sys-inspector-server | grep TSA`).

#### O que acontece quando a TSA recusa ou não responde

- **A captura não se perde nem muda.** Ela já foi guardada antes do pedido, e o resumo, o elo da cadeia e a assinatura do agente continuam conferindo.
- **Ela fica sem carimbo, em definitivo.** O servidor faz um pedido por captura e não repete: um carimbo obtido depois levaria a hora do novo pedido, não a da coleta.
- **As capturas seguintes não são afetadas.** Cada uma faz o próprio pedido.
- **A próxima captura carimbada do mesmo host também serve de prova.** O registro dela contém o resumo da anterior. O carimbo dela mostra, portanto, que a captura sem carimbo já existia naquela hora, enquanto a cadeia entre as duas estiver íntegra. A data comprovada é a do carimbo seguinte.

O servidor envia os pedidos em sequência, sem esperar entre eles, e por isso pode passar do limite de uma TSA pública quando muitas capturas chegam juntas: vários hosts no mesmo instante, um intervalo curto entre capturas ou um agente que volta e entrega o que acumulou. Mesmo dentro do limite pode haver recusa: num teste com a FreeTSA, em cerca de 670 pedidos houve duas, uma com dois pedidos por segundo e outra com três segundos entre eles.

Se todas as capturas precisam de carimbo, sem falhas, use uma TSA contratada ou própria, com limite de pedidos e disponibilidade acordados para o número de hosts e o intervalo entre capturas. O sys-inspector não controla nem garante o serviço da TSA.

Para processo judicial ou auditoria, confirme antes que a TSA escolhida é aceita ali. O valor da prova depende de quem opera o serviço.

### 5.3 Chave de assinatura no TPM 2.0 do host (`src/core/chave_tpm.py`)

Por padrão, a chave que assina as capturas é um arquivo legível só pelo `root`. Quem copia esse arquivo consegue assinar de outra máquina. Com `security.agent_key_store: "tpm"`, a chave (P-256, `ecdsa-p256-sha256`) é criada dentro do TPM 2.0 do host e não pode ser copiada: os arquivos `agent_tpm_key.*` da pasta de estado só funcionam no TPM que os criou.

Para ligar:

1. Atualize o servidor antes dos agentes. Um servidor anterior à `2.1.0` não confere essa assinatura.
2. No host, instale as ferramentas do TPM: `tpm2.0-tools` no SUSE, `tpm2-tools` nas outras distribuições. O dispositivo `/dev/tpmrm0` precisa existir.
3. Em `/etc/sys-inspector/config-agent.yaml`, na seção `security`, inclua `agent_key_store: "tpm"` e reinicie o agente.

O que acontece com a chave:

- **Troca de arquivo para TPM:** a chave antiga assina a autorização da nova. O servidor aceita a troca sozinho, mostra-a na tela de custódia e continua conferindo as capturas antigas com a chave antiga. Os arquivos da chave antiga ficam no host com o sufixo `.replaced-`, podem ser apagados e não voltam a valer.
- **Troca a partir de uma chave que já está no TPM:** mesmo assinada, espera a aprovação na tela de custódia do host ou `--approve-agent-key` no servidor, porque quem é `root` no host pode pedir ao TPM que assine a troca para uma chave copiável.
- **Sem TPM, sem as ferramentas ou com o TPM recusando a chave:** o agente não inicia (código `78`) e diz o motivo no diário. Ele nunca volta sozinho para a chave em arquivo.
- **TPM limpo ou placa trocada:** a chave se perde. Crie outra com `--new-agent-key` e aprove-a no servidor.
- **Máquina virtual clonada junto com o TPM virtual:** a cópia tem a mesma chave. Rode `--new-agent-key` nela.
- **Atualização de firmware:** a chave não depende das medidas de inicialização (PCR), então continua valendo.

Limites:

- Quem é `root` no host ainda pode pedir assinaturas ao TPM enquanto estiver nele. O que o TPM impede é levar a chave embora.
- O lugar da chave é informado pelo agente. O servidor não tem prova independente de que ela está num TPM.
- A imagem de contêiner do agente não traz as ferramentas do TPM: nela, use a chave em arquivo.
- Cada assinatura leva cerca de 1 segundo, uma por captura.

### 5.4 Tela Configurações

Menu **Configurações**, só para o administrador. Altera quatro assuntos sem reiniciar o serviço: carimbo RFC 3161, retenção, destinos de exportação e alertas.

Como funciona:

- **O arquivo do servidor não é alterado.** O que muda na tela fica no banco e vale por cima dele, inclusive depois de reiniciar e nos outros servidores do mesmo banco. O backup leva junto. **Voltar ao arquivo do servidor** desfaz tudo da seção.
- **Dois passos.** **Conferir** mostra o valor de hoje, o novo e o efeito, sem alterar nada. **Aplicar** pede a senha de novo, e o segundo fator quando a conta usa. Conta que entra pelo OIDC não tem senha aqui: um administrador local aplica.
- **Registro.** Cada opção alterada vira uma linha no registro de acessos, com quem, quando, o valor anterior e o novo.
- **Falha não derruba o servidor.** Se a parte nova não inicia, a anterior continua e a alteração é desfeita.
- **Retenção menor espera 24 horas.** Antes de aplicar, a tela mostra quantas capturas perderiam o conteúdo. Até o prazo, a alteração pode ser cancelada. Desfazer depois não traz de volta o que já foi apagado.

Limites, e o que fazer no servidor:

- **Segredo não é digitado nem mostrado.** Crie no servidor, na pasta do certificado do servidor (`/etc/sys-inspector`), um arquivo com nome começado por `export-`, legível só pelo usuário do serviço, e escolha-o na tela. Um arquivo já usado com um endereço não é enviado a outro.
- **Só `https` para os destinos web**, e nunca a própria máquina nem endereço de enlace local.
- **Login, OIDC, porta, certificado TLS, credencial dos agentes, banco, chaves e pastas** aparecem só para leitura, com o motivo e o caminho para mudar no arquivo.
- **Baixar cópia sanitizada** entrega a configuração em vigor em YAML, sem credenciais nem caminhos. Não há envio de YAML pela tela.

No arquivo do servidor, `settings_screen` restringe ou desliga a tela. Com `enabled: false`, o que tinha sido mudado por ela é ignorado:

```yaml
settings_screen:
  enabled: true
  allowed_hosts:
    - "siem.exemplo.org"
    - "*.interno.exemplo.org"
```

Com `allowed_hosts` vazio, qualquer endereço permitido pelas regras acima é aceito.

---

## 6. Entrega de arquivos personalizados (YARA e OpenSCAP)

Conforme a regra arquitetural documentada no [Guia de Infraestrutura](infraestrutura-requisitos-e-dimensionamento.md#1-regra-de-entrega-de-arquivos-personalizados-sem-envio-pelo-servidor), **nenhum arquivo personalizado é enviado pelo servidor aos agentes**. Use o gerenciador de configuração da organização (**RPM/DEB, Ansible, Salt ou Uyuni**):

- **Regras YARA (`yara_arquivos`):** instale `yara-python` no host, deposite os arquivos `.yar`/`.yara` na pasta apontada por `forensics.yara.rules_dir` e habilite `forensics.yara.enabled: true` no `config.yaml` do agente.
- **OpenSCAP (`scap`):** instale `openscap-utils` (ou `openscap-scanner`) e `scap-security-guide` no host; datastreams personalizados ficam em `/usr/share/xml/scap/ssg/content/` (e um arquivo OVAL local opcional pode ser apontado em `daemon.scap.oval_file`).

---

## 7. Gestão de bases externas (OVAL, EPSS, KEV e Controles)

As bases de vulnerabilidades e de controles normativos são geridas exclusivamente no servidor central:

```bash
# Ambiente com acesso HTTPS/443 de saida:
sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6 suse.linux.enterprise.15-sp6 rhel-9 ubuntu-24.04 debian-12
sudo sys-inspector --mode server --controles-baixar

# Ambiente isolado (air-gapped):
sudo sys-inspector --mode server --vuln-importar /caminho/oval.xml.gz --vuln-tipo oval --vuln-produto opensuse.leap.15.6
sudo sys-inspector --mode server --controles-importar /caminho/olir.xlsx --controles-tipo olir

# Conferencia do manifesto armazenado (ou pela tela /fontes):
sudo sys-inspector --mode server --vuln-situacao
sudo sys-inspector --mode server --controles-situacao
```

O servidor recarrega automaticamente os índices quando o `sha256` do manifesto muda, sem necessidade de reiniciar o daemon.

---

## 8. Rotinas de operação: retenção, backup, restauração e arquivamento frio

### 8.1 Retenção de capturas

A política padrão em `config.yaml` (`retention.mode: security`) preserva a cadeia de custódia substituindo payloads expirados por lápide (`TOMBSTONE`): `full` (`90` dias, `10 GiB`, `500`/agente, `auto: false`), `chaos` (`30` dias, `2 GiB`, `100`/agente, `auto: false`) e `idle` (`7` dias, `auto: true`). A limpeza automática de cada tipo, ligada ou desligada na tela `/retencao`, e os limites alterados em **Configurações** (seção 5.4) prevalecem sobre o arquivo.

**Eventos da Linha do tempo.** Os eventos com mais de `retention.events_max_age_days` (365 dias de fábrica) saem sozinhos. O prazo muda em **Configurações** ou no arquivo; `0` guarda todos e o modo `forensic` não apaga nenhum. **Antes de atualizar um servidor com eventos de mais de 365 dias que precisam ficar**, escreva o prazo desejado no arquivo: a limpeza começa minutos depois da primeira partida da `v2.1.0` e não tem volta.

### 8.2 Backup e restauração (`src/core/backup.py`)

O backup cria um arquivo `.tar.gz` (`0600`) consistente contendo banco SQLite (usando `Connection.backup` ou `VACUUM INTO` com o servidor em execução), chaves, certificados, arquivos de segredo, `config.yaml` e `MANIFESTO.json` com `SHA-256` de cada item. Entram na cópia só os arquivos apontados por chaves de configuração da ferramenta (chaves terminadas em `_file`, `_path`, `_cert`, `_key`, `_dir` e semelhantes); arquivos do host como `/etc/shadow`, `/etc/ssh`, `/root` ou as pastas de cron e do systemd nunca entram, mesmo que uma chave aponte para eles, e a restauração recusa manifesto que grave neles. A cópia guarda segredos em claro: tratá-la como segredo. Com PostgreSQL o comando de cópia se recusa a rodar: copiar o banco com `pg_dump` e a configuração e as chaves com as ferramentas do host.

```bash
# Criar backup consistente
sudo sys-inspector --mode server --backup /var/backups/sys-inspector

# Validar todos os SHA-256 sem gravar nada
sudo sys-inspector --mode server --backup-check /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz

# Testar restauracao em pasta isolada (sem tocar o servidor)
sudo sys-inspector --mode server --restore /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz --restore-root /tmp/teste-restore

# Restauracao oficial (parar o servidor antes; usar --force para substituir existentes mantendo copia com data)
sudo systemctl stop sys-inspector-server
sudo sys-inspector --mode server --restore /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz --force
```

A restauração recusa um banco em uso, pelo servidor ou por outro processo. Antes de pôr o banco da cópia no lugar, ela confere a integridade e o número de capturas, e guarda o banco anterior com os arquivos `-wal`, `-shm` e `-journal`, todos com o mesmo sufixo `.antes-restauracao-<data>`. O banco guardado abre com tudo o que tinha.

### 8.3 Arquivamento frio (`src/core/arquivo_frio.py`)

Move o conteúdo cifrado de capturas antigas do banco operacional para `.tar.gz` (`0600`), mantendo no banco a lápide com o registro de custódia completo e o `archive_sha256`. O banco só muda depois de o arquivo ser relido, conferido e gravado no disco (`fsync` do arquivo e da pasta). Uma captura de cada vez fica na memória:

```bash
# Arquivar capturas com mais de 90 dias
sudo sys-inspector --mode server --archive-cold /mnt/worm/sys-inspector --archive-older-than 90

# Conferir integridade do arquivo frio contra o banco e a cadeia de custodia
sudo sys-inspector --mode server --archive-check /mnt/worm/sys-inspector/sys-inspector-arquivo-frio-*.tar.gz

# Restaurar capturas do arquivo frio de volta ao banco quando necessario
sudo sys-inspector --mode server --archive-restore /mnt/worm/sys-inspector/sys-inspector-arquivo-frio-*.tar.gz
```

---

## 9. Diagnóstico de falhas comuns

A tabela abaixo resume as causas mais frequentes na partida e na comunicação e a ação corretiva imediata.

| Sintoma | Causa provável | Ação corretiva |
| --- | --- | --- |
| Agente encerra com código de saída `78` | Pré-requisito de host ausente (`requisitos.py`: sem BTF/libbpf1 para CO-RE e sem `python3-bcc`/headers para BCC, ou sem privilégio). | Conferir `/sys/kernel/btf/vmlinux` e `libbpf1`; em kernel sem BTF, instalar `python3-bcc` e cabeçalhos do kernel. |
| Agente registra falha TLS na entrega | Certificado autoassinado do servidor sem `daemon.ca_cert` configurado e `verify_tls: true`. | Configurar `daemon.ca_cert` com o certificado do servidor (ou usar `init-agent`). |
| Agente falha com `CERTIFICATE_VERIFY_FAILED` após troca do certificado do servidor | No modo autoassinado, `--regen-tls-cert` trocou o par do servidor e o `daemon.ca_cert` dos agentes ainda guarda o certificado anterior. | Copiar o certificado novo do servidor para `daemon.ca_cert` em cada agente, reiniciar o serviço `sys-inspector` e conferir `Delivered N capture(s)` em `journalctl -u sys-inspector` (ou migrar para CA própria, Seção 4.1). |
| Navegador bloqueia o painel por HSTS sem botão de prosseguir | O navegador já registrou o HSTS do nome e o certificado atual (ou sua CA) não está na loja de confiança do sistema operacional, em geral depois de uma troca de certificado. | Importar `ca.pem` (ou `server_cert.pem` no modo autoassinado) na loja raiz do sistema operacional conforme a Seção 4.1 e reabrir o navegador. |
| Servidor recusa iniciar | Par TLS inválido ou ausente sem permissão de escrita em `/etc/sys-inspector/`. | Conferir permissões de `/etc/sys-inspector/` ou executar `--regen-tls-cert`. |
| Captura marcada como `key_mismatch` | Chave de assinatura do agente diverge da registrada em `agent_signing_keys`. | Verificar se houve reinstalação legítima do host; se confirmado, aprovar com `--approve-agent-key <UUID>`. |
| Login OIDC recusado após autenticação no provedor | Usuário sem grupo mapeado em `network.auth.oidc.role_map` e `default_role` vazio. | Incluir o grupo do provedor em `role_map` (`admin`, `analista` ou `auditor`). |

---

## 10. Referência de chaves de `conf/config.yaml`

A tabela abaixo consolida os blocos principais da configuração (`/etc/sys-inspector/config-server.yaml` e `/etc/sys-inspector/config-agent.yaml`, gerados a partir do modelo `conf/config.yaml`), o papel em que cada bloco atua e o efeito operacional.

| Bloco / Chave | Papel | Descrição e valor padrão |
| --- | --- | --- |
| `general.mode`, `general.language` | Comum | Papel do processo (`daemon` ou `server`) e idioma padrão (`pt-BR` ou `en`). |
| `security.public_key_path`, `security.private_key_path` | Comum / Servidor | Par RSA-4096 do analista (`public_key.pem` em todos; `private_key.pem` apenas no servidor). |
| `daemon.server_ip`, `daemon.server_port`, `daemon.verify_tls`, `daemon.ca_cert` | Agente | Destino HTTPS do servidor (porta padrão `8080`), validação TLS obrigatória e certificado CA/servidor. |
| `daemon.auth_token_file`, `daemon.enroll_token_file` | Agente | Arquivo `0600` com o token de ingestão ou token de registro único para mTLS. |
| `daemon.capture_every`, `daemon.capture_duration`, `daemon.idle_mode` | Agente | Cadência de captura, duração da janela eBPF e modo ocioso com auto-escalada. |
| `network.bind_address`, `network.bind_port`, `network.auth.*` | Servidor | Endereço/porta do painel (`8080` no pacote, `8443` no contêiner/Vagrant), RBAC, TOTP e OIDC. |
| `server.ssl_cert`, `server.ssl_key`, `server.tls_san` | Servidor | Certificado/chave TLS e lista de SANs para `--regen-tls-cert`. |
| `server.agent_auth_mode`, `server.agent_port`, `server.auth_token_file` | Servidor | Modo de autenticação dos agentes (`token`, `hibrido` ou `mtls`), porta mTLS dedicada e arquivo de token. |
| `storage.type`, `storage.sqlite_path`, `storage.postgresql_dsn` | Servidor | Motor de persistência (`sqlite` ou `postgresql`), caminho SQLite ou a cadeia de conexão do PostgreSQL 16. |
| `custody.tsa.enabled`, `custody.tsa.url`, `custody.tsa.ca_cert` | Servidor | Carimbo de tempo externo RFC 3161 (desligado por padrão), URL da TSA e CA para verificação `openssl ts -verify`. |
| `retention.mode`, `retention.max_age_days`, `retention.max_total_mb` | Servidor | Modo `forensic` (sem remoção automática) ou `security` (com lápides `TOMBSTONE`). |
| `settings_screen.enabled`, `settings_screen.allowed_hosts` | Servidor | Liga a tela Configurações (`true` por padrão) e limita os endereços que ela aceita (seção 5.4). |
| `forensics.yara.rules_dir`, `forensics.acquisition.enabled` | Agente | Pasta local de regras YARA entregues pelo gerenciador de configuração e chave da aquisição dirigida (desligada por padrão). |

---

## 11. Referências

- **openSUSE Build Service (OBS):** <https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector>
- **RFC 3161 (Internet X.509 Public Key Infrastructure Time-Stamp Protocol):** <https://datatracker.ietf.org/doc/html/rfc3161>
- **RFC 6238 (TOTP: Time-Based One-Time Password Algorithm):** <https://datatracker.ietf.org/doc/html/rfc6238>
- **OpenID Connect Core 1.0:** <https://openid.net/specs/openid-connect-core-1_0.html>
- **OpenSCAP Project:** <https://www.open-scap.org/>
- **Podman Rootless Documentation:** <https://docs.podman.io/en/latest/markdown/podman-run.1.html>
