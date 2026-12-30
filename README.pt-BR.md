<p align="center">
  <img src="docs/assets/branding/sys-inspector-mascot.png" alt="Sys-Inspector" width="148">
</p>

# Sys-Inspector (v2.1.0)

**Language / Idioma:** [English](README.md) | Português

**Site:** https://mariosergiosl.github.io/sys-inspector/

[![OBS Build Status](https://build.opensuse.org/projects/home:mariosergiosl:sys-inspector/packages/sys-inspector/badge.svg)](https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector)
[![CI Build Status](https://img.shields.io/github/actions/workflow/status/mariosergiosl/sys-inspector/ci.yml?branch=main&label=ci)](https://github.com/mariosergiosl/sys-inspector/actions/workflows/ci.yml)
[![Security CI](https://img.shields.io/github/actions/workflow/status/mariosergiosl/sys-inspector/security.yml?label=security)](https://github.com/mariosergiosl/sys-inspector/actions/workflows/security.yml)
[![PyPI version](https://img.shields.io/pypi/v/sys-inspector.svg)](https://pypi.org/project/sys-inspector/)
[![GitHub Release](https://img.shields.io/github/v/release/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/releases)
[![Licença: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE.md)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![eBPF C (CO-RE + BCC)](https://img.shields.io/badge/eBPF-C%20(CO--RE%20%2B%20BCC)-22c55e.svg?logo=c&logoColor=white)](docs/pt-BR/metodologia-forense-e-captura.md)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-green.svg?logo=linux&logoColor=white)](https://www.kernel.org/)
[![15 alvos do OBS](https://img.shields.io/badge/alvos%20OBS-15%20Linux-a855f7.svg?logo=linux&logoColor=white)](docs/pt-BR/matriz-de-testes.md)
[![MITRE ATT&CK + D3FEND](https://img.shields.io/badge/MITRE-ATT%26CK%20%2B%20D3FEND-0891b2.svg)](docs/pt-BR/conformidade-normas.md)
[![OpenSCAP + OVAL](https://img.shields.io/badge/OpenSCAP-OVAL%20%2B%20ARF-0891b2.svg)](docs/pt-BR/conformidade-normas.md)
[![GitHub Stars](https://img.shields.io/github/stars/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/network/members)
[![GitHub Issues](https://img.shields.io/github/issues/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/issues)
[![Code Size](https://img.shields.io/github/languages/code-size/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector)
[![Last Commit](https://img.shields.io/github/last-commit/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/commits/main)

O **Sys-Inspector** é uma plataforma focada exclusivamente em **Linux** para observabilidade forense, telemetria em tempo de execução, priorização de vulnerabilidades e conformidade, baseada em **eBPF** (`libbpf/CO-RE` como padrão e `BCC` de reserva).

Reúne quatro disciplinas em uma arquitetura leve de servidor único (SQLite ou PostgreSQL 16, sem necessidade de cluster de busca):

1. **Telemetria comportamental no kernel (`81` sondas eBPF):** objeto `CO-RE` carregado via `libbpf1` sem compilador nem cabeçalhos de kernel no host monitorado (fallback automático `BCC` em kernels antigos sem BTF), `32` bits de risco e `18` módulos de detecção plugáveis (`src/detections/`, conjunto `2026.12.8`).
2. **Cadeia de custódia verificável externamente:** capturas cifradas antes do disco (`AES-256-GCM` + `RSA-4096-OAEP`), encadeamento `SHA-256` com retenção por lápide (`TOMBSTONE`), verificação criptográfica da assinatura `rsa-pss-sha256` do agente no servidor (`agent_signing_keys`, TOFU com prova de posse), carimbo de tempo externo RFC 3161 opcional (`custody.tsa`, verificável offline com `openssl ts -verify`), trilha nominal de acessos encadeada (`acessos.py`) e exportação CASE/UCO (`DigitalSignatureInfoFacet`).
3. **Priorização de vulnerabilidades por execução efetiva e SBOM:** avaliação multi-distribuição (SUSE/openSUSE, SLE Micro, Red Hat/Rocky/AlmaLinux, Oracle Linux, Fedora, Amazon Linux 2023, Ubuntu e Debian) combinada com CVSS v3.1/v4.0, FIRST EPSS, CISA KEV, uso efetivo em memória (`em_uso`), portas em escuta e `copias_apagadas`, além de exportação SBOM CycloneDX 1.5 e SPDX 2.3.
4. **Conformidade, relatórios e integrações abertas:** avaliação OpenSCAP/ARF sob demanda com cálculo de deriva, `28` relatórios (`src/reports/`, `/relatorios` e `--report`), MITRE ATT&CK (`35` técnicas locais), MITRE D3FEND, NIST SP 800-53r5, CIS Controls v8.1.2, NIST CSF 2.0, ISO/IEC 27001:2022, PCI DSS, LGPD, GDPR, API REST somente leitura (`/api/pub/v1/`), Syslog CEF, STIX 2.1, OCSF 1.1, Prometheus `/metrics`, RBAC (`admin`/`analista`/`auditor`), TOTP 2FA, OIDC com PKCE e mTLS por agente.

## Por que o Sys-Inspector existe

Com o avanço da automação e dos modelos de linguagem, inclusive executados localmente, qualquer serviço Linux exposto sofre varredura e tentativa de exploração em escala e velocidade cada vez maiores. Manter a infraestrutura segura, em conformidade com normas de mercado e com visibilidade contínua normalmente obriga as equipes a costurar quatro ou cinco ferramentas separadas: uma para telemetria, outra para vulnerabilidades em disco, outra para conformidade, outra para coleta forense e relatórios manuais para a gestão. Esse modelo fragmentado torna a operação lenta, cara e imprecisa.

O Sys-Inspector foi construído a partir dessa lacuna: reunir observabilidade de kernel por eBPF, triagem forense com cadeia de custódia verificável, priorização de vulnerabilidades pelo que está em execução e conformidade OpenSCAP em uma única plataforma Linux, atendendo da operação técnica (SRE, SOC e perícia) à visão executiva e de auditoria.

## Modelo de detecção em três camadas

O Sys-Inspector combina três camadas complementares em vez de depender apenas de nomes de binários ou hashes conhecidos:

1. **Detecção comportamental / por primitiva de kernel (camada principal):** `81` sondas eBPF (`CO-RE`/`BCC`) e `18` detectores modulares observam diretamente a ação no kernel (`memfd_create` + `execveat`, páginas de memória `W+X`, shell reverso por `dup2` + socket, `setuid`/`setgid` fora do gerenciador de pacotes, fuga de contêiner por `setns`/`unshare` e PIDs ocultos), independentemente do nome do processo.
2. **Heurística de risco e correlação:** combina `32` bits de risco (`src/core/risk.py`), contexto de execução (`CONTAINER`, `SSH`, `SUDO`, binário apagado em disco, utilitário renomeado) e regras de correlação entre múltiplos eventos, separando explicitamente fato observado de confiança (`confirmed`, `probable` ou `heuristic`).
3. **Assinatura e integridade determinística (camada complementar):** regras YARA em arquivos (`src/detections/yara_arquivos.py`), bases OVAL multi-distribuição cruzadas com CISA KEV e EPSS, verificação de integridade de pacotes (`rpmverifyfile`/`dpkg`) e hashes `SHA-256`.

## Princípios arquiteturais

- **Observador estritamente passivo (`D-024`):** nenhum bloqueio, encerramento de processo ou remediação automática nos hosts monitorados.
- **Comunicação *pull-only*:** agentes não abrem nenhuma porta de escuta e nunca acessam a internet.
- **Nenhum envio de arquivos do servidor aos agentes:** arquivos personalizados (regras YARA locais em `forensics.yara.rules_dir`, datastreams SCAP em `/usr/share/xml/scap/ssg/content/`, `config-agent.yaml`, chaves e certificados) são entregues exclusivamente pelo gerenciador de configuração da organização (RPM/DEB, Ansible, Salt ou Uyuni).
- **Foco exclusivo em Linux:** construído em Linux e para Linux, preservando profundidade técnica em eBPF CO-RE, `/proc`, `auditd`/`journald`, integridade RPM/`dpkg`, OVAL e OpenSCAP.

## Matriz de distribuições (v2.1.0)

O papel **servidor** é empacotado nativamente para SUSE / openSUSE e distribuído universalmente via contêiner OCI (`containers/server/docker-compose.yml` com PostgreSQL 16). O papel **agente** é empacotado em RPM e DEB assinados por GPG no openSUSE Build Service (OBS) para **15 alvos**, um repositório cada:

- **SUSE / openSUSE:** openSUSE Leap `15.3` (BCC), `15.5`, `15.6` (CO-RE) e `16.0`, openSUSE Tumbleweed, SLES `15 SP6`, `15 SP7`, `16.0` e `16.1`.
- **Família Red Hat e derivados:** Rocky Linux `9` (também o Oracle Linux `9`, UEK7), AlmaLinux `10`, Fedora `45`, Amazon Linux `2023`.
- **Debian / Ubuntu (`packaging/obs/`):** Debian `13`, Ubuntu `24.04 LTS`.

O agente roda em máquinas do laboratório com 13 dessas distribuições (openSUSE Leap `15.3` e `15.6`, SLES `15 SP6`, `15 SP7`, `16.0` e `16.1`, Debian `13`, Ubuntu `24.04`, Rocky Linux `9`, Oracle Linux `9`, AlmaLinux `10`, Fedora `45`, Amazon Linux `2023`), e os pacotes de todos os alvos foram instalados a partir dos repositórios de publicação; a [Matriz de Testes](docs/pt-BR/matriz-de-testes.md) registra cada teste.

## Canais de instalação (v2.1.0)

O Sys-Inspector é distribuído em cinco canais gratuitos:

| Canal | Papel | Comando e conferência de integridade |
| --- | --- | --- |
| **OBS (RPM / DEB, assinado GPG)** | Servidor (SUSE/openSUSE) e Agente (15 alvos do OBS) | `zypper` / `dnf` / `apt-get`; conferir assinatura do RPM instalado com `rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\n' sys-inspector-agent` (Key ID `9f8d1ac9e2beeabc`) |
| **Contêineres OCI (`ghcr.io` e `docker.io`)** | Servidor + PostgreSQL 16 e Agente (CO-RE) | `podman` ou `docker` com `ghcr.io/mariosergiosl/sys-inspector-{server,agent}:2.1.0` ou `docker.io/mariosergiosl/sys-inspector-{server,agent}:2.1.0`, ou construção local a partir de `containers/` |
| **GitHub Releases** | Código-fonte, wheel, SBOM CycloneDX, manuais em PDF, chave de assinatura, `SHA256SUMS` e `SHA256SUMS.asc` | `gpg --verify SHA256SUMS.asc SHA256SUMS` (impressão digital da chave `2CB9 39E5 E354 EDE2 CF37 705D 8E6C 7A7E 7A51 75B8`) e `sha256sum -c SHA256SUMS` |
| **PyPI** | CLI / Python 3.6 a 3.14 | `pip install sys-inspector` |
| **Laboratório descartável (Vagrant)** | 2 VMs (`si-server` + `si-agent`) | `cd examples/lab-vagrant && vagrant up` |

## Início rápido

```bash
# Captura pontual local (sem servidor)
sudo sys-inspector --mode daemon --once

# Inicializar e subir o servidor central
sudo sys-inspector init-server
sudo sys-inspector --mode server

# Inicializar e subir o agente apontando para o servidor
sudo sys-inspector init-agent --server https://<IP_DO_SERVIDOR>:8080
sudo sys-inspector --mode daemon
```

## Suíte oficial de documentação (v2.1.0)

| Documento | Português | English |
| --- | --- | --- |
| Guia de Início Rápido | [docs/pt-BR/inicio-rapido.md](docs/pt-BR/inicio-rapido.md) | [docs/en/quick-start.md](docs/en/quick-start.md) |
| Manual de Instalação, Configuração e Operação | [docs/pt-BR/manual-instalacao-configuracao.md](docs/pt-BR/manual-instalacao-configuracao.md) | [docs/en/installation-configuration-guide.md](docs/en/installation-configuration-guide.md) |
| Manual do Analista e da Interface Web | [docs/pt-BR/interface-do-relatorio.md](docs/pt-BR/interface-do-relatorio.md) | [docs/en/report-interface.md](docs/en/report-interface.md) |
| Dossiê de Arquitetura, Segurança e Modelo de Ameaças | [docs/pt-BR/seguranca-e-auditoria.md](docs/pt-BR/seguranca-e-auditoria.md) | [docs/en/security-and-auditing.md](docs/en/security-and-auditing.md) |
| Metodologia Forense, Captura e Cadeia de Custódia | [docs/pt-BR/metodologia-forense-e-captura.md](docs/pt-BR/metodologia-forense-e-captura.md) | [docs/en/forensic-methodology-and-capture.md](docs/en/forensic-methodology-and-capture.md) |
| Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades | [docs/pt-BR/conformidade-normas.md](docs/pt-BR/conformidade-normas.md) | [docs/en/standards-compliance.md](docs/en/standards-compliance.md) |
| Referência de API Pública e Integrações SIEM/SOAR | [docs/pt-BR/api-e-integracoes.md](docs/pt-BR/api-e-integracoes.md) | [docs/en/api-and-integrations.md](docs/en/api-and-integrations.md) |
| Catálogo Público de Decisões de Arquitetura (ADR) | [docs/pt-BR/decisoes-de-arquitetura.md](docs/pt-BR/decisoes-de-arquitetura.md) | [docs/en/architecture-decisions.md](docs/en/architecture-decisions.md) |
| Guia de Equipes de Segurança, Papéis e Casos de Uso | [docs/pt-BR/equipes-e-casos-de-uso.md](docs/pt-BR/equipes-e-casos-de-uso.md) | [docs/en/teams-and-use-cases.md](docs/en/teams-and-use-cases.md) |
| Guia de Infraestrutura, Rede, Diretórios e Dimensionamento | [docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md](docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md) | [docs/en/infrastructure-requirements-and-sizing.md](docs/en/infrastructure-requirements-and-sizing.md) |
| Catálogo e Arquitetura do Motor de Relatórios | [docs/pt-BR/motor-de-relatorios.md](docs/pt-BR/motor-de-relatorios.md) | [docs/en/reporting-engine.md](docs/en/reporting-engine.md) |
| Manual do Operador e Playbooks de Ataque | [docs/pt-BR/manual-do-operador.md](docs/pt-BR/manual-do-operador.md) | [docs/en/operator-manual.md](docs/en/operator-manual.md) |
| Referência Completa de Configuração e CLI | [docs/pt-BR/referencia-configuracao-e-cli.md](docs/pt-BR/referencia-configuracao-e-cli.md) | [docs/en/configuration-and-cli-reference.md](docs/en/configuration-and-cli-reference.md) |

## Licença, governança e suporte comercial

- **Licença de código aberto:** `AGPL-3.0-only` para o núcleo da `v2.1.0` (`GPL-2.0-only OR AGPL-3.0-only` para as sondas eBPF de kernel).
- **Governança:** contribuições exigem aceite de `CLA.md`; diretrizes de marca constam em `TRADEMARK.md`; relatos privados de vulnerabilidade seguem `SECURITY.md`.
- **Núcleo aberto e módulos premium:** o núcleo aberto continua na 3.x sob `AGPL-3.0-only`, com novidades, atualizações de segurança e correções. Os módulos comerciais opcionais (alta disponibilidade, campos e grupos de hosts, saída completa de dados) serão instalados sobre a mesma versão do núcleo aberto. Ver [ROADMAP.md](ROADMAP.md).
- **Contato oficial:** `sys-inspector@nordico.club` (suporte, licenciamento comercial e relatos de segurança).
