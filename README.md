<p align="center">
  <img src="docs/assets/branding/sys-inspector-mascot.png" alt="Sys-Inspector" width="148">
</p>

# Sys-Inspector (v2.1.0)

**Language / Idioma:** English | [Português](README.pt-BR.md)

**Website:** https://mariosergiosl.github.io/sys-inspector/

[![OBS Build Status](https://build.opensuse.org/projects/home:mariosergiosl:sys-inspector/packages/sys-inspector/badge.svg)](https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector)
[![CI Build Status](https://img.shields.io/github/actions/workflow/status/mariosergiosl/sys-inspector/ci.yml?branch=main&label=ci)](https://github.com/mariosergiosl/sys-inspector/actions/workflows/ci.yml)
[![Security CI](https://img.shields.io/github/actions/workflow/status/mariosergiosl/sys-inspector/security.yml?label=security)](https://github.com/mariosergiosl/sys-inspector/actions/workflows/security.yml)
[![PyPI version](https://img.shields.io/pypi/v/sys-inspector.svg)](https://pypi.org/project/sys-inspector/)
[![GitHub Release](https://img.shields.io/github/v/release/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/releases)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE.md)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![eBPF C (CO-RE + BCC)](https://img.shields.io/badge/eBPF-C%20(CO--RE%20%2B%20BCC)-22c55e.svg?logo=c&logoColor=white)](docs/en/forensic-methodology-and-capture.md)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-green.svg?logo=linux&logoColor=white)](https://www.kernel.org/)
[![15 OBS targets](https://img.shields.io/badge/OBS%20targets-15%20Linux-a855f7.svg?logo=linux&logoColor=white)](docs/en/test-matrix.md)
[![MITRE ATT&CK + D3FEND](https://img.shields.io/badge/MITRE-ATT%26CK%20%2B%20D3FEND-0891b2.svg)](docs/en/standards-compliance.md)
[![OpenSCAP + OVAL](https://img.shields.io/badge/OpenSCAP-OVAL%20%2B%20ARF-0891b2.svg)](docs/en/standards-compliance.md)
[![GitHub Stars](https://img.shields.io/github/stars/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/network/members)
[![GitHub Issues](https://img.shields.io/github/issues/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/issues)
[![Code Size](https://img.shields.io/github/languages/code-size/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector)
[![Last Commit](https://img.shields.io/github/last-commit/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/commits/main)

**Sys-Inspector** is a Linux-only forensic observability, runtime telemetry, vulnerability prioritization and compliance platform powered by **eBPF** (`libbpf/CO-RE` default with `BCC` fallback).

It combines four disciplines in a lightweight single-server architecture (SQLite or PostgreSQL 16, no search cluster required):

1. **Kernel runtime telemetry (`85` eBPF probes):** `CO-RE` object loaded via `libbpf1` with no compiler or kernel headers on the monitored host (automatic `BCC` fallback on older kernels without BTF), `32` risk bits and `18` pluggable detection modules (`src/detections/`, set `2026.12.8`).
2. **External-grade chain of custody:** Captures encrypted before touching disk (`AES-256-GCM` + `RSA-4096-OAEP`), `SHA-256` hash chaining with `TOMBSTONE` retention, server-side `rsa-pss-sha256` agent signature verification (`agent_signing_keys`, TOFU with proof of possession), optional RFC 3161 external timestamping (`custody.tsa`, offline `openssl ts -verify`), `SHA-256` chained access log (`acessos.py`) and CASE/UCO (`DigitalSignatureInfoFacet`).
3. **Execution-aware vulnerability prioritization and SBOM:** Multi-distro evaluation (SUSE/openSUSE, SLE Micro, Red Hat/Rocky/AlmaLinux, Oracle Linux, Fedora, Amazon Linux 2023, Ubuntu and Debian) combined with CVSS v3.1/v4.0, FIRST EPSS, CISA KEV, in-memory process usage (`em_uso`), listening ports and `copias_apagadas`, plus CycloneDX 1.5 and SPDX 2.3 SBOM export.
4. **Compliance, reporting and open integrations:** On-demand OpenSCAP/ARF evaluation with drift tracking, `28` reports (`src/reports/`, `/relatorios` and `--report`), MITRE ATT&CK (`35` local techniques), MITRE D3FEND, NIST SP 800-53r5, CIS Controls v8.1.2, NIST CSF 2.0, ISO/IEC 27001:2022, PCI DSS, LGPD, GDPR, read-only REST API (`/api/pub/v1/`), Syslog CEF, STIX 2.1, OCSF 1.1, Prometheus `/metrics`, RBAC (`admin`/`analista`/`auditor`), TOTP 2FA, OIDC with PKCE and per-agent mTLS.

## Why Sys-Inspector Exists

As automation and language models mature, including locally hosted ones, any exposed Linux service faces scanning and exploitation at growing speed and scale. Keeping infrastructure secure, compliant with industry standards, and continuously visible usually forces teams to stitch together four or five disconnected tools: one for telemetry, another for disk-level vulnerability scans, another for compliance, another for forensic collection, and manual spreadsheets for leadership. That fragmented stack makes operations slow, costly, and imprecise.

Sys-Inspector was built to close that gap: bringing eBPF kernel observability, verifiable forensic chain of custody, execution-aware vulnerability prioritization, and OpenSCAP compliance into a single Linux platform built for every level of the organization, from SRE, SOC, and forensics to audit and management.

## Three-Layer Detection Model

Sys-Inspector combines three complementary detection layers rather than relying on binary names or static hashes alone:

1. **Kernel behavioral / TTP-based detection (primary layer):** `85` eBPF probes (`CO-RE`/`BCC`) and `18` modular detectors observe kernel primitives directly (`memfd_create` + `execveat`, `W+X` memory pages, `dup2` + socket reverse shells, `setuid`/`setgid` outside package managers, `setns`/`unshare` container escapes, and hidden PIDs) independently of process names.
2. **Heuristic risk scoring and correlation:** combines `32` risk bits (`src/core/risk.py`), execution context (`CONTAINER`, `SSH`, `SUDO`, deleted binary on disk, renamed utility), and multi-event correlation across processes and captures while explicitly declaring confidence (`confirmed`, `probable`, or `heuristic`).
3. **Signature and deterministic integrity (complementary layer):** optional YARA file rules (`src/detections/yara_arquivos.py`), multi-distro OVAL feeds crossed with CISA KEV and EPSS, package integrity checks (`rpmverifyfile`/`dpkg`), and `SHA-256` hashes.

## Architecture Principles

- **Strictly passive observer (`D-024`):** Zero blocking, zero process termination and zero automatic remediation on monitored hosts.
- **Pull-only communication:** Agents open zero listening ports and never access the internet.
- **No file push from server to agents:** Custom files (local YARA rules in `forensics.yara.rules_dir`, custom SCAP datastreams in `/usr/share/xml/scap/ssg/content/`, `config-agent.yaml`, keys and certificates) are delivered exclusively by the organization's configuration manager (RPM/DEB, Ansible, Salt or Uyuni).
- **Linux-only focus:** Built exclusively for Linux to preserve depth across eBPF CO-RE, `/proc`, `auditd`/`journald`, RPM/`dpkg` integrity, OVAL and OpenSCAP.

## Target Distribution Matrix (v2.1.0)

The **server** role is packaged natively for SUSE / openSUSE and distributed universally via OCI container (`containers/server/docker-compose.yml` with PostgreSQL 16). The **agent** role is packaged as GPG-signed RPM and DEB packages on the openSUSE Build Service (OBS) for **15 targets**, one repository each:

- **SUSE / openSUSE:** openSUSE Leap `15.3` (BCC), `15.5`, `15.6` (CO-RE) and `16.0`, openSUSE Tumbleweed, SLES `15 SP6`, `15 SP7`, `16.0` and `16.1`.
- **Red Hat family and derivatives:** Rocky Linux `9` (also Oracle Linux `9`, UEK7), AlmaLinux `10`, Fedora `45`, Amazon Linux `2023`.
- **Debian / Ubuntu (`packaging/obs/`):** Debian `13`, Ubuntu `24.04 LTS`.

The agent runs on lab machines with 13 of these distributions (openSUSE Leap `15.3` and `15.6`, SLES `15 SP6`, `15 SP7`, `16.0` and `16.1`, Debian `13`, Ubuntu `24.04`, Rocky Linux `9`, Oracle Linux `9`, AlmaLinux `10`, Fedora `45`, Amazon Linux `2023`), and the packages of every target were installed from the release repositories; the [Test Matrix](docs/en/test-matrix.md) records each test.

## Installation Channels (v2.1.0)

Sys-Inspector is distributed across five free channels:

| Channel | Role | Command / Verification |
| --- | --- | --- |
| **OBS (RPM / DEB, GPG-signed)** | Server (SUSE/openSUSE) and Agent (15 OBS targets) | `zypper` / `dnf` / `apt-get`; verify installed RPM signature with `rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\n' sys-inspector-agent` (Key ID `9f8d1ac9e2beeabc`) |
| **OCI Containers (`ghcr.io` and `docker.io`)** | Server + PostgreSQL 16 and Agent (CO-RE) | `podman` or `docker` with `ghcr.io/mariosergiosl/sys-inspector-{server,agent}:2.1.0` or `docker.io/mariosergiosl/sys-inspector-{server,agent}:2.1.0`, or a local build from `containers/` |
| **GitHub Releases** | Source distribution, wheel, CycloneDX SBOM, PDF manuals, release signing key, `SHA256SUMS`, `SHA256SUMS.asc` | `gpg --verify SHA256SUMS.asc SHA256SUMS` (key fingerprint `2CB9 39E5 E354 EDE2 CF37 705D 8E6C 7A7E 7A51 75B8`) and `sha256sum -c SHA256SUMS` |
| **PyPI** | CLI / Python 3.6 to 3.14 | `pip install sys-inspector` |
| **Disposable Lab (Vagrant)** | 2 VMs (`si-server` + `si-agent`) | `cd examples/lab-vagrant && vagrant up` |

## Quick Start

```bash
# Single local capture (no server required)
sudo sys-inspector --mode daemon --once

# Initialize and start central server
sudo sys-inspector init-server
sudo sys-inspector --mode server

# Initialize and start agent pointing to server
sudo sys-inspector init-agent --server https://<SERVER_IP>:8080
sudo sys-inspector --mode daemon
```

## Official Documentation Suite (v2.1.0)

| Document | English | Português |
| --- | --- | --- |
| Quick Start Guide | [docs/en/quick-start.md](docs/en/quick-start.md) | [docs/pt-BR/inicio-rapido.md](docs/pt-BR/inicio-rapido.md) |
| Installation, Configuration and Operations Manual | [docs/en/installation-configuration-guide.md](docs/en/installation-configuration-guide.md) | [docs/pt-BR/manual-instalacao-configuracao.md](docs/pt-BR/manual-instalacao-configuracao.md) |
| Analyst and Web Interface Manual | [docs/en/report-interface.md](docs/en/report-interface.md) | [docs/pt-BR/interface-do-relatorio.md](docs/pt-BR/interface-do-relatorio.md) |
| Architecture, Security and Threat Model Dossier | [docs/en/security-and-auditing.md](docs/en/security-and-auditing.md) | [docs/pt-BR/seguranca-e-auditoria.md](docs/pt-BR/seguranca-e-auditoria.md) |
| Forensic Methodology, Capture and Chain of Custody | [docs/en/forensic-methodology-and-capture.md](docs/en/forensic-methodology-and-capture.md) | [docs/pt-BR/metodologia-forense-e-captura.md](docs/pt-BR/metodologia-forense-e-captura.md) |
| Standards, Frameworks and Vulnerability Matrix | [docs/en/standards-compliance.md](docs/en/standards-compliance.md) | [docs/pt-BR/conformidade-normas.md](docs/pt-BR/conformidade-normas.md) |
| Public API and SIEM/SOAR Integrations | [docs/en/api-and-integrations.md](docs/en/api-and-integrations.md) | [docs/pt-BR/api-e-integracoes.md](docs/pt-BR/api-e-integracoes.md) |
| Public Architecture Decision Catalog (ADR) | [docs/en/architecture-decisions.md](docs/en/architecture-decisions.md) | [docs/pt-BR/decisoes-de-arquitetura.md](docs/pt-BR/decisoes-de-arquitetura.md) |
| Security Teams, Roles and Use Cases | [docs/en/teams-and-use-cases.md](docs/en/teams-and-use-cases.md) | [docs/pt-BR/equipes-e-casos-de-uso.md](docs/pt-BR/equipes-e-casos-de-uso.md) |
| Infrastructure, Network, Directories and Sizing | [docs/en/infrastructure-requirements-and-sizing.md](docs/en/infrastructure-requirements-and-sizing.md) | [docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md](docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md) |
| Reporting Engine Catalog and Architecture | [docs/en/reporting-engine.md](docs/en/reporting-engine.md) | [docs/pt-BR/motor-de-relatorios.md](docs/pt-BR/motor-de-relatorios.md) |
| Operator Manual and Attack Playbooks | [docs/en/operator-manual.md](docs/en/operator-manual.md) | [docs/pt-BR/manual-do-operador.md](docs/pt-BR/manual-do-operador.md) |
| Complete Configuration and CLI Reference | [docs/en/configuration-and-cli-reference.md](docs/en/configuration-and-cli-reference.md) | [docs/pt-BR/referencia-configuracao-e-cli.md](docs/pt-BR/referencia-configuracao-e-cli.md) |

## Licensing, Governance and Commercial Support

- **Open-source license:** `AGPL-3.0-only` for the `v2.1.0` core (`GPL-2.0-only OR AGPL-3.0-only` for kernel eBPF probe files).
- **Governance:** Contributions require accepting `CLA.md`; trademark guidelines are in `TRADEMARK.md`; private vulnerability reports follow `SECURITY.md`.
- **Open core and premium modules:** The open core continues in 3.x under `AGPL-3.0-only`, with new features, security updates and fixes. Optional commercial modules (high availability, host fields and groups, complete data output) will be installed on top of the same open core version. See [ROADMAP.md](ROADMAP.md).
- **Official contact:** `sys-inspector@nordico.club` (support, commercial licensing and security disclosures).
