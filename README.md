<p align="center">
  <img src="docs/assets/branding/sys-inspector-mascot.png" alt="Sys-Inspector" width="148">
</p>

# Sys-Inspector (v2.0.0)

**Language / Idioma:** English | [Português](README.pt-BR.md)

[![OBS Build Status](https://build.opensuse.org/projects/home:mariosergiosl:sys-inspector/packages/sys-inspector/badge.svg)](https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector)
[![PyPI version](https://img.shields.io/pypi/v/sys-inspector.svg)](https://pypi.org/project/sys-inspector/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-green.svg?logo=linux&logoColor=white)](https://www.kernel.org/)

**Sys-Inspector** is a Linux-only forensic observability, runtime telemetry, vulnerability prioritization and compliance platform powered by **eBPF** (`libbpf/CO-RE` default with `BCC` fallback).

It combines four disciplines in a lightweight single-server architecture (SQLite or PostgreSQL 16, no search cluster required):

1. **Kernel runtime telemetry (`44` eBPF probes):** `CO-RE` object loaded via `libbpf1` with no compiler or kernel headers on the monitored host (automatic `BCC` fallback on older kernels without BTF), `31` risk bits and `8` pluggable detection modules (`src/detections/`, set `2026.12.2`).
2. **External-grade chain of custody:** Captures encrypted before touching disk (`AES-256-GCM` + `RSA-4096-OAEP`), `SHA-256` hash chaining with `TOMBSTONE` retention, server-side `rsa-pss-sha256` agent signature verification (`agent_signing_keys`, TOFU with proof of possession), optional RFC 3161 external timestamping (`custody.tsa`, offline `openssl ts -verify`), `SHA-256` chained access log (`acessos.py`) and CASE/UCO (`DigitalSignatureInfoFacet`).
3. **Execution-aware vulnerability prioritization and SBOM:** Multi-distro OVAL evaluation (SUSE/openSUSE, Red Hat/Rocky/AlmaLinux, Oracle Linux, Ubuntu and Debian) combined with CVSS v3.1/v4.0, FIRST EPSS, CISA KEV, in-memory process usage (`em_uso`), listening ports and `copias_apagadas`, plus CycloneDX 1.5 and SPDX 2.3 SBOM export.
4. **Compliance, reporting and open integrations:** On-demand OpenSCAP/ARF evaluation with drift tracking, `28` reports (`src/reports/`, `/relatorios` and `--report`), MITRE ATT&CK (`34` local techniques), MITRE D3FEND, NIST SP 800-53r5, CIS Controls v8.1.2, NIST CSF 2.0, ISO/IEC 27001:2022, PCI DSS, LGPD, GDPR, read-only REST API (`/api/pub/v1/`), Syslog CEF, STIX 2.1, OCSF 1.1, Prometheus `/metrics`, RBAC (`admin`/`analista`/`auditor`), TOTP 2FA, OIDC with PKCE and per-agent mTLS.

## Architecture Principles

- **Strictly passive observer (`D-024`):** Zero blocking, zero process termination and zero automatic remediation on monitored hosts.
- **Pull-only communication:** Agents open zero listening ports and never access the internet.
- **No file push from server to agents:** Custom files (local YARA rules in `forensics.yara.rules_dir`, custom SCAP datastreams in `/usr/share/xml/scap/ssg/content/`, `config.yaml`, keys and certificates) are delivered exclusively by the organization's configuration manager (RPM/DEB, Ansible, Salt or Uyuni).
- **Linux-only focus:** Built exclusively for Linux to preserve depth across eBPF CO-RE, `/proc`, `auditd`/`journald`, RPM/`dpkg` integrity, OVAL and OpenSCAP.

## Target Distribution Matrix (v2.0.0)

The **server** role is packaged natively for SUSE / openSUSE and distributed universally via OCI container (`containers/server/docker-compose.yml` with PostgreSQL 16). The **agent** role is packaged as GPG-signed RPM and DEB packages on the openSUSE Build Service (OBS) across **13 Linux distributions**:

- **SUSE / openSUSE:** openSUSE Leap `15.6` (CO-RE), openSUSE Leap `15.3` (BCC), SLES `15 SP6`, SLES `15 SP7`, SLES `16.0`, SLES `16.1`.
- **Red Hat family and derivatives:** Rocky Linux `9.9`, Oracle Linux `9.5` (UEK7), AlmaLinux `10.3`, Fedora `45`, Amazon Linux `2023`.
- **Debian / Ubuntu (`packaging/obs/`):** Debian `13.8`, Ubuntu `24.04.3 LTS`.

## Installation Channels (v2.0.0)

Sys-Inspector is distributed across five free channels:

| Channel | Role | Command / Verification |
| --- | --- | --- |
| **OBS (RPM / DEB, GPG-signed)** | Server (SUSE/openSUSE) and Agent (13 Linux distros) | `zypper` / `dnf` / `apt-get`; verify installed RPM signature with `rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\n' sys-inspector-agent` (Key ID `9f8d1ac9e2beeabc`) |
| **OCI Containers (`ghcr.io` and `docker.io`)** | Server + PostgreSQL 16 and Agent (CO-RE) | `podman` (including *rootless* and `:Z` volume labels under SELinux) or `docker` with `ghcr.io/mariosergiosl/sys-inspector-server:2.0.0` / `docker.io/mariosergiosl/sys-inspector-server:2.0.0` |
| **GitHub Releases** | Source tarball, `SHA256SUMS`, `SHA256SUMS.asc`, SBOM, PDFs | Verify integrity with `sha256sum -c SHA256SUMS` and `gpg --verify SHA256SUMS.asc SHA256SUMS` |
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

## Official Documentation Suite (v2.0.0)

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

- **Open-source license:** `AGPL-3.0-only` for the `v2.0.0` core (`GPL-2.0-only OR AGPL-3.0-only` for kernel eBPF probe files).
- **Governance:** Contributions require accepting `CLA.md`; trademark guidelines are in `TRADEMARK.md`; private vulnerability reports follow `SECURITY.md`.
- **Open Core (upcoming releases):** Optional enterprise scale modules (multi-node HA, multi-tenancy, bidirectional connectors) follow an Open Core / commercial licensing model while keeping the `v2.0.0` core open under `AGPL-3.0-only`.
- **Official contact:** `sys-inspector@nordico.club` (support, commercial licensing and security disclosures).
