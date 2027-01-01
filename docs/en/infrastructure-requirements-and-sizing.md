# Infrastructure, Requirements, Networking, Directories, and Sizing Guide

> Technical reference for Networking, Firewall, Security, SRE, and Storage teams to plan and approve Sys-Inspector deployment: exclusive custom-file delivery via configuration manager, port and flow matrix, official URLs queried by the server, complete directory and permission map, per-role packages, and disk space sizing.

**Language / Idioma:** English | [Português](../pt-BR/infraestrutura-requisitos-e-dimensionamento.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.7` |
| Date | 2026-12-29 |
| Status | Published (`v2.1.0`) |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 1.0 | 2026-12-04 | Mario Luz | Creation of the infrastructure, networking, external web addresses, directory mapping (including custom files via configuration manager), per-role packages, and disk sizing guide synced to commit `72f3364`, with 2 vector diagrams. |
| 1.1 | 2026-12-04 | Mario Luz | Addition of Section 7 with 3 illustrated topology diagrams by scenario (Lab/Small, Corporate Multi-Distribution, and Isolated Air-Gapped) and matrix of lab-validated Linux distributions (SLES 15 SP6/16.1, openSUSE Leap 15.6, Oracle Linux 9.5, Rocky Linux 9.9, AlmaLinux 10.3, Fedora 45, Amazon Linux 2023, Ubuntu 24.04.3, and Debian 13.8.0). |
| 2.0 | 2026-12-08 | Mario Luz | Sync for `v2.0.0` (`a887d8a`): full matrix of the **13 target distributions** from v2.0.0 (including openSUSE Leap `15.3` with BCC, SLES `15 SP7`, and SLES `16.0`), multi-distro `.spec` (RPM) and `packaging/obs` (`.deb`) packaging with GPG signing on OBS, optional outbound HTTPS/443 for RFC 3161 TSA (`custody.tsa`) with `0600` tokens, and agent signing public key registry (`agent_signing_keys`, PEM up to `16 KiB`). |
| 2.1 | 2026-12-12 | Mario Luz | Section 6.3 with the consumption measured in the lab per agent and on the server, and per-day estimates; `escalation` retention type; server dependencies (`python3-Werkzeug`). |
| 2.2 | 2026-12-15 | Mario Luz | Distribution matrix: `chaos_maker.sh` ships in the `agent` package; the former `scenarios` package no longer exists. SLES `16.0` and `16.1`: OBS packages installed and measured. SLES `15 SP7`: own `15.7` repository. |
| 2.3 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.4 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.5 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.6 | 2026-12-24 | Mario Luz | Period of 365 days of the Timeline events and the space they take. |
| 2.7 | 2026-12-29 | Mario Luz | Vulnerability sources of AlmaLinux 10, Fedora and Amazon Linux 2023; connection limits of the server; measurement of the 44 probes marked with its date. |

## Related documents

The table below guides navigation between this infrastructure reference and the other technical documents in the Sys-Inspector suite.

| Document | Relationship to this guide |
| --- | --- |
| [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) | Details trust boundaries, TLS, mTLS, RBAC/TOTP/OIDC, nominal access trail, and STRIDE model justifying the network isolation and permissions described here. |
| [Forensic Methodology, Capture Methods, and Chain of Custody](forensic-methodology-and-capture.md) | Describes the 85 eBPF probes (CO-RE and BCC), detection modules (`src/detections/`), targeted acquisition (`4 MiB`/capture), and cryptographic chain. |
| [Standards, Frameworks, and Vulnerabilities Coverage Matrix](standards-compliance.md) | Explains how the server uses the OVAL, EPSS, KEV, CTID, NIST OLIR, MITRE D3FEND, and OpenSCAP/ARF databases whose addresses and directories are mapped in this document. |
| [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) | Maps how SRE (Gray Team), DevSecOps (Green Team), SOC, Blue Team, DFIR, and Auditors consume the platform and split operational duties. |
| [Public Architecture Decision Catalog (ADR)](architecture-decisions.md) | Records the decisions bounding passive scope (`D-024`), mandatory HTTPS (`D-033`), server-only downloads (`D-041`), no databases bundled in packages (`D-042`), and CO-RE as default engine (`D-051`). |

---

## Table of contents

1. [Custom file delivery rule (no server push)](#1-custom-file-delivery-rule-no-server-push)
2. [Port, protocol, and network flow matrix](#2-port-protocol-and-network-flow-matrix)
3. [Official web addresses queried by the server (proxy/firewall and offline mode)](#3-official-web-addresses-queried-by-the-server-proxyfirewall-and-offline-mode)
4. [Complete directory, custom file, and permission map](#4-complete-directory-custom-file-and-permission-map)
5. [Mandatory, recommended, and optional packages by role](#5-mandatory-recommended-and-optional-packages-by-role)
6. [Disk space sizing, retention, and database planning](#6-disk-space-sizing-retention-and-database-planning)
7. [Illustrated topologies by deployment scenario](#7-illustrated-topologies-by-deployment-scenario)
8. [References](#8-references)

---

## 1. Custom file delivery rule (no server push)

Sys-Inspector enforces a strict separation between **forensic observation** and **configuration management**:

> **Mandatory standard:** no custom file (local YARA rules, SCAP/XCCDF datastreams, local OVAL files, `config.yaml`, public keys, certificates, or tokens) is ever delivered by the central server to agents. All file delivery to monitored hosts must occur exclusively through the organization's configuration manager (**RPM/DEB**, **Ansible**, **Salt**, or **Uyuni**), never through the server dashboard.

This boundary stems from three architectural requirements:

- **Blast-radius containment:** the central server never writes arbitrary files to monitored hosts; communication is always agent-initiated (pull-only) and accepts only five closed commands (`collect`, `chaos`, `restart`, `cadence`, `scap`). Compromising the dashboard does not turn into a file-distribution channel across Linux servers.
- **Existing change governance:** configuration managers and package repositories already provide versioning, peer review, cryptographic package signing, and formal approval trails before modifying any host.
- **Determinism in disconnected environments:** with files placed locally on the host at known paths (mapped in Section 4), the agent continues operating predictably even during loss of connectivity to the server.

---

## 2. Port, protocol, and network flow matrix

The agent opens no listening ports on monitored Linux hosts. All collection connections are initiated by the agent toward the central server over HTTPS (mandatory TLS, per [D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)). Figure 1 summarizes internal and external flows of the architecture.

![Visual Matrix of Ports, Network Flows, and External Sources](../assets/diagrams/en/24_vis_topologia_rede_portas_urls.svg)

*Figure 1: Network flows, configurable ports, and isolation of outbound HTTPS/443 access exclusively on the central server.*

The table below lists all firewall rules required for full deployment, distinguishing mandatory flows from optional integrations.

| Source | Destination | Default port (config key) | Protocol | Mandatory | Purpose |
| --- | --- | --- | :---: | :---: | --- |
| Agent (monitored host) | Central server | `443` or `8080`/`8443` (`daemon.server_port` -> `server.agent_port` or `network.bind_port`) | TCP / HTTPS (TLS `>= 1.2`) | Yes | mTLS certificate enrollment/renewal, pull-only check-in, encrypted capture delivery, and command return. |
| Operator browser / Public API / Prometheus | Central server | `8080` (`network.bind_port`; `8443` in `docker-compose.yml`) | TCP / HTTPS (TLS `>= 1.2`) | Yes | Authenticated web dashboard access (RBAC + TOTP/OIDC), read-only public API, STIX 2.1/SBOM export, and `/metrics` scraping. |
| Central server | PostgreSQL database | `5432` (`storage.postgresql_dsn`) | TCP (internal network / loopback) | Optional | Relational persistence when `storage.type: postgresql`; do not publish externally (kept on internal network in Compose). |
| Central server | Identity provider (OIDC) | `443` (`network.auth.oidc.issuer`) | TCP / HTTPS | Optional | Corporate OIDC authentication with PKCE (Keycloak, Dex, Microsoft Entra ID). |
| Central server | Corporate SIEM | `514` (`siem.port`, `siem.host`) | UDP, TCP, or TLS (`siem.protocol`) | Optional | Asynchronous forwarding of findings in Syslog CEF (RFC 5424), disabled by default (`siem.enabled: false`). |
| Central server | Telegram / Webhook | `443` (`notify.*`) | TCP / HTTPS | Optional | Sanitized alert delivery (no command lines, environment variables, or raw payloads). |
| Central server | Time-Stamping Authority (RFC 3161 TSA) | `443` (`custody.tsa.url`) | TCP / HTTPS (TLS `>= 1.2`, no redirects) | Optional | Asynchronous external timestamping over signed custody records (`custody.tsa.enabled: false` by default; tokens written with mode `0600`). |
| Central server (CLI) | Official external sources | `443` (only via `--vuln-baixar` and `--controles-baixar`) | TCP / HTTPS | Optional | Manual download of OVAL, EPSS, KEV, CTID, NIST OLIR, and MITRE D3FEND feeds; not needed in 100% offline operation. |
| Any source | Agent (monitored host) | None (`0` open ports) | None | No | The agent does not listen on any network port. |

**Note on port separation for mTLS:** when setting `server.agent_auth_mode` to `hibrido` or `mtls`, the server requires `server.agent_port` to differ from `network.bind_port`. This way the human dashboard port never prompts the browser for a client certificate, while the dedicated port requires or accepts the agent mTLS certificate.

---

## 3. Official web addresses queried by the server (proxy/firewall and offline mode)

Agents **never access the internet** (`D-041`). On the central server, the `sys-inspector-server` package installs and enables the daily `sys-inspector-feeds.timer` (`sys-inspector-feeds.service`), which runs `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar` once per day (with randomized delay, strictly rejecting any URL not starting with `https://`, `300 s` timeout, and `512 MiB` per-file cap). In air-gapped environments, disable the timer (`sudo systemctl disable --now sys-inspector-feeds.timer`) and use offline import.

The table below lists all official domains and URLs defined in `src/core/vulndb.py` and `src/core/controls.py` for corporate proxy or egress firewall allowlisting.

| Official database | CLI command | Domain (outbound `HTTPS/443`) | Exact URL configured on the server |
| --- | --- | --- | --- |
| **SUSE / openSUSE OVAL** | `--vuln-baixar` | `ftp.suse.com` | `https://ftp.suse.com/pub/projects/security/oval/{produto}.xml.gz` |
| **Red Hat OVAL v2** (RHEL 5 to 9, Rocky 9, AlmaLinux up to 9) | `--vuln-baixar` | `security.access.redhat.com` | `https://security.access.redhat.com/data/oval/v2/RHEL{versao}/rhel-{versao}.oval.xml.bz2` |
| **Red Hat CSAF VEX** (RHEL, Rocky, and AlmaLinux 10) | `--vuln-baixar` | `security.access.redhat.com` | `https://security.access.redhat.com/data/csaf/v2/vex/csaf_vex_{date}.tar.zst`, named by `archive_latest.txt` and checked against `.sha256`: about 500 MB per download, read without being written; about 10 MB are kept |
| **Fedora** (`updateinfo`) | `--vuln-baixar` | `dl.fedoraproject.org` | `https://dl.fedoraproject.org/pub/fedora/linux/updates/{version}/Everything/x86_64/repodata/` |
| **Amazon Linux 2023** (`updateinfo`) | `--vuln-baixar` | `cdn.amazonlinux.com` | `https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list` and the repository it names |
| **Oracle Linux OVAL** | `--vuln-baixar` | `linux.oracle.com` | `https://linux.oracle.com/security/oval/com.oracle.elsa-{versao}.xml.bz2` |
| **Ubuntu OVAL** | `--vuln-baixar` | `security-metadata.canonical.com` | `https://security-metadata.canonical.com/oval/com.ubuntu.{codinome}.cve.oval.xml.bz2` |
| **Debian OVAL** | `--vuln-baixar` | `www.debian.org` | `https://www.debian.org/security/oval/oval-definitions-{codinome}.xml.bz2` |
| **FIRST EPSS** | `--vuln-baixar` | `epss.cyentia.com` | `https://epss.cyentia.com/epss_scores-current.csv.gz` |
| **CISA KEV** | `--vuln-baixar` | `www.cisa.gov` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| **CTID Mappings Explorer (SP 800-53r5)** | `--controles-baixar` | `raw.githubusercontent.com` | `https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json` |
| **CTID Mappings Explorer (CIS v8.1.2)** | `--controles-baixar` | `raw.githubusercontent.com` | `https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/cis/attack-19.1/cis-8.1.2/enterprise/cis-8.1.2_attack-19.1-enterprise.json` |
| **NIST OLIR (CSF 2.0 Reference Tool)** | `--controles-baixar` | `csrc.nist.gov` | `https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all` |
| **MITRE D3FEND API** | `--controles-baixar` | `d3fend.mitre.org` | `https://d3fend.mitre.org/api/offensive-technique/attack/{tecnica}.json` |

> **Fedora and RHEL 10 need the `zstd` program on the server** (package `zstd`), used to open the `.zst` files. On a server without internet, the `oval-rhel-10.raw` file kept by another server, already reduced, or the Red Hat `.tar.zst` archive can be imported with `--vuln-importar`.

### 100% offline operation (air-gapped)

In environments where the central server has no outbound internet access, disable the daily timer (`sudo systemctl disable --now sys-inspector-feeds.timer`); no external proxy rule is needed. The files above are downloaded on an external workstation, transferred via approved media or internal repository, and imported on the server with full format validation and `DOCTYPE`/`ENTITY` blocking:

- Vulnerabilities: `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-importar <file> --vuln-tipo <oval|epss|kev> [--vuln-produto <product>]`
- Controls: `sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --controles-importar <file> --controles-tipo <ctid_80053|ctid_cis|olir|d3fend>`

**Note on container images:** when deploying from the official `Containerfile` definitions (agent build or server with PostgreSQL), the build host or mirrored internal registry pulls from `registry.opensuse.org` (`opensuse/leap:15.6` and `opensuse/postgres:16`).

---

## 4. Complete directory, custom file, and permission map

Figure 2 presents the directory layout split between monitored host (agent) and central server, highlighting which folders receive custom files exclusively through the organization's configuration manager.

![Directory Map and Custom File Delivery Rule](../assets/diagrams/en/25_vis_mapa_diretorios_entrega_config.svg)

*Figure 2: Separation between agent and server directories, illustrating the single delivery channel for custom files (RPM/DEB, Ansible, Salt, or Uyuni) and the absence of server-pushed files.*

### 4.1 Directories and files on the monitored host (Agent)

The table below maps all paths used by the agent on the Linux host, indicating who delivers each file and which permissions must be preserved.

| Host path (Agent) | Origin / Delivered by | Permissions | Purpose and notes |
| --- | --- | :---: | --- |
| `/etc/sys-inspector/config-agent.yaml` | Configuration manager / `init-agent` | `0640` (`root:root`) | Agent configuration (`mode: daemon`, `server_ip`, `server_port`, `probe_engine`, `forensics.*`, `scap.*`). |
| `/etc/sys-inspector/public_key.pem` | Configuration manager / `init-agent` | `0644` | Server RSA-4096 public key used to encrypt captures before writing to disk. **Never** place `private_key.pem` on the agent. |
| `daemon.ca_cert` (e.g., `/etc/sys-inspector/server_ca.pem`) | Configuration manager / `init-agent` | `0644` | Server certificate or trusted CA for `verify_tls: true` without altering the system-wide CA store. |
| `daemon.auth_token_file` / `daemon.enroll_token_file` | Configuration manager | `0600` | Shared token file or single-use enrollment token for mTLS registration (automatically cleared after enrollment). |
| `daemon.client_cert` / `daemon.client_key` | Generated locally on the agent (mTLS) | `0644` / `0600` | mTLS client certificate pair (`90`-day validity, automatic renewal `30` days ahead); private key never leaves the host. |
| Directory set in `forensics.yara.rules_dir` | **Configuration manager (custom)** | `0750` (files `0640`) | Local directory where security teams place `.yar` / `.yara` rules for `yara_arquivos` (disabled by default in `forensics.yara.enabled: false`; requires `yara-python`). |
| `/usr/share/xml/scap/ssg/content/` | Package `scap-security-guide` or **Configuration manager (custom)** | `0755` (files `0644`) | SCAP/XCCDF datastreams read on demand by `oscap` when `scap` is requested. Custom organizational datastreams are placed here by the configuration manager. |
| Path set in `daemon.scap.oval_file` | **Configuration manager (custom, optional)** | `0644` | Optional local OVAL file for complementary `oscap` evaluation without external access (`--fetch-remote-resources` is never used). |
| `/usr/lib/sys-inspector/base_trace.bpf.o` | Package `sys-inspector-agent` (or container image) | `0644` | Precompiled eBPF CO-RE object for the host architecture. |
| `/var/lib/sys-inspector/sys_inspector.db` | Created by the agent | `0750` (dir) | Local SQLite outbox queue holding encrypted captures awaiting server delivery and `.agent_id` identity file. |
| `/var/lib/sys-inspector/acquired/` (`forensics.acquisition.dir`) | Created by the agent (when enabled) | `0700` (copies `0400`) | Copies preserved by targeted acquisition (disabled by default in `forensics.acquisition.enabled: false`; `4 MiB` cap per capture). |
| `/var/lib/sys-inspector/scap/` | Created by the agent (on `scap` command) | `0700` | Full ARF reports compressed in `.xz` with recorded `SHA-256` (keeps the `keep_arf: 3` most recent; `0` disables local retention). |
| `/var/log/sys-inspector/reports/` | Base package (`sys-inspector`) | `0750` | Optional local output for single-run executions (`--mode daemon --once`). |

**Volumes in the containerized agent (`containers/agent/Containerfile`):** when run in a privileged container with `pid=host` and `net=host` namespaces, host directories are mounted read-only while the agent's own state lives solely in the two dedicated volumes `/config` (`0700`) and `/var/lib/sys-inspector` (`0700`).

### 4.2 Directories and files on the Central Server

The table below details configuration files, secrets, state, external databases, backups, and cold archives on the central server.

| Server path | Origin / Created by | Permissions | Purpose and notes |
| --- | --- | :---: | --- |
| `/etc/sys-inspector/config-server.yaml` | Configuration manager / `init-server` | `0640` | Server configuration (`mode: server`, `network.*`, `storage.*`, `retention.*`, `server.*`, `siem.*`, `vulnerability.*`). |
| `/etc/sys-inspector/private_key.pem` | `init-server` / `generate_keys.py` | `0600` | RSA-4096 private key used exclusively on the server to decrypt captures and generate reports. |
| `/etc/sys-inspector/server_cert.pem` and `server_key.pem` | Configuration manager / self-signed `398` days | `0644` / `0600` | Mandatory TLS pair for dashboard and API (regenerable via `--regen-tls-cert`, keeping the prior pair with a date suffix). |
| `/etc/sys-inspector/agent_ca_cert.pem` and `agent_ca_key.pem` | Created by server or supplied in `server.agent_ca_*` | `0644` / `0600` | Internal Certificate Authority for issuing/renewing agent mTLS certificates (`hibrido`/`mtls`). |
| `/etc/sys-inspector/auth-secret.key` (`network.auth.secret_key_path`) | Created by server | `0600` | AES-GCM key encrypting TOTP (RFC 6238) secrets in the database. |
| `/etc/sys-inspector/dashboard-password` (`initial_password_file`) | Created by server on first startup | `0600` | Random initial password for the emergency `admin` account when `password_hash` is omitted (forces change on first login). |
| `/etc/sys-inspector/pgpass` (or `segredo/pg_password.txt` in Compose) | Configuration manager / operator | `0600` (`0700` on `segredo/`) | PostgreSQL credential kept outside `config.yaml` and environment variables. |
| `oidc.client_secret_file`, `siem.ca_file`, `notify.telegram_token_file`, `notify.telegram_chat_file`, `server.auth_token_file` | Configuration manager | `0600` | Secrets and CAs for optional integrations (OIDC, SIEM TLS, Telegram, agent token rotation with `auth_token_previous_file`). |
| `/var/lib/sys-inspector/sys_inspector.db` | Created by server (SQLite mode) | `0750` (dir) | SQLite database holding encrypted captures, chain of custody, `agent_signing_keys` (PEM up to `16 KiB`), RBAC users, `acessos.py` trail, and `ScapStore` runs. |
| `/var/lib/pgsql/data` (`si-pg` volume in Compose) | PostgreSQL 16 (`uid 499` in openSUSE image) | `0700` | Relational storage when `storage.type: postgresql`. |
| `/var/lib/sys-inspector/vuln/` | `--vuln-baixar` or `--vuln-importar` | `0750` | Compressed indexes (`.idx.json.gz`) and `sha256` manifest for OVAL, EPSS, and CISA KEV databases. |
| `/var/lib/sys-inspector/controles/` | `--controles-baixar` or `--controles-importar` | `0750` | Indexes and `sha256` manifest for CTID (800-53r5, CIS v8.1.2), NIST OLIR, and MITRE D3FEND databases. |
| External folder for `--backup <DIR>` | Operator / scheduled task (CLI) | `0600` (`.tar.gz` file) | Intact copy of SQLite database (consistent while server is active), keys, certificates, secrets, and `config.yaml` + `MANIFESTO.json` with `SHA-256` (for PostgreSQL, combine with `pg_dump`). |
| External folder for `--archive-cold <DIR>` | Operator / scheduled task (CLI) | `0600` (`.tar.gz` file) | Cold archiving of old encrypted captures: database keeps the `TOMBSTONE` with intact chain of custody and cold archive `SHA-256` (verifiable with `--archive-check`, restorable with `--archive-restore`). |

---

## 5. Mandatory, recommended, and optional packages by role

Packaging (`sys-inspector.spec`) separates dependencies strictly by role to avoid installing a web server on monitored hosts or compilers and kernel headers on the central server.

### 5.1 Packages on the monitored host (Agent)

The table below lists required packages according to the eBPF engine and optional modules enabled on the host.

| Category | Packages (SUSE/openSUSE and RPM/DEB equivalents) | When to install | Technical notes |
| --- | --- | --- | --- |
| **Mandatory base** | `sys-inspector`, `sys-inspector-agent`, `python3` (`3.6` to `3.14`), `python3-cryptography`, `python3-PyYAML`, `libbpf1`, `binutils` | Always on agent | Default **CO-RE** engine (`D-051`): requires kernel `>= 5.8` with BTF at `/sys/kernel/btf/vmlinux`. **Dispenses with** `kernel-devel`, `clang`, and `llvm` on the monitored host. |
| **BCC fallback** | `python3-bcc`, `kernel-devel` (or `linux-headers`) | Only on kernels without BTF or when `probe_engine: bcc` | Recommended in RPM for compatibility with older kernels; compiles `base_trace.c` at load time. |
| **Forensic clock** | `chrony` (`chronyc`) | Recommended on every host | Required to measure `clock_offset` and `corrected_ts`; without `chronyc`, the field records `measured: false`. |
| **Timeline logs** | `systemd` (`journalctl`) and `audit` (`ausearch`/auditd logs) | Optional (`forensics.host_logs.enabled: true`) | Collects entries from the capture window (up to `500` per source, `3600 s` max lookback) with password and token masking. |
| **OpenSCAP auditing** | `openscap-utils` (or `openscap-scanner`) and `scap-security-guide` | Optional (only if using `scap` command) | Without these packages on the host, the `scap` command returns an explicit status reporting the missing package. |
| **Local YARA rules** | `yara-python` (or `python3-yara`) | Optional (only if `forensics.yara.enabled: true`) | Without the module or `.yar`/`.yara` files in `forensics.yara.rules_dir`, `yara_arquivos` logs `nao_executado` with the reason. |
| **Inventory and integrity** | `rpm` (SUSE/RHEL/Oracle) or `dpkg` (Debian/Ubuntu), `iproute2`, `procps` | Distribution default | Used read-only (`rpm -qa`/`-Vf`, `dpkg-query`/`dpkg --verify`). |
| **Test scenario** | `sys-inspector-agent` (`/usr/bin/chaos_maker.sh`) | Every agent | Run at least once per host to measure what the collection sees; `daemon.allow_scenarios: false` blocks it on a host. |

### 5.2 Packages on the Central Server

The table below lists server-role components for RPM or container installation.

| Category | Packages / Images | When to install | Technical notes |
| --- | --- | --- | --- |
| **Mandatory base** | `sys-inspector`, `sys-inspector-server`, `python3` (`3.6` to `3.14`), `python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug` | Always on server | Does not install `libbpf1`, `bcc`, `clang`, or `kernel-devel` on the server. |
| **PostgreSQL database (optional)** | `registry.opensuse.org/opensuse/postgres:16` (or local PostgreSQL 16) + Python driver `psycopg` (`psycopg2` or `psycopg3`) | When `storage.type: postgresql` | Recommended for environments above ~20 agents or long retention. On SQLite, uses the standard library `sqlite3` module. |

---

## 6. Disk space sizing, retention, and database planning

Storage sizing splits between **local agent disk** (small and bounded by hard caps) and **central server disk** (driven by host count, capture cadence, downloaded feeds, and retention policy).

### 6.1 Measured usage and configurable code limits per component

The table below collects measured sizes and hard caps enforced directly in code (`conf/config.yaml`, `vulndb.py`, `controls.py`, `scap.py`, `acquisition.py`).

| Component | Location | Typical usage / Code cap | Operational control |
| --- | --- | --- | --- |
| **CO-RE object + agent code** | Agent (`/usr/lib/sys-inspector`, `/usr/lib/python*`) | `< 15 MB` | Fixed by RPM package or container image. |
| **Local SQLite queue (outbox)** | Agent (`/var/lib/sys-inspector/sys_inspector.db`) | `~10 MB` to `200 MB` with the server answering; up to `1 GB` with the server down | A capture leaves when the server confirms it was stored. `storage.max_pending_mb: 1024` and `storage.min_free_mb: 512` limit the ones still waiting for delivery or for the confirmation; `storage.max_snapshots: 100` limits an agent without a server. |
| **Targeted acquisition (`acquired/`)** | Agent (`/var/lib/sys-inspector/acquired/`) | `0 MB` by default (disabled); `4 MiB` cap per capture when enabled | `forensics.acquisition.capture_max_bytes: 4194304`, `copy_max_bytes: 262144`. |
| **Local OpenSCAP ARFs (`scap/`)** | Agent (`/var/lib/sys-inspector/scap/`) | `7 MB` to `23 MB` per run (ARF `.xz`, measured on SLE 15) x `keep_arf: 3` = `~21` to `70 MB` | `daemon.scap.keep_arf: 3` (`0` disables local ARF retention). |
| **Vulnerability databases (`vuln/`)** | Server (`/var/lib/sys-inspector/vuln/`) | `~50 MB` to `300 MB` compressed as `.idx.json.gz` (varies by distro count); streaming decompression capped at `2 GiB` (SLE 15 SP6 ~240 MB raw) | Updated on demand with `--vuln-baixar` / `--vuln-importar`. |
| **Control databases (`controles/`)** | Server (`/var/lib/sys-inspector/controles/`) | `< 30 MB` (CTID JSON + NIST OLIR `.xlsx` ~1.3 MB XML + consolidated D3FEND) | Updated on demand with `--controles-baixar` / `--controles-importar`. |
| **Captures in database (default retention)** | Server (`sys_inspector.db` or PostgreSQL) | Default policy in `config.yaml`: `full` up to `10 GiB` (`90` days, `500`/agent, `auto: false`); `escalation` up to `4 GiB` (`365` days, `200`/agent, `auto: false`); `chaos` up to `2 GiB` (`30` days, `100`/agent, `auto: false`); `idle` `7` days (`auto: true`) | Adjustable on `/retencao` (overrides config file) and complemented by `--archive-cold`. |

### 6.2 Recommended sizing tiers

For initial disk planning and database selection on the central server (assuming `idle_mode: true` with `capture_every: 3600`, `90`-day retention, and a `2x` safety margin for indexes, WAL, local backups, and multi-distribution OVAL feeds), the table below offers three reference tiers. Per-capture size varies with process and package counts on each host; validate measured usage after the first 7 days on `/retencao`.

| Environment size | Monitored hosts | Recommended database | Server disk (`/var/lib/sys-inspector` or PG) | Additional disk for `--backup` and `--archive-cold` |
| --- | :---: | --- | --- | --- |
| **Small / Lab** | Up to 20 hosts | SQLite (`storage.type: sqlite`) | `10 GiB` to `20 GiB` | `10 GiB` (separate volume or external storage) |
| **Medium** | 20 to 100 hosts | SQLite or PostgreSQL 16 (`storage.type: postgresql`) | `40 GiB` to `100 GiB` | `50 GiB` to `100 GiB` (or internal WORM/S3 repository) |
| **Large** | 100 to 500+ hosts | Dedicated PostgreSQL 16 (with `pg_dump` and weekly `--archive-cold`) | `150 GiB` to `500 GiB+` | Size according to legal retention window (1 to 5 years in `.tar.gz` cold archives) |

**Recommendation for long forensic retention (`retention.mode: forensic`):** rather than keeping years of encrypted payloads inside the operational database, schedule `sys-inspector --mode server --archive-cold <DIR> --archive-older-than 90` to move older encrypted content into `.tar.gz` (`0600`) files on cold or WORM storage. The database retains only the tombstone with the custody record (`digest`, `previous_digest`, signature, and `archive_sha256`), keeping database queries fast without breaking end-to-end chain verifiability.

**What changes between the two databases.** In speed, both serve 500 hosts on a single server (section 6.4). PostgreSQL is recommended above 100 hosts because reads and writes do not wait for each other, backups use the tools of the database itself, and it can run on another machine.

### 6.3 Measured consumption in the lab (agent and server)

Measured on 2026-12-12 with version `2.0.0`, on 12 VirtualBox virtual machines on a single workstation, all sending to the same server. Conditions: agents on 2-vCPU VMs, most with about 1 GB of memory; average since process start (about 9 h 40 min of run time) and a 10 s sample; lab capture cadence of 60 to 80 captures per agent per hour, far above the default (`capture_every: 3600`); peak memory includes a test scenario and escalation captures. The figures give an order of magnitude, not a guarantee: they depend on the processes, packages and events of each host.

| Host | Distribution | vCPU / memory (MB) | Processes on the host | Agent RSS (MB) | Agent peak RSS (MB) | Agent average CPU (% of one core) | `/var/lib/sys-inspector` (MB) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `ol95.lab` | Oracle Linux 9.5 | 2 / 951 | 103 | 73 | 103 | 1.5 | 12.7 |
| `debian138` | Debian 13.8 | 2 / 967 | 108 | 149 | 149 | 1.0 | 11.7 |
| `ubuntu2404` | Ubuntu 24.04 | 2 / 961 | 115 | 123 | 142 | 1.1 | 11.6 |
| `sles156efiboot1` | SLES 15 SP6 | 2 / 1,628 | 116 | 133 | 144 | 1.3 | 16.5 |
| `al2023.lab` | Amazon Linux 2023 | 2 / 964 | 116 | 128 | 131 | 1.2 | 13.4 |
| `sles161.lab` | SLES 16.1 | 2 / 962 | 116 | 149 | 154 | 1.2 | 9.8 |
| `rocky99.lab` | Rocky Linux 9.9 | 2 / 764 | 119 | 129 | 134 | 1.5 | 13.5 |
| `sle16tpm.lab` | SLES 16.0 | 2 / 5,908 | 124 | 186 | 186 | 1.2 | 10.9 |
| `alma103.lab` | AlmaLinux 10.3 | 2 / 955 | 128 | 123 | 126 | 1.2 | 12.6 |
| `obsworker` | openSUSE Leap 15.6 | 2 / 2,982 | 131 | 198 | 215 | 1.3 | 14.0 |
| `fedora45.lab` | Fedora 45 | 2 / 944 | 154 | 132 | 148 | 1.3 | 15.3 |

The agent runs 2 threads; in the 10 s sample its CPU stayed between 0 % and 8 % of one core. The agent `/var/lib/sys-inspector` folder stayed between 9.8 and 16.5 MB with the queue delivered to the server.

**Server** (SQLite database, local agent on the same 6-vCPU, 7,943 MB VM): RSS of 2,198 MB at rest after dashboard use, peak of 2,346 MB; average CPU of 33.7 % of one core with heavy dashboard use and 13.7 % in the 10 s sample. With 4 GB in the VM, the unfiltered timeline reached 1.8 GB and the vulnerability reports 2.2 GB; the process does not return peak memory to the system. With 4 GB in the VM the server was once killed for lack of memory (3.4 GB of anonymous memory); with 8 GB this did not happen again.

**Server database** (SQLite, 29,673 captures and 2,955,361 events from 13 agents): 3.18 GB, of which captures 1,695 MB, events 891 MB, event indexes about 350 MB, ingestion queue 46 MB, SCAP 20 MB and heartbeats 20 MB. Size of each encrypted capture: full from 31 to 118 KB per host, escalation from 55 to 174 KB, test scenario from 116 to 270 KB. Each event takes about 420 bytes, counting the indexes.

**Period of the events:** `retention.events_max_age_days` (365 days by default) limits the growth of the Timeline. The space of the events, once stable, is the number of events per day times the period times 420 bytes: 100 thousand events per day give about 15 GB in 365 days and 3.8 GB in 90. The first cleanup of an old database goes little by little, at most 5 seconds per round, so that the captures that arrive are not delayed. The database reuses the space set free.

**Estimates** (computed from the measurements above, not measured over a whole day): at the lab cadence, about 80 MB of captures and 50 MB of events per agent per day. At the default cadence (`capture_every: 3600`, 24 full captures per day), from 0.7 to 2.8 MB of captures per agent per day, from the measured size range; the event volume depends on host activity, not on the cadence. Check the consumption of each environment on the `/retencao` screen after the first 7 days.

### 6.4 Measured capacity of one server

Measured on 2026-12-22 with `tools/simulate_agents.py`, which sends synthetic captures, encrypted and signed, of 45 KB and 130 processes each. The simulator ran on another machine. The server was in a 6-vCPU, 8 GB VM, with the agent and a server in use beside it, and PostgreSQL 16 in the same VM. Each measurement took 60 seconds. The 37-second cycle is that of the agent in continuous mode (`idle_mode: false`), the heaviest one: 1.6 captures per minute per host.

| Hosts | Database | Captures per minute | Delivered and stored | Largest queue | Server CPU (% of one core) | PostgreSQL CPU (% of one core) | Server memory (MB) |
| :---: | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| 100 | SQLite | 156 | all | 12 | 12 | | 60 |
| 100 | PostgreSQL | 167 | all | 12 | 10 | 4 | 56 |
| 250 | SQLite | 396 | all | 29 | 40 | | 83 |
| 250 | PostgreSQL | 417 | all | 31 | 42 | 16 | 124 |
| 500 | SQLite | 788 | all | 51 | 63 | | 119 |
| 500 | PostgreSQL | 790 | all | 57 | 53 | 19 | 117 |

- **Limit:** with 500 hosts sending every 12 seconds (2,490 per minute), the server with PostgreSQL stored 1,062 captures in one minute, at 81 % of one core. The excess waits on the agent, which tries again in 15 to 30 seconds; no capture was lost.
- **Scheduled mode** (`idle_mode: true`, `capture_every: 3600`): 500 hosts send about 8 captures per minute, 1 % of the load above.
- **History:** writing to SQLite gets slower over time. The events of one capture took 11 ms in an empty database and 25 ms in one with 690 thousand events.
- **Outside these measurements:** several people using the dashboard during the load, databases with months of history, and PostgreSQL on another machine.

**Host with 10 thousand processes.** The agent took 151 seconds to build the capture, limited to half a core by the `CPUQuota` of the service, and reached 380 MB of memory, within the `MemoryMax` of 768 MB. The encrypted capture has 1.2 MB. On the server, ten of these hosts sending every 37 seconds used 52 % to 54 % of one core and up to 400 MB, and the report of the capture opened in 2 seconds. On this kind of host, prefer the scheduled mode.

To measure your server, prepare a test database and run, from another machine, with its token and public key:

```bash
python3 tools/simulate_agents.py --host server.example --port 8080 --token-file token --public-key public_key.pem --agents 100 --cycle 37 --duration 60
```

---

## 7. Illustrated topologies by deployment scenario

The three scenarios below illustrate the physical and logical layout of servers, workstations, databases, network boundaries, and configuration managers for the most common deployment sizes, incorporating the Linux distributions validated with the eBPF CO-RE engine (`80` probes with no compiler or kernel headers on monitored hosts).

### 7.1 Scenario 1: Lab and small scale (up to 20 hosts)

Suited for proofs of concept, validation labs, and small estates, this topology runs the central server on **openSUSE Leap 15.6** or **SLES 15 SP6 / 16.1** using the embedded **SQLite** database and self-signed TLS (`398` days). Every agent ships the test scenario (`chaos_maker.sh`); run it at least once per host to measure what the collection sees, and a dedicated VM can repeat it periodically as a detection test. Figure 3 illustrates the components and flows of this scenario.

![Illustrated Topology: Lab and Small Scale](../assets/diagrams/en/26_vis_topologia_cenario_lab_pequeno.svg)

*Figure 3: Small-scale topology with a single server (openSUSE / SLE + SQLite), CO-RE/BCC agents, a dedicated validation-scenario VM, analyst workstation, and local CLI backup.*

### 7.2 Scenario 2: Corporate multi-distribution environment (medium and large scale)

In heterogeneous environments above 20 hosts, the central server (**openSUSE / SLE**, native or OCI container) separates persistence to **PostgreSQL 16** (`TCP/5432` on a private network) and enables **mTLS** on the dedicated `server.agent_port`. Agents run the same CO-RE object (`base_trace.bpf.o`) across validated RPM and DEB families, while the organization's configuration manager (**Ansible**, **Salt**, **Uyuni**, or **RPM/DEB** repositories) delivers packages, `config.yaml`, local YARA rules, and SCAP datastreams. Figure 4 shows the full topology, followed by the validated Linux distribution matrix.

![Illustrated Topology: Corporate Multi-Distribution Environment](../assets/diagrams/en/27_vis_topologia_cenario_corporativo_multidistro.svg)

*Figure 4: Corporate multi-distribution topology with native or containerized CO-RE agents, dedicated mTLS port, PostgreSQL 16, OIDC, Prometheus `/metrics`, SIEM Syslog CEF, and cold storage (`--archive-cold`).*

The table below summarizes the **13 Linux distributions on which the agent ran in the lab** (the 15 OBS repositories also publish openSUSE Leap `15.5` and `16.0` and openSUSE Tumbleweed; what was tested on each is in the [Test Matrix](test-matrix.md); multi-distro `sys-inspector.spec` for RPM and `packaging/obs/` for `.deb`, GPG-signed on openSUSE Build Service), highlighting supported roles, default eBPF engine, default LSM, and server OVAL feed. The release project publishes 15 repositories: besides these distributions, openSUSE Leap `15.5` and `16.0` and openSUSE Tumbleweed have their own repository, with packages installed in containers; the repository of each target is in the [Installation, Configuration, and Operations Guide](installation-configuration-guide.md), section 2.

| # | Linux distribution | Version | Packages published on OBS | Default eBPF engine | Default LSM | Server OVAL feed (`vulndb.py`) |
| :---: | --- | --- | --- | :---: | :---: | --- |
| 1 | **openSUSE Leap** | `15.6` | `base`, `agent`, `server` (RPM, `15.6` repo) + OCI Container | CO-RE (BCC fallback) | AppArmor | openSUSE OVAL (`ftp.suse.com`) |
| 2 | **openSUSE Leap** | `15.3` | `base`, `agent`, `server` (RPM, `15.3` repo) | BCC (`python3-bcc`, kernel without BTF) | AppArmor | openSUSE OVAL (`ftp.suse.com`) |
| 3 | **SUSE Linux Enterprise Server** | `15 SP6` | `base`, `agent`, `server` (RPM, `SLE_15_SP6` repo) | CO-RE (BCC fallback) | AppArmor | SUSE OVAL (`ftp.suse.com`) |
| 4 | **SUSE Linux Enterprise Server** | `15 SP7` | `base`, `agent`, `server` (RPM, `15.7` repo) | CO-RE (BCC fallback) | AppArmor | SUSE OVAL (`ftp.suse.com`) |
| 5 | **SUSE Linux Enterprise Server** | `16.0` | `base`, `agent`, `server` (RPM, `SLES_16.0` repo; OBS agent package installed and measured on 2026-12-14) | CO-RE (historical measurement of 2026-12-14: `44/44` probes of version 2.0.0) | SELinux Enforcing | SUSE OVAL (`ftp.suse.com`) |
| 6 | **SUSE Linux Enterprise Server** | `16.1` | `base`, `agent`, `server` (RPM, `SLES_16.1` repo; OBS agent and server packages installed and agent measured on 2026-12-14) | CO-RE (historical measurement of 2026-12-14: `44/44` probes of version 2.0.0, kernel `6.12`) | SELinux Enforcing | SUSE OVAL (`ftp.suse.com`) |
| 7 | **Debian** | `13.8` (Trixie) | `base`, `agent` (DEB `Debian_13`; install `curl gpg` first on minimal Debian) | CO-RE (`dpkg --verify`) | AppArmor | Debian OVAL (`www.debian.org`) |
| 8 | **Ubuntu LTS** | `24.04.3` (Noble) | `base`, `agent` (DEB `xUbuntu_24.04`) | CO-RE (`dpkg --verify`) | AppArmor | Ubuntu OVAL (`security-metadata.canonical.com`) |
| 9 | **Rocky Linux** | `9.9` | `base`, `agent` (RPM `RockyLinux_9`; requires `--enablerepo=crb`) | CO-RE | SELinux | Red Hat OVAL v2 (`rhel-9`) |
| 10 | **Oracle Linux** | `9.5` (UEK7) | `base`, `agent` (RPM `RockyLinux_9`; requires `--enablerepo=ol9_codeready_builder`) | CO-RE (no `kernel-uek-devel` needed) | SELinux | Oracle Linux OVAL (`linux.oracle.com`) |
| 11 | **AlmaLinux** | `10.3` | `base`, `agent` (RPM `AlmaLinux_10`; requires `--enablerepo=crb`) | CO-RE | SELinux | Red Hat CSAF VEX, reduced to RHEL 10 (`security.access.redhat.com`) |
| 12 | **Fedora** | `45` | `base`, `agent` (RPM `Fedora_45`) | CO-RE | SELinux | Advisories of the updates repository (`updateinfo.xml`) |
| 13 | **Amazon Linux** | `2023` | `base`, `agent` (RPM `AmazonLinux_2023`) | CO-RE | SELinux | Advisories of the distribution repository (`updateinfo.xml`) |

### 7.3 Scenario 3: Isolated environment without internet access (Air-Gapped)

In classified, industrial, or highly restricted networks where no internal server has an internet route, Sys-Inspector operates fully offline. An external workstation downloads the official feeds, validates their `SHA-256` digests, and transfers them via approved media or internal repository for import via `--vuln-importar` and `--controles-importar`. The embedded `35`-technique MITRE ATT&CK catalog, `SHA-256` / `RSA-PSS` chain of custody, and standalone HTML reports operate with zero external dependency, as shown in Figure 5.

![Illustrated Topology: Air-Gapped Isolated Network](../assets/diagrams/en/28_vis_topologia_cenario_airgapped.svg)

*Figure 5: Air-gapped operation with validated offline import, internal configuration manager (Uyuni / Ansible / Salt), and examiner/auditor workstation analyzing standalone HTML reports.*

---

## 8. References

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
