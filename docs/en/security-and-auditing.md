# Architecture, Security, and Threat Model Dossier

> Reference covering architecture (C4 and deployment), trust boundaries, least privilege, cryptographic transport, application controls, STRIDE threat model, privacy under LGPD, software supply chain, and technical review FAQ (InfoSec, AppSec, and GRC).

**Language / Idioma:** English | [Português](../pt-BR/seguranca-e-auditoria.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.6` |
| Date | 2026-12-29 |
| Status | Published (`v2.1.0`) |

## Revision History

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | First consolidated architecture, security, STRIDE threat model, privacy (LGPD), and InfoSec/GRC technical review dossier for version `1.4.1`. |
| 1.1 | 2026-11-30 | Mario Luz | Added origin explanation for C4, trust boundaries `TB-1` to `TB-4`, and STRIDE; replaced STRIDE table image with native Markdown table; added 4 flow/architecture diagrams; detailed limit formulas, versions, supply chain, individual limitations, expanded Section 10 (16 questions), and Section 11 References. |
| 1.2 | 2026-11-30 | Mario Luz | Added diagram `15_uml_estados_fila_comandos_backoff.svg` in Section 5.3; tightened phrasing in Section 9; renamed Section 10 to *Technical Review FAQ (InfoSec, AppSec, and GRC)*. |
| 2.0 | 2026-12-03 | Mario Luz | Full update to commit `648f7fc`: multi-user RBAC (`admin`/`analista`/`auditor`) with TOTP (RFC 6238) and OIDC with PKCE (`autenticacao.py`, `oidc.py`), per-agent mTLS (`mtls.py`), SHA-256 chained access log (`acessos.py`), `398`-day self-signed certificate with host SAN and `--regen-tls-cert`, CO-RE agent container (`containers/agent/`), openSUSE PostgreSQL, `scap` command in the closed queue, SBOM download (`/sbom/<uuid>`), provisioning (`init-server`/`init-agent`), and `.github/workflows/security.yml` pipeline (Bandit, `pip-audit`, CycloneDX + Sigstore, OWASP ZAP). |
| 2.1 | 2026-12-08 | Mario Luz | Synchronized to `v2.0.0` (`a887d8a`): server-side `rsa-pss-sha256` agent signature verification (`chaves_agentes.py`, `agent_signing_keys`, TOFU with proof of possession), optional RFC 3161 timestamping (`carimbo_tempo.py`, `custody.tsa`), public API `/api/pub/v1/`, Syslog CEF (`siem.*`), Prometheus `/metrics`, `--backup`/`--archive-cold`, license governance (`AGPL-3.0-only`, eBPF `GPL-2.0-only OR AGPL-3.0-only`, `CLA.md`, `TRADEMARK.md`, `SECURITY.md`, contact `sys-inspector@nordico.club`, Open Core in upcoming releases (Open Core)), and GPG signing on OBS. |
| 2.2 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.3 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.4 | 2026-12-23 | Mario Luz | Connection time limits in section 5.3 and section 5.4, changing the configuration on the dashboard. Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.5 | 2026-12-24 | Mario Luz | Period of the Timeline events in the row of retention limits and deletion. |
| 2.6 | 2026-12-29 | Mario Luz | Limit of the shared token and mTLS as the recommendation; deadline of the request body, limits of connections and login attempts; renewal and revocation of certificates. |

## Related Documents

The table below places this dossier within the Sys-Inspector documentation suite, showing which document answers questions outside the architecture and security scope.

| Document | Relationship to this dossier |
| --- | --- |
| [Quick Start Guide](quick-start.md) | Condensed steps to start the first server and agent in minutes. |
| [Installation, Configuration, and Operations Guide](installation-configuration-guide.md) | Covers role-based deployment procedures, keys, mTLS/TLS certificates, backup, cold archiving, and upgrades. |
| [Analyst and Web Interface Manual](report-interface.md) | Operational guide for web screens, WCAG 2.2 AA accessibility, i18n (`pt-BR`/`en-US`), filters, and capture investigation. |
| [Forensic Methodology, Capture Methods, and Chain of Custody](forensic-methodology-and-capture.md) | Details the 68 eBPF probes (CO-RE and BCC), the 18 detection modules (`2026.12.8`), directed acquisition, server-verified signatures, RFC 3161 timestamping, and risk scale. |
| [Standards, Frameworks, and Vulnerability Coverage Matrix](standards-compliance.md) | Maps the technical controls in this dossier to MITRE ATT&CK, D3FEND, NIST SP 800-53r5, CSF 2.0, ISO/IEC 27001/27037, PCI DSS, LGPD, GDPR, OpenSCAP/ARF, and OVAL/CVSS/EPSS/KEV. |
| [Public API and SIEM/SOAR Integrations Reference](api-and-integrations.md) | Specifies `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`), and Prometheus `/metrics`. |
| [Public Architecture Decision Records (ADR)](architecture-decisions.md) | Records context, discarded alternatives, and trade-offs of the architectural decisions (`D-015` onward) cited throughout this dossier. |
| [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) | Connects each architectural and security control to SOC, Blue Team, DFIR, Purple Team, Red Team, Green Team, Gray Team, and Auditors/GRC routines. |
| [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md) | Maps ports, official external web addresses, packages for the 15 OBS targets, disk space estimates, and custom file directories. |
| [Reporting Engine Catalog and Architecture](reporting-engine.md) | Documents all 28 items in `src/reports/` (`CATALOGO`), HTML/CSV/JSON/attachment formats, and `--report` CLI usage. |

---

## Table of Contents

1. [Purpose and Security Posture](#1-purpose-and-security-posture)
2. [C4 Architecture and Trust Boundaries](#2-c4-architecture-and-trust-boundaries)
3. [Deployment, Role Separation, and Least Privilege](#3-deployment-role-separation-and-least-privilege)
4. [Mandatory HTTPS Transport and Cryptography](#4-mandatory-https-transport-and-cryptography)
5. [Application and Protocol Security Controls](#5-application-and-protocol-security-controls)
6. [STRIDE Threat Model](#6-stride-threat-model)
7. [Privacy, Data Minimization, and LGPD](#7-privacy-data-minimization-and-lgpd)
8. [Supply Chain, Dependencies, and Packaging](#8-supply-chain-dependencies-and-packaging)
9. [Known Limitations and Planned Evolution](#9-known-limitations-and-planned-evolution)
10. [Technical Review FAQ (InfoSec, AppSec, and GRC)](#10-technical-review-faq-infosec-appsec-and-grc)
11. [References](#11-references)

---

## 1. Purpose and Security Posture

Sys-Inspector is a distributed forensic collection, triage, and preservation tool for Linux servers. This dossier provides the technical basis for architectural review and approval by Information Security (InfoSec), Application Security (AppSec), Governance, Risk, and Compliance (GRC), and infrastructure engineering teams.

The security posture of version `2.1.0` rests on five structural premises:

1. **Passive observation, no active response (architectural decision):** following the principle of passive forensic scope and modular detection ([D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)), the agent does not terminate processes, isolate network interfaces, or modify system files. Limiting the agent's write capabilities simultaneously lowers operational risk on critical servers and narrows the abuse surface if the control plane is compromised.
2. **Single-direction traffic (*pull-only*, segmentation best practice):** the central server never initiates a TCP or UDP connection toward an inspected host. The agent opens no listening port, eliminates inbound corporate firewall rules, and operates seamlessly behind NAT (*Network Address Translation*).
3. **Fail-closed on critical controls (security best practice):** the server refuses to start if TLS (*Transport Layer Security*) initialization fails ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)); enforces mandatory authentication on the dashboard (including `127.0.0.1`, with no open mode), rejecting sessions without a valid role or OIDC logins without a mapped group; and rejects commands outside the closed list of five permitted actions (`collect`, `chaos`, `restart`, `cadence`, `scap`).
4. **Encrypt before disk with key separation (*Zero-Knowledge*, architectural decision):** the agent encrypts every capture with the analyst's RSA-4096 public key before writing to the local SQLite database and never receives the analyst's private key. On the central server, the analyst's private key is optional: without it, the server acts as a blind vault for encrypted envelopes.
5. **No file push from server to agents (configuration management separation):** local YARA rules (`forensics.yara.rules_dir`), custom SCAP datastreams (`/usr/share/xml/scap/ssg/content/`), `config.yaml`, public keys, and certificates are delivered to hosts exclusively through the organization's configuration management system (RPM/DEB, Ansible, Salt, or Uyuni), never through the server dashboard (detailed in the [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md)).

---

## 2. C4 Architecture and Trust Boundaries

To communicate the architecture across different audiences (risk/GRC managers and security engineers), this dossier uses the **C4** model (*Context, Containers, Components, Code*), created by Simon Brown (`c4model.com`). The first two levels (Context and Containers) are combined in Figure 1 with **Trust Boundary** (`TB`) notation, a standard threat-modeling concept (Microsoft SDL and OWASP Threat Modeling) marking the points where privilege level, administrative control, or network domain changes. The numbering `TB-1` through `TB-4` is this dossier's convention for the four domains of the system.

![C4 Architecture and Trust Boundaries](../assets/diagrams/en/08_c4_contexto_conteineres_fronteiras.svg)

*Figure 1: C4 Context and Container diagram delineating the four trust boundaries (`TB-1` to `TB-4`) and strict agent-to-server traffic direction.*

### 2.1 Description of Trust Boundaries

Every crossing between boundaries requires explicit validation on entry to the receiving domain, as described below:

- **TB-1 (Inspected Linux host):** runs `sys-inspector --mode daemon` (`src/controllers/daemon_controller.py`), operated by infrastructure or DFIR (*Digital Forensics and Incident Response*) teams. It holds the highest privilege in the system (`root` with `LimitMEMLOCK=infinity`) because it must load eBPF (*extended Berkeley Packet Filter*) programs into the kernel and read privileged descriptors under `/proc`. To offset this privilege, it opens no listening port, installs no web server, refuses direct PostgreSQL connections (`main.py` accepts `storage.type: postgresql` only in `server` mode), and never stores the analyst's private key.
- **TB-2 (Corporate network in transit):** crossed exclusively by `HTTPS` (`TLS >= 1.2`) requests initiated by the agent (`src/core/outbox.py`) toward the central server. Plaintext transport (`HTTP`) has been removed from the codebase ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)). In addition to TLS, the forensic payload travels inside an `AES-256-GCM` + `RSA-4096-OAEP-SHA256` hybrid envelope, preserving end-to-end confidentiality even if TLS terminates at an intermediate reverse proxy.
- **TB-3 (Central server and database):** runs `sys-inspector --mode server` (`src/controllers/server_controller.py`). It receives captures, queues them in `ingest_queue` (`src/core/ingest.py`), drains them into permanent storage (local `SQLite` or `PostgreSQL 16`), verifies the chain of custody (`conferir_na_ingestao`), and serves the web dashboard. In the container model (`containers/server/Containerfile`), it runs under an unprivileged account (`siserver`, UID `990`, shell `/sbin/nologin`) with `umask 077`. PostgreSQL runs on an internal Compose private network with no host-published port.
- **TB-4 (Human operation and external alerts):** covers the analyst's HTTPS browser (authenticated with PBKDF2-SHA256 hashed credentials and protected against CSRF) and external notification channels (`Telegram` or `Webhook` in `src/core/notify.py`). External alerts are disabled by default (`notify.enabled: false`) and send only severity, a truncated title, and a return link, never command lines, file paths, or evidence content.

### 2.2 Pull-Only Communication Flow

The `src/core/outbox.py` module declares four versioned route constants under `/api/v1/`: `PATH_SLOT` (`/api/v1/queue/request`), `PATH_INGEST` (`/api/v1/ingest`), `PATH_COMMANDS` (`/api/v1/commands`), and `PATH_COMMAND_RESULT` (`/api/v1/commands/result`). In normal version `2.1.0` operation, **three routes are active**: command retrieval piggybacks on the `/api/v1/queue/request` response (avoiding a second polling timer on the agent), while `PATH_COMMANDS` remains reserved in the module without separate server use.

Figure 2 details the full sequence of messages initiated exclusively by the agent and the analyst, including local cleanup gated on confirmed permanent persistence on the server.

![Pull-Only Protocol Sequence](../assets/diagrams/en/10_uml_seq_fluxo_pull_only.svg)

*Figure 2: UML 2.5 sequence diagram of the pull-only protocol across agent, HTTPS server, queue database, and analyst.*

The table below summarizes the contract of each active route in the agent-server protocol.

| Route | Method | Initiator | Purpose and exchanged data |
| --- | --- | --- | --- |
| `/api/v1/queue/request` | `POST` | Agent | Reports `agent_uuid`, pending capture count, host identity (`hostname`, `fqdn`, `ip_addresses`, `os_info`, `capabilities`, `clock_offset`), and `confirm_digests` list (up to 500 digests). In the same response, the server returns granted `slots`, confirmed `stored_digests` in permanent storage, and `commands` queued by analysts. |
| `/api/v1/ingest` | `POST` | Agent | Submits a capture containing `bundle` (cryptographic envelope), `custody` (signed seal), `metrics`, `findings_summary` (severity counts only), `capture_type` (`full`, `chaos`, or `idle`), and `host` metadata. The server responds `201 {"status": "received"}` or `200 {"status": "duplicate"}`. |
| `/api/v1/commands/result` | `POST` | Agent | Returns `id`, `ok` (boolean), and `result` (truncated to 2,000 characters) for a previously delivered command. The server accepts completion only if the authenticated `agent_uuid` owns that command and its current state is `SENT` (or `FAILED` by timeout), returning `409` otherwise. |

Combining storage confirmation (`stored_digests`) with command pickup (`commands`) in the same round trip ensures the agent deletes local captures only after confirmed persistence in the server's final database (not merely in `ingest_queue`), eliminating double-loss risk if the server crashes between HTTP receipt and disk commit.

**Example JSON exchange between agent and server:**

```json
// 1. Agent request: POST /api/v1/queue/request
// Headers: Authorization: Bearer <token>, X-Agent-Id: 7f2c9a10-...
{
  "agent_uuid": "7f2c9a10-4b3e-4d1c-9a21-8e5d0c123456",
  "pending": 2,
  "host": {
    "hostname": "app-srv-01",
    "fqdn": "app-srv-01.corp.internal",
    "ip_address": "10.20.30.40",
    "os_info": "SUSE Linux Enterprise Server 15 SP6",
    "cycle_seconds": 30,
    "capture_every": 3600,
    "idle_mode": false,
    "clock_offset": -0.0012,
    "clock_measured": true
  },
  "confirm_digests": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3..."]
}

// 2. Server response: HTTP 200 OK
{
  "granted": true,
  "slots": 2,
  "retry_after": 0,
  "priority": 50,
  "stored_digests": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3..."],
  "commands": [
    {"id": 42, "command": "collect", "params": {}}
  ]
}
```

---

## 3. Deployment, Role Separation, and Least Privilege

Privilege separation in Sys-Inspector follows the principle of least privilege (systems security best practice) across four complementary planes: package splitting by role, operating system execution account, filesystem permissions at file creation time, and cryptographic key isolation. Figure 3 presents the UML 2.5 deployment diagram for the three planned nodes.

![UML 2.5 Deployment and Least Privilege Diagram](../assets/diagrams/en/09_uml_implantacao_topologias.svg)

*Figure 3: UML 2.5 deployment diagram detailing dependency separation, execution accounts, disk permissions, and key placement across inspected host, central server, and PostgreSQL database.*

### 3.1 Role-Based Dependency Separation (`sys-inspector.spec` and `Containerfile`)

RPM packaging (`sys-inspector.spec`, version `2.1.0`, compatible with Python `3.6` through `3.14`) splits installation into a minimal base package and three functional subpackages, while `main.py` loads each controller on demand (`load_controller`), ensuring the server never imports eBPF code and the agent never loads a web server. The table below compares the exact dependencies installed and excluded in each artifact. The `sys-inspector-server` RPM subpackage and the container image both require `python3-Werkzeug` directly; Flask is not used.

| Package / Image (`v2.1.0`) | Installed dependencies | Explicitly excluded | Security rationale |
| --- | --- | --- | --- |
| `sys-inspector` (base RPM) | `python3` (`3.6` to `3.14`), `python3-cryptography`, `python3-PyYAML` | `bcc`, `kernel-devel`, `Flask`, `Werkzeug` | Common core with neither kernel nor web interface dependencies. |
| `sys-inspector-agent` (RPM) | Base + `libbpf1`, `binutils`, `/usr/bin/chaos_maker.sh` (recommends `python3-bcc` and `kernel-devel` for kernels without BTF) | `Flask`, `Jinja2`, `Werkzeug`, `psycopg2` | Avoids installing a web stack on the inspected host, where no listening port exists. |
| `sys-inspector-server` (RPM) | Base + `python3-Werkzeug` (optional `python3-psycopg2`) | `python3-bcc`, `kernel-devel`, `binutils` | Avoids compilers and kernel headers on the central ingestion server. |
| `sys-inspector-server` container | `registry.opensuse.org/opensuse/leap:15.6` with `python3`, `python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug`, `python3-psycopg2` | `bcc`, `kernel-devel`, `gcc`, `llvm`, network utilities | Minimal image built with `zypper --no-recommends` and `zypper clean -a`, with no external `pip install`. |
| `sys-inspector-agent` container | 2-stage build (`leap:15.6`): final stage with `python3`, `python3-cryptography`, `python3-PyYAML`, `libbpf1`, `binutils`, `iproute2`, `openscap-utils`, and precompiled `base_trace.bpf.o` | `clang`, `llvm`, `bpftool`, `kernel-devel`, `Flask`, `chaos_maker.sh` | Runs the CO-RE engine without a compiler in the final image; mounts host paths read-only and isolates state in `/config` and `/var/lib/sys-inspector` (`0700`). |
| Database container (optional) | `registry.opensuse.org/opensuse/postgres:16` | External host port | Relational database on the same openSUSE base as the server, isolated on an internal Compose network (`docker-compose.yml`, volume `/var/lib/pgsql/data`). |

### 3.2 Execution Accounts and Privilege Rationale

Each component runs under the lowest privilege compatible with its technical role, strictly separating the agent's kernel-access requirement from the unprivileged server container. The table below details the execution account, system limits, and technical rationale for each role in version `2.1.0`.

| Component | Execution account | Privileges / Limits | Technical rationale and residual limit |
| --- | --- | --- | --- |
| Agent (`sys-inspector.service`) | `root` (UID `0`) | `LimitMEMLOCK=infinity` | Linux kernel requirement: necessary to attach eBPF probes (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` on kernels prior to 5.8), inspect `/proc/<pid>/mem`, `/proc/<pid>/environ`, and read `/etc/shadow` metadata. |
| Containerized server (`Containerfile`) | `siserver` (UID `990`) | `/sbin/nologin`, `umask 077`, unprivileged port `8443` | Full least privilege: does not run as `root`, has no interactive shell, and writes all future files (database, keys, `pgpass`) without group or world read access. |
| RPM server (`sys-inspector-server.service`) | `root` (current `v2.1.0` state) | No `LimitMEMLOCK` | The RPM systemd unit still declares `User=root`. For deployments requiring an unprivileged host server, prefer the `siserver` container (UID `990`) or override `User=` via a systemd drop-in with port `>= 1024`. |
| Data feed update (`sys-inspector-feeds.service`, daily timer) | `root` (RPM) | Runs `--vuln-baixar hosts --controles-baixar` | The only server part that downloads data from the internet (OVAL, EPSS, KEV, controls) and parses external XML and JSON. The XML parsers refuse `DOCTYPE` and entities; the residual limit is the `root` account, since the update only writes to the server databases. Turn the timer off on servers that import the data from a file. |
| PostgreSQL database (`docker-compose.yml`) | `postgres` (UID `999`) | Port `5432` only on internal Compose network | No port exposed on the host interface; marked healthy only after `pg_isready -h 127.0.0.1` confirms TCP acceptance. |

### 3.3 Disk Permissions and Safe Secret Creation

Every private key written by Sys-Inspector (`server_key.pem`, the agent's RSA-3072 key, and the analyst's `private_key.pem`) goes through `grava_privado()` in `src/core/crypto.py`, which calls `os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)` followed by `os.fchmod(fd, 0o600)`.

**Origin and technical rationale:** the common pattern of opening a file with `open()` and calling `os.chmod(caminho, 0o600)` afterward creates a race-condition window (*TOCTOU*, *Time-of-Check to Time-of-Use*) between creation (inheriting `umask`, often `0644`) and permission tightening. Creating the descriptor directly with `0o600` closes it from the first byte, and `os.fchmod()` also tightens any preexisting file that had broader permissions.

The table below lists the filesystem permissions enforced by code and packaging for each sensitive path.

| Path | Mode | Owner | Contents and protection |
| --- | --- | --- | --- |
| `/etc/sys-inspector/public_key.pem` | `0644` | `root` / `siserver` | Analyst RSA-4096 public key (only analyst key present on the agent). |
| `/etc/sys-inspector/private_key.pem` | `0600` | `root` / `siserver` | Analyst RSA-4096 private key (server or offline workstation only; never on agents). |
| `/etc/sys-inspector/server_key.pem` | `0600` | `root` / `siserver` | Server TLS private key, written via `grava_privado()`. |
| `/etc/sys-inspector/server_cert.pem` | `0644` | `root` / `siserver` | Public X.509 server certificate. |
| `/etc/sys-inspector/config.yaml` (container) | `0600` | `siserver` | Holds `server.auth_token` and `password_hash`; created under `umask 077` on first startup. |
| `/etc/sys-inspector/dashboard-password` (container) | `0600` | `siserver` | Initial random password (`secrets.token_urlsafe(18)`) generated on first startup, never printed to logs. |
| `/var/lib/sys-inspector/` | `0750` | `root:root` / `siserver` | SQLite database, `.agent_id`, and agent RSA-3072 signing key (`0600`). |
| `/var/lib/sys-inspector/acquired/` | `0700` | `root:root` | Copies preserved by directed acquisition (disabled by default); each copy written with mode `0400` (read-only). |
| `/var/lib/sys-inspector/pgpass` (container) | `0600` | `siserver` | Specific `host:port:database:user` `.pgpass` file (no `*` wildcards), regenerated on every startup from `/run/secrets/pg_password`. |
| `containers/server/segredo/` (host) | `0700` | operator | Restricted host directory isolating `pg_password.txt` (`0644` to allow bind-mount reading by UIDs `999` and `990` inside containers without opening the directory to other host accounts). |

---

## 4. Mandatory HTTPS Transport and Cryptography

Data protection in transit and at rest uses two independent cryptographic layers: TLS at the transport layer and hybrid encryption with digital signature at the application layer. This separation ensures that even when a corporate reverse proxy terminates TLS for load balancing or header inspection, forensic content remains encrypted and signed end to end. Figure 4 illustrates the nesting of these layers.

![Two Independent Cryptographic Layers](../assets/diagrams/en/12_vis_camadas_cripto_transporte.svg)

*Figure 4: Nesting of the two independent cryptographic layers (outer TLS >= 1.2 tunnel and inner AES-256-GCM + RSA-4096-OAEP hybrid envelope + RSA-3072-PSS seal).*

### 4.1 Mandatory HTTPS and Rejection of Plaintext (`D-033`)

Per the single-transport architectural decision ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)), there is no `tls_enabled` key on the server and no `http://` branch in the agent (`src/core/outbox.py` always builds `"https://%s:%s"`).

- **Minimum TLS version (RFC 8996):** `tls_minimo_12()` (`src/core/tls.py`) enforces `TLSv1.2` as the floor on both sides (server and agent), using `context.minimum_version = ssl.TLSVersion.TLSv1_2` on Python 3.7+ and `ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1` on Python 3.6.
- **Server certificate resolution order:** `caminhos_tls()` (`src/controllers/server_controller.py`) checks `server.ssl_cert`/`server.ssl_key`, then `network.ssl_cert`/`network.ssl_key`, and falls back to `/etc/sys-inspector/server_cert.pem` and `/etc/sys-inspector/server_key.pem`.
- **First-boot self-signing and rotation (`--regen-tls-cert`):** if either file is missing, `ensure_self_signed_cert()` (`src/core/tls.py`) automatically generates an RSA-2048 pair signed with SHA-256, maximum validity of **`398` days** (aligned with modern browser policy), `BasicConstraints(ca=False, critical=True)`, server key usages, and a `SubjectAlternativeName` (SAN) extension issued for the host FQDN, including short name, FQDN, `localhost`, `127.0.0.1`, `::1`, host addresses, and extra entries declared in `server.tls_san`. If both files already exist (corporate PKI), they are preserved untouched. Running `--regen-tls-cert` generates a new pair while preserving the previous pair with a date suffix.
- **Mutual agent authentication via client certificate (`mTLS`, `src/core/mtls.py`):** beyond `token` mode, the server supports `hibrido` and `mtls` modes, operating an internal agent CA (`Sys-Inspector Agent CA`, `1,825`-day validity, `0600` key). The agent generates its own private key (which never leaves the host), submits a CSR (*Certificate Signing Request*) with an enrollment token atomically counted in the database, and receives a client-only certificate (`90` days by default) carrying `SAN URI urn:sys-inspector:agent:<uuid>`. The mTLS API listens on a dedicated port (`server.agent_port`), separate from the web dashboard so browsers are never prompted for client certificates. The previous certificate becomes valid only for the configured transition window once the new one is used for the first time. Revocation reaches every certificate of the agent still within validity. In `hibrido`, the shared token is refused for an agent that has a valid certificate. With only one of the two CA files, the server does not start.
- **Fail-closed:** if `_wrap_tls()` fails for any reason (permissions, corrupted key, mismatched certificate), `ServerController.run()` logs a `CRITICAL` error, closes the socket, and terminates with `RuntimeError`. The server never downgrades to HTTP.
- **Agent certificate verification (`daemon.verify_tls`):** enabled by default (`true`). Disabling it (`false`) is intended only for self-signed lab certificates and preserves TLS encryption, while logging an explicit warning `[OUTBOX] TLS sem verificacao de certificado` on every startup, making clear that the option protects against passive eavesdropping rather than active interception.

### 4.2 Cryptographic Parameters

All algorithms below are delegated to the `cryptography` library (OpenSSL), with no custom cryptographic implementation. In the table, **AEAD** stands for *Authenticated Encryption with Associated Data* (authenticated cipher validating integrity before yielding plaintext), **OAEP** for *Optimal Asymmetric Encryption Padding*, **MGF1** for *Mask Generation Function 1*, **PSS** for *Probabilistic Signature Scheme*, **PBKDF2** for *Password-Based Key Derivation Function 2*, and **CSPRNG** for *Cryptographically Secure Pseudorandom Number Generator*.

| Security function | Algorithm and key size | Parameters and module | Origin and classification |
| --- | --- | --- | --- |
| HTTPS transport | TLS 1.2 or higher; self-signed cert RSA-2048 + SHA-256 | `src/core/tls.py`, `days=398`, full host SAN + `server.tls_san` | External standard (IETF RFC 8996 deprecates TLS 1.0/1.1; current browser `398`-day cap) + decision [D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path). |
| Agent mTLS identity | Internal CA RSA-2048 (`1,825` days) + client cert (`90` days) | `src/core/mtls.py`, `SAN URI urn:sys-inspector:agent:<uuid>` | Per-machine mutual authentication best practice on a dedicated port (`server.agent_port`), without the agent private key ever leaving the host. |
| Capture confidentiality (data) | `AES-256-GCM` (AEAD) | Random 256-bit session key per capture; 12-byte (96-bit) IV; 128-bit tag (`src/core/crypto.py`) | External standard (NIST SP 800-38D): ensures confidentiality and detects any tampered ciphertext bit before `zlib` decompression. |
| Session key envelope | `RSA-4096` with `OAEP-SHA256` (`MGF1-SHA256`) | `src/core/crypto.py` | External standard (IETF RFC 8017): asymmetric encapsulation resistant to padding-oracle attacks (replaces PKCS#1 v1.5). |
| Agent custody signature | `RSA-3072` with `RSA-PSS-SHA256` (`MGF1-SHA256`, `MAX_LENGTH`), or P-256 with `ECDSA-SHA256` when the key is in the TPM 2.0 | `src/core/crypto.py`, `src/core/chave_tpm.py`, `src/core/custody.py` | External standard (IETF RFC 8017) + identity separation decision: allows the agent to sign provenance without holding the analyst's decryption private key. |
| Integrity and chaining | `SHA-256` over canonical JSON (`sort_keys=True`, `separators=(",",":")`) | `src/core/custody.py` | External standard (FIPS 180-4) + decision [D-038](architecture-decisions.md#13-d-038-active-custody-verification-and-per-collector-outcome): linked chain via `previous_digest` starting from `GENESIS` (`"0" * 64`). |
| Dashboard password hash | `PBKDF2-HMAC-SHA256` (via `werkzeug.security`) | `tools/gen_password.py`, `containers/server/entrypoint.sh` | OWASP Password Storage best practice: slow derivation with per-password random salt; never stores plaintext passwords in `config.yaml`. |
| Token and initial password generation | `secrets.token_hex(32)` (256 bits) and `secrets.token_urlsafe(18)` (144 bits) | `containers/server/entrypoint.sh` | Cryptographic best practice: OS CSPRNG (`/dev/urandom` via standard `secrets` module). |

---

## 5. Application and Protocol Security Controls

In addition to transport and envelope cryptography, every request received by the server (`src/controllers/server_controller.py`) passes through a sequential defense-in-depth pipeline before touching the database or queuing any action. Figure 5 summarizes the seven barriers enforced in strict order.

![HTTP Request Defense-in-Depth Pipeline](../assets/diagrams/en/13_vis_pipeline_defesa_http.svg)

*Figure 5: Sequential defense-in-depth pipeline applied to dashboard and API HTTP requests on the central server (`src/controllers/server_controller.py`).*

### 5.1 Authentication, RBAC, OIDC, mTLS, and Named Access Log

Human credentials and machine credentials are segregated into independent mechanisms, preventing agent credentials from granting dashboard read access or human sessions from interfering with ingestion:

1. **Multi-user login, roles (RBAC), and TOTP (`src/core/autenticacao.py`):** the dashboard requires mandatory authentication on all interfaces (including `127.0.0.1`, with no open mode), checked before routing on every request. Role-Based Access Control (**RBAC**) defines three fixed roles: **`auditor`** (`ver`, `ver_acessos`, `propria_conta`), **`analista`** (`ver`, `comandar`, `propria_conta`), and **`admin`** (`ver`, `ver_acessos`, `comandar`, `comando_de_risco`, `gerir_usuarios`, `propria_conta`). High-impact routes (`/cmd/chaos/`, `/cmd/restart/`, `/cmdretencao`) require `admin`; management routes (`/admin/usuarios`, `/admin/certificados`) require `gerir_usuarios`. Local login enforces a minimum `12`-character password, constant-time hashing against user enumeration (`_HASH_FICTICIO`), **TOTP (RFC 6238, `30 s` step)** second factor with secret encrypted in `AES-GCM` in a `0600` file outside the database, and replay blocking for the same code. Wrong passwords and codes lock the account only for the address they came from (`max_attempts`, `lockout_minutes`), so knowing a user name does not keep that person out; when many addresses try the same name, its answers are delayed by up to `5 s`, for names that exist or not. Role changes, password changes, or account deactivation immediately invalidate active sessions.
2. **OpenID Connect (OIDC) with PKCE (`src/core/oidc.py`):** supports corporate providers (Keycloak, Dex, Microsoft Entra ID) using the *Authorization Code* flow with **PKCE (RFC 7636)**, `/.well-known/openid-configuration` discovery, cryptographic `id_token` verification (`RS256/384/512` and `ES256/384/512`), `iss`/`aud`/`exp`/`nbf`/`nonce`/`sub` validation, blocking non-HTTPS redirects, and single-use `600 s` state tokens. The RBAC role derives from provider groups; without a mapped group, login fails closed.
3. **Agent authentication (`token`, `hibrido`, or `mtls`) and `server.allowed_agents`:** beyond the Bearer token compared with `hmac.compare_digest` and the `server.allowed_agents` allowlist (`HTTP 403`), the server supports per-agent client certificates (`src/core/mtls.py`) on a dedicated port (`server.agent_port`) with `SAN URI urn:sys-inspector:agent:<uuid>`.
4. **Chained named access log (`src/core/acessos.py`):** every capture decryption on the server (web or file report, executive view, 3-layer view, packages, SBOM, process detail, diff, and timeline) records timestamp, user, origin, route, and action in `SHA-256`-chained entries, auditable at `/admin/acessos` and automatically checked in `standards.py` (RFC 3227 4.2 and Brazilian CPP art. 158-E para. 3).

### 5.2 Defenses Against Web Vulnerabilities (XSS, CSRF, Injection, and Clickjacking)

The controls below address OWASP Top 10 and OWASP Cheat Sheet Series vulnerability classes across the server and bootstrap modules.

| Vulnerability class | Implemented control | Code reference |
| --- | --- | --- |
| **Injection and XSS (*Cross-Site Scripting*) via identifiers** | `SAFE_ID_PATTERN = re.compile(r'^[A-Za-z0-9\-]{1,64}\Z')` (`id_valido`) | Strict allowlist applied to every UUID from URLs, query strings (`destino_do_log`), and ingestion JSON bodies. Uses `\Z` (not `$`) to block trailing newlines (`\n`) that could inject `Location` headers. On rejection (`_recusa_id`), returns `HTTP 400` with a fixed message without ever echoing the received value. |
| **Stored XSS in HTML reports** | `_esc()` in `src/exporters/html_report.py` and `server_controller.py` | All host-controlled data (process names, command lines, hostnames, evidence, and titles) is HTML-escaped before rendering. Action return codes (`AVISOS_DA_ACAO`) use a closed dictionary, never free text from the URL. |
| **CSRF (*Cross-Site Request Forgery*) on dashboard actions** | `pedido_da_propria_origem()` + mandatory `POST` (`ACOES_DO_PAINEL`) | All five mutation routes (`/cmd/`, `/cmdcancel/`, `/cmdclear/`, `/priority/`, `/cmdcadencia/`) require `POST` and validate `Sec-Fetch-Site` in `("same-origin", "none")`; when absent, they require `Origin` or `Referer` with `netloc` matching the `Host` header. Without any of the three, the request is rejected. Prevents external pages from triggering commands while the browser holds cached credentials. |
| **HTTP security headers** | `CABECALHOS_SEGURANCA` in `ServerHTTPHandler.end_headers()` | Emitted automatically on **every** HTTP server response (success or error): `Content-Security-Policy` (`default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, and `Strict-Transport-Security: max-age=31536000`. |
| **SQL injection** | Single layer `src/core/sqldb.py` | All modules use positional placeholders (`?` on SQLite, translated to `%s` outside literals/comments on PostgreSQL). Dynamic table/column names during schema maintenance pass through `_nome_valido()` (alphanumeric and `_` only). |
| **Unsafe YAML deserialization** | `yaml.safe_load` in `src/utils/config_loader.py` and `src/utils/cadencia.py` | Never calls unrestricted `yaml.load`; rejects documents whose root is not a mapping (`dict`). |
| **SSRF (*Server-Side Request Forgery*) and redirects in alerts** | `webhook_aceito()` and `_SemRedirecionamento` in `src/core/notify.py` | Webhooks accept only `http` and `https` schemes with non-empty `netloc` (rejecting `file:`, `ftp:`) and block HTTP redirects (`301`/`302`/`307`/`308`) to prevent steering alert payloads to internal addresses. |
| **`$PATH` hijacking in bootstrap** | Fixed absolute paths in `main.py` | When locating `setup_env.sh`, `main.py` checks only the code directory and `/usr/bin/setup_env.sh`, avoiding `shutil.which()` under `root`. |

### 5.3 Resource Exhaustion Limits (DoS) and Closed Command Queue

To prevent legitimate post-outage bursts or malicious loads from exhausting server memory, disk, or queues, the project enforces explicit ceilings on both sides. **Backpressure** denotes the mechanism by which the receiver (server) throttles sender (agent) upload rates according to its own draining capacity. Figure 6 illustrates side by side the state machine of the closed command queue (`src/core/commands.py`) and the backpressure and exponential backoff dynamics (`src/core/ingest.py` and `src/core/outbox.py`).

![Closed Command Queue and Flow Control](../assets/diagrams/en/15_uml_estados_fila_comandos_backoff.svg)

*Figure 6: State machine of the closed command queue (`agent_commands`) on the left, and backpressure and exponential backoff mechanisms on the right.*

The table below states the classification (best practice, derived formula, or engineering decision), formula, and behavior of each implemented constant.

| Constant / Parameter | Default value | Location | Classification, calculation, and technical rationale |
| --- | --- | --- | --- |
| `MAX_CORPO_BYTES` | `268,435,456` (`256 MiB`) | `server_controller.py` | **Engineering decision (memory defense):** compressed and encrypted captures occupy a few megabytes; the `256 * 1024 * 1024` ceiling prevents negative, invalid, or multi-gigabyte `Content-Length` values from forcing unbounded `rfile.read()` allocation. |
| TLS handshake time, header time and connection queue | `10 s`, `60 s` and `128` | `server_controller.py` | **Engineering decision (idle connection):** the handshake has 10 seconds, and the request line with the headers has 60 seconds in total. A connection that sends nothing is closed without holding the dashboard or the delivery of the agents. A body the server refuses is read and thrown away up to `64 MiB` or 10 seconds, so that the agent receives the answer. |
| `MAX_DESCOMPRIMIDO` | `536,870,912` (`512 MiB`) | `crypto.py` | **Best practice (`zlib` bomb defense):** `descomprime_com_teto()` halts decompression as soon as output reaches `512 MiB` without `eof`, preventing RAM exhaustion even inside an authenticated envelope. |
| `DEFAULT_SLOTS` and backlog ceiling | `10` slots; pause at `backlog >= 200` | `ingest.py` | **Derived backpressure calculation:** `backlog >= max_slots * 20` (`10 * 20 = 200`) returns `granted: false, retry_after` of `15` to `30` seconds, fixed per agent so that they do not return all together. While open, the room left in the queue is split among the waiting agents and the one asking: `max(1, (200 - backlog) // (waiting + 1))` slots, preventing one heavily backlogged host from monopolizing the server. |
| `BACKOFF_BASE` and `BACKOFF_MAX` | `5 s` to `300 s` | `outbox.py` | **Best practice against reconnect storms (*thundering herd*):** formula `delay = min(5 * (2 ** (failures - 1)), 300)`, producing the exact sequence `5 s, 10 s, 20 s, 40 s, 80 s, 160 s, 300 s` (5-minute cap) across consecutive failures, resetting on first success. |
| `PAYLOAD_DESCARTADO` | `'{"_purged": true}'` | `ingest.py` | **Engineering decision (disk control):** once written to the final table, the `ingest_queue` payload is replaced by the purge marker, preserving the audit trail without duplicating storage. |
| `ALLOWED` (command queue) | `collect`, `chaos`, `restart`, `cadence`, `scap` | `commands.py` | **Security decision (least privilege):** closed list of 5 auditable actions (`chaos` and `restart` restricted to `admin`); the server cannot instruct an agent to run arbitrary shell commands even if the dashboard is compromised. |
| `MAX_PENDING_PER_AGENT` | `10` commands | `commands.py` | **Operational decision:** prevents burst queuing (in a prior incident, ~30 orders piled up unchecked); combined with duplicate rejection (`DuplicateCommand`) when an identical command is already `PENDING` or `SENT`. |
| `DEFAULT_TTL` / `STUCK_LIMIT` / `RETRY_AFTER` | `3,600 s` / `600 s` / `420 s` | `commands.py` | **Derived calculation:** `RETRY_AFTER = 420 s` equals the maximum expected test scenario duration (`300 s`) plus `120 s` margin to avoid redelivery during legitimate execution; `STUCK_LIMIT = 600 s` closes unresponsive orders; `DEFAULT_TTL = 3,600 s` expires undelivered orders. |
| `FAIXAS` (MD5 of the executable) | `256 MiB` per file; per capture and per user, `32 MiB` for files up to `1 MiB`, `64 MiB` up to `16 MiB` and `256 MiB` above | `md5_do_executavel.py` | **Engineering decision (reading by the agent):** a file is read again only when its device, inode, size or dates change. Large files do not take the limit of small ones, nor one user the limit of another; an executable that is deleted, in memory or in an unsafe folder has a separate limit of the same size. All common users together have twice the limit of one. An executable in a network or FUSE mount is read with a `2 s` deadline, and a capture waits at most `4 s` for them per user and `8 s` for all common users together. **What a user can still do:** use up their own limit, with large programs or a slow mount, and leave another program of theirs without the MD5 in that capture. The process stays in the report with its path, command line and findings, and the MD5 line gives the reason; the next capture tries again if the program is still running. |
| `Tetos` (content of one capture) | Per common user: `4,000` processes, plus `1,000` with a detection signal; `20,000` file names, `20,000` network addresses and names; `4 MiB` of command lines. Per process: `1,000` items in each list (`5,000` for root), `32 KiB` of command line and `20,000` descriptors | `tetos_da_captura.py` | **Engineering decision (agent memory and size of the capture):** root has a separate limit, twice the size; all common users together have twice the limit of one, and each one always has `1/20` guaranteed. The UID of a user namespace (`/etc/subuid`) counts for the account that owns it. A credential file has room of its own and enters even with the list full. What did not fit is counted on the process and in the outcome of the `processes` collector; a command line that was cut keeps the size and the SHA-256 of the whole text. Each detection module reports up to `50` findings about processes of one common user, the gravest first, and reads up to `256 MiB` of its programs in memory; root has no limit of findings. |
| Limits per common user of the other collectors | `500,000` lines of memory maps for the packages in use and `500,000` for the memory checks; `200` systemd units per account; `5 s` for the open connections of its network namespaces (`20 s` for all); `50` values of library injection variables | `packages.py`, `memory_forensics.py`, `persistence.py`, `conexoes_abertas.py`, `process_security.py` | **Engineering decision (agent time):** root has no such limit, and what was left out is in the outcome of the collector or in the finding. The queries to the package manager have `120 s` in the whole capture; past it the provenance is reported as not answered, never as a file of no package. |
| `MAX_REGISTROS` (records between captures) | `5,000`, with a reserve per user | `vigilancia.py` | **Engineering decision (agent memory):** `1,000` places are guaranteed to root and `1,000` to the records without a trigger of the other users, in equal parts among the ones present (up to `64`; the others share one part). The remaining `3,000` belong to whoever arrives. A guarantee not in use is available and comes back when its owner needs it. With the room full, the record that leaves is of the user that holds the most above its own guarantee: first one without a trigger, then one of the rule in which it holds the most. An address of a user namespace (`/etc/subuid`) counts for the account that owns it. The server applies the same rule to the timeline, and the report gives how many were left out, by rule and by UID. |
| `MAX_POR_CAPTURA` (timeline) | `5,000` records and `5,000` host log lines per capture | `events.py` | **Engineering decision (server load):** the server has its own ceiling, because an agent may send more than it should. Records with a trigger, and the most serious log lines, stay first; the timeline has an event with how many were left out. |
| `CADENCIA_MINIMA` / `CADENCIA_MAXIMA` | `0` or `60 s` to `604,800 s` (7 days) | `cadencia.py` | **Derived calculation (`7 * 24 * 3600`):** double validation (server and agent) prior to atomic `config.yaml` write using `fsync` + `os.replace()` while preserving original file mode. |
| `DURACAO_CENARIO_MIN` / `MAX` | `30 s` to `3,600 s` (default `90 s`) | `daemon_controller.py` | **Operational decision:** `90 s` covers ~20 s of scenario setup + capture window + observation margin; the 1-hour ceiling prevents forgotten artifacts on test hosts. |

### 5.4 Changing the Configuration on the Dashboard

Whoever controls an administrator session cannot silently change where the evidence goes or shorten the retention. The Settings screen (`src/core/config_painel.py`) applies these controls:

| Risk | Control |
| --- | --- |
| Session left open or stolen | Password and second factor asked again on each change, with the same lock by attempts as the login; a request coming from another site is refused. |
| Secret taken outside | The secret is never typed or shown. Only `export-*` files in the server folder can be chosen, and a file used with one address does not go to another. |
| Server used to reach the internal network (SSRF) | Address of the machine itself and link-local refused, also when the name resolves to them; `https` mandatory for web destinations; `settings_screen.allowed_hosts` restricts the list. The name is resolved during the check: whoever needs protection against a later DNS change uses the list and the egress filter of the network. |
| Loss of evidence | A shorter retention waits 24 hours and can be cancelled; the digest, the signature and the timestamp remain. |
| Change of the access control itself | Login, OIDC, port, TLS, agent credential, database, keys and folders do not change on the screen. |
| No trace | One row per option in the chained access record, with the previous and the new value. |

---

## 6. STRIDE Threat Model

The threat model follows the **STRIDE** methodology (*Spoofing*, *Tampering*, *Repudiation*, *Information Disclosure*, *Denial of Service*, and *Elevation of Privilege*), developed by Microsoft and systematized by Adam Shostack (*Threat Modeling: Designing for Security*, 2014). STRIDE enables systematic review of each security property (authenticity, integrity, non-repudiation, confidentiality, availability, and authorization) across all four trust boundaries (`TB-1` to `TB-4`).

The table below consolidates the mapping between STRIDE categories, affected boundaries, concrete attack vectors, version `2.1.0` controls, and residual risks with operational mitigations.

| STRIDE Category | Affected boundaries | Concrete threat vector | Implemented control (`v2.1.0`) | Residual risk and mitigation |
| --- | --- | --- | --- | --- |
| **S: Spoofing** | `TB-2`, `TB-3`, `TB-4` | Unauthorized agent submits captures; compromised agent tries to close another host's command; brute force on dashboard login. | Bearer token + `hmac.compare_digest`; `server.allowed_agents` allowlist (`HTTP 403`); command closure restricted to owning `agent_uuid` (`HTTP 409`); password with `PBKDF2-SHA256`, account lock and limit of attempts per address, and delay of the answers when many addresses try the same user. In `hibrido`, the shared token is refused for an agent with a valid certificate. | With the shared token, whoever has it on one host delivers captures and takes commands under the `agent_uuid` of another: when hosts do not trust each other, use `server.agent_auth_mode: mtls`, where the server checks the `agent_uuid` against the certificate. |
| **T: Tampering** | `TB-1`, `TB-2`, `TB-3` | Modifying a capture on disk or in transit; silent deletion of history; CSRF on action routes; XSS or SQL injection in the dashboard. | `RSA-PSS-SHA256` signature + `previous_digest` chain; `conferir_na_ingestao()`; `TOMBSTONE` retention; CSRF (`Sec-Fetch-Site`/`Origin`) + `POST`; `_esc()` + `SAFE_ID_PATTERN`; parameterized SQL. | Signing key resides on the inspected host: `root` compromise allows signing *future* captures, not altering captures already delivered to the server. |
| **R: Repudiation** | `TB-1`, `TB-3`, `TB-4` | Denying a command request, silent agent key swap, or deletion of historical evidence. | `agent_commands` records `requested_by`, timestamps, and `CANCELLED` without deleting; `custody` records `agent_key_fingerprint` and `agent_key_event`; `RetentionPolicy` uses `TOMBSTONE`. | Single-account Basic Auth in legacy setups (multi-user RBAC available); local logs require forwarding to SIEM or centralized `journald`. |
| **I: Information Disclosure** | `TB-1`, `TB-2`, `TB-3`, `TB-4` | Passive network eavesdropping; unauthorized reading of database or backups; password leaked in error logs; evidence exposed in external alerts. | HTTPS-only (`TLS >= 1.2`, no HTTP); `AES-256-GCM` + `RSA-4096-OAEP` hybrid encryption; `grava_privado()` (`0600`) and `umask 077`; `destino_sem_senha()`/`sem_segredo()`; alerts omit `cmdline` and paths. | `verify_tls: false` in labs exposes traffic to active interception (logged at startup); triage metadata travels outside the envelope (protected by TLS). |
| **D: Denial of Service** | `TB-1`, `TB-2`, `TB-3` | Delivery storm after outage; `zlib` bomb; huge `Content-Length`; flooded command queue; hang on FIFO/named pipe. | Backpressure (`grant_slots`, pause at `backlog >= 200`); `5 s`..`300 s` backoff; `MAX_CORPO_BYTES = 256 MiB`; `MAX_DESCOMPRIMIDO = 512 MiB`; `MAX_PENDING_PER_AGENT = 10`; `O_NONBLOCK` + `S_ISREG`. | `ThreadingHTTPServer` has no per-IP rate limit on the dashboard; publish behind a reverse proxy on broad networks. |
| **E: Elevation of Privilege** | `TB-1`, `TB-3` | Arbitrary shell execution on agent via server; compromised server reading kernel; `$PATH` hijacking or YAML deserialization. | Closed list of 4 legacy commands (5 with `scap`: `collect`, `chaos`, `restart`, `cadence`, `scap`); `siserver` UID `990` container without `bcc`/`root`; fixed paths for `setup_env.sh`; `yaml.safe_load`. | Agent requires `root` for eBPF and `/proc`; RPM server systemd unit still uses `User=root` (container uses UID `990`). |

### 6.1 Detailed Analysis by Category

Each category below outlines concrete attack scenarios, explains how the implemented control breaks the exploitation chain, and bounds the residual risk.

- **Spoofing:** if an attacker on the corporate network attempts to inject fake captures into `/api/v1/ingest`, the request is rejected in `ServerHTTPHandler._authorized()` (`HTTP 401`) without the Bearer token; even with the token, an `agent_uuid` outside `server.allowed_agents` receives `HTTP 403` with a `[SECURITY]` log entry. On command completion (`/api/v1/commands/result`), a compromised agent cannot close an order targeting another host because `CommandQueue.report()` enforces `AND agent_uuid = ?`, returning `HTTP 409`. On the human dashboard, username comparison uses constant time (`hmac.compare_digest`) and passwords use `PBKDF2-SHA256`.
- **Tampering:** modifying a single bit in the encrypted envelope causes immediate failure of the 128-bit GCM authentication tag prior to decompression; any change to canonical JSON or historical sequence breaks `digest`, `previous_digest`, or the `RSA-PSS-SHA256` signature, flagged automatically by `conferir_na_ingestao()`. On the web plane, a malicious external page attempting to trigger `/cmd/restart/<uuid>` while an operator is logged in is blocked by the `POST` requirement and `pedido_da_propria_origem()` (`Sec-Fetch-Site`/`Origin`/`Referer`).
- **Repudiation:** orders queued in `agent_commands` preserve authorship (`requested_by`) and creation, delivery, and completion timestamps, and cancellations transition state to `CANCELLED` without `DELETE`. Changes to agent cryptographic identity are recorded in `custody.agent_key_event` (`existing`, `migrated`, `created`) and `agent_key_fingerprint`. Server retention replaces old payloads with `TOMBSTONE`, preserving cryptographic links.
- **Information Disclosure:** network traffic never uses plaintext ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)). Database copies expose only `AES-256-GCM` + `RSA-4096-OAEP` encrypted envelopes. The server backup (`--backup`) is different: it holds the analyst private key, the TLS key, the dashboard password and the agent token in clear text inside the `0600` `.tar.gz`, and must be stored as a secret. PostgreSQL connection errors and Telegram delivery errors have credentials stripped by `destino_sem_senha()`, `ocultar_senha()`, and `sem_segredo()` before logging. External alerts omit command lines and file paths.
- **Denial of Service:** the server regulates throughput across all agents via slot allocation (`grant_slots`), pausing ingestion when the backlog reaches `200` entries (`retry_after` of `15` to `30` seconds), while agents space retries with exponential backoff up to `300 s`. On the inspected host, directed acquisition rejects special files (FIFO, sockets, devices) via `S_ISREG` + `O_NONBLOCK` + `fstat` revalidation, preventing collection-loop hangs ([D-015](architecture-decisions.md#2-d-015-a-silent-agent-is-worse-than-a-terminated-agent)).
- **Elevation of Privilege:** even under full compromise of the web server, an attacker has no mechanism to send arbitrary commands to agents: only the permitted closed actions (`collect`, `chaos`, `restart`, `cadence`, `scap`) pass double validation in `commands.py` and `daemon_controller.py`. The `chaos` command only runs the fixed `chaos_maker.sh` of the agent package, and an agent with `daemon.allow_scenarios: false` refuses it.

---

## 7. Privacy, Data Minimization, and LGPD

Although Sys-Inspector collects technical infrastructure and security telemetry, corporate Linux environments inevitably contain indirect identifiers linked to natural persons, such as usernames (`/etc/passwd`), UIDs, SSH session IP addresses, and command-line arguments. The architecture embeds technical minimization controls at collection time, as illustrated in Figure 7.

![Data Minimization and LGPD Privacy Pipeline](../assets/diagrams/en/11_vis_fluxo_privacidade_lgpd.svg)

*Figure 7: Data minimization pipeline showing what is discarded at the source, what travels as triage metadata under TLS, and what is sealed inside the Zero-Knowledge cryptographic envelope.*

### 7.1 Minimization of Personal Data and Secrets at Collection

Five barriers implemented directly in code reduce personal data collection and block operational secret leakage before any data leaves the inspected host:

1. **Password hash discard (`src/collectors/host_posture.py`):** when evaluating local accounts, the collector reads `/etc/shadow` solely to inspect posture flags (such as empty password or unlocked account) and never stores or transmits the cryptographic password hash.
2. **Closed allowlist of environment variables (`src/collectors/process_security.py`):** process environment variables frequently carry application secrets (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`, JWT tokens). The collector reads `/proc/<pid>/environ` (capped at `64 KiB`) and retains **exclusively 8 variables** relevant to execution injection or hiding (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONPATH`, `PROMPT_COMMAND`, `BASH_ENV`, `HISTFILE`, `HISTSIZE`), discarding all others at the source.
3. **No bulk content collection (`D-027` and `D-032`):** the agent does not capture full RAM images, does not record network packets (PCAP), and does not read user data files or business databases. Directed acquisition of suspicious artifacts (`src/core/acquisition.py`) ships **disabled by default** (`forensics.acquisition.enabled: false`) and, when enabled, is capped at a `4 KiB` excerpt and file copies up to `256 KiB` within a `4 MiB` global budget per capture.
4. **External alert sanitization (`src/core/notify.py`):** notifications sent to Telegram or webhooks always omit command lines, arguments, file paths, and raw evidence; on escalation captures, only the triggering rule name (`origem[:160]`) is reported.
5. **Log secret sanitization (`sqldb.py` and `notify.py`):** PostgreSQL connection errors pass through `destino_sem_senha()` and `ocultar_senha()`, stripping credentials from both `user:password@` URI syntax and `password=` parameters; Telegram delivery failures pass through `sem_segredo()`, masking the bot token before writing logs.

### 7.2 Alignment with LGPD (Brazilian Law No. 13.709/2018)

To assist the Data Protection Officer (DPO) and legal reviewers, the table below maps applicable LGPD provisions to the technical mechanisms implemented in code.

| LGPD Principle / Provision | Technical implementation in Sys-Inspector |
| --- | --- |
| **Purpose and necessity (Art. 6, I and III)** | Collection strictly bounded to forensic telemetry and security posture; password hashes and environment variables outside the 8 security keys are discarded at the source. |
| **Security and prevention (Art. 6, VII and VIII; Art. 46)** | `AES-256-GCM` + `RSA-4096-OAEP` hybrid encryption before disk write; `HTTPS`-only transport (`TLS >= 1.2`); Zero-Knowledge mode allows operating the central server without the decryption private key. |
| **Retention limits and deletion (Art. 15 and Art. 16)** | `RetentionPolicy` (`src/core/retention.py`) in `security` mode removes captures past the per-type limits (full: 90 days, `10,240 MiB`, 500 per agent; escalation: 365 days, `4,096 MiB`, 200; scenario: 30 days, `2,048 MiB`, 100). Automatic removal is optional and is off by default for these three types (`auto: false`): with the default `config.yaml` only idle heartbeats (7 days) are removed without operator action, and the others wait for the `/retencao` screen or `auto: true`. Removal deletes the encrypted payload and keeps the `TOMBSTONE`, to preserve the integrity of the audit chain. Timeline events older than 365 days (`retention.events_max_age_days`) leave without operator action. |
| **Accountability (Art. 6, X)** | Auditable command trail (`agent_commands`), cryptographic identity log (`custody`), and explicit per-collector outcomes ([D-038](architecture-decisions.md#13-d-038-active-custody-verification-and-per-collector-outcome)). |

---

## 8. Supply Chain, Dependencies, and Packaging

Software supply chain security (structured by **NIST SP 800-218 SSDF**, *Secure Software Development Framework*, and **SLSA**, *Supply-chain Levels for Software Artifacts*) evaluates how a project reduces compromise risk from source code through execution on hosts. Figure 8 maps the six links of the Sys-Inspector supply chain, separating controls active in `2.1.0` from planned evolutions.

![Supply Chain and Controls per Link](../assets/diagrams/en/14_vis_cadeia_suprimentos.svg)

*Figure 8: Mapping of the six Sys-Inspector supply chain links, distinguishing controls active in version `2.1.0` from planned evolutions.*

### 8.1 Controls per Link in Version `2.1.0`

1. **Link 1 (Source code and governance):** code maintained in a single Git repository with a private vulnerability reporting policy (`SECURITY.md`, via *GitHub Private Vulnerability Reporting*), mandatory `yaml.safe_load`, and fixed absolute paths in bootstrap (`main.py`), eliminating `$PATH` execution under `root`.
2. **Link 2 (Minimization of direct and transitive dependencies):** agent and server rely exclusively on the Python standard library for HTTP/HTTPS transport (`urllib.request`, `http.server`), notifications (`notify.py`), and chain of custody (`custody.py`). Third-party libraries are limited to 3 to 4 native Linux distribution packages (`python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug`, and optional `python3-psycopg2` on the server), sharply reducing exposure to transitive dependency and *typosquatting* attacks.
3. **Link 3 (Build isolation and CI/Security pipelines):** `.dockerignore` explicitly excludes secrets (`containers/server/segredo/`), keys (`conf/private_key.pem`, `conf/public_key.pem`), local databases (`data`, `conf/*.db`), `.git`, and tests from the container build context. The quality pipeline (`.github/workflows/ci.yml`) runs `pytest`, `flake8` across the repository, and `pylint` with a minimum score of `9.5`. The dedicated security pipeline (`.github/workflows/security.yml`) runs **SAST** (*Static Application Security Testing*) with `bandit` (failing on high severity with medium or higher confidence), **SCA** (*Software Composition Analysis*) with `pip-audit`, project **CycloneDX SBOM** + `SHA256SUMS` generation with signed provenance attestation via **Sigstore** (`actions/attest-build-provenance@v2`) on `v*` tags, and **DAST** (*Dynamic Application Security Testing*) with **OWASP ZAP baseline** against `/login`.
4. **Link 4 (RPM packaging and container images):** the server `Containerfile` builds on the official `registry.opensuse.org/opensuse/leap:15.6` image, installs only signed RPM packages via `zypper --no-recommends` (no `pip install`), and runs as `siserver` (UID `990`). The agent `Containerfile` (`containers/agent/Containerfile`) uses a two-stage build to compile `base_trace.bpf.o` (CO-RE) and produce a final image without `clang`/`llvm`/`bpftool`, mounting the host filesystem read-only. `sys-inspector.spec` separates dependencies into role subpackages (`agent`, with the test scenario `chaos_maker.sh`, and `server`), and `src/core/provisionamento.py` provides `init-server` and `init-agent` for reproducible deployment.
5. **Link 5 (Distribution channels and no remote auto-update):** Sys-Inspector has no remote *auto-update* mechanism that downloads and executes code without human intervention; upgrades follow the operator's change management process exclusively (GPG-signed RPM/OBS repositories, GitHub Releases with `SHA256SUMS` and Sigstore attestation, OCI images with immutable digests, or PyPI).
6. **Link 6 (Host verification and SBOM of monitored systems):** on RPM hosts, integrity of installed binaries is audited with `rpm -Vf /usr/bin/sys-inspector` (and `dpkg --verify` on Debian/Ubuntu). For software inventory of monitored hosts, `src/core/sbom.py` generates **SBOM** (*Software Bill of Materials*) in **CycloneDX 1.5** and **SPDX 2.3 JSON** with **Package URL (`purl`)** identifiers (`pkg:rpm/...` and `pkg:deb/...`), available for direct download from the web interface (`/sbom/<uuid>` and `/pacotes/<uuid>`).

### 8.2 Planned Supply Chain Evolution

Core NIST SSDF (SP 800-218) and SLSA controls are active in `.github/workflows/security.yml` (SAST with Bandit, SCA with `pip-audit`, DAST with OWASP ZAP baseline, CycloneDX SBOM, `SHA256SUMS`, and Sigstore `attest-build-provenance`), complemented in v2.1.0 by **GPG** signing of RPM and DEB packages on the openSUSE Build Service (OBS) and GPG signing of `SHA256SUMS` on GitHub Releases.

For legal and licensing governance, the project adopts **AGPL-3.0-only** for the `v2.1.0` core (with kernel eBPF probes dual-licensed under **`GPL-2.0-only OR AGPL-3.0-only`** for Linux kernel verifier compatibility), `CLA.md` (individual and corporate), `TRADEMARK.md`, `SECURITY.md`, `.github/FUNDING.yml`, and official contact **`sys-inspector@nordico.club`**. Starting in **upcoming releases (Open Core)**, optional large-scale modules (high availability, host fields and groups, and complete data output) follow an **Open Core** / commercial license model, keeping the `v2.1.0` core fully open under `AGPL-3.0-only` and focused exclusively on **Linux**.

---

## 9. Known Limitations and Planned Evolution

To support informed decisions in corporate environments, the table below summarizes the remaining architectural limitations in version `2.1.0` (version `2.1.0`), followed by individual technical breakdowns covering scenario, compensating layers, immediate mitigation, and planned evolution.

| Current limitation (`648f7fc`) | Main impact | Immediate recommended mitigation | Planned evolution |
| --- | --- | --- | --- |
| RPM server systemd unit runs as `root` | Higher privilege than needed outside the container model. | Deploy the server via container (`siserver`, UID `990`) or a systemd drop-in with a dedicated user and port `>= 1024`. | Dedicated `siserver` system account in the RPM subpackage. |
| Connection limit per address, without a request rate limit | A whole network of addresses can still take the `512` connections of a port. | Bind `network.bind_address` to `127.0.0.1` or a management VLAN behind a rate-limiting reverse proxy. | Own port for the agents (`server.agent_port`), counted apart from the dashboard. |
| Inline content in CSP (`'unsafe-inline'`) | Standalone HTML report requires embedded CSS and JS in a single file. | Retained with `default-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, and `_esc()` escaping. | Per-response nonces on dynamic server screens. |
| Agent signing key resides on the monitored host | Host `root` compromise allows signing *future* captures (not altering already delivered ones). | Combine mTLS (`mtls.py`), prompt forwarding to the server, and `agent_key_fingerprint` checks. | `security.agent_key_store: "tpm"` prevents taking the key to another machine; `root` can still ask for signatures while on the host. |
| No direct LDAP integration | Corporate directories require an OIDC bridge (Keycloak, Dex, Entra ID) instead of direct LDAP bind. | Use the OIDC flow with PKCE (`src/core/oidc.py`) integrated with the corporate provider, avoiding password traffic through the server. | Retained by design: OIDC replaces direct LDAP without exposing credentials. |

### 9.1 Technical Breakdown of Limitations

Each item below describes the concrete manifestation scenario, what remains protected by other layers, and the operational measure applicable today:

- **RPM server systemd unit runs as `root`:** while the official container runs as `siserver` (UID `990`), `systemd/sys-inspector-server.service` still declares `User=root`. *What remains protected:* the server process loads no eBPF modules, has no `LimitMEMLOCK`, and installs neither `bcc` nor kernel headers. *Mitigation today:* prefer the container deployment (`containers/server/`) or add a systemd drop-in setting a dedicated user and port `>= 1024`.
- **Connection limit per address, without a request rate limit:** each port accepts `512` simultaneous connections, at most `64` from the same address (`network.max_connections` and `network.max_connections_per_address`), and refuses the others at once. There are `16` more places per address, `128` in all, only for a connection that leaves from a port below 1024, which on the host of the agent only root can use: a refused agent tries again from one of these ports, and a common user who holds the `64` places does not keep that host from delivering. It does not help an agent behind a NAT or proxy that changes the source port, nor a host with `net.ipv4.ip_unprivileged_port_start` below 1024. Many addresses together can still take all of them. *What remains protected:* the headers have `60 s`; the body has `10 s` in forms and `30 s` in the delivery of a capture, plus the time the received bytes would take at `1 KiB/s`, and one that stops arriving is closed; request body size (`256 MiB`) and decompression (`512 MiB`) are capped; the login has a limit of attempts per address before the password computation, and locks the account for the address of the wrong passwords; the ingestion queue applies backpressure (`backlog >= 200`). *Mitigation today:* move the agents to `server.agent_port`, which has its own count, and publish the dashboard only on the management network or behind a rate-limiting reverse proxy.
- **Inline content in CSP (`'unsafe-inline'`):** required because the HTML report is designed to be saved and opened offline as a single self-contained file. *What remains protected:* external resource loading (`default-src 'self'`), iframe framing (`frame-ancestors 'none'`, `X-Frame-Options: DENY`), and form redirection (`form-action 'self'`) are blocked, and all host-originated text passes through `_esc()`.
- **Agent signing key on the monitored host:** the agent's RSA-3072 private key sits in `/var/lib/sys-inspector/` (`0600`). An attacker with `root` on the host can forge captures produced after compromise, but cannot retroactively alter captures already delivered to the server or spoof another agent's identity when mTLS is active.
- **No direct LDAP:** corporate directory integration works via OIDC with PKCE (`src/core/oidc.py`), preventing directory passwords from traversing the Sys-Inspector server.

---

## 10. Technical Review FAQ (InfoSec, AppSec, and GRC)

This section serves as a practical guide providing direct answers to the 16 recurring questions in infrastructure, information security, and governance technical reviews (not tied to a single regulatory form), pointing each item to its corresponding source-code reference.

| # | Recurring technical review question | Technical answer (`v2.1.0`) | Code reference |
| :---: | --- | --- | --- |
| 1 | **Does the agent open any listening port on the monitored server?** | No. Zero TCP or UDP ports opened. All communication is initiated from the agent to the server (`pull-only`). | `src/core/outbox.py`, `src/core/commands.py` |
| 2 | **Can the agent kill processes, block networking, or modify business files?** | No. The scope is strictly passive ([D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)). The only 5 commands accepted from the queue are `collect`, `chaos` (lab only, requires `admin`), `restart` (daemon itself, requires `admin`), `cadence`, and `scap` (read-only OpenSCAP audit run). | `src/core/commands.py`, `src/utils/cadencia.py`, `src/core/scap.py` |
| 3 | **How is data protected in transit?** | Exclusively `HTTPS` with mandatory `TLS >= 1.2` on both ends; there is no plaintext HTTP option ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)). Forensic content is additionally encrypted in `AES-256-GCM` + `RSA-4096-OAEP`. | `src/core/tls.py`, `src/core/outbox.py`, `src/core/crypto.py` |
| 4 | **If a monitored server is compromised, can the attacker read prior captures?** | No. Captures are encrypted with the analyst's public key before touching local disk. The analyst's private key is never installed on agents. | `src/core/crypto.py` (`ensure_crypto_environment`), `src/controllers/daemon_controller.py` |
| 5 | **Does the agent collect passwords, `/etc/shadow` hashes, or environment variables with credentials?** | No. `/etc/shadow` hashes are discarded on read and `/proc/<pid>/environ` goes through a closed allowlist of only 8 execution-security variables. | `src/collectors/host_posture.py`, `src/collectors/process_security.py` |
| 6 | **How is evidence integrity protected against tampering?** | Every capture receives a `SHA-256` seal over canonical JSON, chained via `previous_digest` and signed with `RSA-3072` (`rsa-pss-sha256`), cryptographically verified on the server against `agent_signing_keys` (`chaves_agentes.py`, with TOFU requiring proof of possession and `key_mismatch` blocking), and can also receive an optional external RFC 3161 timestamp (`carimbo_tempo.py`, verifiable with `openssl ts -verify`). | `src/core/custody.py`, `src/core/chaves_agentes.py`, `src/core/carimbo_tempo.py` |
| 7 | **Does the server need to run as `root` or hold kernel privileges?** | No. In the official container, the server runs as the unprivileged user `siserver` (UID `990`, `/sbin/nologin`, `umask 077`), with no `bcc`, no kernel headers, and PostgreSQL isolated on a private network. | `containers/server/Containerfile`, `containers/server/entrypoint.sh`, `containers/server/docker-compose.yml` |
| 8 | **How are database and dashboard credentials stored?** | The dashboard password is stored as a `PBKDF2-SHA256` hash. The PostgreSQL password enters via a Compose secret (`/run/secrets/pg_password`) into a `0600` `pgpass` file (never in `config.yaml`, environment variables, or logs). | `containers/server/entrypoint.sh`, `src/core/sqldb.py`, `tools/gen_password.py` |
| 9 | **How does the server handle data retention and disposal (LGPD)?** | `RetentionPolicy` supports `security` mode (purging by age, size, or per-agent quota by replacing the payload with a `TOMBSTONE`) and `forensic` mode (full preservation without automatic removal). | `src/core/retention.py` |
| 10 | **Does it generate SBOMs for monitored hosts?** | Yes. The server exports SBOMs in CycloneDX 1.5 and SPDX 2.3 JSON with `purl` directly via `/sbom/<uuid>` and the packages page `/pacotes/<uuid>`. | `src/core/sbom.py`, `src/collectors/packages.py`, `src/exporters/pagina_pacotes.py` |
| 11 | **What is the agent's CPU, memory, and disk impact on a monitored host?** | Resources are bounded by design: `hibrido` mode collects only low-frequency security events outside capture windows (cap of `5,000` records in memory); `idle_mode: true` spaces heavy captures by `capture_every` (`60 s` to 7 days); directed acquisition is disabled by default (maximum `4 MiB` budget per capture when enabled); the local SQLite database is bounded by `storage.max_snapshots` (default `100` captures on an agent without a server) and `storage.max_pending_mb` (default `1024 MB` of captures waiting for delivery or confirmation). | `src/core/vigilancia.py`, `src/core/acquisition.py`, `conf/config.yaml` |
| 12 | **What happens if the central server goes down or the network drops?** | The agent operates in *store-and-forward* mode: writes locally to encrypted SQLite, applies exponential backoff (`5 s` to `300 s`), and resumes delivery under slot control (`grant_slots`) once connectivity returns, deduplicating by `digest` (`HTTP 200 duplicate`). Local captures are purged only after `stored_digests` confirms permanent persistence. A capture the server received and could not store is tried again by it, with a wait of `30 s` to `1 h`, up to `30` attempts; after them, the Health screen shows it and an alert goes out. | `src/core/outbox.py`, `src/core/ingest.py` |
| 13 | **What is the required port and firewall matrix?** | **Monitored host (Agent):** 0 inbound ports; 1 outbound port `TCP/443` (or `daemon.server_port`, e.g., `8443`) to the server. **Central server:** 1 inbound HTTPS port (`8443` in container, default `8080` in `config.yaml`) reachable by agents and analysts; optional outbound `TCP/443` to Telegram/Webhook only if `notify.enabled: true`. **PostgreSQL:** `TCP/5432` only on the internal Compose network. | `conf/config.yaml`, `containers/server/docker-compose.yml`, `src/core/notify.py` |
| 14 | **How do token, password, and certificate rotations work?** | `server.auth_token` and `daemon.auth_token` are updated in `config.yaml` (the agent reloads the file automatically without restart via `reload_config_if_changed()`). Dashboard passwords are reset by running `tools/gen_password.py`. Corporate TLS certificates replace `server_cert.pem`/`server_key.pem` with a server restart. The container PostgreSQL password is reapplied to `pgpass` on every startup via `write_pgpass`. | `src/controllers/daemon_controller.py`, `tools/gen_password.py`, `containers/server/entrypoint.sh` |
| 15 | **Does the tool perform remote automatic code updates?** | No. Sys-Inspector has no remote *auto-update* and never downloads executables from the internet at runtime. Every upgrade occurs exclusively through RPM/DEB packages, OCI images, or controlled releases managed by operations. | `sys-inspector.spec`, `containers/server/Containerfile`, `src/core/commands.py` |
| 16 | **What is the vulnerability reporting and handling policy?** | Security reports are received privately through *GitHub Private Vulnerability Reporting* under the repository's *Security* tab or via the official contact `sys-inspector@nordico.club`, without public disclosure before a fix, as documented in `SECURITY.md`. | `SECURITY.md`, `TRADEMARK.md`, `CLA.md` |

---

## 11. References

1. **C4 Model for Visualising Software Architecture** (Simon Brown): [https://c4model.com/](https://c4model.com/)
2. **STRIDE Threat Modeling** (Microsoft Learn / Adam Shostack, *Threat Modeling: Designing for Security*, 2014): [https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
3. **OWASP Threat Modeling Process and Cheat Sheet Series** (CSRF, Password Storage, HTTP Headers): [https://cheatsheetseries.owasp.org/](https://cheatsheetseries.owasp.org/)
4. **IETF RFC 8996** (Deprecating TLS 1.0 and TLS 1.1, 2021): [https://datatracker.ietf.org/doc/html/rfc8996](https://datatracker.ietf.org/doc/html/rfc8996)
5. **IETF RFC 8017** (PKCS #1: RSA Cryptography Specifications Version 2.2, OAEP and PSS, 2016): [https://datatracker.ietf.org/doc/html/rfc8017](https://datatracker.ietf.org/doc/html/rfc8017)
6. **NIST SP 800-38D** (Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode, AES-GCM): [https://csrc.nist.gov/publications/detail/sp/800-38d/final](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
7. **NIST SP 800-218** (Secure Software Development Framework, SSDF v1.1): [https://csrc.nist.gov/publications/detail/sp/800-218/final](https://csrc.nist.gov/publications/detail/sp/800-218/final)
8. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving): [https://datatracker.ietf.org/doc/html/rfc3227](https://datatracker.ietf.org/doc/html/rfc3227)
9. **Brazilian General Data Protection Law (LGPD)** (Law No. 13.709/2018, Brazil): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
10. **OWASP CycloneDX 1.5 Specification** (SBOM): [https://cyclonedx.org/specification/overview/](https://cyclonedx.org/specification/overview/)
11. **SPDX 2.3 Specification** (ISO/IEC 5962:2021 / Linux Foundation): [https://spdx.github.io/spdx-spec/v2.3/](https://spdx.github.io/spdx-spec/v2.3/)
12. **Package URL (`purl`) Specification**: [https://github.com/package-url/purl-spec](https://github.com/package-url/purl-spec)
13. **SLSA (Supply-chain Levels for Software Artifacts)**: [https://slsa.dev/](https://slsa.dev/)
14. **OpenSSF Best Practices Badge Program**: [https://www.bestpractices.dev/](https://www.bestpractices.dev/)
