# sys-inspector - eBPF-based System Inspector and Audit Tool

**Language / Idioma:** English | [Português](README.pt-BR.md)

[![OBS Build Status](https://build.opensuse.org/projects/home:mariosergiosl:sys-inspector/packages/sys-inspector/badge.svg)](https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector)
[![PyPI version](https://img.shields.io/pypi/v/sys-inspector.svg)](https://pypi.org/project/sys-inspector/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-green.svg?logo=linux&logoColor=white)](https://www.kernel.org/)
[![GitHub Stars](https://img.shields.io/github/stars/mariosergiosl/sys-inspector?style=social)](https://github.com/mariosergiosl/sys-inspector/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/mariosergiosl/sys-inspector?style=social)](https://github.com/mariosergiosl/sys-inspector/network/members)
[![GitHub Release](https://img.shields.io/github/v/release/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/mariosergiosl/sys-inspector/ci.yml?branch=main)](https://github.com/mariosergiosl/sys-inspector/actions)
[![Issues](https://img.shields.io/github/issues/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/issues)
[![Code Size](https://img.shields.io/github/languages/code-size/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector)
[![Last Commit](https://img.shields.io/github/last-commit/mariosergiosl/sys-inspector)](https://github.com/mariosergiosl/sys-inspector/commits/main)
![Code Quality](https://github.com/mariosergiosl/sys-inspector/actions/workflows/ci.yml/badge.svg)

**Sys-Inspector** is an advanced observability and forensic tool powered by **eBPF** (Extended Berkeley Packet Filter).

Unlike traditional tools that poll `/proc` periodically, Sys-Inspector hooks directly into the Linux Kernel to capture events (process execution, file I/O, network connections) in real-time.

## Features (v2.0.0)

* **New in v2.0.0 - Interface in Brazilian Portuguese, and in English:** Every screen, the login, the Packages page, the 3-layer view and the agent report take their labels from one catalog, including sentences with a value in the middle. Collected data is never translated, and CSV and JSON keep the base text.
* **New in v2.0.0 - Installation manual by role and architecture map:** [docs/en/installation.md](docs/en/installation.md) and [docs/en/architecture.md](docs/en/architecture.md).
* **New in v2.0.0: Two probe engines, CO-RE first:** On a kernel with BTF (5.8 or newer) the agent loads a prebuilt CO-RE object through libbpf, with no compiler and no kernel headers on the host; on an older kernel, or when CO-RE fails to load, it falls back to BCC. The report says which engine made each capture and why. A comparison mode runs both engines on the same window and counts the events of each, for lab validation. Seven new probes in both engines: execveat, process_vm_writev, kexec_file_load, setuid or setgid bit (chmod), io_uring_setup and userfaultfd. The idle agent sends a fixed-size heartbeat (host vitals, agent health, watched-file alarms, socket counters) that can start a capture, with per-agent escalation settings and retention per capture type.
* **New in v2.0.0: Vulnerabilities by what is running:** The server crosses each capture's package inventory with the SUSE OVAL of the host product, EPSS and the CISA KEV, and ranks by what is in use and exposed. New tabs show collection and custody against RFC 3227, ISO/IEC 27037 and NIST SP 800-86, and the D3FEND response and the NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001 and PCI DSS controls of each ATT&CK technique. A three-layer page links fact, response and governance; a packages page shows the full inventory and downloads the SBOM (CycloneDX 1.5, SPDX 2.3); a Fontes screen lists the stored data. The self-signed certificate now carries the host names and addresses.
* **Changed in v1.4.1 - Every empty field says what it is:** No screen shows a bare dash any more. The report's "looked and found nothing" state reads "nada encontrado" (nothing found), and other empty cells say what happened in their context, such as "sem captura" for an hour without captures. The referral block of every finding is now "Encaminhamento para analise".
* **Fixed in v1.4.0 - The signing identity survives a redeploy on a correctly configured agent:** Three defects found in the lab inside the 1.3.0 fix: the inheritance failed on agents holding only the analyst public key, declaring half of the key pair regenerated the other half, and an agent without the analyst private key was refused at startup. `verify_tls` is now documented in `conf/config.yaml`.
* **New in v1.4.0 - Finding the capture that matters:** The navigation bar shows each capture's type, and a capture taken while the test scenario runs is marked as such however it was started. The SSH and container badges no longer light up on host processes, and the interface now says Hosts and Report, with capture (agent) distinct from collection (server).
* **New in v1.3.0 - A signing identity that survives a redeploy:** The key that signs captures now lives where state lives, next to the database, and is inherited from the old location rather than regenerated. Every capture carries the fingerprint of the key that signed it and says how that key got there. A new key is legitimate; being born silently is not, because the same agent signing with two keys and nothing explaining it is exactly what the opposing side looks for.
* **New in v1.3.0 - An agent that can actually be idle:** Off by default. When on, the heavy capture stops running every cycle and happens for a reason: the declared cadence, an analyst command, or the agent's first cycle. A cycle that does not capture writes down why, with the time remaining, so an idle agent never looks like a stuck one.
* **New in v1.2.0 - The report as an exhibit:** It downloads as a file named after the host and the moment of COLLECTION, always complete, built by the same code path that draws the screen, and without the navigation bar, because a dead button in a forensic document is worse than no button. The bar itself now moves between captures (previous, next, latest, "capture N of M"), and an arrow with nowhere to go stays visible and dimmed rather than vanishing: the edge of the collection is information.
* **New in v1.2.0 - Absence answers, on screen:** A filter matching nothing says how many processes it examined instead of just emptying the tree, and the jump to the process now appears on every finding that concerns one, not only on those whose reported path happens to be running. When the process is gone from the capture, the screen says so.
* **New in v1.1.0 - Directed acquisition and referral:** A suspect file or memory region is hashed, excerpted and, when it fits the declared byte budget, copied - always recording the hash SCOPE, so a partial hash is never read as identifying the whole object. Every finding can also state which in-depth analysis concludes what it cannot, why, and on which object: the tool collects enough to identify and direct, never the mass that proves, and that is only honest when it says who finishes the job.
* **New in v1.1.0 - Rootkit hunting and container escape:** Crosses the three kernel module lists with the taint flags, judges every library in `/etc/ld.so.preload` by package provenance, and follows `mount` and `pivot_root` - the step that turns a broken namespace into host access. TLS SNI completes "who with" where DNS does not reach (cache, fixed IP, DoH).
* **New in v1.1.0 - A single execution path:** Agent and server, nothing else. For one machine, install both on the same host. HTTPS is the only transport; the plaintext path was removed from the code rather than switched off.
* **New in v1.1.0 - A report built for the tree:** The inventory block collapses to give the process tree the screen, columns resize by dragging the divider in the header, and the tree scrolls in both axes with the header staying put. Every detail block is always present, in one of three states: a value, "looked and found nothing", or "not captured by this capture".
* **New in v1.0.0 - Answer contract per finding:** Every finding declares its **confidence** (confirmed / probable / heuristic), so a heuristic is never shown as a fact, and its **custody** (what was preserved of the artifact). The forensic report reads as an investigation: a "how to read" strip (Findings -> Processes -> ATT&CK), a severity legend with the operator action, tooltips on every evidence field, and clickable pivots in both directions between a finding and its ATT&CK technique.
* **New in v1.0.0 - Distributed hosts:** Pull-model agents forward encrypted captures to a central server (store-and-forward outbox, prioritized ingestion, audited command queue, per-agent capabilities, HTTPS). The Manager shows each command's progress as a live stepper.
* **New in v1.0.0 - Runtime and anti-forensic detection:** Hidden processes, thread-count divergence, W+X memory, on-disk binary replacement, untrusted libraries, and immutable files in writable directories.
* **Forensic Findings:** Every collector emits normalized findings on a single severity scale (Info to Critical), each carrying the source that produced it, the MITRE ATT&CK technique, the raw evidence and a recommended action.
* **Persistence Enumeration:** Answers the first question after a suspected compromise, how would an intruder survive a reboot: systemd units, cron/at jobs, startup and profile scripts, `/etc/ld.so.preload`, kernel module autoload, udev rules, PAM stacks and per-user `authorized_keys`. Baseline items stay informational; severity rises only on real indicators such as execution from user-writable paths, world-writable files, hidden names or recent modification.
* **Hosts Dashboard (Manager):** Monitor multiple infrastructure nodes from a single centralized web interface.
* **Forensic Time Machine:** Pause live execution and travel back in time to inspect historical snapshots stored in SQLite.
* **Kernel-Level Visibility:** Uses eBPF kprobes/tracepoints for zero-blindspot monitoring.
* **Deep Forensics:**

  * **Real-time MD5 Hashes:** Calculates hashes of executed binaries instantly.
  * **Context Awareness:** Detects SSH origin IPs, Sudo users, and Tmux sessions.
  * **Recursive Alert Bubbling:** Child process anomalies (e.g., Unsafe Libs, Net Errors) propagate warnings up to the parent process in the tree view.
* **Topology & Infrastructure:**

  * **Storage Topology:** Hierarchical view of Disks -> Partitions -> LVM -> Mount Points with HCTL info.
  * **Network Topology:** Auto-detection of Gateway, DNS servers, and Interfaces.
* **Enterprise Reporting:**

  * Generates self-contained, interactive **HTML Dashboards**.
  * **Custom Logo Support:** Embeds your organization's logo automatically.
  * **Visual Badges:** Instant identification of `[SSH]`, `[SUDO]`, `[UNSAFE]`, `[NET ERR]`.
  * **Active-state Toolbar:** The report toolbar highlights the sort and filter currently applied.
* **Dashboard Security:**

  * **HTTPS always:** It is the server's only transport (D-033). Zero manual PKI, a self-signed pair is generated on first start; operator-provided certificates are honored. If TLS cannot be enabled, the server does not start.
  * **Dashboard login, always on:** several users, three profiles, sessions kept on the server, optional second factor and corporate login (OIDC).
  * Details in the "Dashboard Security" section below.

## Requirements

* Linux Kernel 4.15+.
* Root privileges (`sudo`).
* Python 3.6+.
* Probe engine, one of the two (the agent picks at start, CO-RE first):
  * CO-RE: kernel with BTF (`/sys/kernel/btf/vmlinux`, 5.8 or newer) and `libbpf1` (1.0 or newer). No compiler and no kernel headers on the host.
  * BCC: `python3-bcc` plus the headers of the running kernel (`kernel-devel` on SLE and openSUSE).
* `iproute2` (for `tc` command, required only for Chaos Maker).
* Additional Python libs: `werkzeug` (server), `cryptography`, `pyyaml`.

## Installation (PyPI)

Step by step for each role (packages, analyst keys, server certificate, agent):
[docs/en/installation.md](docs/en/installation.md). Module map: [docs/en/architecture.md](docs/en/architecture.md).

Works on any Linux distribution with Python 3.6+.

```bash
    pip install sys-inspector
```

## Installation (RPM / openSUSE)

You can install **Sys-Inspector** directly via `zypper` using the openSUSE Build Service repository.

1. **Add the Repository:**

```bash
    zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/15.6/home:mariosergiosl:sys-inspector.repo
```

1. **Refresh and Accept GPG Key:**
   During the refresh, you will be asked to trust the repository GPG key.

**Fingerprint:** 7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC

```bash
    zypper refresh
    # Type 'a' to trust always when prompted.
```

1. **Install the Package:**

```bash
    zypper install sys-inspector
```

1. **Run:**
   Once installed, the command is available globally:

```bash
    sys-inspector
```

## Screenshots

![Hosts screen](https://raw.githubusercontent.com/mariosergiosl/sys-inspector/v1.4.1/docs/Capturas/01_hosts/hosts.jpg)

![Captures / Collections calendar, one day](https://raw.githubusercontent.com/mariosergiosl/sys-inspector/v1.4.1/docs/Capturas/03_capturas_coletas/dia_horas_e_lista.jpg)

![Report, finding with the referral for analysis](https://raw.githubusercontent.com/mariosergiosl/sys-inspector/v1.4.1/docs/Capturas/07_relatorio/achado_encaminhamento_para_analise.jpg)

Every screen, with the text of each tooltip, is in [docs/Capturas](https://github.com/mariosergiosl/sys-inspector/blob/main/docs/Capturas/README.md).

## Usage

Sys-Inspector is orchestrated via the `main.py` entry point (or globally as `sys-inspector`). It supports multiple execution modes.

The tool has a single path: an **agent** that collects and a **server** that
receives and renders. For a single machine, install both on the same host.

### 1. Server (dashboard)

Receives captures from the agents and serves the Manager dashboard (the host list).

```bash
    sudo sys-inspector --mode server
    # Access the dashboard at https://localhost:8080
    # TLS is on by default; a self-signed pair is generated on first start,
    # so the browser will warn about the unknown issuer.
```

### 2. Agent (collector)

Collects, encrypts, stores and forwards to the server configured in
`daemon.server_ip`.

```bash
    sudo sys-inspector --mode daemon
```

### 3. One-off run (no server)

A single capture cycle, kept locally. This is the shortest way to try the tool:
no keys to exchange, no token, no second process.

```bash
    sudo sys-inspector --mode daemon --once
```

### 4. Custom Logo

To include your company logo in the report header, simply place a PNG file at the following path:

```bash
    /etc/sys-inspector/logo.png
```

The application will automatically detect, resize (max-height: 40px), encode it to Base64, and embed it in the HTML.

### 5. Server database: SQLite or PostgreSQL

The server keeps the captures, the ingestion queue, the commands and the
timeline in SQLite by default. PostgreSQL is an option of the server only, set
in `storage`; the agent always keeps its local queue in SQLite.

```yaml
storage:
  type: "postgresql"
  postgresql_dsn: "postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass"
  # The folder of sqlite_path keeps the local state (.agent_id).
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"
```

- The password never goes in `config.yaml`: it comes from the `passfile=` file
  (`.pgpass` format, mode 0600), from `PGPASSWORD` or from `~/.pgpass`.
- The driver is `psycopg2` (`python3-psycopg2` on openSUSE and SLES). Without it,
  a `postgresql` storage is refused at start with a clear message.
- The schema is created on the first start, as with SQLite.
- To move an existing server, or to have the same data on both engines, copy
  the SQLite file with `tools/copiar_sqlite_para_postgres.py`. The copy keeps
  the original ids, compares row count and SHA-256 of every table on both
  sides, and exits 0 only when all of them match. It refuses a destination
  that already has data, unless `--substituir`.

```bash
    sudo python3 tools/copiar_sqlite_para_postgres.py \
        --origem /var/lib/sys-inspector/sys_inspector.db \
        --destino 'postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass'
```

- One difference between the engines: on PostgreSQL an insert refused as a
  duplicate still consumes a number of the id sequence, so ids may skip. The
  custody chain links captures by digest, not by id.
- `containers/server/docker-compose.yml` starts the server with a PostgreSQL
  container (see `containers/server/README.md`).

### 6. Vulnerabilities, controls and SBOM (server)

The server crosses each capture with data it stores; the agent only sends its
package inventory (`packages.enabled` in `config.yaml`) and never reaches the
internet. The data is downloaded or imported on the server by command, with the
same `--config` as the running server, and is not shipped in the package:

```bash
    # EPSS, KEV and the SUSE OVAL of each product the agents run
    sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6 suse.linux.enterprise.15-sp6
    # Without internet: import a file instead (oval needs --vuln-produto)
    sudo sys-inspector --mode server --vuln-importar opensuse.leap.15.6.xml.gz --vuln-tipo oval --vuln-produto opensuse.leap.15.6
    # Control mappings: CTID (ATT&CK to NIST SP 800-53 and CIS), NIST OLIR (CSF 2.0), MITRE D3FEND
    sudo sys-inspector --mode server --controles-baixar
    # What is stored
    sudo sys-inspector --mode server --vuln-situacao --controles-situacao
```

- The priority rule (`imediata`, `alta`, `planejar`, `conferir`) and its two
  thresholds are in the `vulnerability` section of `config.yaml`.
- In the report: the Vulnerabilities, Coleta e Custodia and Controles e
  Resposta tabs; in the report bar, **Visao em 3 camadas** (fact, response and
  governance linked by technique, process and CVE) and **Pacotes / SBOM** (full
  inventory, CycloneDX and SPDX downloads). The **Fontes** screen of the
  dashboard lists each stored base with its date, SHA-256, origin and
  attribution.
- What is not evaluated says so on screen ("nao avaliado"), never a blank.

### 7. Integrations and operations (server)

- **Read-only API** under `/api/pub/v1` (`/hosts`, `/captures`,
  `/captures/<id>`, `/findings`), JSON, authenticated only by a token sent as
  `Authorization: Bearer <token>`. Each user creates and revokes tokens on the
  **Conta** screen; an admin can revoke all tokens of a user, and deactivating
  a user or forcing a password change also stops the tokens. More than 20
  refused attempts in 60 s from one address answer 429.
- **Prometheus metrics** at `/metrics`, with the same token; the **Saude**
  screen shows the same numbers in a table.
- **SIEM**: findings sent as CEF over syslog (UDP, TCP or TLS), section `siem`
  of `config.yaml`, off by default. Sending runs on a background queue and
  never holds the ingestion.
- **STIX 2.1**: the report bar downloads the findings of a capture as a STIX
  bundle (`/stix/<uuid>?capture=<id>`).
- **Labels** per host (environment, criticality, owner), edited from the
  label icon on the Hosts row (admin and analista) and used as filters on
  the Hosts screen.
- **Host logs on the timeline**: journald and auditd entries of the capture
  window, with passwords and tokens masked (`forensics.host_logs`).
- **Alert links** use `network.public_url`; set it to the name the dashboard
  is reached by.
- **Backup and restore**, with the server running for the backup:

```bash
    sudo sys-inspector --mode server --backup /var/backups/sys-inspector
    sudo sys-inspector --mode server --backup-check ARQUIVO.tar.gz
    # Restore test that leaves the server untouched
    sudo sys-inspector --mode server --restore ARQUIVO.tar.gz --restore-root /var/tmp/teste
```

  The archive (0600) carries the configuration, the SQLite database, keys,
  certificates and secret files, each with its SHA-256; restore checks them
  all before writing, never overwrites without `--force` and keeps the
  replaced file beside it with a date suffix. PostgreSQL is backed up with
  `pg_dump`.

- **Cold archive**: the encrypted content of old captures leaves the database
  for a `.tar.gz` and the database keeps the custody record, so the chain
  stays verifiable:

```bash
    sudo sys-inspector --mode server --archive-cold /srv/arquivo --archive-older-than 180
    sudo sys-inspector --mode server --archive-check ARQUIVO.tar.gz
    sudo sys-inspector --mode server --archive-restore ARQUIVO.tar.gz
```

- **Agent signature and external timestamp**: the server keeps each agent's
  signing public key and checks the signature of every custody record; a
  capture signed with another key is flagged and never replaces the registered
  key. The RFC 3161 timestamp is optional (`custody.tsa` in `config.yaml`, off
  by default) and is checked offline against the TSA certificate:

```bash
    sudo sys-inspector --mode server --register-agent-key UUID agent_public_key.pem
    sudo sys-inspector --mode server --list-agent-keys
    sudo sys-inspector --mode server --approve-agent-key UUID
```

### 8. Compliance (OpenSCAP) and collections that need packages

The agent evaluates a host with OpenSCAP only when asked, from the Action
icon on the Hosts screen or from the host **Compliance** screen (the request
asks for confirmation). It needs `oscap` and the SCAP content of the
distribution on the host:

| Family                                    | Install command                                          |
| ----------------------------------------- | -------------------------------------------------------- |
| SUSE                                      | `zypper install openscap-utils scap-security-guide`    |
| RHEL, Rocky, Alma, Oracle, Fedora, Amazon | `dnf install openscap-scanner scap-security-guide`     |
| Debian                                    | `apt install openscap-scanner ssg-base ssg-debian`     |
| Ubuntu                                    | `apt install openscap-scanner ssg-base ssg-debderived` |

The **Capabilities** screen shows, per host, whether `oscap`, the SCAP content
and the YARA module (`python3-yara`) are present and, when not, the command
for that host. A content package can be installed without the file of the
distribution version (measured on Debian 13 and Ubuntu 24.04); the screen says
so and lists the files present. In that case `daemon.scap.datastream` in the
agent `config.yaml` points to a file of the nearest version, with rules of
another version and an approximate result.

### 9. Reports (server)

The **Relatorios** screen of the dashboard (`/relatorios`) lists 26 reports and
two exchange formats in seven sections (management, audit and GRC, SOC,
vulnerabilities, operations, forensics, exchange). Each card says what the
report is for, the standards it supports and the teams that use it (Blue, Red
and Gray Team, plus the audience of the section); the **Time** filter shows only
the cards of one team, and each section folds, with the state kept in the
browser. The filters at the top (host, environment, criticality, owner,
OpenSCAP profile, period in UTC) apply to the report of the clicked button;
every report states which filters it used and which do not apply.

- Outputs: HTML (one layout, with scope, date, version and SHA-256; the PDF comes
  from the browser print), CSV (UTF-8 with BOM, protected against formulas) and
  JSON; STIX 2.1, OCSF (`.jsonl`) and CASE/UCO (`.jsonld`) for exchange.
- HTML tables stop at 200 rows, with links to the full CSV and JSON.
- Reports that decrypt captures record each access in the evidence access log.
- Vulnerability counts per capture live in an index (counts in clear, detail
  encrypted with the analyst public key). Purged or archived captures keep the
  counts and lose the detail.

```bash
    # List the catalog
    sudo sys-inspector --mode server --report-list
    # Generate a report from the command line
    sudo sys-inspector --mode server --report vulnerabilidades --report-format csv --report-output /root/vuln.csv
    # Fill the vulnerability index with every capture not yet indexed
    sudo sys-inspector --mode server --report-index
```

## Dashboard Security (Authentication & HTTPS)

HTTPS is mandatory: the server has no plaintext path and refuses to start if TLS fails. Responses use TLS 1.2 at minimum and carry the `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control: no-store, no-cache, must-revalidate`, `Strict-Transport-Security`, `Permissions-Policy` and cross-origin isolation headers. The dashboard login is always on, including on 127.0.0.1; the certificate and key are read from `server.ssl_cert` and `server.ssl_key` and, when absent, from `network.ssl_cert` and `network.ssl_key`.

### Dashboard login

The login is always on and has no switch. On the first start, `network.auth` (`username` and
`password_hash`, made with `python3 tools/gen_password.py`) becomes the local emergency administrator; without it,
`admin` is created with a random password written to a 0600 file (`network.auth.initial_password_file`, by default
`dashboard-password` next to the server certificate). `network.auth.enabled: false` is ignored and logged. The agent
routes keep the agent credential. See [docs/en/dashboard_security.md](docs/en/dashboard_security.md).

### HTTPS (TLS)

TLS is always on; there is no switch. The pair is read from `server.ssl_cert`
and `server.ssl_key`. When the files are missing, a self-signed pair is
generated on the first start, issued to the host FQDN, with the short name,
`localhost`, `127.0.0.1`, `::1`, the host addresses and the names in
`server.tls_san` in the SAN, valid for 398 days (browsers warn about the
unknown issuer, which is expected):

```yaml
    server:
      ssl_cert: "/etc/sys-inspector/server_cert.pem"
      ssl_key: "/etc/sys-inspector/server_key.pem"
      tls_san: ["sys-inspector.example.lab"]   # names the host does not know
```

To issue a new self-signed pair (new address, name added, expiry), run
`sudo sys-inspector --mode server --regen-tls-cert` and restart the server; the
previous pair is kept with a date suffix and goes back in place if the new one
cannot be issued.

**Certificate signed by your CA (recommended).** Place your certificate and key
at the configured paths and they are used instead of generating one. The path
validated in the lab: generate the key and the request on the server (the key
never leaves it), have the CA sign it with the server name, the host name and
the address in the SAN and the `serverAuth` extended usage, install the pair
and restart.

```bash
    openssl req -new -newkey rsa:3072 -sha256 -nodes \
        -keyout server_key.pem -out server.csr -subj "/CN=sys-inspector.example.lab" \
        -addext "subjectAltName=DNS:sys-inspector.example.lab,IP:192.0.2.10"
```

On each agent, trust the CA in the system store (on SLE and openSUSE:
`/etc/pki/trust/anchors/` and `update-ca-certificates`), set `daemon.server_ip`
to the name in the certificate and `daemon.verify_tls: true`. With
`verify_tls: false` the agent still encrypts, but does not check whom it talks
to, and says so in its log.

See [docs/en/dashboard_security.md](docs/en/dashboard_security.md) for details.

## Chaos Engineering (Testing Tool)

Included in `tools/chaos_maker.sh` is a stress testing tool designed to validate the inspector's detection capabilities.

**⚠️ WARNING: DO NOT RUN ON PRODUCTION SYSTEMS.**
This script uses `tc` (Traffic Control) to purposefully degrade network quality (packet loss/latency) and consumes CPU/Disk resources.

### Capabilities

* **Network Degradation:** Injects 100ms latency and 20% packet loss to trigger `[NET ERR]` alerts in the report.
* **Process Anomalies:** Hides processes in `/dev/shm` to trigger `[WARN]` alerts.
* **Unsafe Library Loading:** Forces loading of dynamic libraries from `/tmp` via a Python script to trigger `[UNSAFE]` alerts.
* **Disk Stress:** Generates high I/O throughput to test IO accounting.

### How to Run

```bash
    sudo ./tools/chaos_maker.sh
```

To Stop: Press Ctrl+C. The script traps the signal and automatically cleans up the network rules (tc qdisc del) and temporary files.

### Project Structure

```bash
    ├── conf/                  # Configuration and Cryptographic Keys
    ├── data/                  # SQLite Persistence and Agent IDs
    ├── docs/                  # Narrative documentation (docs/en, docs/pt-BR)
    ├── scripts/               # Development helpers (formatting, venv, test runner)
    ├── src/
    │   ├── collectors/        # eBPF Engine and Process Tree Builders
    │   ├── controllers/       # Agent (daemon) and server
    │   ├── core/              # Database and Crypto Logic
    │   ├── exporters/         # HTML and Web Assets
    │   ├── probes/            # C eBPF source code
    │   ├── storage/           # Storage interface and handlers
    │   └── utils/             # Configuration loaders
    ├── tests/                 # Automated test suite (pytest)
    ├── tools/                 # Operational tools (chaos_maker, setup_env, key/password generation)
    └── main.py                # Unified Entry Point
```

## License

Sys-Inspector is free software distributed under the **GNU Affero General Public
License v3.0 only (AGPL-3.0-only)**. See [LICENSE.md](LICENSE.md) for the full text.

The AGPL was chosen because Sys-Inspector can be operated as a network service
(multi-agent server and web dashboard). If you run a modified version and make it
available to users over a network, you must offer those users the corresponding
source of your modified version.

The license covers the source code only. **"Sys-Inspector" and its logo are
trademarks** and are not licensed with the code; see [TRADEMARK.md](TRADEMARK.md)
and [NOTICE](NOTICE).

## Commercial Licensing, Support & Services

The Sys-Inspector v2.0.0 core is open source under the AGPL-3.0-only: it can be
used freely, including in internal environments and audits.

- **Commercial license (dual licensing):** for companies, integrators and MSSPs
  that need to embed or offer Sys-Inspector without the AGPL-3.0-only obligations.
- **Optional services:** assisted deployment, support with SLA, customization of
  reports and standards, and training.

Contact: [sys-inspector@nordico.club](mailto:sys-inspector@nordico.club).
