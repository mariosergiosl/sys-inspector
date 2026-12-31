# Installation, Configuration, and Operations Guide

> Complete guide to deployment, role-based configuration, key and certificate provisioning (TLS, mTLS, and agent signing), RFC 3161 timestamping, external database updates, backup, cold archiving, and ongoing maintenance of Sys-Inspector `v2.1.0`.

**Language / Idioma:** English | [Português](../pt-BR/manual-instalacao-configuracao.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.8` |
| Date | 2026-12-31 |
| Status | Published (`v2.1.0`) |

## Revision History

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Initial Installation, Configuration, and Operations Guide for `v2.0.0` (`a887d8a`), covering multi-distribution packaging across the 13 v2.0.0 distributions (RPM/OBS, DEB/`packaging/obs`, PyPI, and OCI), `init-server`/`init-agent`, RBAC/TOTP/OIDC, mTLS, `chaves_agentes.py`, `carimbo_tempo.py` (RFC 3161), OVAL/controls databases, `--backup`/`--restore`, and `--archive-cold`. |
| 2.1 | 2026-12-08 | Mario Luz | Incorporated exact commands validated in the OBS installation test (`4e113d7`): Debian/Ubuntu repositories (`curl`, `gpg`, `Release.key`, `Debian_13`/`xUbuntu_24.04`), RPM repositories (`RockyLinux_9`, `AlmaLinux_10`, `Fedora_45`, `AmazonLinux_2023`, `--enablerepo=crb`, `--enablerepo=ol9_codeready_builder`), installed RPM GPG check (`rpm -q --qf`), SLES 15 SP7 note (uses `SLE_15_SP6` package due to `libexpat1`), default package port `8080`, initial password in `/etc/sys-inspector/dashboard-password`, and direct `/etc/sys-inspector/config.yaml` agent setup. |
| 2.2 | 2026-12-15 | Mario Luz | SLES 15 SP7 installs from its own `15.7` OBS repository. |
| 2.3 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets with the test of each, container images and release files updated; agent enrollment with the server container (`SI_TLS_SAN`, `--bundle-out`) in section 2.4. |
| 2.4 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.5 | 2026-12-23 | Mario Luz | Section 5.4, Settings screen; RFC 3161 timestamp step by step, with FreeTSA and DigiCert walkthroughs, and correction: the TSA address may also be `http`; refusal of an agent key. Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.6 | 2026-12-24 | Mario Luz | Section 8.1: period of the Timeline events. |
| 2.7 | 2026-12-29 | Mario Luz | Section 4.3: mTLS recommended, renewal, revocation and agent CA. Section 8: restore refuses a database in use, and the cold archive reaches the disk before the database changes. |
| 2.8 | 2026-12-31 | Mario Luz | Section 3: indexes made at the first start of the server after the upgrade. |

## Related Documents

The table below connects this operational guide to the specialized references in the documentation suite.

| Document | Relationship to this guide |
| --- | --- |
| [Quick Start Guide](quick-start.md) | Condensed steps to bring up a first environment in minutes. |
| [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md) | Port matrix, 11 official external URLs, directory and permission map, illustrated topologies, and disk sizing formulas. |
| [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) | C4 model, trust boundaries, STRIDE, HTTP controls, and license/security governance. |
| [Analyst and Web Interface Manual](report-interface.md) | Daily operation of the dashboard screens after deployment. |
| [Public API and SIEM/SOAR Integrations Reference](api-and-integrations.md) | Configuration of `/api/pub/v1/` tokens, Syslog CEF, Prometheus `/metrics`, and exporters. |
| [Reporting Engine Catalog and Architecture](reporting-engine.md) | Operational use of the 28 reports in `/relatorios` and via `--report`. |

---

## Table of Contents

1. [Role Separation and Installation Channels](#1-role-separation-and-installation-channels)
2. [Installation on the 15 OBS Targets (RPM, DEB, OCI, and PyPI)](#2-installation-on-the-15-obs-targets-rpm-deb-oci-and-pypi)
3. [Initial Provisioning (`init-server` and `init-agent`)](#3-initial-provisioning-init-server-init-agent-and-direct-configuration)
4. [Security Configuration: TLS, RBAC, TOTP, OIDC, and mTLS](#4-security-configuration-tls-rbac-totp-oidc-and-mtls)
5. [Agent Signing Key Management and RFC 3161 Timestamping](#5-agent-signing-key-management-and-rfc-3161-timestamping)
6. [Delivering Custom Files (YARA and OpenSCAP)](#6-delivering-custom-files-yara-and-openscap)
7. [Managing External Databases (OVAL, EPSS, KEV, and Controls)](#7-managing-external-databases-oval-epss-kev-and-controls)
8. [Operational Routines: Retention, Backup, Restore, and Cold Archiving](#8-operational-routines-retention-backup-restore-and-cold-archiving)
9. [Troubleshooting Common Failures](#9-troubleshooting-common-failures)
10. [`conf/config.yaml` Key Reference](#10-confconfigyaml-key-reference)
11. [References](#11-references)

---

## 1. Role Separation and Installation Channels

Sys-Inspector splits its dependencies into three subpackages (`sys-inspector.spec` and `packaging/obs/`) to keep the attack surface minimal on every machine:

| Subpackage | Where to install | Exclusive dependencies |
| --- | --- | --- |
| `sys-inspector` (base) | All hosts | `python3` (`3.6` to `3.14`), `python3-cryptography`, `python3-PyYAML`, directories `/etc/sys-inspector`, `/var/lib/sys-inspector`, `/var/log/sys-inspector`. |
| `sys-inspector-agent` | Monitored Linux hosts | CO-RE eBPF object (`base_trace.bpf.o`), `libbpf1`, `binutils` (and `python3-bcc` on kernels without BTF), and the test scenario `chaos_maker.sh`; no web server installed. |
| `sys-inspector-server` | Central server (SLES / openSUSE) | `python3-Werkzeug` and `sys-inspector-server.service` unit; no eBPF components or kernel headers. |

After installing an agent, run the test scenario once on it (operator manual, section 5) to measure what the collection sees on that host.

The **server** role is packaged natively on **SLES and openSUSE** and distributed universally as an **OCI container** (`containers/server/Containerfile` + `docker-compose.yml` with PostgreSQL 16). The **agent** role is packaged in RPM and DEB for the 15 OBS targets of section 2 and is also available as a CO-RE container (`containers/agent/Containerfile`).

---

## 2. Installation on the 15 OBS Targets (RPM, DEB, OCI, and PyPI)

All RPM and DEB packages published on the **openSUSE Build Service (OBS)** are signed with the project GPG key (`7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC`, `Key ID 9f8d1ac9e2beeabc`). The server RPM package starts the HTTPS dashboard on **default port `8080`** (`network.bind_port`), whereas `docker-compose.yml` publishes port **`8443`**. The release project publishes 15 repositories, one per target; Oracle Linux 9 uses the `RockyLinux_9` repository, and SLES 15 SP7 uses `15.7`. Roles, eBPF engine and OVAL feed per distribution are in the [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md), and the measurements in the [Test Matrix](test-matrix.md).

| Repository | Distribution | Package manager | Architectures | Tested |
| --- | --- | --- | --- | --- |
| `15.3` | openSUSE Leap 15.3 | zypper | x86_64 | package install; agent on VM (BCC engine) |
| `15.5` | openSUSE Leap 15.5 | zypper | x86_64 | package install |
| `15.6` | openSUSE Leap 15.6 | zypper | x86_64 | package install; agent (CO-RE and BCC) and server on VM |
| `15.7` | SLES 15 SP7 | zypper | x86_64, aarch64 | package install; agent on VM |
| `16.0` | openSUSE Leap 16.0 | zypper | x86_64, aarch64 | package install |
| `openSUSE_Tumbleweed` | openSUSE Tumbleweed | zypper | x86_64 | package install |
| `SLE_15_SP6` | SLES 15 SP6 | zypper | x86_64 | package install |
| `SLES_16.0` | SLES 16.0 | zypper | x86_64 | package install; agent on VM |
| `SLES_16.1` | SLES 16.1 | zypper | x86_64 | package install; agent on VM |
| `Debian_13` | Debian 13 (trixie) | apt | x86_64 | package install; agent on VM |
| `xUbuntu_24.04` | Ubuntu 24.04 LTS | apt | x86_64 | package install; agent on VM |
| `RockyLinux_9` | Rocky Linux 9, Oracle Linux 9 | dnf | x86_64 | package install; agent on VM (both) |
| `AlmaLinux_10` | AlmaLinux 10 | dnf | x86_64 | package install; agent on VM |
| `Fedora_45` | Fedora 45 | dnf | x86_64 | package install; agent on VM |
| `AmazonLinux_2023` | Amazon Linux 2023 | dnf | x86_64 | package install; agent on VM |

"Package install" means the packages of the repository installed in a container of the distribution with the commands below (agent and server on the zypper repositories, agent on the others), with `sys-inspector --version` run after it; the RPM signature was checked against the project key, and on Debian and Ubuntu apt checked the repository signature (2026-12-18, packages 2.1.0). "On VM" rows are the runs of the [Test Matrix](test-matrix.md).

### 2.1 SUSE / openSUSE (zypper)

Use the OBS repository matching your distribution version (`15.3`, `15.5`, `15.6`, `15.7` for SLES 15 SP7, `16.0` for openSUSE Leap 16.0, `openSUSE_Tumbleweed`, `SLE_15_SP6`, `SLES_16.0`, or `SLES_16.1`; do not reuse the `15.6` repository across different releases).

```bash
# Replace <REPO> with 15.3, 15.5, 15.6, 15.7, 16.0, openSUSE_Tumbleweed, SLE_15_SP6, SLES_16.0, or SLES_16.1
sudo zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/<REPO>/home:mariosergiosl:sys-inspector.repo
sudo zypper refresh

# On the central server:
sudo zypper install sys-inspector-server

# On monitored hosts (agent):
sudo zypper install sys-inspector-agent
```

On systems with a kernel lacking BTF (such as openSUSE Leap `15.3`), the `sys-inspector-agent` package automatically requires `python3-bcc` and the kernel headers.

### 2.2 Red Hat Family, Oracle Linux, Fedora, and Amazon Linux 2023 (dnf)

On RPM systems outside SUSE, create `/etc/yum.repos.d/sys-inspector.repo` with `baseurl`, `gpgcheck=1`, and `gpgkey` pointing to the distribution repository (`RockyLinux_9` for Rocky Linux 9 and Oracle Linux 9, `AlmaLinux_10`, `Fedora_45`, or `AmazonLinux_2023`):

```ini
[sys-inspector]
name=Sys-Inspector OBS Repository
baseurl=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/
enabled=1
gpgcheck=1
gpgkey=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/repodata/repomd.xml.key
```

Install the agent while enabling the extra dependency repository where required:

```bash
# Rocky Linux 9 and AlmaLinux 10 (require CRB for dependencies):
sudo dnf --enablerepo=crb install -y sys-inspector-agent

# Oracle Linux 9 (RockyLinux_9 repository; requires ol9_codeready_builder):
sudo dnf --enablerepo=ol9_codeready_builder install -y sys-inspector-agent

# Fedora 45 and Amazon Linux 2023:
sudo dnf install -y sys-inspector-agent
```

With the default **CO-RE** engine (`base_trace.bpf.o` + `libbpf1`), installing `kernel-devel`, `kernel-uek-devel`, or `clang` is not required.

**Verifying the GPG signature on the installed RPM package:** because `dnf` deletes cached `.rpm` files after installation, do not check `/var/cache/dnf/...`; query the RPM database directly and verify `Key ID 9f8d1ac9e2beeabc`:

```bash
rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\n' sys-inspector-agent
```

### 2.3 Debian 13 and Ubuntu 24.04 (apt / DEB)

The `.deb` packages built from `packaging/obs/` publish `sys-inspector` and `sys-inspector-agent` (with the test scenario). Minimal Debian installations do not ship `curl` or `gpg` by default; install both before importing the GPG key:

```bash
# Prerequisite on minimal Debian:
sudo apt-get update && sudo apt-get install -y curl gpg

# Replace <DISTRO> with Debian_13 (Debian 13) or xUbuntu_24.04 (Ubuntu 24.04):
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/Release.key \
  | sudo gpg --dearmor -o /etc/apt/keyrings/sys-inspector.gpg

echo "deb [signed-by=/etc/apt/keyrings/sys-inspector.gpg] https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/<DISTRO>/ /" \
  | sudo tee /etc/apt/sources.list.d/sys-inspector.list

sudo apt-get update && sudo apt-get install -y sys-inspector-agent
```

A new installation leaves the agent off: fill in `/etc/sys-inspector/config-agent.yaml` (server address and token) and run `sudo systemctl enable --now sys-inspector`. An upgrade restarts the agent where the service was enabled or running. When `config-agent.yaml` was changed locally and the new package brings another version of it, `dpkg` asks which one to keep; in an upgrade without a terminal (automation), add `-o Dpkg::Options::=--force-confold` to `apt-get` to keep the local file, and the package version is left beside it as `config-agent.yaml.dpkg-dist`.

### 2.4 OCI Container (Server with PostgreSQL 16 and CO-RE Agent)

Each release publishes the server and agent images on **GHCR** and **Docker Hub**, for `linux/amd64`, tagged with the version and with `latest`:

| Image | GHCR | Docker Hub |
| --- | --- | --- |
| Server | `ghcr.io/mariosergiosl/sys-inspector-server:2.1.0` | `docker.io/mariosergiosl/sys-inspector-server:2.1.0` |
| Agent | `ghcr.io/mariosergiosl/sys-inspector-agent:2.1.0` | `docker.io/mariosergiosl/sys-inspector-agent:2.1.0` |

Both images are built from `containers/server/Containerfile` and `containers/agent/Containerfile` (base `opensuse/leap:15.6`) and can be built locally from the repository instead of pulled. They run with **`podman`** or **`docker`**.

- **Server + PostgreSQL 16:** `containers/server/docker-compose.yml` starts the server and `registry.opensuse.org/opensuse/postgres:16`, with the database password as a compose secret in `segredo/pg_password.txt` (directory `0700`, file `0644` so UIDs `499` for openSUSE PostgreSQL and `990` for `siserver` can read it). The server listens on `https://127.0.0.1:8443` with volumes `si-config` (`/etc/sys-inspector`), `si-data` (`/var/lib/sys-inspector`), and `si-pg` (`/var/lib/pgsql/data`). The compose file names the server image `sys-inspector-server` and builds it only when no image with that name exists:

```bash
cd containers/server
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt

# Published image:
podman pull ghcr.io/mariosergiosl/sys-inspector-server:2.1.0
podman tag ghcr.io/mariosergiosl/sys-inspector-server:2.1.0 sys-inspector-server
podman compose up -d

# Or local build from the repository:
podman compose up -d --build
```

- **Agent enrollment with the server container:** set `SI_TLS_SAN` (comma-separated host names and IPs the agents use) on the first start, so the server certificate carries them; to accept agents from other hosts, publish port `8443` on an interface they reach, after the first dashboard login. The entry bundle of the agents is written inside the container and copied out:

```bash
SI_TLS_SAN=192.0.2.10,inspector.example.org podman compose up -d
C=$(podman ps --filter label=com.docker.compose.service=server --format '{{.Names}}')
podman exec "$C" sys-inspector-server-entrypoint \
    --bundle-out /var/lib/sys-inspector/agent-bundle.tar.gz --server-name 192.0.2.10
podman cp "$C":/var/lib/sys-inspector/agent-bundle.tar.gz /root/agent-bundle.tar.gz
```

  `--server-port` gives another published port and `--ca` another CA file; the bundle (`0600`) carries the agents token. Details in `containers/server/README.md`, section "Enrolling Agents".

- **CO-RE agent in a container:** `containers/agent/run-agent.sh` runs the agent image with `--pid=host`, `--network=host`, the host paths mounted read-only and two writable volumes (`/config` and `/var/lib/sys-inspector`). By default it adds the capabilities `BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_RESOURCE` and `DAC_READ_SEARCH`, with `seccomp=unconfined`, `label=disable` and `apparmor=unconfined`; `-P` uses `--privileged` instead. The image carries only the CO-RE engine: hosts without BTF or with kernels older than 5.8 need the agent package.

```bash
# Published image:
containers/agent/run-agent.sh -i ghcr.io/mariosergiosl/sys-inspector-agent:2.1.0 -b /root/agent-bundle.tar.gz

# Or local build from the repository root, then run with the default image name:
podman build -f containers/agent/Containerfile -t sys-inspector-agent .
containers/agent/run-agent.sh -b /root/agent-bundle.tar.gz
```

### 2.5 Installation via PyPI and GitHub Releases (`SHA256SUMS`)

For testing or environments running Python `3.6+`:

```bash
pip install sys-inspector
```

`pip` installs only the program: no configuration file and no systemd unit reach `/etc`. Download `conf/config.yaml`
from the tag of the installed version and give it with `--config`. For a permanent agent or server, use the packages
of sections 2.1 to 2.4.

```bash
sys-inspector --config /root/sys-inspector/config.yaml --mode daemon --once
```

Each **GitHub Release** carries these files:

| File | Content |
| --- | --- |
| `sys_inspector-2.1.0.tar.gz` | Source distribution, the same file published on PyPI |
| `sys_inspector-2.1.0-py3-none-any.whl` | Python wheel, the same file published on PyPI |
| `sys-inspector-2.1.0-sbom.cdx.json` | CycloneDX SBOM produced by the security workflow of the release tag |
| `sys-inspector-2.1.0-manuals-en.zip`, `sys-inspector-2.1.0-manuals-pt-BR.zip` | The manuals in PDF |
| `sys-inspector-release-signing-key.asc` | Public key that signs `SHA256SUMS` |
| `SHA256SUMS`, `SHA256SUMS.asc` | SHA-256 of every file above and its detached GPG signature |

The release signing key is `Sys-Inspector Release Signing <sys-inspector@nordico.club>`, fingerprint `2CB9 39E5 E354 EDE2 CF37 705D 8E6C 7A7E 7A51 75B8`, valid until `2028-12-16`. It is a different key from the OBS package key. Check the fingerprint before trusting the signature:

```bash
gpg --import sys-inspector-release-signing-key.asc
gpg --fingerprint sys-inspector@nordico.club
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```

---

## 3. Initial Provisioning (`init-server`, `init-agent`, and direct configuration)

The `init-server` and `init-agent` subcommands automate secure key generation and initial configuration (prefer `sys-inspector init-server` to generate the analyst RSA key pair directly in `/etc/sys-inspector/`; avoid calling `/usr/bin/generate_keys.py` directly while its output directory fix is finalized in packaging):

1. **On the central server (`src/core/provisionamento.py`):**

```bash
# Default: local PostgreSQL (D-049); pass --db sqlite for SQLite or --db postgresql-remoto
sudo sys-inspector init-server --bundle-out /etc/sys-inspector/agent-onboarding.tar.gz
sudo systemctl enable --now sys-inspector-server
```

The `init-server` subcommand is idempotent (existing files are kept; `--force` regenerates them and backs up previous copies with a date suffix). It generates `/etc/sys-inspector/private_key.pem` (`0600`), `/etc/sys-inspector/public_key.pem` (`0644`), the shared agent token at `/etc/sys-inspector/agent_token` (`0600`), the operator initial password at `/etc/sys-inspector/painel-senha` (`0600`), the TLS pair (`server_cert.pem`/`server_key.pem`), and `/etc/sys-inspector/config-server.yaml` (`mode: server`, default port **`8080`**). When the server starts for the first time without a preconfigured `password_hash`, it creates the `admin` user with a random password written to `/etc/sys-inspector/dashboard-password` (mode `0600`, never logged) and enforces a password change on first login. With `--bundle-out`, it exports `agent-onboarding.tar.gz` (`0600`) containing `public_key.pem`, `server_ca.pem`, and onboarding configuration.

2. **Distributing at scale to agents:** copy exclusively `public_key.pem`, the server or CA certificate (`ca_cert`), and the token file (`auth_token_file` or `enroll_token_file` with mode `0600`), or `agent-onboarding.tar.gz`, to monitored hosts via your configuration management tool (**RPM/DEB, Ansible, Salt, Uyuni, or BigFix**). **Never** copy `private_key.pem` to agents.
3. **On the monitored host (option A: direct configuration in `/etc/sys-inspector/config-agent.yaml`, validated in OBS tests):**

```yaml
general:
  mode: "daemon"
daemon:
  server_ip: "<SERVER_IP_OR_FQDN>"
  server_port: 8080
  auth_token_file: "/etc/sys-inspector/auth_token"
  verify_tls: true
  ca_cert: "/etc/sys-inspector/server_cert.pem"
```

Enable the service after saving the file:

```bash
sudo systemctl enable --now sys-inspector
```

4. **On the monitored host (option B: `init-agent` helper via onboarding bundle or pinned public key fetch):**

```bash
# Using the bundle exported by init-server --bundle-out:
sudo sys-inspector init-agent --bundle /path/to/agent-onboarding.tar.gz --enable

# Or fetching the public key from /api/v1/pubkey with SHA-256 verification:
sudo sys-inspector init-agent --server https://<SERVER>:8080 --fetch-pubkey --pubkey-sha256 <SHA256> --enable
```

5. **Server databases (OVAL, EPSS, KEV, and controls):** correlation runs exclusively on the central server (agents need no extra packages or downloads). The `sys-inspector-server` package enables the daily `sys-inspector-feeds.timer` (`--vuln-baixar hosts --controles-baixar`) on a new installation only; an upgrade keeps the timer as the administrator left it, so a server upgraded from a version without the timer needs `sudo systemctl enable --now sys-inspector-feeds.timer`. The Sources screen shows whether the timer is on. To trigger an immediate update on demand:

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar
```

On air-gapped servers without internet access, disable the timer (`sudo systemctl disable --now sys-inspector-feeds.timer`) and import files offline as detailed in [Infrastructure, Requirements and Sizing](infrastructure-requirements-and-sizing.md).

> **Upgrading from `v1.4.1`:** in `v2.0.0`, agent and server use separate configuration files and databases (`/etc/sys-inspector/config-agent.yaml` with `agent.db` and `/etc/sys-inspector/config-server.yaml` with `server.db`). When upgrading from `1.4.1`, the previous `/etc/sys-inspector/config.yaml` is preserved by the package manager (`.rpmsave` or `.dpkg-old`); copy your customized settings into the corresponding role file.

> **First start of the server after the upgrade to `v2.1.0`:** the server makes the missing indexes of the database in the background. On a SQLite database of 22 GB, with 116 thousand captures, this took 3 minutes and 28 seconds, close to 10 seconds for each GB. Meanwhile the database takes no writes. The login to the panel, and a page opened after 30 seconds without use, write the session: they may take up to 30 seconds and end in an error; log in again when the indexes are ready. A capture the agent cannot deliver stays stored on the agent and goes in the next attempt. Restarting the server halfway loses no data; it goes on from the index that is missing. Another command that writes to the same database at that time may end with `database is locked`; run it again later.

---

## 4. Security Configuration: TLS, RBAC, TOTP, OIDC, and mTLS

### 4.1 Server TLS Certificate

HTTPS is mandatory ([D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)). The server supports three TLS certificate modes configured via `server.ssl_cert` and `server.ssl_key` in `/etc/sys-inspector/config-server.yaml`:

1. **Self-signed (default on first startup):** created automatically with `398` days validity, including the short hostname, FQDN, `localhost`, `127.0.0.1`, `::1`, and local host addresses in the SAN (hostnames exceeding `64` characters have their CN truncated to the RFC limit while preserving the full name in the SAN). To add DNS aliases or NAT addresses, set `server.tls_san` in `/etc/sys-inspector/config-server.yaml` and regenerate the pair without losing the previous one (saved with a date suffix):

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --regen-tls-cert
sudo systemctl restart sys-inspector-server
```

2. **Private CA (recommended for internal networks and labs):** create and distribute the root CA once to agents and browsers. When the server certificate expires or needs new SAN entries, reissue only the server pair without touching any agent or workstation:

```bash
# 1. Create the root CA (store ca-key.pem in a vault, never on agents)
openssl genrsa -out ca-key.pem 4096
openssl req -x509 -new -nodes -key ca-key.pem -sha256 -days 3650 \
  -subj "/CN=Sys-Inspector Internal CA" -out ca.pem

# 2. Create server key and CSR
openssl genrsa -out server-key.pem 2048
openssl req -new -key server-key.pem -subj "/CN=sys-inspector.example.local" -out server.csr

# 3. Issue the server certificate with SAN (adjust DNS and IP)
cat > server-ext.cnf <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:sys-inspector.example.local,IP:192.168.56.161
EOF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out server-cert.pem -days 398 -sha256 -extfile server-ext.cnf
```

Place `server-cert.pem` (`0644`) and `server-key.pem` (`0600`) in `/etc/sys-inspector/`, set `server.ssl_cert` and `server.ssl_key` in `/etc/sys-inspector/config-server.yaml`, restart `sys-inspector-server`, and distribute **only `ca.pem`** to agents (`daemon.ca_cert` in `/etc/sys-inspector/config-agent.yaml`) and browsers.

3. **Corporate PKI:** create the key and CSR with the server SAN, request signing from your corporate CA, and point `server.ssl_cert` (including any intermediate chain) and `server.ssl_key` in `/etc/sys-inspector/config-server.yaml`. On agents, point `daemon.ca_cert` to the corporate root CA (or system CA bundle).

#### Rotating an active certificate

- **Self-signed mode:** after running `--regen-tls-cert`, the previous certificate no longer matches. Copy the new `/etc/sys-inspector/server_cert.pem` (default name of the generated pair) to each agent's `daemon.ca_cert` path (for example, `/etc/sys-inspector/server-ca.pem`), restart the agent service (`sudo systemctl restart sys-inspector`), and verify the `Delivered N capture(s)` line in `journalctl -u sys-inspector`.
- **Private CA and corporate PKI modes:** rotating the server certificate requires no changes on agents or browsers as long as the root CA stays the same.

#### Browser trust and HSTS enforcement

The server sends the `Strict-Transport-Security` (HSTS) header with `max-age=31536000`. When the server certificate (or its issuing CA) is not in the operating system trust store, the browser shows the usual unknown-certificate warning, with a bypass option, and ignores the header (RFC 6797, section 8.1). After one access with a trusted certificate, the browser keeps the HSTS entry for that name for one year; if the certificate later stops being trusted (for example, after `--regen-tls-cert` without updating the workstation), access is blocked with no bypass option (RFC 6797, section 12.1). Install `ca.pem` (CA/PKI mode) or `server_cert.pem` (self-signed mode) on analyst workstations:

- **Windows (Administrator PowerShell):**

```powershell
Import-Certificate -FilePath C:\path\ca.pem -CertStoreLocation Cert:\LocalMachine\Root
```

- **Linux (Debian and Ubuntu):**

```bash
sudo cp /path/ca.pem /usr/local/share/ca-certificates/sys-inspector-ca.crt
sudo update-ca-certificates
```

- **Linux (openSUSE and SLES):**

```bash
sudo cp /path/ca.pem /etc/pki/trust/anchors/sys-inspector-ca.crt
sudo update-ca-certificates
```

- **Linux (RHEL, Rocky, AlmaLinux, Oracle Linux, Fedora, and Amazon Linux):**

```bash
sudo cp /path/ca.pem /etc/pki/ca-trust/source/anchors/sys-inspector-ca.crt
sudo update-ca-trust extract
```

- **macOS:**

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /path/ca.pem
```

### 4.2 Mandatory Login, RBAC, TOTP, and OIDC

The dashboard requires authentication on every interface (including `127.0.0.1`). The three roles (`admin`, `analista`, and `auditor`) are managed at `/admin/usuarios`, and **TOTP** second factor (RFC 6238, with SVG QR code and secret encrypted with AES-GCM using `network.auth.secret_key_path`) is enabled per user at `/conta`.

To integrate a corporate identity provider (**Keycloak**, **Dex**, or **Microsoft Entra ID**), configure `network.auth.oidc` in `/etc/sys-inspector/config-server.yaml` with `issuer`, `client_id`, `client_secret_file` (`0600`), `redirect_uri` (`https://<server>:<port>/auth/oidc/callback`), `groups_claim`, and `role_map` (`admin`, `analista`, `auditor`). Users without a mapped group are rejected by default (fail closed).

### 4.3 Mutual Agent Authentication (mTLS)

Recommended whenever the monitored hosts do not trust each other. The token is the same on every agent and the server cannot tie the `agent_uuid` to who sends it: whoever reads the token on one host can deliver captures and take commands under the name of another. With mTLS, the server checks the `agent_uuid` against the certificate of each agent.

To migrate from a shared token to per-agent client certificates (`90` days validity, automatic renewal `30` days before expiration):

1. On the server, set `server.agent_auth_mode: hibrido` (during migration) and `server.agent_port` (a dedicated port distinct from `network.bind_port`, so browsers are not prompted for client certificates).
2. Issue a one-time enrollment token from `/admin/certificados` and place it on the agent at `daemon.enroll_token_file` (`0600`). Binding the token to the agent UUID is recommended: an unbound token is accepted for any new UUID while it is valid, and an agent that already has an active certificate is only re-enrolled with a token bound to its own UUID.
3. Once all agents have enrolled their certificates (`SAN URI urn:sys-inspector:agent:<uuid>`), switch `server.agent_auth_mode` to `mtls`.

**Renewal:** the transition window of the previous certificate (`server.agent_cert_transition_hours`, `24` hours) starts at the first use of the new one. If the renewal answer is lost, the agent keeps the previous certificate and asks again. A refused renewal appears in the agent log as `Certificate renewal refused by the server`.

**Token during the migration:** in `hibrido`, a host without a certificate still gets in with the shared token. Once it has a valid certificate, the server refuses the token in its name (`HTTP 403`, `certificate_required`), so whoever has the token does not speak for a host already migrated. A host reinstalled, or that lost its certificate, says so in the agent log and keeps its captures in the queue: revoke the old certificate, or issue an enrollment token bound to its UUID.

**Revocation:** revoking a certificate in `/admin/certificados` also revokes the other certificates of the same agent that are still within validity, and the screen shows how many.

**Agent CA:** if only one of the files `agent_ca_cert.pem` and `agent_ca_key.pem` exists, the server does not start and says which one is missing. Restore it from the backup: another CA would invalidate the certificates of every agent.

---

## 5. Agent Signing Key Management and RFC 3161 Timestamping

### 5.1 Agent Signature Verification (`src/core/chaves_agentes.py`)

The server maintains agent signing public keys in the `agent_signing_keys` table (rejecting RSA keys smaller than `2048` bits or PEM files larger than `16 KiB`). `init-agent` creates the agent key and enrolls the public one on the server before the first capture (`provisionamento`), with proof of possession, and shows the UUID and the fingerprint to compare with `--list-agent-keys`. If the server does not answer at that moment, or is older than `2.1.0`, the key goes with the first capture: without prior registration, the server accepts the key via trust on first use (`tofu`), requiring proof of possession (a valid signature produced by the submitted key and matching fingerprint in the record). If an agent presents a divergent key, it does not replace the existing key: the capture is flagged as `key_mismatch` pending administrative review. The only exception is a change signed by the registered key itself, described in section 5.3.

The table below lists the CLI commands for managing agent signing keys on the server.

| CLI command | Purpose |
| --- | --- |
| `sudo sys-inspector --mode server --register-agent-key <UUID> <path.pem>` | Pre-registers the agent's public key (RSA or P-256) (avoids TOFU). |
| `sudo sys-inspector --mode server --list-agent-keys` | Lists registered agents, `sha256:...` fingerprints, origin (`cadastro`, `provisionamento`, `tofu`, `troca aprovada`, `troca assinada pela chave anterior`), and pending key changes. |
| `sudo sys-inspector --mode server --approve-agent-key <UUID>` | Formally approves a pending key after confirming a legitimate change on the host. |
| `sudo sys-inspector --mode server --refuse-agent-key <UUID>` | Refuses the pending key. It does not ask for approval again, and its captures stay marked. |
| `sudo sys-inspector --new-agent-key --config /etc/sys-inspector/config-agent.yaml` | On the agent: creates another signing key (section 5.3). |

The same is done on the dashboard, in the **Custody** menu: one row per agent, with the **Approve** and **Refuse** buttons. To register later a key that had been refused, `--register-agent-key` asks for `--force`.

### 5.2 External RFC 3161 Timestamping (`src/core/carimbo_tempo.py`)

Disabled by default (`custody.tsa.enabled: false`) so isolated environments have no external network dependency. The timestamp proves, through an outside authority, that the capture already existed at that moment. Only the SHA-256 digest leaves the server, never the content.

A TSA is a service that signs the date and time, usually from another organization. Sys-inspector requests and verifies the timestamp, but does not include a TSA nor give support for its service.

For continuous use, the organization should contract a TSA or run its own. The walkthroughs with FreeTSA and DigiCert, at the end of this section, are for testing: they are third-party services, which may change, limit or stop access without notice.

Step by step for any TSA:

1. Choose the TSA (internal or public) and note its address.
2. Download the CA certificate of that TSA and check its fingerprint against the one it publishes, by another path (`openssl x509 -in tsa-ca.pem -noout -fingerprint -sha256`). This certificate is what allows checking whether the answer was signed by the TSA; a swapped certificate would make a false signature look good.
3. Copy the file to `/etc/sys-inspector/tsa-ca.pem`, on the server.
4. Turn it on in the **Settings** menu, section **RFC 3161 timestamp**: tick the option, give the address, choose the certificate in the list, click **Check**, type the password and click **Apply**. No restart is needed.
5. Check on the next capture: **Custody** menu, host name, timestamp column. Earlier captures stay without a timestamp.

The timestamp belongs to the server: once on, it applies to all hosts. To turn it on in the file instead of on the screen, edit `/etc/sys-inspector/config-server.yaml` and restart the service:

```yaml
custody:
  tsa:
    enabled: true
    url: "https://tsa.example.org/tsr"
    ca_cert: "/etc/sys-inspector/tsa-ca.pem"
    timeout: 15
```

The server requests timestamps asynchronously through its own queue, without following redirects, strictly validates the `nonce` and `TSTInfo` in the response, writes the token with mode `0600`, and exposes its status on `/custodia`, on the **Collection and Custody** tab, in the custody certificate, and in **CASE/UCO** exports (`DigitalSignatureInfoFacet`). Independent offline verification of the token and TSA signature is performed with `openssl ts -verify`.

With an `https` address, the request uses TLS `1.2+`. An `http` address, common in public TSAs, is accepted too: it carries only the digest, and the answer is still checked by the TSA signature.

#### Walkthrough with FreeTSA

A public service that needs no registration. Its usage policy accepts commercial use and one request per second from each IP address, and does not guarantee availability. Each capture makes one request: 40 hosts that capture every 40 seconds already reach the limit.

1. On the server, download the certificate of the authority and show its fingerprint:

   ```bash
   sudo mkdir -p /etc/sys-inspector/freetsa
   sudo curl -sS -o /etc/sys-inspector/freetsa/cacert.pem https://freetsa.org/files/cacert.pem
   openssl x509 -in /etc/sys-inspector/freetsa/cacert.pem -noout -fingerprint -sha256
   ```

2. Compare the result with the fingerprint of "FreeTSA Root CA" in the [FreeTSA usage policy](https://freetsa.org/freetsa.html). On 2026-12-23 it was `A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC`. If it differs, do not use the file.
3. Make a test request before turning it on:

   ```bash
   cd "$(mktemp -d)" && date > test.txt
   openssl ts -query -data test.txt -sha256 -cert -out test.tsq
   curl -sS -H "Content-Type: application/timestamp-query" --data-binary @test.tsq -o test.tsr https://freetsa.org/tsr
   openssl ts -verify -data test.txt -in test.tsr -CAfile /etc/sys-inspector/freetsa/cacert.pem
   ```

   The expected result is `Verification: OK`.
4. In the **Settings** menu, section **RFC 3161 timestamp**, tick the option, enter `https://freetsa.org/tsr`, choose `freetsa/cacert.pem` in the list, click **Check**, type the password and click **Apply**.

#### Walkthrough with DigiCert

A public service of a commercial certificate authority, with no registration. The [service page](https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server) presents it for file signing and states no request limit: ask DigiCert before using it with many hosts.

1. On the server, copy the certificate of the authority, DigiCert Trusted Root G4. On openSUSE and SLES it already comes with the system:

   ```bash
   sudo mkdir -p /etc/sys-inspector/digicert
   sudo cp -L /etc/ssl/certs/DigiCert_Trusted_Root_G4.pem /etc/sys-inspector/digicert/
   ```

   On other distributions, if the file is not at that path, download `DigiCertTrustedRootG4` from the service page, in PEM format.
2. Make the test request of the previous walkthrough with `http://timestamp.digicert.com` in `curl` and `/etc/sys-inspector/digicert/DigiCert_Trusted_Root_G4.pem` in `-CAfile`.
3. In the **Settings** menu, enter `http://timestamp.digicert.com` and choose `digicert/DigiCert_Trusted_Root_G4.pem` in the list. The address is `http`: the request carries only the digest, and the signature of the answer is verified with that certificate.

DigiCert replaces the certificate that signs the timestamps at least every 15 months. This needs no change here, because the server verifies through the authority.

#### If the capture has no timestamp

| What appears | What to check |
| --- | --- |
| Signature not verified | No certificate was chosen on the screen. |
| Invalid timestamp | The certificate is from another TSA, or it is the one of the TSA itself instead of its authority. |
| Connection error or time out | The test request above, made on this server, shows whether the firewall or the service is refusing. |
| `TSA recusou o pedido (PKIStatus 2)` (the TSA refused the request) | The TSA answered that it would not make the timestamp. It may be its request limit or a failure of the service itself. |
| Pending, long after the capture | The server was restarted with the request in the queue, or the queue, of 1,000 requests, was full. |

The reason is kept in the custody record of the capture and in the service journal (`journalctl -u sys-inspector-server | grep TSA`).

#### What happens when the TSA refuses or does not answer

- **The capture is neither lost nor changed.** It was stored before the request, and the digest, the chain link and the agent signature still verify.
- **It stays without a timestamp for good.** The server makes one request per capture and does not repeat it: a timestamp obtained later would carry the time of the new request, not of the collection.
- **The next captures are not affected.** Each one makes its own request.
- **The next timestamped capture of the same host is also proof.** Its record contains the digest of the previous one. Its timestamp therefore shows that the capture without one already existed at that time, as long as the chain between the two is intact. The proven date is the one of the later timestamp.

The server sends the requests one after another, without waiting between them, so it may go over the limit of a public TSA when many captures arrive together: several hosts at the same moment, a short interval between captures, or an agent that comes back and delivers what it accumulated. A refusal may happen even within the limit: in a test with FreeTSA, about 670 requests had two, one at two requests per second and the other with three seconds between them.

If every capture needs a timestamp, without failures, use a contracted TSA or your own, with a request limit and availability agreed for the number of hosts and the interval between captures. Sys-inspector neither controls nor guarantees the TSA service.

For court or an audit, confirm first that the chosen TSA is accepted there. The value of the proof depends on who runs the service.

### 5.3 Signing key in the TPM 2.0 of the host (`src/core/chave_tpm.py`)

By default, the key that signs the captures is a file readable only by `root`. Whoever copies that file can sign from another machine. With `security.agent_key_store: "tpm"`, the key (P-256, `ecdsa-p256-sha256`) is created inside the TPM 2.0 of the host and cannot be copied: the `agent_tpm_key.*` files in the state folder only work on the TPM that created them.

To turn it on:

1. Update the server before the agents. A server older than `2.1.0` does not verify this signature.
2. On the host, install the TPM tools: `tpm2.0-tools` on SUSE, `tpm2-tools` on the other distributions. The device `/dev/tpmrm0` must exist.
3. In `/etc/sys-inspector/config-agent.yaml`, section `security`, add `agent_key_store: "tpm"` and restart the agent.

What happens to the key:

- **Change from file to TPM:** the old key signs the authorization of the new one. The server accepts the change by itself, shows it on the custody screen and keeps verifying the old captures with the old key. The files of the old key stay on the host with the `.replaced-` suffix, can be deleted and never become valid again.
- **Change from a key that is already in the TPM:** even when signed, it waits for the approval on the custody screen of the host or `--approve-agent-key` on the server, because `root` on the host can ask the TPM to sign a change to a key that can be copied.
- **No TPM, no tools, or the TPM refusing the key:** the agent does not start (exit code `78`) and gives the reason in the journal. It never goes back to the file key by itself.
- **TPM cleared or board replaced:** the key is lost. Create another one with `--new-agent-key` and approve it on the server.
- **Virtual machine cloned together with its virtual TPM:** the copy has the same key. Run `--new-agent-key` on it.
- **Firmware update:** the key does not depend on the boot measurements (PCR), so it remains valid.

Limits:

- `root` on the host can still ask the TPM for signatures while on it. What the TPM prevents is taking the key away.
- The place of the key is stated by the agent. The server has no independent proof that it is in a TPM.
- The agent container image does not include the TPM tools: there, use the file key.
- Each signature takes about 1 second, one per capture.

### 5.4 Settings Screen

**Settings** menu, administrator only. It changes four subjects without restarting the service: RFC 3161 timestamp, retention, export destinations and alerts.

How it works:

- **The server file is not changed.** What changes on the screen stays in the database and prevails over it, also after a restart and on the other servers of the same database. The backup includes it. **Go back to the server file** undoes the whole section.
- **Two steps.** **Check** shows the value of today, the new one and the effect, without changing anything. **Apply** asks for the password again, and for the second factor when the account uses one. An account that signs in through OIDC has no password here: a local administrator applies.
- **Record.** Each changed option becomes a row in the access record, with who, when, the previous and the new value.
- **A failure does not take the server down.** If the new part does not start, the previous one stays and the change is undone.
- **A shorter retention waits 24 hours.** Before applying, the screen shows how many captures would lose their content. Until then the change can be cancelled. Undoing it later does not bring back what was already erased.

Limits, and what to do on the server:

- **A secret is never typed or shown.** On the server, in the folder of the server certificate (`/etc/sys-inspector`), create a file whose name starts with `export-`, readable only by the service user, and choose it on the screen. A file already used with one address is not sent to another.
- **Only `https` for web destinations**, and never the machine itself or a link-local address.
- **Login, OIDC, port, TLS certificate, agent credential, database, keys and folders** are read-only, with the reason and the way to change them in the file.
- **Download sanitized copy** delivers the configuration in force in YAML, without credentials or paths. There is no YAML upload on the screen.

In the server file, `settings_screen` restricts the screen or turns it off. With `enabled: false`, what had been changed on it is ignored:

```yaml
settings_screen:
  enabled: true
  allowed_hosts:
    - "siem.example.org"
    - "*.internal.example.org"
```

With `allowed_hosts` empty, any address allowed by the rules above is accepted.

---

## 6. Delivering Custom Files (YARA and OpenSCAP)

In accordance with the architectural rule documented in the [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md), **no custom file is pushed from the server to agents**. Use your organization's configuration management tool (**RPM/DEB, Ansible, Salt, or Uyuni**):

- **YARA rules (`yara_arquivos`):** install `yara-python` on the host, place `.yar`/`.yara` files in the directory configured by `forensics.yara.rules_dir`, and enable `forensics.yara.enabled: true` in the agent's `config.yaml`.
- **OpenSCAP (`scap`):** install `openscap-utils` (or `openscap-scanner`) and `scap-security-guide` on the host; custom datastreams go in `/usr/share/xml/scap/ssg/content/` (and an optional local OVAL file can be referenced in `daemon.scap.oval_file`).

---

## 7. Managing External Databases (OVAL, EPSS, KEV, and Controls)

Vulnerability and regulatory control databases are managed exclusively on the central server:

```bash
# Environment with outbound HTTPS/443 access:
sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6 suse.linux.enterprise.15-sp6 rhel-9 ubuntu-24.04 debian-12
sudo sys-inspector --mode server --controles-baixar

# Air-gapped environment:
sudo sys-inspector --mode server --vuln-importar /path/oval.xml.gz --vuln-tipo oval --vuln-produto opensuse.leap.15.6
sudo sys-inspector --mode server --controles-importar /path/olir.xlsx --controles-tipo olir

# Check stored manifest status (or via the /fontes screen):
sudo sys-inspector --mode server --vuln-situacao
sudo sys-inspector --mode server --controles-situacao
```

The server automatically reloads the indexes when the manifest `sha256` changes, without requiring a daemon restart.

---

## 8. Operational Routines: Retention, Backup, Restore, and Cold Archiving

### 8.1 Capture Retention

The default policy in `config.yaml` (`retention.mode: security`) preserves the chain of custody by replacing expired payloads with a tombstone (`TOMBSTONE`): `full` (`90` days, `10 GiB`, `500`/agent, `auto: false`), `chaos` (`30` days, `2 GiB`, `100`/agent, `auto: false`), and `idle` (`7` days, `auto: true`). The automatic cleanup of each type, turned on or off on the `/retencao` screen, and the limits changed in **Settings** (section 5.4) override the file.

**Timeline events.** Events older than `retention.events_max_age_days` (365 days by default) leave by themselves. The period is changed in **Settings** or in the file; `0` keeps them all and `forensic` mode deletes none. **Before upgrading a server with events older than 365 days that have to stay**, write the period you want in the file: the cleanup begins minutes after the first start of `v2.1.0` and cannot be undone.

### 8.2 Backup and Restore (`src/core/backup.py`)

Backup creates a consistent `.tar.gz` archive (`0600`) containing the SQLite database (using `Connection.backup` or `VACUUM INTO` while the server is running), keys, certificates, secret files, `config.yaml`, and `MANIFESTO.json` with a `SHA-256` for each item. Only files that configuration keys of the tool point to enter the copy (keys ending in `_file`, `_path`, `_cert`, `_key`, `_dir` and similar); host files such as `/etc/shadow`, `/etc/ssh`, `/root` or the cron and systemd folders never enter it, even if a key points there, and the restore refuses a manifest that writes to them. The copy holds secrets in clear text: store it as one. With PostgreSQL the backup command refuses to run: copy the database with `pg_dump` and the configuration and keys with the tools of the host.

```bash
# Create a consistent backup
sudo sys-inspector --mode server --backup /var/backups/sys-inspector

# Verify all SHA-256 hashes without writing anything
sudo sys-inspector --mode server --backup-check /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz

# Test restore into an isolated directory (without touching the running server)
sudo sys-inspector --mode server --restore /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz --restore-root /tmp/test-restore

# Official restore (stop the server first; use --force to overwrite existing files while keeping a dated backup)
sudo systemctl stop sys-inspector-server
sudo sys-inspector --mode server --restore /var/backups/sys-inspector/sys-inspector-backup-*.tar.gz --force
```

The restore refuses a database in use, by the server or by another process. Before the database of the copy takes its place, it checks the integrity and the number of captures, and keeps the previous database with its `-wal`, `-shm` and `-journal` files, all with the same suffix `.antes-restauracao-<date>`. The kept database opens with everything it had.

### 8.3 Cold Archiving (`src/core/arquivo_frio.py`)

Moves encrypted payloads of older captures out of the active database into a `.tar.gz` archive (`0600`), retaining the tombstone in the database with the complete custody record and `archive_sha256`. The database only changes after the archive is read back, checked and written to the disk (`fsync` of the file and of the folder). One capture at a time is in memory:

```bash
# Archive captures older than 90 days
sudo sys-inspector --mode server --archive-cold /mnt/worm/sys-inspector --archive-older-than 90

# Verify integrity of the cold archive against the database and chain of custody
sudo sys-inspector --mode server --archive-check /mnt/worm/sys-inspector/sys-inspector-arquivo-frio-*.tar.gz

# Restore captures from a cold archive back into the database when needed
sudo sys-inspector --mode server --archive-restore /mnt/worm/sys-inspector/sys-inspector-arquivo-frio-*.tar.gz
```

---

## 9. Troubleshooting Common Failures

The table below summarizes the most common startup and communication failures along with the immediate corrective action.

| Symptom | Probable cause | Corrective action |
| --- | --- | --- |
| Agent exits with status code `78` | Missing host prerequisite (`requisitos.py`: no BTF/`libbpf1` for CO-RE and no `python3-bcc`/headers for BCC, or insufficient privileges). | Check `/sys/kernel/btf/vmlinux` and `libbpf1`; on kernels without BTF, install `python3-bcc` and kernel headers. |
| Agent logs TLS error on delivery | Self-signed server certificate without `daemon.ca_cert` configured while `verify_tls: true`. | Configure `daemon.ca_cert` with the server certificate (or use `init-agent`). |
| Agent fails with `CERTIFICATE_VERIFY_FAILED` after server certificate rotation | In self-signed mode, `--regen-tls-cert` replaced the server pair while agents still hold the previous certificate in `daemon.ca_cert`. | Copy the new server certificate to `daemon.ca_cert` on each agent, restart the `sys-inspector` service, and confirm `Delivered N capture(s)` in `journalctl -u sys-inspector` (or switch to a private CA, Section 4.1). |
| Browser blocks the dashboard under HSTS with no bypass option | The browser already recorded HSTS for the name and the current certificate (or its issuing CA) is not in the operating system trust store, usually after a certificate rotation. | Import `ca.pem` (or `server_cert.pem` in self-signed mode) into the OS root store as described in Section 4.1 and restart the browser. |
| Server refuses to start | Invalid or missing TLS pair without write permission in `/etc/sys-inspector/`. | Check permissions on `/etc/sys-inspector/` or run `--regen-tls-cert`. |
| Capture marked as `key_mismatch` | Agent signing key differs from the key registered in `agent_signing_keys`. | Verify whether a legitimate host reinstall occurred; if confirmed, approve with `--approve-agent-key <UUID>`. |
| OIDC login rejected after provider authentication | User has no group mapped in `network.auth.oidc.role_map` and `default_role` is empty. | Add the provider group to `role_map` (`admin`, `analista`, or `auditor`). |

---

## 10. `conf/config.yaml` Key Reference

The table below summarizes the primary sections of the configuration (`/etc/sys-inspector/config-server.yaml` and `/etc/sys-inspector/config-agent.yaml`, generated from the template `conf/config.yaml`), the role where each section applies, and its operational effect.

| Section / Key | Role | Description and default |
| --- | --- | --- |
| `general.mode`, `general.language` | Common | Process role (`daemon` or `server`) and default interface language (`pt-BR` or `en`). |
| `security.public_key_path`, `security.private_key_path` | Common / Server | Analyst RSA-4096 key pair (`public_key.pem` on all hosts; `private_key.pem` on server only). |
| `daemon.server_ip`, `daemon.server_port`, `daemon.verify_tls`, `daemon.ca_cert` | Agent | Server HTTPS target (default port `8080`), mandatory TLS verification, and CA/server certificate path. |
| `daemon.auth_token_file`, `daemon.enroll_token_file` | Agent | Mode `0600` file holding the ingestion token or one-time mTLS enrollment token. |
| `daemon.capture_every`, `daemon.capture_duration`, `daemon.idle_mode` | Agent | Capture cadence, eBPF window duration, and idle mode with auto-escalation. |
| `network.bind_address`, `network.bind_port`, `network.auth.*` | Server | Dashboard bind address/port (`8080` in package, `8443` in container/Vagrant), RBAC, TOTP, and OIDC. |
| `server.ssl_cert`, `server.ssl_key`, `server.tls_san` | Server | TLS certificate/key and SAN list used by `--regen-tls-cert`. |
| `server.agent_auth_mode`, `server.agent_port`, `server.auth_token_file` | Server | Agent authentication mode (`token`, `hibrido`, or `mtls`), dedicated mTLS port, and token file. |
| `storage.type`, `storage.sqlite_path`, `storage.postgresql_dsn` | Server | Storage engine (`sqlite` or `postgresql`), SQLite file path, or the PostgreSQL 16 connection string. |
| `custody.tsa.enabled`, `custody.tsa.url`, `custody.tsa.ca_cert` | Server | External RFC 3161 timestamping (disabled by default), TSA URL, and CA bundle for `openssl ts -verify`. |
| `retention.mode`, `retention.max_age_days`, `retention.max_total_mb` | Server | `forensic` mode (no automatic deletion) or `security` mode (with `TOMBSTONE` records). |
| `settings_screen.enabled`, `settings_screen.allowed_hosts` | Server | Turns the Settings screen on (`true` by default) and limits the addresses it accepts (section 5.4). |
| `forensics.yara.rules_dir`, `forensics.acquisition.enabled` | Agent | Local YARA rules directory delivered via configuration management and targeted acquisition switch (disabled by default). |

---

## 11. References

- **openSUSE Build Service (OBS):** <https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector>
- **RFC 3161 (Internet X.509 Public Key Infrastructure Time-Stamp Protocol):** <https://datatracker.ietf.org/doc/html/rfc3161>
- **RFC 6238 (TOTP: Time-Based One-Time Password Algorithm):** <https://datatracker.ietf.org/doc/html/rfc6238>
- **OpenID Connect Core 1.0:** <https://openid.net/specs/openid-connect-core-1_0.html>
- **OpenSCAP Project:** <https://www.open-scap.org/>
- **Podman Rootless Documentation:** <https://docs.podman.io/en/latest/markdown/podman-run.1.html>
