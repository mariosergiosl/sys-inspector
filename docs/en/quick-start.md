# Quick Start Guide

> Condensed step-by-step guide to test Sys-Inspector `v2.1.0` in minutes on Linux, choosing between a standalone single-cycle capture without a server (`--once`), a direct server + agent setup (`init-server`/`init-agent`), or a containerized stack with PostgreSQL 16.

**Language / Idioma:** English | [Português](../pt-BR/inicio-rapido.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.3` |
| Date | 2026-12-23 |
| Status | Published (`v2.1.0`) |

## Revision History

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Initial Quick Start Guide for `v2.0.0` (`a887d8a`), covering single-cycle execution (`--once`), `init-server`/`init-agent` provisioning, container deployment with PostgreSQL 16, and initial dashboard verification. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |

## Related Documents

The table below guides further reading after the first successful test.

| Document | When to consult |
| --- | --- |
| [Installation, Configuration, and Operations Guide](installation-configuration-guide.md) | Full deployment on the 15 OBS targets, mTLS, OIDC, RFC 3161 TSA, backup, and cold archiving. |
| [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md) | Firewall ports, official external URLs, packages per role, custom file delivery rule, and disk sizing. |
| [Analyst and Web Interface Manual](report-interface.md) | Reading the dashboard, process tree, timeline, custody views, and reports. |
| [Reporting Engine Catalog and Architecture](reporting-engine.md) | Using all 28 reports in `/relatorios` and via `--report`. |

---

## 1. Minimum Prerequisites

Sys-Inspector runs exclusively on **Linux**. For the quick test, verify the three requirements below:

- **Linux kernel `>= 5.8` with BTF** (`/sys/kernel/btf/vmlinux`) and `libbpf1` for the default **CO-RE** engine (no compiler or kernel headers required). On older kernels without BTF (such as openSUSE Leap `15.3`), install `python3-bcc` and the kernel headers.
- **Python `3.6+`** with `cryptography` and `PyYAML` (on the server, also `Werkzeug`).
- **`root` privilege (`sudo`)** on the monitored host to attach the `80` eBPF probes and read `/proc`.

---

## 2. Path A: Local Single-Cycle Capture Without a Server (2 Minutes)

Suitable for trying out collection on a single Linux machine without starting a web server or exchanging keys:

1. Install the package from your distribution's OBS repository (or `pip install sys-inspector` in a test environment).
2. Run a single capture cycle:

```bash
sudo sys-inspector --mode daemon --once
```

3. Once the cycle completes, the agent writes the encrypted capture locally to `/var/lib/sys-inspector/sys_inspector.db` and the local report to `/var/log/sys-inspector/reports/`.

---

## 3. Path B: Server and Agent with `init-server` and `init-agent` (5 Minutes)

To start the HTTPS dashboard and connect the first monitored host using the built-in `v2.1.0` assistants:

1. **Initialize the central server** (on openSUSE Leap `15.6` or SLES `15`/`16`):

```bash
sudo sys-inspector init-server
```

The assistant generates the analyst key pair (`public_key.pem` and `private_key.pem` with mode `0600`), the self-signed TLS certificate (`398` days, with host name and local addresses in the SAN), and fills in `/etc/sys-inspector/config-server.yaml` (`config.yaml` in the container image and in source installs).

2. **Start the server:**

```bash
sudo sys-inspector --mode server
```

On first startup without a prior `password_hash`, the server creates the `admin` account with a random password written exclusively to `/etc/sys-inspector/dashboard-password` (mode `0600`, never printed to logs).

3. **Initialize and start the agent** (on the same host or another Linux server):

```bash
sudo sys-inspector init-agent --server https://<SERVER_IP>:8080
sudo sys-inspector --mode daemon
```

4. **Access the dashboard:** open `https://<SERVER_IP>:8080` in a browser, sign in with `admin` and the password from `/etc/sys-inspector/dashboard-password`, and complete the mandatory password change on first login.

---

## 4. Path C: Containerized Server with PostgreSQL 16

To launch the central server with PostgreSQL 16 (`registry.opensuse.org/opensuse/postgres:16`) on an isolated network using Docker or Podman Compose:

```bash
cd containers/server
install -d -m 0700 segredo
head -c 24 /dev/urandom | base64 | tr -d '/+=' > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
docker compose up -d --build
```

The dashboard is exposed at `https://127.0.0.1:8443` with PostgreSQL reachable only inside the Compose internal network (`TCP/5432`).

---

## 5. Post-Installation Next Steps

After confirming the first agent appears on the **Hosts** screen:

1. **Download the official databases on the server** (optional; in air-gapped environments, use `--vuln-importar` and `--controles-importar`):

```bash
sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6
sudo sys-inspector --mode server --controles-baixar
```

2. **Verify the agent signing key:** confirm the fingerprint registered in `agent_signing_keys` with `sudo sys-inspector --mode server --list-agent-keys`.
3. **Generate the first consolidated report:** open `/relatorios` in the dashboard or run `sudo sys-inspector --mode server --report panorama --report-output /tmp/panorama.html`.
4. **Recommended next step:** consult the [Installation, Configuration, and Operations Guide](installation-configuration-guide.md) to configure mTLS (`server.agent_port`), TOTP second factor, corporate OIDC, retention, and backup routines.

---

## 6. References

- **Installation, Configuration and Operations Manual:** [installation-configuration-guide.md](installation-configuration-guide.md)
- **openSUSE Build Service (OBS):** <https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector>
- **Official Repository and Releases (`SHA256SUMS`):** <https://github.com/mariosergiosl/sys-inspector/releases>
- **PyPI (`sys-inspector`):** <https://pypi.org/project/sys-inspector/>
