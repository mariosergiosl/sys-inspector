# Complete Configuration and CLI Reference

**Language / Idioma:** English | [Português](../pt-BR/referencia-configuracao-e-cli.md)

| Field | Value |
| --- | --- |
| Document | Doc 13: Complete Configuration (`config.yaml`, `config-agent.yaml`, `config-server.yaml`) and CLI Reference |
| Document version | `2.6` |
| Product version | `2.1.0` (`src/version.py`) |
| Author | Mario Luz |
| Date | 2026-12-29 |
| Audience | Linux administrators, platform engineers, DFIR analysts and automation operators |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-09 | Mario Luz | Initial exhaustive reference of role-separated configuration files (`config.yaml`, `config-agent.yaml`, `config-server.yaml`), `systemd` unit limits and complete CLI commands and flags (`main.py` and `src/core/provisionamento.py`). |
| 2.1 | 2026-12-15 | Mario Luz | `-V`, `--version` option. |
| 2.2 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.3 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.4 | 2026-12-23 | Mario Luz | `settings_screen` keys and `--refuse-agent-key` command. Synchronized to `v2.1.0`: version numbers, container images and release files updated. Key `daemon.escalation.systemd_exemption`. |
| 2.5 | 2026-12-24 | Mario Luz | Added the keys that the program reads and were missing (`notify`, `detections`, `exports`, YARA, OpenSCAP, delivery and agent key). Removed `security.crypto_backend` and the `features` section, which had no effect. Key `retention.events_max_age_days`. |
| 2.6 | 2026-12-29 | Mario Luz | Limits of connections and of login attempts per address; the restore refuses a database in use. |

## Related documents

- [Installation, Configuration and Operations Manual](installation-configuration-guide.md)
- [Operator Manual and Attack Playbooks](operator-manual.md)
- [Infrastructure, Requirements, Network, Directories and Sizing Guide](infrastructure-requirements-and-sizing.md)
- [Architecture, Security and Threat Model Dossier](security-and-auditing.md)

## Table of contents

1. [Role-separated configuration architecture](#1-role-separated-configuration-architecture)
2. [Common sections (`general`, `security`, `storage`)](#2-common-sections-general-security-storage)
3. [Agent configuration (`config-agent.yaml`)](#3-agent-configuration-config-agentyaml)
4. [Server configuration (`config-server.yaml`)](#4-server-configuration-config-serveryaml)
5. [Complete CLI reference (`sys-inspector`)](#5-complete-cli-reference-sys-inspector)
6. [Minimal ready-to-use examples per role](#6-minimal-ready-to-use-examples-per-role)
7. [References](#7-references)

---

## 1. Role-separated configuration architecture

**Sys-Inspector** shares one unified YAML schema (`conf/config.yaml`, from which the package generates `/etc/sys-inspector/config-agent.yaml` and `/etc/sys-inspector/config-server.yaml`), while the two `systemd` units explicitly separate agent and server configuration files. This prevents conflicts when both roles run on the same host and ensures server-only secrets never enter the agent configuration file.

The table below summarizes the configuration files and their associated units.

| File | Service / Usage | Role | Operational note |
| --- | --- | --- | --- |
| `conf/config.yaml` | Full commented template of the source tree and default `--config` target when run from it | Reference | Contains all 15 commented sections. Since `v2.0.0` the package no longer installs `/etc/sys-inspector/config.yaml`; it generates the two files below from this template. |
| `/etc/sys-inspector/config-agent.yaml` | `sys-inspector.service` (`--mode daemon --config /etc/sys-inspector/config-agent.yaml`) | Agent | Bounded by `systemd` to `CPUQuota=50%`, `MemoryHigh=512M`, `MemoryMax=768M`, `Nice=5`, `LimitMEMLOCK=infinity`, `LimitNOFILE=65536` and `RestartPreventExitStatus=78`. **Must never** contain `private_key_path`. |
| `/etc/sys-inspector/config-server.yaml` | `sys-inspector-server.service` (`--mode server --config /etc/sys-inspector/config-server.yaml`) | Server | Loads no eBPF and needs no `LimitMEMLOCK`. Refuses to start if TLS cannot be enabled. |
| `containers/server/config.yaml.template` | Server OCI container (`containers/server/docker-compose.yml`) | Server (OCI) | Rendered at container startup with PostgreSQL 16 and port `8443`. |

---

## 2. Common sections (`general`, `security`, `storage`)

These three sections control the execution role, zero-knowledge hybrid encryption and local or central persistence.

### 2.1 Section `general`

Controls execution role, logging verbosity and default interface language.

| Key | Type | Default | Role | Description |
| --- | --- | --- | --- | --- |
| `general.mode` | string | `"daemon"` | Common | Execution role: `daemon` (agent) or `server` (central server). Overridden by `--mode`. |
| `general.log_level` | string | `"INFO"` | Common | Log verbosity: `DEBUG`, `INFO`, `WARN` or `ERROR`. |
| `general.language` | string | `"pt-BR"` | Server | Default language for web screens and executive report (`pt-BR` or `en`). Menu toggle (`si_lang`) and `?lang=` take precedence. |

### 2.2 Section `security`

Defines the analyst RSA-4096 key pair used for hybrid capture encryption.

| Key | Type | Default | Role | Description |
| --- | --- | --- | --- | --- |
| `security.public_key_path` | string | `"/etc/sys-inspector/public_key.pem"` | Common | Analyst public key required on every agent to encrypt captures before touching disk. |
| `security.private_key_path` | string | `"/etc/sys-inspector/private_key.pem"` | Server | Analyst private key used only on the server to decrypt captures and render reports. **Never deploy to agents.** |
| `security.agent_private_key_path` / `agent_public_key_path` | string | *(next to the agent database)* | Agent | Pair that signs the captures (`agent_private_key.pem` and `agent_public_key.pem`). Declaring only one of them sets the folder of both. |
| `security.agent_key_store` | string | `"file"` | Agent | Where the key that signs the captures is kept: `file` (file of `root`) or `tpm` (TPM 2.0 of the host, needs `/dev/tpmrm0` and `tpm2-tools`; without them the agent does not start). See section 5.3 of the installation guide. |

### 2.3 Section `storage`

Controls the local database (mandatory SQLite on agents) or central database (SQLite or PostgreSQL 16 on the server).

| Key | Type | Default | Role | Description |
| --- | --- | --- | --- | --- |
| `storage.type` | string | `"sqlite"` | Common | `sqlite` (default) or `postgresql` (server only; agents refuse to start with `postgresql`). |
| `storage.postgresql_dsn` | string | *(commented)* | Server | PostgreSQL DSN (`postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=/etc/sys-inspector/pgpass`). Passwords never enter this file: use `passfile=` (`0600`), `PGPASSWORD` or `~/.pgpass`. |
| `storage.sqlite_path` | string | `"/var/lib/sys-inspector/sys_inspector.db"` | Common | SQLite database path. Its parent directory also stores local state (`.agent_id`) even when the server uses PostgreSQL. |
| `storage.max_snapshots` | int | `100` | Agent | Number of captures kept with content in the local database of an agent without a server; the oldest ones lose their content. With a server configured, a capture leaves when the server confirms it was stored, and this value only applies with little free disk space (`storage.min_free_mb`). |
| `storage.max_pending_mb` | int | `1024` | Agent | Disk limit for captures waiting for delivery or for the confirmation of the server (down, slow or unable to store). Past it, the ones already delivered leave first and then the others, always from the oldest: it loses its content, and its signed custody record goes to the server as a declared loss. |
| `storage.min_free_mb` | int | `512` | Agent | With less than this free on the disk, the local queue keeps no more than `max_snapshots` captures. |

---

## 3. Agent configuration (`config-agent.yaml`)

The sections below run on the monitored host (`mode: daemon`). The agent opens zero listening ports and never connects to the internet.

### 3.1 Section `daemon`: cycle, idle mode, eBPF engine and server transport

This table lists the core collection, heartbeat, eBPF backend selection and HTTPS delivery keys.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `daemon.capture_duration` | int | `15` | Active eBPF capture window duration in seconds. |
| `daemon.interval` | int | `15` | Sleep interval in seconds between cycles in continuous mode. |
| `daemon.idle_mode` | bool | `false` | When `true`, sends lightweight heartbeats and runs full captures only on `capture_every`, escalation or analyst command. |
| `daemon.capture_every` | int | `3600` | Seconds between scheduled full captures when `idle_mode: true` (`0` disables scheduled cadence). |
| `daemon.capabilities_refresh` | int | `21600` | Seconds between host capability cache refreshes. |
| `daemon.clock_refresh` | int | `600` | Seconds between clock-offset measurements (`chronyc`). |
| `daemon.heartbeat.enabled` | bool | `true` | Sends host vitals, agent health, `/proc/net/sockstat` and file alarms on every check-in. |
| `daemon.heartbeat.tripwires` | list | 10 critical paths | Files/directories watched via `stat` (`/etc/ld.so.preload`, `/etc/crontab`, `/etc/cron.d`, `/etc/passwd`, `/etc/shadow`, `/etc/ssh/sshd_config`, `/etc/sudoers`, `/etc/sudoers.d`, `/root/.ssh/authorized_keys`, `/etc/systemd/system`). |
| `daemon.probe_mode` | string | `"hibrido"` | Between-window eBPF behavior: `captura` (window only), `hibrido` (low-frequency security events between windows) or `continuo` (all probes always active). |
| `daemon.probe_engine` | string | `"auto"` | eBPF backend selection: `auto` (`CO-RE` first with `BCC` fallback), `core`, `bcc` or `comparar` (side-by-side lab validation on SLE/openSUSE). |
| `daemon.probe_compare_captures` | int | `3` | Number of initial captures in `comparar` mode. |
| `daemon.allow_scenarios` | bool | `true` | Runs the test scenario (`chaos_maker.sh`, installed with the agent) when the dashboard asks for it. Run it at least once per host to measure what the collection sees. With `false`, the agent refuses the order with the reason. The demo kernel module is looked up in `SI_ROOTKIT_KO` and in `/usr/share/sys-inspector/rootkit_demo/`. |
| `daemon.plan_max_load_per_cpu` | float | `2.0` | Load average per CPU above which the agent skips a capture of a collection plan. `0` turns the check off. |
| `daemon.chaos_capture_min` | int | `20` | Minimum duration in seconds of a capture during a test scenario. |
| `daemon.chaos_next_capture_after` | int | `90` | Cooldown in seconds (60 to 600) after a scenario ends before resuming normal captures. |
| `daemon.server_ip` | string | `"10.0.0.1"` | Central server IP or FQDN. |
| `daemon.server_port` | int | `443` | Server HTTPS port (`8080` in default package; `server.agent_port` when mTLS is active). |
| `daemon.auth_token` | string | `"CHANGE_ME"` | Plaintext shared token (avoid; prefer `auth_token_file`). |
| `daemon.auth_token_file` | string | `""` | Mode `0600` file holding the shared token (takes precedence over `auth_token`). |
| `daemon.client_cert` / `daemon.client_key` | string | `""` | Agent certificate and key pair for mTLS (`hibrido`/`mtls`). The private key never leaves the host. |
| `daemon.enroll_token_file` | string | `""` | Mode `0600` file holding the one-time enrollment token from `/admin/certificados`; emptied after enrollment. |
| `daemon.cert_renew_days` | int | `30` | Days before expiry to trigger automatic mTLS certificate renewal. |
| `daemon.verify_tls` | bool | `true` | Validates the server TLS certificate chain. Keep `true`; disable only against a self-signed lab certificate without `ca_cert`. |
| `daemon.ca_cert` | string | `""` | Server or CA certificate trusted by the agent without modifying the system CA store. |
| `daemon.batch_size` | int | `10` | Maximum number of captures kept on the host that the agent sends in each delivery attempt. |
| `daemon.timeout` | int | `15` | Maximum time, in seconds, of each request from the agent to the server. |

### 3.2 Sections `daemon.escalation` and `daemon.scap`

Control automatic capture escalation from security triggers and on-demand OpenSCAP compliance evaluations.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `daemon.escalation.enabled` | bool | `true` | Starts an immediate full capture when a trigger rule or heartbeat threshold fires. |
| `daemon.escalation.min_interval` | int | `120` | Mandatory cooldown in seconds between escalation captures. |
| `daemon.escalation.max_chain` | int | `3` | Maximum captures of the same rule within `chain_window`. The whole chain has twice as many, and the first capture of each rule is always kept. Up to 2.0.3 it was the total of the chain: a host with `max_chain: 3` may now have up to 6 captures in a chain, plus the first one of a rule that had none. |
| `daemon.escalation.chain_window` | int | `3600` | Window in seconds for an escalation chain. |
| `daemon.escalation.capture_duration` | int | `30` | Duration in seconds of each escalation capture. |
| `daemon.escalation.rules` | list | 6 rules | Enabled rules: `modulo_de_kernel`, `root_sem_trocador`, `memoria_alheia`, `executavel_inseguro`, `conta_alterada`, `kexec`. Other rules follow one of these: `modulo_automatico`, `modulo_sem_procedencia` and `tentativa_de_modulo` follow `modulo_de_kernel`; `tentativa_de_kexec` follows `kexec`; `setuid_acima_da_cota` follows `root_sem_trocador`. |
| `daemon.escalation.load_per_cpu` | float | `4.0` | 5-minute load-per-CPU heartbeat threshold. |
| `daemon.escalation.disk_percent` | int | `95` | `/var` disk usage percentage heartbeat threshold. |
| `daemon.escalation.mode` | string | `"auto"` | `auto` (starts capture) or `suggest` (records suggestion on `/ocioso/<agent>`). |
| `daemon.escalation.recipe` | string | `"agora"` | `agora` (1 capture of `capture_duration`) or `rajada` (10 captures of 20 s). |
| `daemon.escalation.systemd_exemption` | string | `"pid1"` | How the `root_sem_trocador` rule treats a systemd child named `(service)`, child of PID 1 under a service account. `pid1`: exempt only while the kernel says that it runs the program of PID 1 and may change its user; some legitimate children have already started the service and ask for an escalation capture. `name`: exempt by the name, the parent and the account, with no extra capture, but a compromised service account can imitate it; the agent logs a warning while it is in force. `none`: no exemption, every such child asks for a capture. The same choice applies to the finding of a change to root inside the capture window. Adjustable per agent on the server screen. |
| `daemon.scap.profile` | string | `"standard"` | Default OpenSCAP profile when not specified in the dashboard request. |
| `daemon.scap.timeout` | int | `1800` | Maximum execution time in seconds for `oscap`. |
| `daemon.scap.keep_arf` | int | `3` | Number of compressed ARF files kept locally (`0` keeps none). |
| `daemon.scap.fix_types` | list | `[bash, ansible]` | Remediation script formats generated by `oscap` for download (never executed automatically). |
| `daemon.scap.datastream` | string | *(the one of the distribution)* | SCAP content file to use instead of the one found in `/usr/share/xml/scap/ssg/content`. |
| `daemon.scap.oval_file` | string | *(empty)* | Local file of OVAL definitions, evaluated together with the profile. |

### 3.3 Sections `packages`, `forensics` and `detections`

Configure optional agent collectors, package inventory, host logs and targeted evidence acquisition.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `packages.enabled` | bool | `true` | Collects installed packages (`rpm`/`dpkg`), in-memory usage and listening sockets for OVAL and SBOM. |
| `forensics.host_logs.enabled` | bool | `true` | Reads `journald` and `auditd` entries in the capture window with password/token masking. |
| `forensics.host_logs.max_entries` | int | `500` | Maximum entries per source in one capture. |
| `forensics.host_logs.max_lookback` | int | `3600` | Maximum lookback window in seconds. |
| `forensics.host_logs.journald_priority` | int | `6` | Maximum `journald` priority read (`0` emerg to `7` debug; `6` = info). |
| `forensics.acquisition.enabled` | bool | `false` | Disabled by default (`D-032`). When `true`, preserves metadata, hash and bounded excerpt/copy for findings. |
| `forensics.acquisition.excerpt_bytes` | int | `4096` | Per-artifact excerpt size in bytes. |
| `forensics.acquisition.hash_max_bytes` | int | `16777216` | Full-file hashing cap (16 MiB). |
| `forensics.acquisition.copy_max_bytes` | int | `262144` | Full-copy cap per artifact (256 KiB). |
| `forensics.acquisition.capture_max_bytes` | int | `4194304` | Total acquisition budget per capture (4 MiB). |
| `forensics.acquisition.read_max_bytes` | int | `268435456` | Bytes read per capture to compute the hashes (256 MiB). Past it, the hash covers only the excerpt. |
| `forensics.acquisition.dir` | string | `"/var/lib/sys-inspector/acquired"` | Local directory for preserved copies (directory `0700`, files `0400`). |
| `forensics.yara.rules_dir` | string | *(optional)* | Local directory of `.yar`/`.yara` rules delivered by configuration management for `yara_arquivos.py`. |
| `forensics.yara.enabled` | bool | `false` | Turns on the detection by YARA rules. The folder alone is not enough. |
| `forensics.yara.max_files` / `max_mb` / `timeout_s` | int | `500` / `100` / `10` | Ceilings per capture: number of executables, size read of each one (MB) and time of each check (seconds). The executables of root come first, all the checks together stop at 120 seconds, and what a ceiling leaves out is in the outcome of the collector. |
| `forensics.case_id` / `operator` | string | `""` | Identification of the case and of the person in charge, written in the custody record of each capture. |
| `detections.setid_scan_interval_s` / `setid_scan_timeout_s` | float | `86400` / `120` | Time between two scans for `setuid`/`setgid` files outside packages and maximum time of each one, in seconds. |

---

## 4. Server configuration (`config-server.yaml`)

The sections below apply exclusively to the central server (`mode: server`).

### 4.1 Section `network` (HTTPS dashboard, RBAC, TOTP and OIDC)

Controls web listener settings, mandatory authentication, brute-force lockout and OIDC identity providers.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `network.bind_address` | string | `"0.0.0.0"` | Bind IP address for the HTTPS dashboard and API. |
| `network.bind_port` | int | `8080` | HTTPS dashboard port (`8080` in package; `8443` in container/Vagrant). |
| `network.max_connections` | int | `512` | Simultaneous connections of each port; above it, the connection is refused at once. `0`: no limit. |
| `network.max_connections_per_address` | int | `64` | Simultaneous connections from the same address on each port. With many agents behind the same NAT or proxy, raise it. `0`: no limit. |
| `network.public_url` | string | *(commented)* | External base URL used in alert links (for example Telegram). |
| `network.ssl_cert` / `network.ssl_key` | string | `/etc/sys-inspector/server_*.pem` | Fallback TLS pair when `server.ssl_cert`/`server.ssl_key` are unset. |
| `network.auth.username` / `password_hash` | string | `"admin"` / `""` | Local emergency account; if `password_hash` is empty, creates `admin` with a random password in `initial_password_file` (`0600`). |
| `network.auth.initial_password_file` | string | `""` | Path for the initial random password (`dashboard-password` beside the certificate by default). |
| `network.auth.secret_key_path` | string | `""` | Mode `0600` AES key encrypting TOTP secrets in the database (`auth-secret.key` by default). |
| `network.auth.session_idle_minutes` / `session_max_hours` | int | `30` / `8` | Idle session timeout (minutes) and absolute session lifetime (hours). |
| `network.auth.max_attempts` / `lockout_minutes` | int | `5` / `15` | Failed password or TOTP attempts from one address before the account is locked for that address, for that time. The person still gets in from another address. When the wrong attempts of all addresses reach four times `max_attempts` within `lockout_minutes`, every login of that user name, the correct one included, waits `1 s`, `2 s`, `4 s` and at most `5 s` before the answer; this count is in memory and starts again when the server restarts. Behind a reverse proxy, every user has the address of the proxy. |
| `network.auth.max_attempts_per_address` | int | `20` | Password checks each address may ask for per minute, with any user name. Above it, the server answers `HTTP 429` without computing the password. A correct login does not count. `0` turns it off. Behind a reverse proxy, every user has the address of the proxy. |
| `network.auth.min_password_length` | int | `12` | Minimum password length enforced on creation and rotation. |
| `network.auth.analyst_can_run_destructive` | bool | `false` | When `true`, allows `analista` role to trigger test scenarios and agent restarts. |
| `network.auth.oidc.*` | map | `enabled: false` | OIDC with PKCE: `issuer`, `client_id`, `client_secret_file` (`0600`), `redirect_uri`, `scopes`, `groups_claim`, `role_map` (`admin`/`analista`/`auditor`), `default_role` and `ca_cert`. |

### 4.2 Section `server` (TLS, agent allowlist, token rotation and mTLS)

Defines server TLS identity, allowed agent UUIDs and agent authentication modes.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `server.ssl_cert` / `server.ssl_key` | string | `/etc/sys-inspector/server_*.pem` | Primary server TLS pair (398-day self-signed pair generated on first start if absent). |
| `server.tls_san` | list | `[]` | Additional DNS names or NAT IPs included in the SAN by `--regen-tls-cert`. |
| `server.allowed_agents` | list | `[]` | Closed allowlist of agent UUIDs accepted on the agent API (empty allows all; unlisted UUIDs receive HTTP `403`). |
| `server.auth_token_file` | string | `""` | Mode `0600` file holding the shared token accepted from agents. |
| `server.auth_token` | string | `""` | Shared token written in the file itself (avoid; prefer `auth_token_file`, which wins). Without either of them, agent delivery is open. |
| `server.auth_token_previous` / `auth_token_previous_file` / `auth_token_previous_until` | string | `""` | Zero-downtime token rotation: accepts the previous token until the UTC date/timestamp in `auth_token_previous_until`. |
| `server.agent_auth_mode` | string | `"token"` | Agent authentication mode: `token`, `hibrido` (migration: the shared token is refused for an agent that already has a valid certificate) or `mtls` (certificate only). |
| `server.agent_port` | int | `0` | Dedicated agent API port, in any mode. In `hibrido`/`mtls` it keeps client certificate prompts away from browsers; in `token` too it gives the agents a connection count of their own, apart from the dashboard port. |
| `server.agent_cert_days` / `agent_cert_transition_hours` | int | `90` / `24` | Agent certificate validity (days) and grace overlap window after renewal (hours). |
| `server.agent_ca_cert` / `agent_ca_key` | string | `""` | Dedicated agent CA (`agent_ca_cert.pem` / `agent_ca_key.pem` `0600` generated by default). |
| `server.chaos_duration` / `chaos_duration_per_agent` | int / map | `90` / `{}` | Duration (30 to 3600 s) of dashboard-triggered test scenarios, global or per UUID. |

### 4.3 Sections `custody.tsa`, `retention`, `vulnerability.priority`, `exports`, `notify` and `siem`

Control external timestamping, retention policies, vulnerability priority thresholds, outputs, alerts and Syslog CEF forwarding.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `custody.tsa.enabled` | bool | `false` | Enables optional external RFC 3161 timestamping on a dedicated async queue. |
| `custody.tsa.url` | string | `""` | `http` or `https` TSA endpoint (redirects are refused). |
| `custody.tsa.ca_cert` | string | `""` | TSA CA PEM certificate for offline signature verification via `openssl ts -verify`. |
| `custody.tsa.timeout` / `verify_tls` | int / bool | `5` / `true` | Request timeout in seconds and TSA TLS verification flag. |
| `retention.mode` | string | `"security"` | `security` (removes payloads while keeping `TOMBSTONE` custody chain intact) or `forensic` (never deletes). |
| `retention.by_type.full` / `escalation` / `chaos` / `idle` | map | `auto: false` (`full`/`escalation`/`chaos`), `auto: true` (`idle`, 7 days) | Per-type limits (`auto`, `max_age_days`, `max_total_mb`, `max_per_agent`). The automatic cleanup chosen in `/retencao` and the limits changed in `/configuracoes` override this file. Above `max_total_mb`, the oldest capture of the agent that takes the most leaves first. |
| `retention.max_age_days` / `max_total_mb` / `max_per_agent` | int | *(previous format)* | Apply to every type except `idle`, only when there is no `by_type`. Prefer `by_type`. |
| `retention.events_max_age_days` | int | `365` | Period, in days, of the Timeline events, counted from their reception by the server; the older ones leave by themselves, little by little. `0` keeps them all. In `forensic` mode none leaves. The captures the events came from follow the limits of each type. |
| `retention.vacuum_every` | int | `500` | Number of removals after which the server looks at the free space of the database. On SQLite, it gives the space back to the system when at least half of the file, and 64 MB, is free; until then the next captures use that space. While it runs, the server does not store heartbeats. The operation needs free disk space of up to twice the data in use; without it, the server only logs how much is missing and the next captures use the free space of the file. |
| `vulnerability.priority.epss_probable` | float | `0.1` | EPSS probability threshold (0 to 1) above which exploitation counts as probable. |
| `vulnerability.priority.cvss_high` | float | `7.0` | Minimum CVSS (v4 or v3) score for an in-use package to rank as `alta` priority. |
| `exports.destinations` | list | `[]` | Outputs with a queue in the database (signed webhook, Splunk, Elasticsearch, OpenTelemetry, e-mail, syslog, Graylog, TAXII). See section 2.1 of `api-and-integrations.md`. |
| `exports.repeat_window` / `max_age_hours` | int | `86400` / `72` | Time in which the same finding of the same host is not sent again (seconds) and deadline to give up on what was not delivered (hours). |
| `notify.enabled` | bool | `false` | Turns on the alerts by Telegram or webhook. |
| `notify.min_severity` / `repeat_window` | string / int | `"High"` / `3600` | Minimum severity of an alert and time, in seconds, in which the same finding of the same host is not alerted again. |
| `notify.max_per_round` / `quiet` | int / bool | `3` / `false` | Maximum number of findings named per capture and silent delivery on Telegram. |
| `notify.telegram_token_file` / `telegram_chat_file` | string | `""` | Mode `0600` files with the bot token and the chat identifier. They win over `telegram_token` and `telegram_chat`. |
| `notify.telegram_token` / `telegram_chat` | string | `""` | The same values written in this file (avoid). |
| `notify.webhook_url` / `verify_tls` | string / bool | `""` / `true` | Address that receives the alert in JSON and check of its certificate. |
| `collection_plan.max_hosts` / `max_captures_per_minute` | int / float | `20` / `200` | Collection plan ceilings: hosts per plan and captures per minute over all plans in progress. |
| `collection_plan.max_mb` / `min_free_mb` | float | `2048` / `2048` | Maximum space of a plan and free space that has to remain on the server disk (SQLite). A plan stops by itself beyond them. |
| `settings_screen.enabled` | bool | `true` | Settings screen of the dashboard. With `false`, it changes nothing and what had been changed on it is ignored. |
| `settings_screen.allowed_hosts` | list | `[]` | Addresses the screen accepts for the TSA and the destinations (`siem.example.org`, `*.example.org`). When empty, any address except the machine itself and link-local. |
| `siem.enabled` | bool | `false` | Enables async Syslog CEF forwarding (RFC 5424, 1000-event queue, 5 to 300 s backoff). |
| `siem.host` / `port` / `protocol` | string / int | `"siem.example"` / `514` / `"udp"` | Destination host, port and transport (`udp`, `tcp` or `tls`). With `udp`, a message above 8,192 bytes is cut, and its last field, `siCutBytes`, says how many bytes were left out; `tcp` and `tls` send it whole. |
| `siem.min_severity` / `repeat_window` / `facility` | string / int | `"Medium"` / `3600` / `"local4"` | Minimum forwarded severity, deduplication window in seconds and syslog facility. |
| `siem.ca_file` / `verify_tls` | string / bool | *(optional)* / `true` | CA bundle and TLS verification when `siem.protocol: "tls"`. |

---

## 5. Complete CLI reference (`sys-inspector`)

All commands below run via `/usr/bin/sys-inspector` (or `python3 main.py` from source).

### 5.1 Core execution and local inspection

Controls execution role, configuration file selection and one-off local collection.

| Command / Flag | Role | Purpose |
| --- | --- | --- |
| `-V`, `--version` | Common | Prints the version (`sys-inspector 2.1.0`) and exits; answers even before the dependency check. |
| `--mode {daemon,server}` | Common | Selects agent (`daemon`) or server (`server`), overriding `general.mode`. |
| `--config FILE` | Common | YAML configuration path (default: `conf/config.yaml`; systemd units use `config-agent.yaml` and `config-server.yaml`). |
| `--once` | Agent | Runs one local capture cycle and exits (no server needed). |
| `--interval SECONDS` | Agent | Overrides collection duration/interval in seconds. |
| `--decrypt-snapshot ID` | Server | Decrypts and displays a specific capture by numeric ID. |

### 5.2 Role provisioning (`init-server` and `init-agent`)

Idempotent subcommands in `src/core/provisionamento.py` creating all secrets with mode `0600`.

| Subcommand and flags | Purpose |
| --- | --- |
| `sys-inspector init-server [--db {postgresql,sqlite}] [--pg-host HOST] [--pg-port 5432] [--pg-db sysinspector] [--pg-user sysinspector] [--pg-password-file FILE] [--server-name NAME] [--server-port 8443] [--ca FILE] [--bundle-out FILE.tar.gz] [--force]` | Configures the server (local PostgreSQL by default), generates the analyst RSA pair, `agent_token` (`0600`), `painel-senha` (`0600`), TLS pair and optional `agent-onboarding.tar.gz` (`0600`). |
| `sys-inspector init-agent --bundle FILE.tar.gz [--enable] [--force]` | Configures an agent from the exported server onboarding bundle, tests HTTPS connectivity, creates the agent signing key and enrolls the public one on the server, and optionally enables `sys-inspector.service`. |
| `sys-inspector init-agent --server URL [--port PORT] [--token-file FILE] [--ca FILE] [--public-key FILE \| --fetch-pubkey --pubkey-sha256 HASH] [--enable] [--force]` | Configures an agent directly against the server using a local public key or `/api/v1/pubkey` verified against `--pubkey-sha256`. |

### 5.3 Agent signing keys and TLS management (server)

Administrative commands for external custody verification and TLS certificate regeneration.

| Command | Purpose |
| --- | --- |
| `sys-inspector --mode server --register-agent-key UUID PEM [--force]` | Registers an agent signing public key (RSA >= 2048 bits or P-256, file <= 16 KB); `--force` replaces an existing key. |
| `sys-inspector --mode server --approve-agent-key UUID` | Approves a pending agent key rotation after verifying a legitimate host reinstall. |
| `sys-inspector --mode server --refuse-agent-key UUID` | Refuses the pending key change of an agent. A refused key does not become pending again; to register it later, `--register-agent-key` asks for `--force`. |
| `sys-inspector --mode server --list-agent-keys` | Lists registered agent signing keys, their `sha256:` fingerprints and pending rotations. |
| `sys-inspector --new-agent-key --config FILE` | On the agent: creates another signing key, in the place set by `security.agent_key_store`. The present key signs the change, if it still works; otherwise the server waits for `--approve-agent-key`. |
| `sys-inspector --mode server --regen-tls-cert` | Regenerates the self-signed TLS pair including `server.tls_san` entries, preserving the previous pair with a date suffix. |

### 5.4 Vulnerability feeds and control catalogs (server)

Agents never access the internet; all downloads and offline imports run on the server.

| Command | Purpose |
| --- | --- |
| `sys-inspector --mode server --vuln-baixar [PRODUCT ...]` | Downloads EPSS, CISA KEV and OVAL feeds for each listed product (for example `opensuse.leap.15.6`). |
| `sys-inspector --mode server --vuln-importar FILE --vuln-tipo {oval,epss,kev} [--vuln-produto PRODUCT]` | Imports a vulnerability file manually (for air-gapped environments). |
| `sys-inspector --mode server --vuln-situacao` | Lists stored vulnerability sources with timestamp and `SHA-256`. |
| `sys-inspector --mode server --controles-baixar` | Downloads control mapping catalogs (MITRE CTID 800-53/CIS, NIST OLIR and D3FEND). |
| `sys-inspector --mode server --controles-importar FILE --controles-tipo {ctid_80053,ctid_cis,olir,d3fend}` | Imports a control mapping catalog manually offline. |
| `sys-inspector --mode server --controles-situacao` | Lists stored control mapping catalogs on the server. |

### 5.5 Reports, backup, restore and cold archiving (server)

Commands for reporting automation, disaster recovery and long-term custody archiving.

| Command | Purpose |
| --- | --- |
| `sys-inspector --mode server --report-list` | Lists all 28 reports available in the catalog. |
| `sys-inspector --mode server --report KEY [--report-format {html,csv,json,stix,ocsf,case_uco}] [--report-output FILE] [--report-filter FIELD=VALUE]` | Generates a report with optional filters (`agente`, `ambiente`, `criticidade`, `dono`, `periodo`); `--report-output` writes mode `0600`. |
| `sys-inspector --mode server --report-index` | Indexes vulnerability counts for captures not yet indexed. |
| `sys-inspector --mode server --backup DIR` | Writes a `.tar.gz` backup (`0600`) with a `SHA-256` manifest. |
| `sys-inspector --mode server --backup-check FILE` | Verifies every `SHA-256` inside a backup without writing to disk. |
| `sys-inspector --mode server --restore FILE [--restore-root DIR] [--force]` | Restores a backup (stop the server first: a database in use is refused); `--restore-root` tests into an alternate directory; `--force` backs up existing files with a date suffix. |
| `sys-inspector --mode server --archive-cold DIR --archive-older-than DAYS [--archive-agent UUID]` | Moves older encrypted payloads into `.tar.gz` (`0600`) while keeping tombstones and custody chain in the database. |
| `sys-inspector --mode server --archive-check FILE` | Verifies a cold archive against the database and chain of custody. |
| `sys-inspector --mode server --archive-restore FILE` | Restores verified cold-archive payloads back into the operational database. |

---

## 6. Minimal ready-to-use examples per role

The two minimal templates below cleanly separate agent and server roles for their respective `systemd` units.

### 6.1 `/etc/sys-inspector/config-agent.yaml` (minimal agent)

```yaml
general:
  mode: "daemon"
  log_level: "INFO"

security:
  public_key_path: "/etc/sys-inspector/public_key.pem"

storage:
  type: "sqlite"
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"

daemon:
  server_ip: "192.168.56.161"
  server_port: 8080
  auth_token_file: "/etc/sys-inspector/agent_token"
  verify_tls: true
  ca_cert: "/etc/sys-inspector/server_cert.pem"
  probe_engine: auto
  probe_mode: hibrido
  idle_mode: false
```

### 6.2 `/etc/sys-inspector/config-server.yaml` (minimal server)

```yaml
general:
  mode: "server"
  log_level: "INFO"
  language: "en"

network:
  bind_address: "0.0.0.0"
  bind_port: 8080

security:
  public_key_path: "/etc/sys-inspector/public_key.pem"
  private_key_path: "/etc/sys-inspector/private_key.pem"

storage:
  type: "sqlite"
  sqlite_path: "/var/lib/sys-inspector/sys_inspector.db"

server:
  ssl_cert: "/etc/sys-inspector/server_cert.pem"
  ssl_key: "/etc/sys-inspector/server_key.pem"
  auth_token_file: "/etc/sys-inspector/agent_token"
  agent_auth_mode: token

custody:
  tsa:
    enabled: false
```

---

## 7. References

- **Full commented schema in repository:** `conf/config.yaml`
- **Role-separated `systemd` units:** `systemd/sys-inspector.service` and `systemd/sys-inspector-server.service`
- **Automated provisioning module:** `src/core/provisionamento.py`
- **RFC 3161 (Time-Stamp Protocol):** <https://datatracker.ietf.org/doc/html/rfc3161>
- **RFC 5424 (The Syslog Protocol):** <https://datatracker.ietf.org/doc/html/rfc5424>
- **systemd Resource Control (`CPUQuota`, `MemoryHigh`, `MemoryMax`):** <https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html>
