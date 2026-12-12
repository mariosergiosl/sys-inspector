# Operator Manual: Visual Screen Guide and Attack Playbooks

**Language / Idioma:** English | [Português](../pt-BR/manual-do-operador.md)

| Field | Value |
| --- | --- |
| Document | Doc 12: Operator Manual and Attack Scenario Playbooks |
| Document version | 2.0 |
| Product version | `2.0.0` (`src/version.py`) |
| Author | Mario Luz |
| Date | 2026-12-08 |
| Audience | SOC operators, incident response (DFIR) analysts, Linux administrators and security teams |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Initial screen-by-screen visual guide for `v2.0.0` (14 screens with numbered slots for final captures) and catalog of 10 operational playbooks correlating `tools/chaos_maker.sh` and `src/detections/` to attack scenarios, MITRE ATT&CK, MITRE D3FEND and evidence preservation. |

## Related documents

- [Analyst and Web Interface Manual](report-interface.md)
- [Reporting Engine Catalog and Architecture](reporting-engine.md)
- [Forensic Methodology, Capture Methods and Chain of Custody](forensic-methodology-and-capture.md)
- [Standards, Frameworks and Vulnerability Matrix](standards-compliance.md)
- [Security Teams, Roles and Use Cases Guide](teams-and-use-cases.md)

## Table of contents

1. [Purpose and daily operator routine](#1-purpose-and-daily-operator-routine)
2. [Visual guide to dashboard screens (v2.0.0)](#2-visual-guide-to-dashboard-screens-v200)
3. [How to read badges, severities and confidence](#3-how-to-read-badges-severities-and-confidence)
4. [Attack scenario playbooks (from lab calibration to operational response)](#4-attack-scenario-playbooks-from-lab-calibration-to-operational-response)
5. [Quick calibration matrix with `chaos_maker.sh`](#5-quick-calibration-matrix-with-chaos_makersh)
6. [What the operator must not do during triage](#6-what-the-operator-must-not-do-during-triage)
7. [References](#7-references)

---

## 1. Purpose and daily operator routine

This manual guides day-to-day operation of the **Sys-Inspector** (`v2.0.0`) web dashboard. While the [Installation Manual](installation-configuration-guide.md) covers deployment and the [Security Dossier](security-and-auditing.md) details architecture and threats, this document answers two practical on-shift questions: **where to click on each screen** and **what each finding means when mapped to a concrete intrusion attempt**.

A lean daily shift routine follows five ordered steps:

1. Open the **Hosts** screen (`/`) to check active agents, version mismatches, `Medium`-or-above alerts and queue status.
2. Open the **Timeline** (`/timeline`) filtered to the last 24 hours to inspect correlated events across hosts.
3. Investigate each host with an active alert through the **Technical Report** (`/agent/<uuid>`) across the **Findings**, **Processes**, **Vulnerabilities** and **Collection & Custody** tabs.
4. Use the **Executive Report** (`/executivo/<uuid>`) or the **Reports** portal (`/relatorios`) to communicate priorities to management and system owners.
5. Verify **Custody** (`/custodia/<uuid>`), **Health** (`/saude`) and **Retention** (`/retencao`) before ending the shift or archiving incident evidence.

---

## 2. Visual guide to dashboard screens (v2.0.0)

Each subsection below explains the screen purpose, interactive controls and what to verify first. Markers `[CAPTURA PENDENTE v2.0.0: op_NN_...]` reserve exact slots for the final `v2.0.0` screenshots.

### 2.1 Login, language switch and top navigation bar

The dashboard requires authentication on every address (including `127.0.0.1`). On first login as `admin` (initial password written to `/etc/sys-inspector/dashboard-password`, mode `0600`), the server requires setting a new password before unlocking navigation. The top bar provides instant **PT** / **EN** switching (translating interface labels and headings without altering collected raw data), active role indicator (`admin`, `analista` or `auditor`) and direct access to every operational screen.

> **HTTPS certificate and HSTS:** because the server sends `Strict-Transport-Security` (HSTS), browsers block access with no bypass option if the server certificate (or internal CA) is not installed in the operating system trust store. Step-by-step instructions to trust the certificate on Windows, Linux, and macOS, issue certificates from a private CA or corporate PKI, and redistribute `daemon.ca_cert` after rotating a self-signed certificate are in the [Installation and Configuration Guide, Section 4.1](installation-configuration-guide.md#41-server-tls-certificate).

> `[CAPTURA PENDENTE v2.0.0: op_01_login_e_barra_superior.png]`

### 2.2 Hosts screen (`/`)

The home screen consolidates all registered agents in a table sortable by any column. Operators monitor connectivity status (green/red icon), agent Linux distribution, IP address, FQDN, host and agent uptime, next scheduled capture, latest alert (`Medium` or above) and quick actions (trigger on-demand capture, open history, open technical report, open executive view or run a test scenario on a disposable lab host).

> `[CAPTURA PENDENTE v2.0.0: op_02_tela_hosts.png]`

### 2.3 Timeline (`/timeline`) and Captures / Collections (`/calendario?agent=<uuid>`)

Both calendars share colors and a 24-hour strip inside each day. **Timeline** correlates findings and events across all hosts in chronological order, applying clock-offset corrections measured via `chronyc` (`clock_offset`) and showing an explicit warning whenever a host clock could not be measured. **Captures / Collections** details a single host's history, grouping consecutive identical idle captures and distinguishing full captures, idle heartbeats and test scenario runs.

> `[CAPTURA PENDENTE v2.0.0: op_03_linha_do_tempo_e_calendario.png]`

### 2.4 Queue (`/queue`), Commands (`/log`) and Capabilities (`/capabilities`)

The queue shows prioritized server ingestion and any load-shedding drops. **Commands** records every action sent to agents in a closed, audited queue (`enqueued`, `on agent`, `done` or `failed`) with a live timer. **Capabilities** reports the active eBPF engine (`CO-RE` or `BCC`), kernel version, `/sys/kernel/btf/vmlinux` presence, `libbpf` version and enabled collectors, separating "nothing found" from "not measured due to missing host capability".

> `[CAPTURA PENDENTE v2.0.0: op_04_fila_comandos_capacidades.png]`

### 2.5 Technical Report (`/agent/<uuid>`): Findings tab and ATT&CK / D3FEND coupling

The **Findings** tab aggregates all deviations detected in the capture, sorted by severity (`Critical`, `High`, `Medium`, `Low`, `Info`), showing finding source, confidence (`confirmed`, `probable` or `heuristic`), custody level, the **Referral for analysis** block and a direct jump to the corresponding process in the tree. Clicking a **MITRE ATT&CK** technique filters linked findings and surfaces **MITRE D3FEND** countermeasures (`Detect`, `Isolate`, `Harden`, `Evict`) alongside NIST SP 800-53, CIS, ISO 27001, PCI DSS, LGPD and GDPR controls.

> `[CAPTURA PENDENTE v2.0.0: op_05_relatorio_aba_achados.png]`

### 2.6 Technical Report: Process Tree tab

The hierarchical process tree displays PID, PPID, effective user, SSH or `sudo` origin, executable path, arguments, memory usage (`RSS` vs `VSZ`), network/disk activity and risk badges propagated from child processes up to the root. Empty cells always state their status explicitly (`nothing found` or `not collected`), never a bare dash.

> `[CAPTURA PENDENTE v2.0.0: op_06_relatorio_arvore_processos.png]`

### 2.7 Technical Report: Vulnerabilities, Packages and SBOM tabs

The **Vulnerabilities** tab cross-references the host package inventory against multi-distro **OVAL** feeds, **CISA KEV**, **EPSS** and approximate **SSVC**, separating packages merely installed on disk from libraries and binaries actively loaded in memory (`em_uso`) or exposed on listening sockets. The **Packages** page (`/pacotes/<uuid>`) lets operators browse the full inventory and download **CycloneDX 1.5** or **SPDX 2.3** SBOMs.

> `[CAPTURA PENDENTE v2.0.0: op_07_relatorio_vulnerabilidades_sbom.png]`

### 2.8 Technical Report: Collection & Custody tab and `/custodia/<uuid>`

Displays capture provenance against **RFC 3227**, **ISO/IEC 27037** and **NIST SP 800-86**: `boot_id`, `machine_id`, canonical `SHA-256` digest, `previous_digest` hash link, server-verified `rsa-pss-sha256` signature status against `agent_signing_keys`, agent key fingerprint and optional **RFC 3161** external timestamp status (`disabled`, `stamped` or `rejected`). The dedicated `/custodia/<uuid>` screen audits the full series and exports custody certificates or **CASE/UCO** bundles.

> `[CAPTURA PENDENTE v2.0.0: op_08_custodia_assinatura_tsa.png]`

### 2.9 Executive Report (`/executivo/<uuid>`) and Comparison (`/diff/<uuid>`)

The **Executive Report** summarizes host posture in direct language for leadership, highlighting only actionable findings, what volatile evidence each action may destroy, whether external memory acquisition is advised and capture integrity status, formatted for clean white-background printing. **Comparison** diffs two captures of the same host, highlighting processes that appeared, vanished or changed hash and findings gained or cleared.

> `[CAPTURA PENDENTE v2.0.0: op_09_executivo_e_comparacao.png]`

### 2.10 Catalog of 28 Reports (`/relatorios`) and Three-Layer View

The `/relatorios` portal centralizes all 28 multi-host and per-host generators (`src/reports/catalogo.py`) with tag, host and time-window filters and **HTML**, **CSV** or **JSON** export (also available via `--report`). The **Three-Layer View** connects the observed host fact, the suggested response (D3FEND) and affected governance controls on one screen.

> `[CAPTURA PENDENTE v2.0.0: op_10_portal_28_relatorios.png]`

### 2.11 OpenSCAP Compliance (`/conformidade/<uuid>`) and Sources (`/fontes`)

**Compliance** triggers on-demand `oscap` (ARF) evaluations, tracks drift between runs and provides remediation scripts from the distribution SCAP content. **Sources** lists every external database loaded on the server (OVAL per product, EPSS, KEV and control catalogs) with timestamp, origin and `SHA-256` hash.

> `[CAPTURA PENDENTE v2.0.0: op_11_conformidade_openscap_e_fontes.png]`

### 2.12 Administration: Users (`/admin/usuarios`), Certificates (`/admin/certificados`), Retention (`/retencao`), Log (`/log`) and Health (`/saude`)

These screens handle server governance. **Users** manages accounts, RBAC roles and TOTP; **Certificates** issues one-time mTLS enrollment tokens and revokes agent certificates; **Retention** tracks storage usage per capture type and switches between `forensic` and `security` modes; **Log** exposes the chained evidence access audit trail (`acessos.py`); and **Health** displays server metrics and internal queues (`/metrics`).

> `[CAPTURA PENDENTE v2.0.0: op_12_administracao_retencao_log_saude.png]`

---

## 3. How to read badges, severities and confidence

Before isolating or rebooting a server, operators should read the three axes of the finding response contract (`src/core/findings.py`) together, as summarized below.

| Axis | Possible values | How the operator should interpret it |
| --- | --- | --- |
| **Severity** | `Critical`, `High`, `Medium`, `Low`, `Info` | Measures potential impact of the observed deviation. Only `Medium` or above turns on the host alert indicator on the Hosts screen. |
| **Confidence** | `confirmed`, `probable`, `heuristic` | Reflects local proof strength: `confirmed` comes from direct kernel measurement or deterministic divergence; `probable` combines two or more consistent signals; `heuristic` flags a suspicious pattern requiring human context verification. |
| **Custody** | `full`, `hash`, `metadata`, `none` | States how much of the artifact was preserved (metadata, `SHA-256` hash or bounded targeted copy), indicating whether external artifact collection is still needed before remediation. |

---

## 4. Attack scenario playbooks (from lab calibration to operational response)

The playbooks below map each scenario exercised by `tools/chaos_maker.sh` and the 8 modular detectors in `src/detections/` to the equivalent intrusion behavior seen in Linux incidents, detailing what appears on screen and how the operator should triage it.

### Playbook 1: Credential and private key harvesting (`credenciais.py`)

- **Equivalent intrusion scenario:** an attacker with initial access attempts to read SSH private keys (`~/.ssh/id_*`), password vaults, browser credential stores or cloud credentials for lateral movement.
- **Module and technique:** `src/detections/credenciais.py` (`T1552.004`, `T1555`, `T1555.003`), exercised in lab via `chaos_maker.sh --atomic` / `--all`.
- **What the operator sees:** finding `Credential file opened by <program>: <file>` under **Findings**, linked to the PID and effective user in the process tree (including SSH or `sudo` origin).
- **Operator action:** check whether the binary belongs to an expected package (`rpm -qf` / `dpkg -S`) and whether the user had scheduled maintenance in that window. If unauthorized, preserve the capture and session logs (`auditd`/`journald`), revoke exposed keys (D3FEND *Credential Revocation*) and rotate tokens accessible to that account.

### Playbook 2: Interactive reverse shell (`shell_reverso.py`)

- **Equivalent intrusion scenario:** after exploiting a vulnerability or running a malicious script, the attacker opens a command channel by redirecting `stdin`/`stdout` of `/bin/sh`, `bash` or an interpreter to a remote TCP socket.
- **Module and technique:** `src/detections/shell_reverso.py` (`T1059.004`), correlated with `rule_active_c2` when combined with an active outbound connection.
- **What the operator sees:** finding `Reverse shell: <program> with standard input and output on a socket`, with remote IP and port in **Processes** and network risk badges propagated up to the parent service.
- **Operator action:** trace the parent process to identify the entry vector, record remote endpoints and binary hashes, and request network isolation (D3FEND *Network Traffic Filtering* / *Isolate*) **without immediately killing the process before memory capture** if forensic analysis requires RAM state.

### Playbook 3: Privilege escalation via `setuid`/`setgid` bit (`bit_setid.py`)

- **Equivalent intrusion scenario:** an attacker or post-exploitation script runs `chmod u+s` or `fchmodat` on a copied shell or utility outside the system package manager to secure instant `root` re-entry.
- **Module and technique:** eBPF `chmod`/`fchmodat` probe (`SETID_BIT`) + `src/detections/bit_setid.py` (`T1548.001`), exercised via `chaos_maker.sh --sondas-novas`. System package managers installed in system directories (`/usr/bin/rpm`, `dpkg`, `zypper`) are excluded; decoys such as `/tmp/rpm` or `/dev/shm/dpkg` still trigger a finding.
- **What the operator sees:** finding `Setuid or setgid bit set by <program>` and `SETID_BIT` badge on the responsible process, listing the target file path and octal mode (`4755` / `2755`).
- **Operator action:** inspect the target file, check ownership and `SHA-256` hash, verify no authorized maintenance occurred and clear the bit or remove the binary after preserving the hash and parent timeline.

### Playbook 4: Renamed system binary masquerading (`utilitario_renomeado.py`)

- **Equivalent intrusion scenario:** to bypass simple process-name alerts, the attacker copies a legitimate system binary (`curl`, `nc`, `python3`, `sh`) into `/tmp` or `/dev/shm` under a benign name.
- **Module and technique:** `src/detections/utilitario_renomeado.py` (`T1036.003`), matching file size and `SHA-256` against system binaries using safe descriptor reads (`O_NONBLOCK`, `S_ISREG` and size cap).
- **What the operator sees:** finding `System utility <original> running renamed as <disguise>` showing both the original system path and the observed executable.
- **Operator action:** inspect full command line, working directory, environment variables and open sockets of the disguised PID; check multi-host correlation (`/relatorios`) to see whether the same hash appeared on other hosts.

### Playbook 5: Fileless execution (`execveat` / `memfd_create`) and `W+X` memory

- **Equivalent intrusion scenario:** fileless loaders create an anonymous descriptor via `memfd_create`, write an ELF binary into RAM and execute it with `execveat`, or allocate writable-and-executable (`W+X`) memory pages to inject code without touching disk.
- **Module and technique:** `execveat` eBPF probe and memory-map inspection (`T1620`), exercised via `chaos_maker.sh --sondas-novas` and `--proc`.
- **What the operator sees:** `EXECVEAT` and `MEM_WX` badges in the process tree, `High`/`Critical` finding and a banner in the **Executive Report** advising external memory acquisition (`LiME` / `AVML`) for the listed PID and memory region.
- **Operator action:** **do not reboot the host** (the artifact exists only in RAM); escalate to DFIR for memory capture of the indicated PID and isolate network connectivity.

### Playbook 6: Cross-process memory writes and kernel exploitation primitives (`process_vm_writev`, `io_uring_setup`, `userfaultfd`, `kexec_file_load`)

- **Equivalent intrusion scenario:** code injection into another process (`process_vm_writev`), classic syscall-monitoring bypass (`io_uring_setup`), kernel race-condition exploitation (`userfaultfd`) or loading an unauthorized kernel (`kexec_file_load`).
- **Module and technique:** security eBPF probes (`T1055`, kernel primitives), exercised via `chaos_maker.sh --sondas-novas`.
- **What the operator sees:** `KERNEL_PRIMITIVE` badge in the process tree and finding attached to the calling process, including target PID when applicable.
- **Operator action:** verify whether the caller is an authorized packaged tool that legitimately uses that primitive (for example, a modern database using `io_uring` or `qemu`/`criu` using `userfaultfd`). Outside signed distribution packages, treat as injection or privilege-escalation activity and escalate immediately.

### Playbook 7: Silent persistence via local accounts and SSH keys (`contas_e_chaves.py`)

- **Equivalent intrusion scenario:** after gaining administrative access, an attacker creates a backup local account, promotes a regular account to UID `0` or appends an SSH public key to `authorized_keys` to retain access after remediation.
- **Module and technique:** `src/detections/contas_e_chaves.py` (`T1136.001`, `T1098.004`), active even in idle mode by comparing the host baseline across captures.
- **What the operator sees:** findings `Account created since the previous capture`, `Account turned into UID 0` or new SSH key additions, correlated in the **Timeline** with preceding process activity (`rule_persistence_after_activity`).
- **Operator action:** correlate creation time with SSH sessions and commands executed in the same window; lock the account and evict the unauthorized key (D3FEND *Account Locking* / *Credential Eviction*) only after preserving the evidence of who inserted it.

### Playbook 8: Container escape attempt (`fuga_de_conteiner.py`)

- **Equivalent intrusion scenario:** a process inside a container attempts namespace switching (`setns`/`unshare`), host filesystem mounting (`mount`), root pivoting (`pivot_root`) or kernel module loading to reach the host.
- **Module and technique:** `src/detections/fuga_de_conteiner.py` (`T1611`), exercised via `chaos_maker.sh --container`.
- **What the operator sees:** finding `Possible container escape: <process>` identifying the container/namespace and suspicious syscall.
- **Operator action:** check whether the container was started with excessive capabilities (`CAP_SYS_ADMIN`, `--privileged` or mounted daemon socket), isolate the pod/container, inspect newly spawned host processes outside the container namespace and audit the container image.

### Playbook 9: Hidden process, `LD_PRELOAD` injection and rootkit indicators

- **Equivalent intrusion scenario:** a user-space rootkit (via `/etc/ld.so.preload`) or kernel module hides PIDs from `/proc`, masks connections or loads an unpackaged module after boot (`taint_flags`).
- **Module and technique:** `src/collectors/rootkit.py` (5 layers S1 to S5) + `/proc` vs kernel signal cross-check (`T1014`, `T1574.006`), exercised via `chaos_maker.sh --rootkit` and `--proc`.
- **What the operator sees:** `Critical` findings detailing the hidden PID, suspect kernel modules, hashes, missing RPM/`dpkg` package ownership and `/etc/ld.so.preload` or `LD_PRELOAD`/`LD_AUDIT` variables.
- **Operator action:** treat the host as compromised at the OS level; do not trust standard local commands (`ps`, `ls`, `ss`) run inside the host, preserve the signed capture and initiate external acquisition and clean reinstallation.

### Playbook 10: Unknown new executable and YARA match (`primeira_execucao.py` and `yara_arquivos.py`)

- **Equivalent intrusion scenario:** first appearance of a binary never seen in the host's history (post-exploitation tool, miner or compiled webshell) or a positive match against a YARA rule maintained by threat intelligence.
- **Module and technique:** `src/detections/primeira_execucao.py` and `src/detections/yara_arquivos.py` (rules delivered to `forensics.yara.rules_dir` via the organization's configuration manager).
- **What the operator sees:** finding listing previously unseen executables or `YARA rule <rule> matched <file>`, with `SHA-256` hash, package provenance and invocation tree.
- **Operator action:** verify whether the binary belongs to an authorized deployment; otherwise, search the `SHA-256` hash across all hosts using the multi-host correlation report (`/relatorios`), export indicators in **STIX 2.1** and block the artifact in downstream controls.

---

## 5. Quick calibration matrix with `chaos_maker.sh`

Run the test scenario at least once on every agent after installation: it measures what the collection sees on that host (kernel, distribution and probes). `chaos_maker.sh` is installed with the agent package at `/usr/bin/chaos_maker.sh` and is started from the dashboard (scenario button of the host) or directly on the host. It creates files, processes and network activity on the local host and removes them at the end; the `--rootkit` module loads a demonstration kernel module, which marks the kernel until the next reboot. On a business server, run it in a maintenance window. `daemon.allow_scenarios: false` blocks the scenario on a host. The table below summarizes the main flags and expected dashboard results.

> `[CAPTURA PENDENTE v2.0.0: op_13_conferencia_cenario_chaos_maker.png]`

| `chaos_maker.sh` flag | Simulated behavior | What to verify in the dashboard |
| --- | --- | --- |
| `--proc` | Execution outside standard paths, `LD_PRELOAD`, `W+X` memory, replaced binary | Process-tree badges and `High`/`Critical` findings |
| `--net` | Anomalous network traffic and test connections | Network column, sockets and TCP/UDP events |
| `--disk` | Heavy read/write I/O and temporary/deleted files | Per-process I/O and `DELETED` badge |
| `--sondas-novas` | `execveat`, `process_vm_writev`, `chmod` SUID/SGID, `io_uring_setup`, `userfaultfd`, `kexec_file_load` | `EXECVEAT`, `SETID_BIT`, `KERNEL_PRIMITIVE` badges and `bit_setid` finding |
| `--atomic` | Atomic Red Team inspired techniques (credentials, persistence, masquerading) | Findings in `credenciais.py`, `utilitario_renomeado.py`, `contas_e_chaves.py` |
| `--container` | Namespace/container activity | Findings in `fuga_de_conteiner.py` |
| `--rootkit` | Hiding artifacts and `/etc/ld.so.preload` on a disposable VM | `Critical` findings from `rootkit.py` |
| `--all` | Full calibration suite | Scenario verification panel listing all expected modules as detected |

---

## 6. What the operator must not do during triage

**Sys-Inspector** is strictly passive: it observes and preserves facts without altering the inspected host. To avoid compromising a technical or forensic investigation, operators must follow four rules:

1. **Do not reboot the host before reviewing the memory acquisition notice:** reboots erase fileless `execveat` processes, `W+X` memory regions, in-RAM keys and active sockets.
2. **Do not run `chaos_maker.sh` on business hosts:** the scenario generator creates test files, processes and network traffic and must run only on disposable lab VMs (such as `examples/lab-vagrant/`).
3. **Do not modify custody files or delete captures directly in the database:** scheduled removal must run through retention (`retention.py`), which preserves the hash chain via `TOMBSTONE` records, or cold archiving (`--archive-cold`).
4. **Do not approve an agent signing key change (`--approve-agent-key`) without confirming a legitimate host reinstall:** a `key_mismatch` alert may indicate unauthorized cloning or agent impersonation.

> `[CAPTURA PENDENTE v2.0.0: op_14_alerta_key_mismatch_e_aquisicao_memoria.png]`

---

## 7. References

- **MITRE ATT&CK Enterprise Matrix:** <https://attack.mitre.org/>
- **MITRE D3FEND Knowledge Graph:** <https://d3fend.mitre.org/>
- **RFC 3227 (Guidelines for Evidence Collection and Archiving):** <https://datatracker.ietf.org/doc/html/rfc3227>
- **NIST SP 800-86 (Guide to Integrating Forensic Techniques into Incident Response):** <https://csrc.nist.gov/pubs/sp/800/86/final>
- **NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity Risk Management):** <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- **ISO/IEC 27037 (Guidelines for identification, collection, acquisition and preservation of digital evidence):** <https://www.iso.org/standard/44381.html>
