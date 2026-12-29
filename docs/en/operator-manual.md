# Operator Manual: Visual Screen Guide and Attack Playbooks

**Language / Idioma:** English | [Português](../pt-BR/manual-do-operador.md)

| Field | Value |
| --- | --- |
| Document | Doc 12: Operator Manual and Attack Scenario Playbooks |
| Document version | `2.6` |
| Product version | `2.1.0` (`src/version.py`) |
| Author | Mario Luz |
| Date | 2026-12-29 |
| Audience | SOC operators, incident response (DFIR) analysts, Linux administrators and security teams |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Initial screen-by-screen visual guide for `v2.0.0` (14 screens with numbered slots for final captures) and catalog of 10 operational playbooks correlating `tools/chaos_maker.sh` and `src/detections/` to attack scenarios, MITRE ATT&CK, MITRE D3FEND and evidence preservation. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-22 | Mario Luz | Section 5.1: why each scenario module triggers an EDR or antivirus and the advice to agree on the run with the security team. |
| 2.4 | 2026-12-23 | Mario Luz | Custody screen for all hosts, Settings and Reference machine; refusal of a key; count of the detection modules. Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.5 | 2026-12-24 | Mario Luz | Address of the screens of a host that were missing; the access record is at `/admin/acessos`, not at `/log`. Section 5: new steps of `--atomic`, one for each technique the agent detects on a process. |
| 2.6 | 2026-12-29 | Mario Luz | Section 2.4: `FAILED` and `EXHAUSTED` captures in the queue. |

## Related documents

- [Analyst and Web Interface Manual](report-interface.md)
- [Reporting Engine Catalog and Architecture](reporting-engine.md)
- [Forensic Methodology, Capture Methods and Chain of Custody](forensic-methodology-and-capture.md)
- [Standards, Frameworks and Vulnerability Matrix](standards-compliance.md)
- [Security Teams, Roles and Use Cases Guide](teams-and-use-cases.md)

## Table of contents

1. [Purpose and daily operator routine](#1-purpose-and-daily-operator-routine)
2. [Visual guide to dashboard screens (v2.1.0)](#2-visual-guide-to-dashboard-screens-v210)
3. [How to read badges, severities and confidence](#3-how-to-read-badges-severities-and-confidence)
4. [Attack scenario playbooks (from lab calibration to operational response)](#4-attack-scenario-playbooks-from-lab-calibration-to-operational-response)
5. [Quick calibration matrix with `chaos_maker.sh`](#5-quick-calibration-matrix-with-chaos_makersh)
6. [What the operator must not do during triage](#6-what-the-operator-must-not-do-during-triage)
7. [References](#7-references)

---

## 1. Purpose and daily operator routine

This manual guides day-to-day operation of the **Sys-Inspector** (`v2.1.0`) web dashboard. While the [Installation Manual](installation-configuration-guide.md) covers deployment and the [Security Dossier](security-and-auditing.md) details architecture and threats, this document answers two practical on-shift questions: **where to click on each screen** and **what each finding means when mapped to a concrete intrusion attempt**.

A lean daily shift routine follows five ordered steps:

1. Open the **Hosts** screen (`/`) to check active agents, version mismatches, `Medium`-or-above alerts and queue status.
2. Open the **Timeline** (`/timeline`) filtered to the last 24 hours to inspect correlated events across hosts.
3. Investigate each host with an active alert through the **Technical Report** (`/agent/<uuid>`) across the **Findings**, **Processes**, **Vulnerabilities** and **Collection & Custody** tabs.
4. Use the **Executive Report** (`/executivo/<uuid>`) or the **Reports** portal (`/relatorios`) to communicate priorities to management and system owners.
5. Verify **Custody** (`/custodia/<uuid>`), **Health** (`/saude`) and **Retention** (`/retencao`) before ending the shift or archiving incident evidence.

---

## 2. Visual guide to dashboard screens (v2.1.0)

Each subsection below explains the screen purpose, interactive controls and what to verify first, accompanied by the final `v2.1.0` screenshots (`1280x800`, lab data).

### 2.1 Login, language switch and top navigation bar

The dashboard requires authentication on every address (including `127.0.0.1`). On first login as `admin` (initial password written to `/etc/sys-inspector/dashboard-password`, mode `0600`), the server requires setting a new password before unlocking navigation. The top bar provides instant **PT** / **EN** switching (translating interface labels and headings without altering collected raw data), active role indicator (`admin`, `analista` or `auditor`) and direct access to every operational screen.

> **HTTPS certificate and HSTS:** because the server sends `Strict-Transport-Security` (HSTS), browsers block access with no bypass option if the server certificate (or internal CA) is not installed in the operating system trust store. Step-by-step instructions to trust the certificate on Windows, Linux, and macOS, issue certificates from a private CA or corporate PKI, and redistribute `daemon.ca_cert` after rotating a self-signed certificate are in the [Installation and Configuration Guide, Section 4.1](installation-configuration-guide.md#41-server-tls-certificate).

![Login screen v2.1.0](../Capturas/v2.1.0/en/00_login_cartao.png)

### 2.2 Hosts screen (`/`)

The home screen consolidates all registered agents in a table sortable by any column. Operators monitor connectivity status (green/red icon), agent Linux distribution, IP address, FQDN, host and agent uptime, next scheduled capture, latest alert (`Medium` or above) and quick actions (trigger on-demand capture, open history, open technical report, open executive view or run a test scenario on a disposable lab host).

![Hosts screen v2.1.0 (silent agents and contact state)](../Capturas/v2.1.0/en/01_hosts.png)

### 2.3 Timeline (`/timeline`) and Captures / Collections (`/calendario?agent=<uuid>`)

Both calendars share colors and a 24-hour strip inside each day. **Timeline** correlates findings and events across all hosts in chronological order, applying clock-offset corrections measured via `chronyc` (`clock_offset`) and showing an explicit warning whenever a host clock could not be measured. **Captures / Collections** details a single host's history, grouping consecutive identical idle captures and distinguishing full captures, idle heartbeats and test scenario runs.

![Timeline v2.1.0](../Capturas/v2.1.0/en/02_timeline.png)

![Captures and Collections Calendar v2.1.0](../Capturas/v2.1.0/en/03_calendario.png)

![Day of the timeline, with the strip of hours v2.1.0](../Capturas/v2.1.0/en/03b_timeline_dia.png)

### 2.4 Queue (`/queue`), Commands (`/log`) and Capabilities (`/capabilities`)

The queue shows prioritized server ingestion and any load-shedding drops. A capture the server could not store stays `FAILED` and is tried again, with a growing wait, for about one day. When the attempts run out it becomes `EXHAUSTED`: the content is kept, the **Health** screen and the alert say whether it was not stored or was stored with a step pending (alerts, exports, events), and it returns to the queue when the server restarts or the agent sends it again. First fix the cause, which is in the server log (`journalctl -u sys-inspector-server`): disk full, permission, database. **Commands** records every action sent to agents in a closed, audited queue (`enqueued`, `on agent`, `done` or `failed`) with a live timer. **Capabilities** reports the active eBPF engine (`CO-RE` or `BCC`), kernel version, `/sys/kernel/btf/vmlinux` presence, `libbpf` version and enabled collectors, separating "nothing found" from "not measured due to missing host capability".

**Collection plan (`/planos`).** Schedules captures of one or more hosts, picked one by one or by label: now, for a while (every 20 seconds for 2 hours, for example), or once a day, for some days. The **Estimate** button shows the captures, the space and the load before creating it. A plan always has an end, can be cancelled and records who asked for it. The server sends the requests in bursts of up to 3 minutes: when the agent or the server restarts, at most the burst in progress and the ones due during the outage are lost. What was not captured on time shows as a lost capture and is not made later. The agent skips a capture when the host load is above the ceiling. With an interval under 1 minute, the host is capturing almost all the time; when a capture takes longer than the interval, the agent observes for less time (at least 5 seconds) and the screen says how long each capture takes on that host.

![Collection plan v2.1.0](../Capturas/v2.1.0/en/27_planos.png)

**Exports (`/exportacao`).** Gathers every format to download, for one host or for all, and shows the state of each automatic output.

![Exports v2.1.0](../Capturas/v2.1.0/en/26_exportacao.png)

![Ingestion Queue v2.1.0](../Capturas/v2.1.0/en/04_fila.png)

![Command Log v2.1.0](../Capturas/v2.1.0/en/05_comandos.png)

![Agent Capabilities v2.1.0](../Capturas/v2.1.0/en/06_capabilities.png)

### 2.5 Technical Report (`/agent/<uuid>`): Findings tab and ATT&CK / D3FEND coupling

The **Findings** tab aggregates all deviations detected in the capture, sorted by severity (`Critical`, `High`, `Medium`, `Low`, `Info`), showing finding source, confidence (`confirmed`, `probable` or `heuristic`), custody level, the **Referral for analysis** block and a direct jump to the corresponding process in the tree. Clicking a **MITRE ATT&CK** technique filters linked findings and surfaces **MITRE D3FEND** countermeasures (`Detect`, `Isolate`, `Harden`, `Evict`) alongside NIST SP 800-53, CIS, ISO 27001, PCI DSS, LGPD and GDPR controls.

![Technical Report: Findings tab v2.1.0](../Capturas/v2.1.0/en/07_relatorio_achados.png)

![Technical Report: MITRE ATT&CK tab v2.1.0](../Capturas/v2.1.0/en/12_relatorio_attack.png)

![Technical Report: inventory with disks and network v2.1.0](../Capturas/v2.1.0/en/28_relatorio_rede.png)

### 2.6 Technical Report: Process Tree tab

The hierarchical process tree displays PID, PPID, effective user, SSH or `sudo` origin, executable path, arguments, memory usage (`RSS` vs `VSZ`), network/disk activity and risk badges propagated from child processes up to the root. Empty cells always state their status explicitly (`nothing found` or `not collected`), never a bare dash.

![Technical Report: Process Tree tab v2.1.0](../Capturas/v2.1.0/en/08_relatorio_processos.png)

### 2.7 Technical Report: Vulnerabilities, Packages and SBOM tabs

The **Vulnerabilities** tab cross-references the host package inventory against multi-distro **OVAL** feeds, **CISA KEV**, **EPSS** and approximate **SSVC**, separating packages merely installed on disk from libraries and binaries actively loaded in memory (`em_uso`) or exposed on listening sockets. The **Packages** page (`/pacotes/<uuid>`) lets operators browse the full inventory and download **CycloneDX 1.5** or **SPDX 2.3** SBOMs.

![Technical Report: Vulnerabilities tab v2.1.0](../Capturas/v2.1.0/en/09_relatorio_vulnerabilidades.png)

![Packages and SBOM v2.1.0](../Capturas/v2.1.0/en/16_pacotes_sbom.png)

### 2.8 Technical Report: Collection & Custody tab and `/custodia/<uuid>`

Displays capture provenance against **RFC 3227**, **ISO/IEC 27037** and **NIST SP 800-86**: `boot_id`, `machine_id`, canonical `SHA-256` digest, `previous_digest` hash link, server-verified `rsa-pss-sha256` signature status against `agent_signing_keys`, agent key fingerprint and optional **RFC 3161** external timestamp status (`disabled`, `stamped` or `rejected`). When the agent shows up with another signing key, the screen shows both fingerprints, where each key is kept and the **Approve the new key** button, for administrators only; the approval goes to the access record with the name of who approved it. The dedicated `/custodia/<uuid>` screen audits the full series and exports custody certificates or **CASE/UCO** bundles.

![Technical Report: Collection and Custody tab v2.1.0](../Capturas/v2.1.0/en/10_relatorio_custodia.png)

![Host Chain of Custody v2.1.0](../Capturas/v2.1.0/en/17_custodia_host.png)

![Approval of the new key of an agent v2.1.0](../Capturas/v2.1.0/en/29_custodia_chave_nova.png)

**All hosts at once (Custody menu).** The screen lists one agent per row, with the ones waiting for a decision first. The menu item shows how many there are, and the Manager warns. On each row, the administrator approves or refuses the new key without opening the host.

![Custody of all hosts v2.1.0](../Capturas/v2.1.0/en/30_custodia_hosts.png)

### 2.9 Executive Report (`/executivo/<uuid>`) and Comparison (`/diff/<uuid>`)

The **Executive Report** summarizes host posture in direct language for leadership, highlighting only actionable findings, what volatile evidence each action may destroy, whether external memory acquisition is advised and capture integrity status, formatted for clean white-background printing. **Comparison** diffs two captures of the same host, with the processes that appeared, vanished or changed executable, owner, parent process or command line, the new findings and the ones that stopped appearing; each row opens the process or the finding in the capture where it exists.

A process is the same in both captures when the PID, the start recorded by the kernel and the boot are the same. A capture made before 2.1.0 does not have that start: the PID and the program decide, and the screen says how many processes were compared this way. In the Timeline, a process without that start is dated by when it was seen, and the event says that the start is not known.

When the collector of a finding failed, did not run or could not read everything, Comparison and Timeline say that it could not be checked, with the reason, instead of giving it as gone or new. When only some folders could not be read, this holds only for a finding inside one of them; the others are still new or gone. The finding that waits for a complete reading is kept only in the memory of the server: if the server restarts in that interval, the disappearance of that finding does not become an event of the timeline. The comparison of two complete captures, one from before and one from after, still shows that it is gone.

![Executive Report v2.1.0](../Capturas/v2.1.0/en/13_executivo.png)

![Capture Comparison v2.1.0](../Capturas/v2.1.0/en/25_host_diff.png)

**Reference machine (`/referencia/<uuid>`).** The **reference machine** button, on the host report, picks the capture of another machine as the standard and shows what this host has more, less or different: packages, listening ports, enabled services, accounts and scheduled tasks.

**Other screens of a host.** The buttons of the Hosts screen and of the report also open: **labels** (`/etiquetas/<uuid>`), which records environment, owner and criticality of the host; **cadence** (`/cadencia/<uuid>`), which changes the time between captures without logging in to the host; **idle mode** (`/ocioso/<uuid>`), with the vital signs, the alarms and the capture suggestions; **3-layer view** (`/normas/<uuid>`); and **packages** (`/pacotes/<uuid>`), with the SBOM.

### 2.10 Catalog of 28 Reports (`/relatorios`) and Three-Layer View

The `/relatorios` portal centralizes all 28 multi-host and per-host generators (`src/reports/catalogo.py`) with tag, host and time-window filters and **HTML**, **CSV** or **JSON** export (also available via `--report`). The **Three-Layer View** connects the observed host fact, the suggested response (D3FEND) and affected governance controls on one screen.

![28 Reports Portal v2.1.0](../Capturas/v2.1.0/en/14_relatorios_portal.png)

![Three-Layer View v2.1.0](../Capturas/v2.1.0/en/15_visao_tres_camadas.png)

### 2.11 OpenSCAP Compliance (`/conformidade/<uuid>`) and Sources (`/fontes`)

**Compliance** triggers on-demand `oscap` (ARF) evaluations, tracks drift between runs and provides remediation scripts from the distribution SCAP content. **Sources** lists every external database loaded on the server (OVAL per product, EPSS, KEV and control catalogs) with timestamp, origin and `SHA-256` hash.

![OpenSCAP Compliance Overview v2.1.0](../Capturas/v2.1.0/en/18_conformidade_geral.png)

![Host OpenSCAP Compliance v2.1.0](../Capturas/v2.1.0/en/19_conformidade_host.png)

![External Sources v2.1.0](../Capturas/v2.1.0/en/20_fontes.png)

### 2.12 Administration: Users (`/admin/usuarios`), Certificates (`/admin/certificados`), Access record (`/admin/acessos`), Retention (`/retencao`), Health (`/saude`) and Settings (`/configuracoes`)

These screens handle server governance. **Users** manages accounts, RBAC roles and TOTP; **Certificates** issues one-time mTLS enrollment tokens and revokes agent certificates; **Retention** tracks storage usage per capture type and switches between `forensic` and `security` modes; **Access record** exposes the chained evidence access audit trail (`acessos.py`); and **Health** displays server metrics and internal queues (`/metrics`).

![Capture Retention v2.1.0](../Capturas/v2.1.0/en/21_retencao.png)

![Server Health v2.1.0](../Capturas/v2.1.0/en/22_saude.png)

**Account (`/conta`).** Each person changes the own password, turns on the second factor and logs out.

![Account and Authentication v2.1.0](../Capturas/v2.1.0/en/23_conta.png)

**Settings (Settings menu, administrator only).** RFC 3161 timestamp, retention, export destinations and alerts. Each section explains what it is, what to fill in, where to get each value and how to confirm that it worked, with the link to the manual. To change one: fill it in, click **Check**, read what changes and the effect, type your password (and the second factor code, if you use one) and click **Apply**. The service does not restart. The history at the end of the screen goes back to an earlier change or to the server file. The period of the Timeline events is also there. A shorter retention only takes effect 24 hours later and can be cancelled until then; content erased by the cleanup does not come back. What the screen does not change shows with the reason and the way to do it on the server.

![Settings v2.1.0](../Capturas/v2.1.0/en/31_configuracoes.png)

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

The playbooks below map each scenario exercised by `tools/chaos_maker.sh` and the 18 modular detectors in `src/detections/` to the equivalent intrusion behavior seen in Linux incidents, detailing what appears on screen and how the operator should triage it.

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

The **Scenarios** screen (`/cenarios`) shows what each step of the scenario produces and what the tool must point out.

![Test Scenarios chaos_maker v2.1.0](../Capturas/v2.1.0/en/24_cenarios.png)

| `chaos_maker.sh` flag | Simulated behavior | What to verify in the dashboard |
| --- | --- | --- |
| `--proc` | Execution outside standard paths, `LD_PRELOAD`, `W+X` memory, replaced binary | Process-tree badges and `High`/`Critical` findings |
| `--net` | Anomalous network traffic and test connections | Network column, sockets and TCP/UDP events |
| `--disk` | Heavy read/write I/O and temporary/deleted files | Per-process I/O and `DELETED` badge |
| `--sondas-novas` | `execveat`, `process_vm_writev`, `chmod` SUID/SGID, `io_uring_setup`, `userfaultfd`, `kexec_file_load` | `EXECVEAT`, `SETID_BIT`, `KERNEL_PRIMITIVE` badges and `bit_setid` finding |
| `--atomic` | One step for each MITRE ATT&CK technique the agent detects on a process (credentials, masquerading, memory, privilege, container) | One row per step in the scenario check, with the expected technique; the **ATT&CK coverage** screen (`/cobertura`) shows which techniques have a step |
| `--container` | Namespace/container activity | Findings in `fuga_de_conteiner.py` |
| `--rootkit` | Demonstration kernel module that hides from the list, on a disposable VM (`/etc/ld.so.preload` comes from `--lote2`) | `Critical` findings from `rootkit.py` |
| `--all` | Full calibration suite | Scenario verification panel listing all expected modules as detected |

The steps of `--atomic` only touch what they create: files in the scenario folder, their own memory, namespaces and control group. The password file, the key, the keyring and the browser passwords they read are fake; the `/etc/shadow` of the host is not opened. A step the host does not allow (no user namespaces or no cgroup v2, for example) shows as not produced, with the reason in the summary of the script. The techniques that would need a change in accounts, services, scheduled tasks or configuration of the host have no step: their detection is proven with simulated data, in the automatic tests.

With no other option, the screen shows the line of each module, the warnings, the errors and the final summary. With `--verbose` (or `-v`), it also shows each step, process and file. The scenario started from the dashboard runs with `--verbose`.

### 5.1 Before running on a host with EDR or antivirus

The scenario reproduces, on purpose, the behaviors that EDR and antivirus rules look for. On a host protected by one of these products, the expected result is an alert, a block or quarantine of the scenario files, and sometimes host isolation from the security team console. Agree on the run with that team first, with the host name, the time and the modules that will run, and prefer the lab VMs.

| Module | What it does on the host | Why the defense reacts |
| --- | --- | --- |
| `--proc` | Programs executed outside the system folders, `LD_PRELOAD`, memory that is writable and executable at the same time, replaced binary | These are signs of code injection and of running a downloaded payload |
| `--atomic` | Reverse shell to a local port, copy with the `setuid` bit, shell history wiped, file date changed, base64 text handed to the shell, read of a fake SSH key, system utility copied under another name, read of a fake password file, keyring and browser passwords, program with the name of a kernel thread, memory page writable and executable, packet socket in a namespace of its own, immutable file in a temporary folder, process without root with `CAP_NET_RAW`, `LD_PRELOAD` in the environment of a process, process that looks like one of a container, mounts and changes namespace, and program run only from memory | Each one is a MITRE ATT&CK technique these products have rules for (`T1059.004`, `T1548.001`, `T1070.003`, `T1070.006`, `T1140`, `T1552.004`, `T1036.003`, `T1003.008`, `T1555`, `T1555.003`, `T1036`, `T1055`, `T1068`, `T1222.002`, `T1548`, `T1574.006`, `T1611` and `T1620`) |
| `--sondas-novas` | `execveat` from memory, `process_vm_writev` on its own process, `kexec_file_load` with invalid descriptors, `setuid` bit on a scenario file, `io_uring_setup` and `userfaultfd` | These are the calls used in code injection and kernel exploitation, even when they have no effect |
| `--lote2` | TLS connection to local port 443, mount and `pivot_root` in its own namespace and `/etc/ld.so.preload` with a scenario library | A global library preload and a root switch are rootkit and container escape signs |
| `--rootkit` | Loads an unsigned demonstration kernel module that hides from the module list | An unsigned module that hides is a rootkit sign; the kernel stays marked until the next reboot |
| `--container` | Container with namespace change and mount | They look like a container escape attempt |
| `--gpu` | Process named `kryptominer` with continuous CPU use | The name and the usage pattern imitate a miner |
| `--fanotify` | Program that holds `fanotify` permission events and freezes another process waiting for the answer | It competes for the same events with an antivirus that already uses `fanotify` on the host and can delay file opening while it runs |
| `--net` and `--firewall` | Delay and packet loss on the network interface and a port blocking rule | They change the traffic of the whole host while they run, not only the scenario traffic |

If the defense blocks or deletes a file, the scenario verification panel shows the module as not detected: the failure is in running the scenario, not in the collection. The record to read, in that case, is the defense own log.

---

## 6. What the operator must not do during triage

**Sys-Inspector** is strictly passive: it observes and preserves facts without altering the inspected host. To avoid compromising a technical or forensic investigation, operators must follow four rules:

1. **Do not reboot the host before reviewing the memory acquisition notice:** reboots erase fileless `execveat` processes, `W+X` memory regions, in-RAM keys and active sockets.
2. **Do not run `chaos_maker.sh` on business hosts:** the scenario generator creates test files, processes and network traffic and must run only on disposable lab VMs (such as `examples/lab-vagrant/`).
3. **Do not modify custody files or delete captures directly in the database:** scheduled removal must run through retention (`retention.py`), which preserves the hash chain via `TOMBSTONE` records, or cold archiving (`--archive-cold`).
4. **Do not approve an agent signing key change (on the custody screen or with `--approve-agent-key`) without confirming a legitimate host reinstall:** a `key_mismatch` alert may indicate unauthorized cloning or agent impersonation. A change shown as signed by the previous key was already verified by the server; check that it was requested. If the change is not legitimate, use **Refuse** on the same screen (or `--refuse-agent-key`).

![Controls and Response and Custody Integrity v2.1.0](../Capturas/v2.1.0/en/11_relatorio_controles.png)

---

## 7. References

- **MITRE ATT&CK Enterprise Matrix:** <https://attack.mitre.org/>
- **MITRE D3FEND Knowledge Graph:** <https://d3fend.mitre.org/>
- **RFC 3227 (Guidelines for Evidence Collection and Archiving):** <https://datatracker.ietf.org/doc/html/rfc3227>
- **NIST SP 800-86 (Guide to Integrating Forensic Techniques into Incident Response):** <https://csrc.nist.gov/pubs/sp/800/86/final>
- **NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity Risk Management):** <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- **ISO/IEC 27037 (Guidelines for identification, collection, acquisition and preservation of digital evidence):** <https://www.iso.org/standard/44381.html>
