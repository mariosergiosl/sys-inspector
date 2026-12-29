# Security Teams, Roles, and Use Cases Guide

> Operational mapping of how each security, operations, and governance team (SOC, Blue Team, DFIR and Forensic Examiners, Purple Team, Red Team, Green Team / DevSecOps, Gray Team / SRE, and Auditors / GRC / DPO) uses Sys-Inspector modules, screens, commands, and artifacts, with applicable standards, integrated workflows, and explicit coverage boundaries.

**Language / Idioma:** English | [Português](../pt-BR/equipes-e-casos-de-uso.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.5` |
| Date | 2026-12-29 |
| Status | Published (`v2.1.0`) |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 1.0 | 2026-12-03 | Mario Luz | Creation of the guide by security, operations, and governance teams synced to commit `648f7fc`, with role comparison matrix, eight dedicated sections, cross-team workflow, RBAC segregation, and 2 vector diagrams. |
| 2.0 | 2026-12-08 | Mario Luz | Sync for `v2.0.0` (`a887d8a`): incorporation of the **8 detection modules** (`2026.12.2`, new `bit_setid.py` and `utilitario_renomeado.py`), **28-report** catalog (`src/reports/`, `--report` and `--report-index`), server-verified signature (`chaves_agentes.py`) + optional RFC 3161 timestamping (`carimbo_tempo.py`), GDPR in `controls.py`, public API `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`), and Prometheus `/metrics`. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.4 | 2026-12-24 | Mario Luz | Coverage matrix: 31 techniques emitted and the three possible situations. |
| 2.5 | 2026-12-29 | Mario Luz | Corrected the count of ATT&CK techniques: 35. |

## Related documents

The table below guides navigation between this teams guide and the other technical documents in the Sys-Inspector suite.

| Document | Relationship to this guide |
| --- | --- |
| [Forensic Methodology, Capture Methods, and Chain of Custody](forensic-methodology-and-capture.md) | Details the 68 eBPF probes (CO-RE and BCC), detection modules, 31 risk bits, targeted acquisition, and cryptographic chain consumed by SOC, Blue Team, and DFIR. |
| [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) | Specifies the RBAC model (`admin`, `analista`, `auditor`), TOTP, OIDC, mTLS, nominal access trail (`acessos.py`), containers, PostgreSQL, and project security pipeline. |
| [Standards, Frameworks, and Vulnerabilities Coverage Matrix](standards-compliance.md) | Details the three normative layers (`standards.py`, `vulndb.py`, `controls.py`), the 35 MITRE ATT&CK techniques, OpenSCAP/ARF, multi-distribution OVAL, LGPD, and GDPR. |
| [Public Architecture Decision Catalog (ADR)](architecture-decisions.md) | Documents the trade-offs defining usage boundaries for each team, especially passive scope (`D-024`), distributed forensics (`D-027`), and targeted acquisition (`D-032`). |
| [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md) | Consolidates ports, external official URLs, per-role packages, disk sizing estimates, and the directory map where the configuration manager delivers custom files. |

---

## Table of contents

1. [Overview: team ecosystem and consolidated matrix](#1-overview-team-ecosystem-and-consolidated-matrix)
2. [SOC (Security Operations Center, L1 to L3)](#2-soc-security-operations-center-l1-to-l3)
3. [Blue Team (Defense, Detection, and Threat Hunting)](#3-blue-team-defense-detection-and-threat-hunting)
4. [DFIR and Forensic Examiners (Incident Response and Digital Forensics)](#4-dfir-and-forensic-examiners-incident-response-and-digital-forensics)
5. [Purple Team (Detection Engineering and Continuous Validation)](#5-purple-team-detection-engineering-and-continuous-validation)
6. [Red Team (Adversary Simulation and Offensive Testing)](#6-red-team-adversary-simulation-and-offensive-testing)
7. [Green Team (Security Engineering, DevSecOps, and Vulnerability Management)](#7-green-team-security-engineering-devsecops-and-vulnerability-management)
8. [Gray Team (SRE, Infrastructure, and Platform Operations)](#8-gray-team-sre-infrastructure-and-platform-operations)
9. [Auditors, GRC, Compliance, and DPO](#9-auditors-grc-compliance-and-dpo)
10. [Integrated cross-team workflow and access segregation (RBAC)](#10-integrated-cross-team-workflow-and-access-segregation-rbac)
11. [References](#11-references)

---

## 1. Overview: team ecosystem and consolidated matrix

As automation and language models mature, including locally hosted ones, any exposed Linux service faces scanning and exploitation at growing speed and scale. Keeping infrastructure secure, compliant with industry standards, and continuously visible usually forces teams to stitch together four or five disconnected tools: one for telemetry, another for disk-level vulnerability scans, another for compliance, another for forensic collection, and manual spreadsheets for leadership. That fragmented stack makes operations slow, costly, and imprecise.

Sys-Inspector was built to close that gap: it combines Linux kernel telemetry via eBPF, modular behavioral detections, cryptographic chain of custody, package inventory with multi-distribution OVAL, on-demand OpenSCAP/ARF auditing, and central server normative cross-referencing. By uniting passive host collection with centralized enrichment, different teams consume distinct slices of the same verifiable data without needing multiple competing agents on the same server. Figure 1 illustrates the link between the four technical cores of the tool and the eight organizational roles.

![Security Teams Ecosystem Served by Sys-Inspector](../assets/diagrams/en/22_vis_ecossistema_equipes_seguranca.svg)

*Figure 1: Connection between the four technical cores of Sys-Inspector and the eight security, operations, and governance teams served.*

The table below consolidates the relationship between each team, the recommended RBAC role on the server (`src/core/autenticacao.py`), primary modules and commands, applicable standards, and the main coverage boundary.

| Team / Role | Recommended RBAC role | Primary modules, screens, and commands | Applicable standards and frameworks | Primary boundary (what it does not replace) |
| --- | :---: | --- | --- | --- |
| **SOC (L1 to L3)** | `analista` | Alerts dashboard, timeline (`events.py`), `vigilancia.py`, `hibrido` mode, `collect` command. | NIST SP 800-61 Rev. 3, NIST SP 800-92, MITRE ATT&CK. | Does not replace a corporate SIEM, SOAR, or network NDR. |
| **Blue Team** | `analista` | 68 eBPF probes (`base_trace.bpf.c`), 31 bits (`risk.py`), 18 modules (`src/detections/`), YARA, `snapshot_diff.py`, D3FEND (`controls.py`). | MITRE ATT&CK (35 techniques), MITRE D3FEND, CIS Controls v8.1.2. | Does not block processes or run automated containment (passive scope `D-024`). |
| **DFIR and Forensic Examiners** | `analista` or `auditor` | `custody.py`, `acquisition.py` (`4 KiB` + `referral`), `retention.py` (`TOMBSTONE`), `acessos.py`, `carimbo_tempo.py`, two timestamps per fact, standalone HTML report. | RFC 3227, NIST SP 800-86, ISO/IEC 27037/27042/27043, CPP arts. 158-A to 158-F. | Does not perform full RAM dump (`LiME`) or disk imaging. |
| **Purple Team** | `analista` | `cobertura.py` (ATT&CK matrix and Atomic Red Team catalog), `src/detections/`, YARA rules, `snapshot_diff.py`. | MITRE ATT&CK, MITRE D3FEND, Atomic Red Team, NIST SP 800-53r5 (`CA-8`). | Covers techniques observable on a Linux host; does not validate phishing, WAF, or cloud controls. |
| **Red Team** | `analista` (in lab) | `chaos` command (`chaos_maker.sh`), `cobertura.py`, 68 eBPF probes, and evasion modules (`T1620`, `T1611`, `T1036.003`). | MITRE ATT&CK, PTES, OWASP / NIST SP 800-115. | Not an offensive exploitation framework or C2; serves as a reference sensor and noise benchmark. |
| **Green Team (DevSecOps)** | `analista` | `vulndb.py` (multi-distro OVAL, CVSS, EPSS, KEV, `em_uso`), `sbom.py` (`/sbom/<uuid>`), `scap.py` (`bash`/`ansible` scripts), `.github/workflows/security.yml`. | CVE, CWE (via KEV), OVAL, CVSS v3.1/v4.0, EPSS, CISA KEV, CycloneDX 1.5, SPDX 2.3, OWASP ASVS. | Does not replace application source-code scanners or automated patch managers. |
| **Gray Team (SRE / Infra)** | `admin` | CO-RE engine (`backend_core.py`, `selecao.py`, `requisitos.py`), `containers/agent/Containerfile`, PostgreSQL 16, `init-server`/`init-agent`, `cadence`, `restart`, `mtls.py`. | CIS Benchmarks (via `scap`), NIST SP 800-123, ITIL / change management. | Does not replace APM, business metrics monitoring (Prometheus/Grafana), or configuration orchestrators (Ansible). |
| **Auditors, GRC, and DPO** | `auditor` | `standards.py` (8 requirements), `controls.py` (800-53r5, CSF 2.0, CIS, ISO 27001, PCI DSS, LGPD, GDPR), `acessos.py`, `scap.py` (ARF/drift). | ISO/IEC 27001:2022, NIST CSF 2.0, NIST SP 800-53r5, PCI DSS, LGPD (Law 13.709/2018), GDPR, CPP art. 158-E. | Delivers host technical evidence; does not replace policies, business risk management, or formal notification to ANPD/supervisory authorities. |

---

## 2. SOC (Security Operations Center, L1 to L3)

The SOC performs continuous monitoring, initial alert triage, multi-host correlation, and escalation to specialist teams. On critical Linux servers, the main challenge for the SOC is distinguishing legitimate administrative activity from early intrusion signals without flooding the shift with false positives or missing short-lived events occurring between periodic scans.

### Modules, screens, and commands serving the SOC

The features below operate directly in L1, L2, and L3 shift routines:

- **`hibrido` mode with automatic escalation (`src/core/vigilancia.py`):** keeps lightweight probes active between periodic captures and triggers an immediate full capture whenever an event hits severity criteria (such as in-memory execution, reverse shell, or container escape), avoiding blind windows between cycles.
- **Alerts dashboard and multi-host timeline (`src/core/events.py`):** consolidates events and findings across all monitored hosts with temporal ordering adjusted by `clock_offset` and two timestamps per fact (occurrence time separated from observation time).
- **Closed `collect` command (`src/core/commands.py`):** lets an L2/L3 analyst request an on-demand capture on a specific host as soon as an external alert (SIEM, firewall, or ticket) flags suspicious activity.
- **Severity rating and 31 risk bits (`src/core/risk.py`):** summarizes into an auditable score which kernel and posture signals triggered for each process, accelerating L1 triage.

### Standards and operational example

SOC operations align with **NIST SP 800-61 Rev. 3** (Detection and Analysis phases), **NIST SP 800-92** (centralized log management with tamper protection), and the **MITRE ATT&CK** taxonomy.

**Concrete routine example:** a `shell_reverso` (`T1059.004`) alert arrives on the dashboard overnight because a web server process opened a shell with descriptors redirected to an external IP. The L1 analyst checks the multi-host timeline to see whether other servers opened connections to the same destination, triggers `collect` on the affected host to capture full process and connection state, and escalates the case to Blue Team and DFIR with the link to the sealed capture.

### Honest boundary for the SOC

Sys-Inspector **does not replace** a corporate SIEM, a SOAR orchestration platform, or network NDR sensors. It does not ingest logs from firewalls, Active Directory, or web applications, and the out-of-window watch buffer is capped at `5,000` records (`vigilancia.py`). The recommended deployment is to run Sys-Inspector as a high-fidelity forensic source for Linux hosts alongside forwarding `journald`/`auditd` to the SIEM.

---

## 3. Blue Team (Defense, Detection, and Threat Hunting)

The Blue Team deepens threat investigations, conducts active threat hunting for persistence and evasion techniques, tunes detections, and recommends technical hardening on Linux servers.

### Modules, screens, and commands serving the Blue Team

The defensive team uses the full telemetry and detection layer of the agent and server:

- **68 eBPF probes (`src/probes/core/base_trace.bpf.c` CO-RE and `src/probes/base_trace.c` BCC):** capture fileless execution (`execveat` + `memfd_create`), cross-process memory writes (`process_vm_writev`), module loading and `kexec_file_load`, `setuid`/`setgid` bit changes (`chmod`/`fchmodat`), anti-forensics (`utimensat`, `truncate`, `unlink`), and kernel primitives (`io_uring_setup`, `userfaultfd`).
- **18 pluggable detection modules (`src/detections/`, set `2026.12.8`):** cover accounts and SSH keys (`contas_e_chaves`), unauthorized access to private keys, keyrings, and browsers (`credenciais`), container escape (`fuga_de_conteiner`), programs run from a temporary folder (`pasta_temporaria`), root processes of a user session with no mediator (`root_sem_mediador`), privileged containers (`conteiner_privilegiado`), setuid or setgid files outside any package (`setid_fora_de_pacote`), packet sockets inside a user namespace of their own (`namespace_e_packet`), first-seen execution against baseline (`primeira_execucao`), reverse shells (`shell_reverso`), `setid` bit activation (`bit_setid`), renamed system utilities (`utilitario_renomeado`), kernel thread names on ordinary programs (`nome_de_thread_do_kernel`), programs only in memory (`execucao_na_memoria`), processes held by an inspector (`espera_por_inspetor`), a disk slower than its peers (`disco_lento`), memory that grows until a restart (`memoria_crescente`), and YARA rule scanning (`yara_arquivos`, disabled by default in `forensics.yara.enabled: false`, requiring `yara-python` and `.yar`/`.yara` files placed locally on the host in `forensics.yara.rules_dir`, with no web upload).
- **Differential capture comparator (`src/core/snapshot_diff.py`, route `/diff/`):** highlights new processes, added `systemd` services, `cron` entries, modified `sudo`/`PAM` rules, and loaded kernel modules between two points in time.
- **Mapping to MITRE D3FEND countermeasures (`src/core/controls.py`):** from each observed ATT&CK technique, directly lists official defensive countermeasures under `Detect`, `Harden`, `Isolate`, and `Evict`.

### Standards and operational example

Blue Team work draws on **MITRE ATT&CK Enterprise** (35 local techniques), **MITRE D3FEND**, and **CIS Controls v8.1.2** (especially `CIS 4`, `CIS 8`, and `CIS 10`).

**Concrete routine example:** during a threat-hunting cycle, infrastructure engineers distribute `.yar` files for known Linux implant families to the local `forensics.yara.rules_dir` directory on monitored servers (with `forensics.yara.enabled: true` in agent `config.yaml` and `yara-python` installed) so `yara_arquivos` scans executables of flagged processes or writable directories. In parallel, the analyst compares database servers in `/diff/` against the previous week's capture via `snapshot_diff.py`. Upon spotting a library listed in `/etc/ld.so.preload` (`T1574.006`) and a newly set `setuid` bit (`T1548.001`), the analyst reviews D3FEND countermeasures directly in the report and prepares the hardening package for infrastructure.

### Honest boundary for the Blue Team

By architectural decision ([D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)), Sys-Inspector is **strictly passive**: it does not terminate processes, isolate network interfaces, or enforce runtime blocking policies (the role of an EDR or LSM such as SELinux, AppArmor, or Tetragon in enforcement mode). This choice avoids disrupting critical services and prevents destroying volatile evidence prior to preservation.

---

## 4. DFIR and Forensic Examiners (Incident Response and Digital Forensics)

DFIR (*Digital Forensics and Incident Response*) teams and forensic examiners (judicial or private) must collect digital traces reproducibly, prove that evidence has not been altered since collection, document who handled it, and preserve a reliable chronology even when a compromised host's clock was tampered with.

### Modules, screens, and commands serving DFIR and Examiners

The entire custody and preservation core of Sys-Inspector is built around formal forensic requirements:

- **Cryptographic chain of custody (`src/core/custody.py`):** computes a canonical `SHA-256` digest of the capture, signs on the agent with `RSA-3072-PSS` (verified on the server via `chaves_agentes.py`), links each capture to the previous one via `previous_digest`, records `agent_key_fingerprint`, `agent_key_event` (`existing`/`migrated`/`created`), clock offset (`clock_offset`/`corrected_ts`), and optional external RFC 3161 timestamping (`carimbo_tempo.py`).
- **Targeted acquisition with verifiable excerpt (`src/core/acquisition.py`):** preserves `copy_sha256`, explicit `hash_scope` (`full`, `excerpt`, `prefix`), a `4 KiB` excerpt of flagged artifacts, and emits the `referral` block indicating precisely when the examiner should proceed to bench acquisition (RAM or disk image).
- **Chained nominal access trail (`src/core/acessos.py`):** logs user, role, timestamp, and capture viewed or downloaded on every server decryption, chaining entries with `SHA-256` to satisfy the handling record required by RFC 3227 and Brazilian CPP (`art. 158-E, par. 3`).
- **Auditable tombstone retention (`src/core/retention.py`):** when old captures expire under the retention policy, retains a `TOMBSTONE` record with the original `digest` so the `previous_digest` chain never loses verifiable continuity.
- **Two timestamps per fact and standalone HTML report (`src/exporters/html_report.py`):** separates occurrence time from collection time and delivers a self-contained report usable offline (including the local 35-technique ATT&CK catalog).

### Standards and operational example

The forensic layer covers **IETF RFC 3227**, **NIST SP 800-86**, **ISO/IEC 27037:2012**, **ISO/IEC 27042:2015**, **ISO/IEC 27043:2015**, and the **Brazilian Code of Criminal Procedure (arts. 158-A to 158-F)**, with automated measurement of the 8 requirements in `src/core/standards.py`.

**Concrete routine example:** after detecting reflective code loading in memory (`memfd_create` + `execveat`, `T1620`), the examiner downloads the standalone HTML report and the encrypted capture envelope, verifies the `RSA-3072-PSS` signature and `previous_digest` continuity, reads the `referral` block pointing to the PID still active in memory, and requests local RAM dump acquisition (`LiME`) on that specific host only, while preserving the full access log in `acessos.py`.

### Honest boundary for DFIR and Examiners

Sys-Inspector **does not replace** full bench acquisition tools (`LiME`, `Volatility`, `dd`/`dc3dd`, `Autopsy`, `Plaso`) per [D-027](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing). External RFC 3161 timestamping (`custody.tsa`) is optional and disabled by default to preserve offline operation; in disputed cases requiring independent third-party temporal proof, enable `custody.tsa` or anchor the chain tip `digest` in an external WORM repository.

---

## 5. Purple Team (Detection Engineering and Continuous Validation)

The Purple Team bridges offense and defense to answer an objective, measurable question: *do the techniques we claim to detect actually trigger alerts under the current agent and server configuration?*

### Modules, screens, and commands serving the Purple Team

The project provides direct instrumentation for continuous coverage validation cycles:

- **Automated coverage matrix (`src/core/cobertura.py`, run via CLI or CI against the codebase):** correlates every one of the 31 techniques emitted across `src/collectors/`, `src/detections/`, and `src/core/correlation.py` against the test scenario manifest (`detection_check.ARTEFATOS` and tests aligned with **Atomic Red Team**), listing techniques exercised and detected, detected with proof only in the automatic tests (those that would need a change in the host), and measured gaps, without manual spreadsheets.
- **Versioned detection modules (`src/detections/`, `VERSAO_DOS_MECANISMOS = "2026.12.8"`):** track exactly which version of the detection set produced or missed a finding in each experiment.
- **Local YARA rules (`yara_arquivos`) and `/diff/` comparator (`snapshot_diff.py`):** allow testing new `.yar`/`.yara` signatures placed in `forensics.yara.rules_dir` on a lab host and measuring false-positive rates before distributing them via automation (Ansible/RPM) to other hosts.

### Standards and operational example

Purple Team work aligns with **MITRE ATT&CK**, **MITRE D3FEND**, **Atomic Red Team**, and **NIST SP 800-53 Rev. 5 `CA-8` (Penetration Testing / Validation Exercises)**.

**Concrete routine example:** during a biweekly cycle, the Purple Team picks five Linux atomic tests (`T1098.004`, `T1548.001`, `T1552.004`, `T1611`, `T1620`), runs them on a lab VM monitored by the agent in `hibrido` mode, confirms in the capture report that each technique fired in the expected module (`contas_e_chaves`, `credenciais`, `fuga_de_conteiner`, `setid_bit`/`execveat` probes), and runs `src/core/cobertura.py` in CI to record gap closure.

### Honest boundary for the Purple Team

The coverage matrix measures exclusively behaviors observable inside a Linux host (8 tactics of the *Enterprise* matrix with active coverage; 6 tactics without host coverage, such as *Reconnaissance*, *Resource Development*, and *Exfiltration* outside `TCP/443` and `UDP/53`). End-to-end kill chain assessments (from phishing to network exfiltration) require combining Sys-Inspector with email, proxy, NDR, and cloud telemetry.

---

## 6. Red Team (Adversary Simulation and Offensive Testing)

The Red Team emulates adversaries to test the organization's effective detection and response capability. Within the Sys-Inspector ecosystem, the tool's role for the Red Team is not offensive execution, but serving as a **kernel visibility reference** during controlled simulations and post-exercise debriefings.

### Modules, screens, and commands serving the Red Team

In laboratory environments or authorized exercises with controlled observation, the Red Team uses:

- **Closed `chaos` command (`tools/chaos_maker.sh`):** triggers a controlled, reproducible scenario of suspicious behaviors (persistence, evasion, file manipulation) to quickly verify that the agent -> server pipeline is operational before running a more complex exercise. Under [D-034](architecture-decisions.md#12-d-034-minimal-coupling-with-the-test-scenario), only the `chaos_maker.sh` process name is recognized, preventing circular validation.
- **Evasion technique telemetry (`src/probes/core/base_trace.bpf.c` and `src/core/risk.py`):** lets the Red Team verify during joint debriefing whether techniques such as in-memory execution (`memfd_create` + `execveat`), renamed utilities (`T1036.003`), cross-process memory writes (`process_vm_writev`), or container escape (`T1611`) left observable traces in the kernel.
- **Timeline and risk bits:** during post-exercise reporting, help show with temporal precision at which stage of the simulated intrusion defense had signal and where it stayed blind.

### Standards and operational example

Red Team work references **MITRE ATT&CK**, **PTES** (*Penetration Testing Execution Standard*), and **NIST SP 800-115** (*Technical Guide to Information Security Testing and Assessment*).

**Concrete routine example:** after completing an authorized exercise on a containerized Linux cluster, the Red Team compares its operations log against the Sys-Inspector timeline alongside the Blue Team. Cross-referencing shows that SSH key reading (`T1552.004`) and the host mount attempt (`T1611`) generated immediate alerts, whereas lateral movement to a neighboring server without an agent went unnoticed, giving objective evidence to prioritize coverage expansion.

### Honest boundary for the Red Team

Sys-Inspector **is not** an exploitation tool, offensive scanner, post-exploitation framework, or C2 infrastructure. Its value to the Red Team lies in the lab phase (measuring kernel noise of Linux techniques) and post-exercise review to quantify Mean Time to Detect (MTTD) and environment blind spots.

---

## 7. Green Team (Security Engineering, DevSecOps, and Vulnerability Management)

The Green Team (often organized as Security Engineering, AppSec, or DevSecOps) focuses on proactively shrinking the attack surface: fixing vulnerabilities prioritized by effective risk, maintaining software inventories (SBOM), hardening baseline configurations, and securing the software delivery pipeline itself.

### Modules, screens, and commands serving the Green Team

Sys-Inspector directly delivers inventory, vulnerability, and assisted remediation artifacts:

- **Multi-distribution OVAL engine with in-memory exposure (`src/core/vulndb.py`):** matches RPM and `dpkg` packages against official feeds for **SUSE/openSUSE**, **Red Hat / AlmaLinux / Rocky Linux**, **Oracle Linux**, **Ubuntu**, and **Debian** (including `extend_definition`, `rpmverifyfile`, and the running kernel on Ubuntu), and against the advisories of **Fedora**, **Amazon Linux 2023**, and **RHEL 10**, avoiding backport false positives. Combines `CVSS v3.1/v4.0`, `EPSS`, `CISA KEV`, `em_uso` state (loaded in `/proc/<pid>/maps` or `/proc/<pid>/exe`), and `escuta` (open TCP/UDP ports) to separate `imediata` from `planejar`.
- **Detection of `copias_apagadas`:** flags processes still running vulnerable libraries in memory after the package was updated on disk, pointing out services that still need a restart.
- **SBOM export (`src/core/sbom.py`, routes `/sbom/<uuid>` and `/pacotes/<uuid>`):** generates host component inventories in **CycloneDX 1.5** and **SPDX 2.3** formats with `purl` identifiers (`pkg:rpm`, `pkg:deb`), ready for vulnerability management and supply-chain platforms.
- **OpenSCAP remediation scripts (`src/core/scap.py`):** generates `bash` and `ansible` scripts (capped at `512 KiB`) from failed XCCDF benchmark rules for review and inclusion in version-controlled engineering playbooks.
- **Secure pipeline reference (`.github/workflows/security.yml`):** the Sys-Inspector repository itself runs Bandit (SAST), `pip-audit` (SCA), CycloneDX + `SHA256SUMS` + Sigstore `attest-build-provenance` (artifact provenance), and OWASP ZAP baseline (DAST), simplifying internal security review prior to adoption.

### Standards and operational example

Green Team operations draw on **CVE**, **CWE** (extracted from CISA KEV), **OVAL**, **CVSS v3.1/v4.0**, **EPSS**, **CISA KEV**, **CycloneDX 1.5**, **SPDX 2.3**, and **OWASP ASVS**.

**Concrete routine example:** during the weekly vulnerability management window, engineering opens the OVAL dashboard and filters only `imediata` items (`em_uso = True` with KEV or `EPSS >= 0.1`). Instead of opening hundreds of tickets based solely on high CVSS scores for idle libraries, the team prioritizes updating `openssl` loaded in services listening on `0.0.0.0:443`, verifies in the next capture that `copias_apagadas` dropped to zero after restarting the service, and archives the updated CycloneDX SBOM via `/sbom/<uuid>`.

### Honest boundary for the Green Team

Sys-Inspector **does not replace** SAST/SCA source-code scanners for custom applications (Java/Node/Python libraries packaged outside the distribution's RPM/`dpkg` manager are not covered by OS OVAL feeds), **does not run** automated patching or SCAP remediation (preserving `D-024`), and **does not implement** a formal SSVC tree with business-impact variables (contextual prioritization uses thresholds configurable in `config.yaml`).

---

## 8. Gray Team (SRE, Infrastructure, and Platform Operations)

The Gray Team (Site Reliability Engineering, SRE, and Linux infrastructure operations) maintains availability, predictable performance, standardized deployment, and low maintenance overhead, ensuring security tools neither degrade servers nor break kernel updates.

### Modules, screens, and commands serving the Gray Team

Sys-Inspector's deployment architecture is built to minimize operational friction:

- **eBPF CO-RE as default engine (`src/probes/backend_core.py`, `selecao.py`, `requisitos.py`):** executes the precompiled `base_trace.bpf.o` object directly via kernel BTF, eliminating `kernel-devel`, kernel headers, `clang`/`llvm`, and runtime compilation on monitored servers (keeping automatic fallback to BCC when needed and clear exit code `78` if prerequisites are missing).
- **Container deployment and supported relational database:** dedicated agent image (`containers/agent/Containerfile` multi-stage build with read-only host mounts) and server with PostgreSQL support (`registry.opensuse.org/opensuse/postgres:16`), plus `init-server` and `init-agent` wizards for guided configuration generation.
- **Pull-only communication with per-agent mTLS (`src/core/mtls.py`):** the agent never opens a listening port on the monitored server; all traffic originates from the agent toward the dedicated `server.agent_port` on the server, simplifying firewall rules and shrinking exposure surface.
- **Exclusive delivery of custom files via configuration manager:** no custom file (YARA rules in `forensics.yara.rules_dir`, SCAP datastreams in `/usr/share/xml/scap/ssg/content/`, `config.yaml`, public keys, or certificates) is pushed by the server to agents; all delivery happens exclusively via RPM/DEB, Ansible, Salt, or Uyuni (full map in the [Infrastructure Guide](infrastructure-requirements-and-sizing.md#4-complete-directory-custom-file-and-permission-map)).
- **Closed operational controls (`cadence`, `restart`, `scap`):** adjust collection cadence without manual service restarts, restart the agent cleanly, and track OpenSCAP configuration drift (`ScapStore`) without saturating the network (the full ARF file stays compressed in `.xz` on the host).

### Standards and operational example

Gray Team operations align with **CIS Benchmarks** (checked on demand via `scap`), **NIST SP 800-123** (*Guide to General Server Security*), and change and availability management practices.

**Concrete routine example:** when upgrading Linux servers to a new kernel release, SRE updates the CO-RE agent image without deploying compiler packages to the machines. During a peak-load window, SRE temporarily adjusts cadence via the `cadence` command and confirms on the dashboard that `hibrido` mode remains stable with zero `eventos_perdidos` and no noticeable CPU impact.

### Honest boundary for the Gray Team

Sys-Inspector **does not replace** performance observability and business metrics platforms (Prometheus, Grafana, OpenTelemetry) or large-scale configuration management systems (Ansible, Salt, Puppet). Its infrastructure scope is limited to security posture, OS integrity, and low-impact forensic telemetry.

---

## 9. Auditors, GRC, Compliance, and DPO

Internal and external auditors, GRC (*Governance, Risk and Compliance*) teams, and the Data Protection Officer (DPO) need traceable, reproducible, honest evidence on the state of technical controls without relying on manual screenshots or reports that conceal gaps.

### Modules, screens, and commands serving Auditors, GRC, and DPO

The central server provides segregated access and verifiable trails aimed directly at auditing:

- **Read-only `auditor` RBAC role (`src/core/autenticacao.py` + `oidc.py`):** allows internal or external auditors to inspect captures, compliance reports, access trails, and SCAP results with individual authentication (strong password + RFC 6238 TOTP or OIDC SSO with PKCE), with no permission to trigger agent commands or modify settings.
- **Automated measurement of the 8 forensic requirements (`src/core/standards.py`):** displays objective status (`atendido`, `com problema`, `nao medido`) for integrity, signature, chaining, retention, clock offset, identification, reproducibility, and nominal access logging (`_medir_acesso`).
- **Cross-referencing strictly via official mappings (`src/core/controls.py`):** links observed techniques to **MITRE D3FEND**, **NIST SP 800-53 Rev. 5**, and **CIS Controls v8.1.2** directly (CTID) and to **NIST CSF 2.0**, **ISO/IEC 27001:2022**, and **PCI DSS** indirectly via NIST OLIR, always displaying the four explicit states (`ligado`, `sem controle publicado`, `fora da base`, `nao avaliado`).
- **Dedicated LGPD and GDPR blocks (`referencia_lgpd()`, `referencia_gdpr()`):** highlight relevant technical provisions (`LGPD arts. 6 VIII, 46, 48, 48 par. 1 IV/VI, 49`; `GDPR arts. 32, 33, 34`), supplying the DPO with objective inputs on incident scope, chronology, and affected controls.
- **Nominal access trail (`src/core/acessos.py`) and OpenSCAP history (`ScapStore`):** prove who accessed every piece of evidence and how adherence to configuration benchmarks evolved across audit cycles.

### Standards and operational example

Auditors, GRC, and DPO rely on **ISO/IEC 27001:2022**, **NIST CSF 2.0**, **NIST SP 800-53 Rev. 5**, **PCI DSS**, **CIS Controls v8.1.2**, **LGPD (Law 13.709/2018)**, **GDPR (Regulation (EU) 2016/679)**, and **CPP arts. 158-A to 158-F**.

**Concrete routine example:** during an annual ISO/IEC 27001 audit (technological controls `A.8.*`) and LGPD posture review, GRC creates an `auditor` account with TOTP enabled for the external auditor. The auditor reviews `scap` scan history, exports the CycloneDX SBOM (`/sbom/<uuid>`), verifies the integrity of the `acessos.py` access trail, and checks the 8 requirements in `standards.py`, without needing SSH access to the monitored servers.

### Honest boundary for Auditors, GRC, and DPO

As detailed in the three compliance planes of the [Standards Coverage Matrix](standards-compliance.md#45-separation-between-automated-technical-evidence-external-infrastructure-and-organizational-control), Sys-Inspector delivers **automated host technical evidence**, never a legal attestation of compliance. Organizational policies, training, vendor contracts, legal bases for personal data processing, and formal incident notification to ANPD or EU supervisory authorities remain under human and legal responsibility.

---

## 10. Integrated cross-team workflow and access segregation (RBAC)

In operational practice, the eight teams do not work in isolation: an event detected by the SOC triggers technical analysis by the Blue Team, forensic preservation by DFIR, operational containment and stability by the Gray Team, structural remediation by the Green Team, regression validation by the Purple Team, adversarial testing by the Red Team, and regulatory closure by Auditors, GRC, and DPO. Figure 2 illustrates this continuous handoff backed by Sys-Inspector artifacts.

![Operational Incident and Continuous Improvement Cycle Across Teams](../assets/diagrams/en/23_vis_fluxo_incidente_entre_equipes.svg)

*Figure 2: Handoff of Sys-Inspector evidence and artifacts across eight integrated stages connecting SOC, Blue Team, DFIR, Gray Team, Green Team, Purple Team, Red Team, and Auditors/GRC/DPO.*

To support this multi-team workflow without one role interfering with another's duties, the central server enforces native privilege segregation (`src/core/autenticacao.py` and `src/core/oidc.py`) with mandatory nominal logging in `src/core/acessos.py`. The table below summarizes the recommended assignment of the three implemented RBAC roles.

| RBAC role | Typical teams | Operational permissions on the server | Security restrictions enforced |
| --- | --- | --- | --- |
| `auditor` | Internal/external Auditors, GRC, DPO, Reviewing Examiner | Read captures, HTML reports, standards matrix (`standards.py`/`controls.py`), `scap` results, SBOM, and access trail. | Read-only: blocked from queuing commands (`collect`, `chaos`, `restart`, `cadence`, `scap`), modifying users, or changing configuration. |
| `analista` | SOC (L1 to L3), Blue Team, DFIR, Purple Team, Green Team, Red Team (in lab) | All `auditor` read permissions, plus authorized operational commands (`collect`, `scap`, and `chaos` in lab), triage management, and downloading forensic artifacts. | Cannot manage user accounts, mTLS CA keys, or structural authentication/OIDC parameters. |
| `admin` | Gray Team (SRE / Infrastructure), Platform Administrator | Full server administration: user accounts and RBAC roles, OIDC/TOTP setup, issuing/revoking mTLS certificates (`mtls.py`), global cadence, and database maintenance. | Every administrative action and capture read remains subject to mandatory authentication (including on `127.0.0.1`) and chained logging in `acessos.py`. |

---

## 11. References

1. **NIST SP 800-181 Rev. 1** (Workforce Framework for Cybersecurity, NICE Framework): [https://csrc.nist.gov/pubs/sp/800/181/r1/final](https://csrc.nist.gov/pubs/sp/800/181/r1/final)
2. **NIST SP 800-61 Rev. 3** (Incident Response Recommendations and Considerations for Cybersecurity Risk Management, April 2025): [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
3. **NIST SP 800-86** (Guide to Integrating Forensic Techniques into Incident Response): [https://csrc.nist.gov/pubs/sp/800/86/final](https://csrc.nist.gov/pubs/sp/800/86/final)
4. **NIST SP 800-92** (Guide to Computer Security Log Management): [https://csrc.nist.gov/pubs/sp/800/92/final](https://csrc.nist.gov/pubs/sp/800/92/final)
5. **NIST SP 800-115** (Technical Guide to Information Security Testing and Assessment): [https://csrc.nist.gov/pubs/sp/800/115/final](https://csrc.nist.gov/pubs/sp/800/115/final)
6. **NIST SP 800-123** (Guide to General Server Security): [https://csrc.nist.gov/pubs/sp/800/123/final](https://csrc.nist.gov/pubs/sp/800/123/final)
7. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving): [https://www.rfc-editor.org/rfc/rfc3227](https://www.rfc-editor.org/rfc/rfc3227)
8. **IETF RFC 6238** (TOTP: Time-Based One-Time Password Algorithm): [https://www.rfc-editor.org/rfc/rfc6238](https://www.rfc-editor.org/rfc/rfc6238)
9. **ISO/IEC 27037:2012** (Guidelines for identification, collection, acquisition and preservation of digital evidence): [https://www.iso.org/standard/44381.html](https://www.iso.org/standard/44381.html)
10. **MITRE ATT&CK for Enterprise**: [https://attack.mitre.org/](https://attack.mitre.org/)
11. **MITRE D3FEND** (Knowledge Graph of Cybersecurity Countermeasures): [https://d3fend.mitre.org/](https://d3fend.mitre.org/)
12. **Atomic Red Team** (Red Canary, ATT&CK behavioral test library): [https://github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team)
13. **OpenSCAP** (Security Content Automation Protocol for Linux): [https://www.open-scap.org/](https://www.open-scap.org/)
14. **OWASP CycloneDX** (SBOM v1.5): [https://cyclonedx.org/](https://cyclonedx.org/)
15. **Linux Foundation SPDX** (Software Package Data Exchange v2.3): [https://spdx.dev/](https://spdx.dev/)
16. **Brazilian Code of Criminal Procedure (CPP)** (Decree-Law 3.689/1941, arts. 158-A to 158-F): [https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm](https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm)
17. **Brazilian General Data Protection Law (LGPD)** (Law 13.709/2018): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
