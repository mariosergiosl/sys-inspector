# Standards, Frameworks, and Vulnerabilities Coverage Matrix

> Complete specification of what Sys-Inspector covers, partially covers, does not cover, or deliberately excludes with respect to forensic and incident response standards (RFC 3227, NIST SP 800-86, NIST SP 800-92, NIST SP 800-61 Rev. 3, ISO/IEC 27037/27042/27043, Brazilian Code of Criminal Procedure arts. 158-A to 158-F), threat and control matrices (MITRE ATT&CK, MITRE D3FEND, NIST SP 800-53 Rev. 5, NIST CSF 2.0, CIS Controls v8.1.2, ISO/IEC 27001:2022, PCI DSS, LGPD, GDPR), and vulnerability management (CVE, CWE, OVAL, CVSS v3.1/v4.0, EPSS, and CISA KEV).

**Language / Idioma:** English | [Português](../pt-BR/conformidade-normas.md)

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
| 1.0 | 2026-11-30 | Mario Luz | Consolidation of the three server-side regulatory enrichment layers (`standards.py`, `vulndb.py`, and `controls.py`), local MITRE ATT&CK catalog (`attack.py`), offline operation of external databases, technical limits, 3 vector diagrams, and official references. |
| 1.1 | 2026-11-30 | Mario Luz | Internal origin of the 8 `REQUISITOS_DE_COLETA` identifiers; practical analysis of forensic gaps and NIST SP 800-61 Rev. 3; coverage by ATT&CK tactic; critical framework matrix and separation of the three evidence planes; subsection on CVE, CWE (via CISA KEV), CVSS v3.1/v4.0 scales, EPSS, and KEV. |
| 1.2 | 2026-11-30 | Mario Luz | Addition of 3 new visual elements (ATT&CK chart, three compliance planes diagram, and CVSS/EPSS/KEV scales infographic) and details on CVSS display in `src/exporters/html_report.py`. |
| 2.0 | 2026-12-03 | Mario Luz | Sync to commit `648f7fc`: SHA-256-chained nominal access log (`acessos.py` / `_medir_acesso` now `atendido`), two timestamps per fact (bitemporality), expansion of the MITRE ATT&CK catalog from 26 to **34 techniques** + automated `cobertura.py` matrix and Atomic catalog, **OpenSCAP/ARF** integration (`src/core/scap.py`), **multi-distribution OVAL** (SUSE/openSUSE, Red Hat, AlmaLinux, Rocky, Oracle Linux, Ubuntu, and Debian `dpkg`, with `extend_definition` and `rpmverifyfile`), and SBOM download in the interface (`/sbom/<uuid>`). |
| 2.1 | 2026-12-08 | Mario Luz | Sync for `v2.0.0` (`a887d8a`): server-verified `rsa-pss-sha256` signature (`chaves_agentes.py`, `agent_signing_keys`) and optional external **RFC 3161** timestamping (`carimbo_tempo.py`, `custody.tsa`, `nonce`, `openssl ts -verify`, `DigitalSignatureInfoFacet` in CASE/UCO); inclusion of dedicated **GDPR** block (`referencia_gdpr()` in `controls.py`); **8 detection modules** (`2026.12.2`); D3FEND with official names; OpenSCAP integrated into `visao_tres_camadas.py` and **28-report** catalog (`src/reports/`). |
| 2.2 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.3 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.4 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.5 | 2026-12-29 | Mario Luz | Corrected the citations of the code. |

## Related documents

The table below guides navigation across the Sys-Inspector documentation suite for topics outside regulatory mapping and vulnerability management.

| Document | Relationship to this matrix |
| --- | --- |
| [Forensic Methodology, Capture Methods, and Chain of Custody](forensic-methodology-and-capture.md) | Details the 81 eBPF probes (CO-RE and BCC), user-space collectors, 18 detection modules, targeted acquisition, and cryptographic chain that feed the facts evaluated in this document. |
| [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) | Presents the C4 architecture, trust boundaries, RBAC/TOTP/OIDC, mTLS, chained access trail, STRIDE model, LGPD privacy, and supply chain. |
| [Public Architecture Decision Catalog (ADR)](architecture-decisions.md) | Records the context and trade-offs of the decisions (`D-019`, `D-020`, `D-024`, `D-025`, `D-027`, `D-032`, `D-033`, `D-034`, `D-038`) that bound compliance scope. |
| [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) | Maps how SOC, Blue Team, DFIR/Forensic Examiners, Purple Team, Red Team, Green Team, Gray Team, and Auditors/GRC/DPO consume these evidences and standards in daily operations. |

---

## Table of contents

1. [Three-layer architecture and coverage legend](#1-three-layer-architecture-and-coverage-legend)
2. [Layer 1: Forensic collection, custody, incident response, and legislation](#2-layer-1-forensic-collection-custody-incident-response-and-legislation)
3. [Local MITRE ATT&CK Enterprise catalog](#3-local-mitre-attck-enterprise-catalog)
4. [Layer 3: Mapping to defensive controls and frameworks](#4-layer-3-mapping-to-defensive-controls-and-frameworks)
5. [Layer 2: Vulnerability management with CVE, CWE, OVAL, CVSS, EPSS, and KEV](#5-layer-2-vulnerability-management-with-cve-cwe-oval-cvss-epss-and-kev)
6. [Offline operation, database management, and import security](#6-offline-operation-database-management-and-import-security)
7. [Positioning relative to market practices and excluded scope](#7-positioning-relative-to-market-practices-and-excluded-scope)
8. [Current limitations and planned evolution](#8-current-limitations-and-planned-evolution)
9. [References](#9-references)

---

## 1. Three-layer architecture and coverage legend

Sys-Inspector strictly separates **fact collection on the host** from **regulatory enrichment on the central server**. The agent never accesses the internet, never downloads external databases, and does not embed volatile vulnerability or third-party framework tables: it sends objective facts (custody, clock offset, collector outcomes, findings with MITRE ATT&CK techniques, and package inventory with runtime usage state and listening ports). The server performs on-demand cross-referencing in three independent layers, as illustrated in Figure 1.

![Three-Layer Enrichment Architecture](../assets/diagrams/en/16_vis_arquitetura_tres_camadas_normas.svg)

*Figure 1: Separation between fact transmission by the agent (without internet access) and three-layer enrichment on the central server (`standards.py`, `vulndb.py`, and `controls.py`).*

Every result displayed by the three layers constitutes **technical evidence of the capture**, never an automated legal or regulatory compliance attestation. Under the three-explicit-states principle ([D-020](architecture-decisions.md#5-d-020-every-field-always-visible-in-three-explicit-states)), the absence of an external database or of a piece of data in the capture always results in an explicit `"nao medido"` or `"nao avaliado"` state, never an empty list that could be interpreted as the absence of risk.

The legend below defines the exact meaning of the four coverage markers used in the matrices of this document.

| Marker | Meaning |
| --- | --- |
| **Covered** | Implemented in the codebase, with module, function, or mechanism cited on the same row. |
| **Partial** | Implemented in part; the exact boundary, what is missed, and what remains open are stated in the section. |
| **Not covered** | Not implemented in the current release; when planned for future evolution, this is explicitly noted. |
| **Out of scope** | Deliberately excluded by project architecture decision (`D-024`, `D-027`, `D-032`, or `D-034`). |

---

## 2. Layer 1: Forensic collection, custody, incident response, and legislation

The first layer (`src/core/standards.py`) automatically evaluates each capture against objective collection, integrity, and preservation requirements drawn from seven normative and legal references: **IETF RFC 3227** (*Guidelines for Evidence Collection and Archiving*, 2002), **ISO/IEC 27037:2012** (*Identification, collection, acquisition and preservation of digital evidence*), **ISO/IEC 27042:2015** (*Analysis and interpretation of digital evidence*), **ISO/IEC 27043:2015** (*Incident investigation principles and processes*), **NIST SP 800-86** (*Guide to Integrating Forensic Techniques into Incident Response*, 2006), **NIST SP 800-92** (*Guide to Computer Security Log Management*, 2006), and the **Brazilian Code of Criminal Procedure (CPP), arts. 158-A to 158-F** (Decree-Law 3.689/1941, as amended by Law 13.964/2019). In the coverage matrix (Section 2.2), Sys-Inspector's role is also positioned against **NIST SP 800-61 Rev. 3** (*Incident Response Recommendations and Considerations for Cybersecurity Risk Management*, April 2025).

### 2.1 The 8 automatically measured requirements per capture (`avaliar_coleta`)

The eight identifiers shown in the table below (`identificacao`, `relogio`, `integridade`, `volatilidade`, `coletores`, `metodo`, `alteracao`, and `acesso`) **are not official codes from any external standard**: they are internal keys created by the project in the `REQUISITOS_DE_COLETA` constant (`src/core/standards.py`). They were defined to condense into eight objectively measurable facts in a single capture the points where the seven forensic standards and the CPP converge (asset identity, time synchronization, chained integrity, collection from most volatile to least volatile, recording of collection failures, method traceability, target preservation, and access trail).

The `avaliar_coleta(data)` function executes eight independent measurement functions over a decrypted capture, always returning one of four states: `atendido`, `atencao`, `com problema`, or `nao medido` ([D-020](architecture-decisions.md#5-d-020-every-field-always-visible-in-three-explicit-states)). Unexpected failures in any function convert into `nao medido` with the reason recorded, without interrupting report generation.

| Internal key (`REQUISITOS_DE_COLETA`) | Fact evaluated in the capture | Criteria for `atendido`, `com problema`, and `nao medido` | Normative provision linked in code |
| --- | --- | --- | --- |
| `identificacao` | Equipment and session identification (`_medir_identificacao`) | `atendido` when `agent_uuid` and `hostname`/`fqdn` are present (attaches `machine_id` and `boot_id` when available); `com problema` if one of the two is missing; `nao medido` if both are absent. | ISO/IEC 27037 (digital evidence identification), RFC 3227 (Section 4.1: where, when, and by whom) |
| `relogio` | Capture timestamp and host clock offset (`_medir_relogio`) | `atendido` when `clock_measured` is true and `abs(clock_offset) <= LIMITE_DESVIO_S` (`1.0 s`, engineering decision under [D-019](architecture-decisions.md#4-d-019-comparable-time-is-a-forensic-requirement)); `com problema` when `abs(clock_offset) > 1.0 s`; `nao medido` when `clock_measured` is false or `clock_offset` is not numeric. | RFC 3227 (Sections 2 and 3.2: difference from UTC and clock drift), NIST SP 800-92 (time synchronization) |
| `integridade` | Integrity and chain of custody (`_medir_integridade`) | `atendido` when `custody.conferir_na_ingestao` finishes with no `problemas`, `conteudo == "ok"`, and `elo in ("ok", "primeira captura")`; `com problema` if any item is in `problemas`; `nao medido` if there is no custody record, verification did not run, or the analyst private key was absent on the server. | RFC 3227 (Sections 3.2 and 4.1: checksum, signature, and chain of custody), CPP art. 158-A, ISO/IEC 27037, NIST SP 800-92 |
| `volatilidade` | Order of volatility and recorded drops (`_medir_volatilidade`) | `atendido` when the process table (`processes`) and network state (`routes`, `arp`, or `interfaces`) are present and `eventos_perdidos == 0`; `com problema` if `eventos_perdidos > 0`; `nao medido` if processes or network state are missing. | RFC 3227 (Section 2.1: from most volatile to least volatile), NIST SP 800-86 (collection phase) |
| `coletores` | Outcome of each collector and acquisition limits (`_medir_coletores`) | `atendido` when `collector_outcome` is present and all collectors have `situacao == "concluido"` ([D-038](architecture-decisions.md#13-d-038-active-custody-verification-and-per-collector-outcome)); `atencao` if a collector did not run or could not list some folder (`incompleto`); `com problema` if any collector failed; `nao medido` if the capture does not carry `collector_outcome`. | RFC 3227 (Section 3.2: document every step), ISO/IEC 27037, NIST SP 800-86 (collection and examination) |
| `metodo` | Method record: version, case, and operator (`_medir_metodo`) | `atendido` when `collector_version` is recorded in the custody seal ([D-018](architecture-decisions.md#3-d-018-single-source-of-version)), attaching `case_id` and `operator` when populated; `nao medido` if `collector_version` is absent. | ISO/IEC 27042 (sufficient information for independent scrutiny), ISO/IEC 27043, CPP art. 158-B, V |
| `alteracao` | Minimal alteration of the inspected host (`_medir_alteracao`) | `com problema` when `capture_type == "chaos"` or `scenario_observed` is true (host deliberately modified by the laboratory scenario); otherwise `nao medido`, stating that non-writing is a design property ([D-025](architecture-decisions.md#8-d-025-scenario-generator-as-a-calibration-instrument)) without per-capture measurement. | RFC 3227 (Section 2: minimize changes during collection), CPP art. 158-B, II (avoid altering the state of things) |
| `acesso` | Record of who accessed the evidence (`_medir_acesso`) | `atendido` on the server when `src/core/acessos.py` logs user, origin, route, and action in an intact `SHA-256` chain; `com problema` if the access chain is tampered with; `nao medido` only for reports generated outside the server. | RFC 3227 (Section 4.2: restricted and documented access), CPP art. 158-E, par. 3 (identification of who accessed the trace) |

**Concrete example of `avaliar_coleta(data)` output for an intact capture:**

```json
[
  {
    "id": "relogio",
    "fato": "Instante da captura e desvio do relogio do host",
    "estado": "atendido",
    "detalhe": "instante 2026-11-30T10:15:02Z; desvio medido de -0.002 s",
    "refs": [
      {"norma": "RFC3227", "nome": "RFC 3227", "local": "2", "trecho": "Note the difference between the system clock and UTC"}
    ]
  },
  {
    "id": "acesso",
    "fato": "Registro de quem acessou a evidencia",
    "estado": "nao medido",
    "detalhe": "o servidor ainda nao registra quem abriu ou baixou esta captura",
    "refs": [
      {"norma": "CPP158", "nome": "CPP, arts. 158-A a 158-F", "local": "art. 158-E, par. 3"}
    ]
  }
]
```

### 2.2 Coverage matrix against forensic and incident response standards

The table below summarizes the structural positioning of Sys-Inspector against forensic, log management, and incident response standards (including NIST SP 800-61 Rev. 3).

| Standard / Legislation | Main requirement or phase | Status | Code reference and scope |
| --- | --- | --- | --- |
| **RFC 3227** | CPU registers, cache, and full RAM dump | **Out of scope** | Excluded by [D-027](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing); the agent flags suspicious regions and emits `referral` for bench analysis. |
| **RFC 3227** | Process table, IPv4/IPv6 routes, ARP cache, and promiscuous mode | **Covered** | `src/collectors/process_tree.py`, eBPF probes in `src/probes/core/base_trace.bpf.c` / `src/probes/base_trace.c`, and reading `/proc/net/route`, `/proc/net/ipv6_route`, `/proc/net/arp`, and `/sys/class/net/*/flags` in `src/collectors/system_inventory.py`. |
| **RFC 3227** | Temporary filesystems and disk | **Partial** | Detects execution in `/tmp`, `/dev/shm`, `/var/tmp`, and `/run/shm`; targeted acquisition collects hash, metadata, `4 KiB` excerpt, and copy up to `256 KiB` (`src/core/acquisition.py`). Full disk imaging is out of scope. |
| **RFC 3227** | Remote logging, topology, and clock offset | **Covered** (offset **Partial** without `chronyc`) | HTTPS delivery (`src/core/outbox.py`, [D-033](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)); `get_net_info()`/`get_hw_info()`; `src/core/clock.py` via `chronyc tracking` ([D-019](architecture-decisions.md#4-d-019-comparable-time-is-a-forensic-requirement)). |
| **NIST SP 800-86** | Collection and Examination (normalization and triage) | **Covered** | eBPF probes + `captura`/`hibrido`/`continuo` modes (`src/core/vigilancia.py`) + static collectors + normalized `Finding` entity (`src/core/findings.py`, [D-022](architecture-decisions.md#6-d-022-finding-response-contract-as-the-product-backbone)). |
| **NIST SP 800-86** | Analysis (correlation) and Reporting | **Partial** | `src/core/correlation.py` correlates findings with runtime, cross-host campaigns, and ATT&CK chains; timeline in `src/core/events.py` and standalone HTML report (`src/exporters/html_report.py`). No native PDF/Markdown export button in the dashboard. |
| **NIST SP 800-92** | Centralization, tamper protection, and retention | **Covered** (continuous log stream **Partial**) | HTTPS store-and-forward, hybrid `AES-256-GCM` + `RSA-4096-OAEP` encryption, `RSA-3072-PSS` signature, and `TOMBSTONE` retention (`src/core/retention.py`). The primary unit is the periodic capture, not a continuous log stream. |
| **NIST SP 800-61 Rev. 3** | Detection, analysis/triage, and evidence preservation | **Covered** | Agent and server feed continuous detection (`hibrido`/`continuo`), automatic trigger escalation (`vigilancia.py`), severity triage, and cryptographic evidence preservation (`custody.py`). |
| **NIST SP 800-61 Rev. 3** | Containment, eradication, and recovery | **Out of scope** | By architectural decision ([D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)), blocking, process termination, and recovery remain under human decision, supported by the `referral` block and D3FEND countermeasures. |
| **ISO/IEC 27037 / 27042 / 27043** | Identification, integrity, identity continuity, and reproducibility | **Covered** | Persistent UUID, FQDNs/IPs, explicit `hash_scope` (`full`/`excerpt`/`prefix`), `previous_digest` chain, `agent_key_fingerprint`, `agent_key_event` (`existing`/`migrated`/`created`), two timestamps per fact (bitemporality), `collector_version`, and `collector_outcome`. |
| **CPP arts. 158-A to 158-F** | Chronological history of the trace, packaging, and access log | **Covered** (external RFC 3161 timestamp **Covered, optional**) | Chronological history and integrity backed by `custody.py`, server-verified signature (`chaves_agentes.py`), `retention.py` (`TOMBSTONE`), `acquisition.py` (`copy_sha256`), `SHA-256`-chained nominal access log (`src/core/acessos.py`, `art. 158-E, par. 3`), and optional external RFC 3161 timestamping (`src/core/carimbo_tempo.py`, `custody.tsa`, offline-verifiable via `openssl ts -verify`). |

### 2.3 Practical analysis of forensic gaps (what is missed and why)

For each item marked **Partial** or **Out of scope** above, the concrete impact for the forensic examiner or incident response team and the technical rationale are detailed below:

- **Full RAM dump and disk imaging (RFC 3227):** *what is missed* is access to artifacts existing exclusively in process heaps (cryptographic keys in memory, payloads decrypted only in RAM, command history never written to disk) and deleted files recoverable only from unallocated disk sectors. *Why it is not covered:* architectural decision ([D-027](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)), because acquiring gigabytes of RAM/disk would make a lightweight agent unviable across dozens or hundreds of servers. *Compensation:* targeted acquisition preserves `4 KiB` excerpts and hashes, while the `referral` field directs the examiner to bench collection (LiME/Volatility or forensic imaging) only on flagged hosts.
- **Periodic capture storage versus continuous log stream (NIST SP 800-92):** *what is missed* is granular recording of very high-frequency events (such as thousands of file reads per second) outside the capture window in `hibrido` mode, or excess events if the `5,000`-record cap in `vigilancia.py` saturates before the next cycle. *Why it is not covered:* Sys-Inspector was designed as a periodic forensic observer with selective watch mode, not as a high-volume log collector competing with `rsyslog`/`auditd`. *Compensation:* use `probe_mode: hibrido` (default) with automatic incident escalation, monitor the root field `eventos_perdidos`, and maintain native forwarding of `journald`/`auditd` to the corporate SIEM.
- **Native PDF/Markdown export in the dashboard (NIST SP 800-86):** *what is missed* is the convenience of generating PDF or Markdown directly via a server button. *Why it is not covered:* the server prioritizes the standalone HTML report (signable, self-contained, and usable offline), alongside JSON and SBOM (`CycloneDX`/`SPDX`) export. *Compensation:* the standalone HTML report can be archived in full with integrity verification or printed to PDF by the analyst's browser when required by document workflows.
- **Optional external RFC 3161 timestamping (`custody.tsa`):** implemented in `src/core/carimbo_tempo.py` and disabled by default (`custody.tsa.enabled: false`) to avoid creating an external network dependency in isolated environments. When disabled, temporal proof relies on the local `SHA-256`/`rsa-pss-sha256` chain (verified on the server via `chaves_agentes.py`) and `clock_offset`; when enabled, the server timestamps the signed record in an asynchronous queue over TLS `1.2+` with `nonce` validation and offline verification via `openssl ts -verify`, also exported in CASE/UCO (`DigitalSignatureInfoFacet`).

---

## 3. Local MITRE ATT&CK Enterprise catalog

**MITRE ATT&CK** (*Adversarial Tactics, Techniques, and Common Knowledge*) is the public knowledge base maintained by The MITRE Corporation organizing tactics and techniques observed in intrusions. Sys-Inspector embeds a local catalog of **35 techniques and sub-techniques** from the *Enterprise* matrix in `src/core/attack.py` (`TECHNIQUES`), ensuring every HTML report remains readable in air-gapped environments or offline dossiers, while also providing a direct link (`technique_url()`) to the official MITRE page when connectivity is available.

The catalog covers these 35 techniques because they represent the surface directly observable inside a Linux host through the **81 kernel eBPF probes** (CO-RE and BCC: execution including `execveat`, modules, cross-process memory, basic networking, file attributes/deletion/setuid, and kernel primitives), static `/proc` and filesystem collectors (persistence, package integrity, account posture, and `sysctl`), and the pluggable detection modules (`src/detections/`, set `2026.12.8`: accounts and SSH keys, access to credentials/keys/browsers, container escape, first execution, reverse shell, local YARA rules configured via `forensics.yara.rules_dir`, `setid` bit activation, and renamed system utilities). In addition, `src/core/cobertura.py` generates via CLI or CI an automated coverage matrix correlating every technique emitted in code against the test scenario manifest (`detection_check.ARTEFATOS` and *Atomic Red Team*-compatible tests), enabling continuous detection regression auditing. Figure 2 visualizes the distribution across the 14 tactics of the *Enterprise* matrix.

![Distribution of the 35 Techniques by MITRE ATT&CK Tactic](../assets/diagrams/en/19_vis_cobertura_taticas_attck.svg)

*Figure 2: Horizontal bar chart showing the distribution of the 35 techniques in `src/core/attack.py` across the 14 tactics of the MITRE ATT&CK Enterprise matrix, highlighting the 6 tactics outside a host sensor.*

The table below details the distribution of the 35 local techniques across the 14 MITRE ATT&CK Enterprise tactics (a single technique may belong to more than one tactic in the official taxonomy).

| MITRE ATT&CK Enterprise Tactic | Techniques in local catalog (`attack.py`) | Observable coverage on a Linux host |
| --- | :---: | --- |
| **Defense Evasion** | 17 | High: rootkits, masquerading and renamed utilities (`T1036.003`), process injection, reflective code loading (`T1620`), anti-forensics (`timestomp`, `truncate`, `unlink`), `chattr`, `setuid`/`setgid` (`T1548.001`), disabling `sysctl` controls, `ld.so.preload`. |
| **Privilege Escalation** | 16 | High: container escape (`T1611`), `setuid`/`setgid` (`T1548.001`), POSIX capabilities, `sudo`/`doas`, process injection, persistence running as `root`, `ld.so.preload`. |
| **Persistence** | 13 | High: `systemd`, `cron`/`at`, boot/shell scripts, `authorized_keys`, local account creation, kernel modules, `PAM`, `ld.so.preload`, `udev`. |
| **Credential Access** | 6 | Expanded: reading `/etc/shadow` (`T1003.008`), SSH/GnuPG private keys (`T1552.004`), system keyrings (`T1555`), browser credential stores (`T1555.003`), promiscuous network interface (`T1040`), and `PAM` tampering (`T1556.003`). |
| **Execution** | 3 | Selective: scheduled tasks (`T1053` and `T1053.003`) and shell interpreters / reverse shells (`T1059.004`). |
| **Initial Access** | 2 | Indirect: abuse of valid local accounts (`T1078` and `T1078.003`). |
| **Command and Control** | 1 | Selective: application layer protocols (`T1071`, connection correlation and DNS/TLS SNI). |
| **Discovery** | 1 | Selective: passive network capture in promiscuous mode (`T1040`). |
| **Reconnaissance, Resource Development, Lateral Movement, Collection, Exfiltration, Impact** | 0 | Outside the local catalog (see analysis in Section 3.1). |

Names and tactics in the complete table below follow the official MITRE Enterprise taxonomy to preserve compatibility with SIEM (*Security Information and Event Management*) tools and external control databases.

| ATT&CK ID | Official name (MITRE ATT&CK Enterprise) | Tactic(s) | Associated behavior in Sys-Inspector |
| --- | --- | --- | --- |
| `T1003.008` | OS Credential Dumping: `/etc/passwd` and `/etc/shadow` | Credential Access | Reading `/etc/shadow` by unauthorized processes or exposure of local credentials. |
| `T1014` | Rootkit | Defense Evasion | Hidden processes, discrepancies across `/proc/modules`, `/sys/module`, and `/proc/kallsyms`, unpackaged modules, or tainted kernel. |
| `T1036` | Masquerading | Defense Evasion | Process assuming a name or path resembling a legitimate system binary. |
| `T1036.003` | Rename System Utilities | Defense Evasion | System utility copied under another name and executed to evade name-based detection rules. |
| `T1037` | Boot or Logon Initialization Scripts | Persistence, Privilege Escalation | Initialization scripts at boot or logon (`rc.local`, `/etc/profile.d`). |
| `T1040` | Network Sniffing | Credential Access, Discovery | Network interface in promiscuous mode capturing traffic destined for other hosts. |
| `T1053` | Scheduled Task/Job | Execution, Persistence, Privilege Escalation | Generic scheduling mechanisms (`at`, timers) that periodically relaunch payloads. |
| `T1053.003` | Scheduled Task/Job: Cron | Execution, Persistence, Privilege Escalation | Suspicious entries in `crontab`, `/etc/anacrontab`, `/etc/cron.*`, or user spools. |
| `T1055` | Process Injection | Defense Evasion, Privilege Escalation | Cross-process memory read/write (`process_vm_readv`/`process_vm_writev`, `ptrace`), execution via `memfd_create`, or anonymous executable regions (`rwxp`). |
| `T1059.004` | Command and Scripting Interpreter: Unix Shell | Execution | Commands run by a shell interpreter with descriptors redirected to a network socket (reverse shell, `shell_reverso` module). |
| `T1068` | Exploitation for Privilege Escalation | Privilege Escalation | Root process of a common user's session with no `sudo`, `su` or other packaged setuid program among the parents (`root_sem_mediador` module, rule AM-001-L1). |
| `T1070.002` | Indicator Removal: Clear Linux or Mac System Logs | Defense Evasion | Truncating log files (`truncate`/`ftruncate`) to erase traces without deleting the file. |
| `T1070.004` | Indicator Removal: File Deletion | Defense Evasion | Removing the executable or artifact right after launch (`(deleted)` in `/proc/<pid>/exe`, `unlink`). |
| `T1070.006` | Indicator Removal: Timestomp | Defense Evasion | Artificially altering access or modification timestamps (`utimensat`), breaking file chronology. |
| `T1071` | Application Layer Protocol | Command and Control | Command-and-control communication over standard application protocols (connection correlation and DNS/TLS SNI). |
| `T1078` | Valid Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Use of legitimate system credentials without a dedicated malicious binary. |
| `T1078.003` | Valid Accounts: Local Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Local accounts without passwords, service accounts with interactive shells, or local account anomalies. |
| `T1098.004` | Account Manipulation: SSH Authorized Keys | Persistence | Adding public keys to `~/.ssh/authorized_keys` for silent remote access (`contas_e_chaves` module). |
| `T1136.001` | Create Account: Local Account | Persistence | Creating a local account, such as a second UID `0` account (`contas_e_chaves` module). |
| `T1222.002` | File and Directory Permissions Modification: Linux | Defense Evasion | Changing extended attributes (such as the immutable flag via `chattr`) to resist deletion or inspection. |
| `T1543.002` | Create or Modify System Process: Systemd Service | Persistence, Privilege Escalation | Systemd units created or modified outside distribution packages. |
| `T1546.004` | Event Triggered Execution: Unix Shell Configuration Modification | Privilege Escalation, Persistence | Commands planted in `.bashrc`, `.profile`, or equivalent shell startup files. |
| `T1547` | Boot or Logon Autostart Execution | Persistence, Privilege Escalation | Generic autostart mechanisms on system boot or session start (such as `udev` rules). |
| `T1547.006` | Boot or Logon Autostart Execution: Kernel Modules and Extensions | Persistence, Privilege Escalation | Persistent kernel module loading (`/etc/modules-load.d`, `init_module`/`finit_module`). |
| `T1548` | Abuse Elevation Control Mechanism | Privilege Escalation, Defense Evasion | High-impact POSIX capabilities on unprivileged processes or privilege elevation without standard switchers. |
| `T1548.001` | Abuse Elevation Control Mechanism: Setuid and Setgid | Privilege Escalation, Defense Evasion | Setting the `setuid` or `setgid` bit via `chmod`/`fchmodat` (bit `2^29 setid_bit`), creating a return path to elevated privileges. |
| `T1548.003` | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation, Defense Evasion | Permissive `sudo` or `doas` rules (`NOPASSWD`, unrestricted commands, or binaries in writable paths). |
| `T1552.004` | Unsecured Credentials: Private Keys | Credential Access | Reading SSH or GnuPG private keys by an unauthorized process (`credenciais` module). |
| `T1555` | Credentials from Password Stores | Credential Access | Reading system or desktop keyrings storing saved passwords and tokens (`credenciais` module). |
| `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | Reading browser credential databases on the host (`credenciais` module). |
| `T1556.003` | Modify Authentication Process: Pluggable Authentication Modules | Credential Access, Defense Evasion, Persistence | Tampering with PAM (*Pluggable Authentication Modules*) stacks in `/etc/pam.d/`. |
| `T1562.001` | Impair Defenses: Disable or Modify Tools | Defense Evasion | Disabling kernel security controls (`sysctl` settings for ASLR, `yama.ptrace_scope`, `kptr_restrict`, Lockdown/LSM). |
| `T1574.006` | Hijack Execution Flow: Dynamic Linker Hijacking | Persistence, Privilege Escalation, Defense Evasion | Shared library injection via `/etc/ld.so.preload`, `LD_PRELOAD`, or `LD_AUDIT`. |
| `T1611` | Escape to Host | Privilege Escalation | Container process reaching the host via namespace switch, mounting the host filesystem, changing root, or loading a kernel module (`fuga_de_conteiner` module). |
| `T1620` | Reflective Code Loading | Defense Evasion | Loading and executing code directly from memory via `memfd_create` followed by `execveat` (bit `2^28 execveat`), without writing a binary to disk. |

### 3.1 What remains outside the ATT&CK catalog and what is missed

Because Sys-Inspector is a Linux host sensor, any activity outside the local operating system remains invisible to it unless integrated with network and application controls:

- **Pre-compromise phases and external initial access (*Reconnaissance*, *Resource Development*, phishing, and web application exploitation):** the agent does not inspect emails, inbound HTTP traffic on a WAF (*Web Application Firewall*), or application logs (SQLi, SSRF in web servers). It only detects the incident once exploitation produces an observable effect in the operating system (such as shell execution, persistence, or outbound connection).
- **Lateral movement on hosts without an agent and cloud control plane:** access between machines where the agent is not installed or abuse of cloud APIs (IAM, S3, Kubernetes control plane) lies outside Sys-Inspector's visibility.
- **Exfiltration outside `TCP/443` and `UDP/53` and business data collection (*Collection*, *Exfiltration*, *Impact*):** the agent measures bytes sent per process, but extracts destination metadata only from DNS (`UDP/53`) and TLS SNI (`TCP/443`), without inspecting transferred content. Bulk encryption of business data (ransomware in a database) or exfiltration over ICMP tunnels or arbitrary ports requires complementary correlation with NDR (*Network Detection and Response*) and SIEM.

---

## 4. Layer 3: Mapping to defensive controls and frameworks

The third layer (`src/core/controls.py`) answers the operational question asked by analysts and governance teams: *given that the capture observed an ATT&CK technique, which technical countermeasures and normative controls correspond to it?*

By design, Sys-Inspector uses **exclusively official mappings published by each database's maintainers** (no custom-invented tables), downloaded on demand or imported offline into `<estado_dir>/controles/`. Figure 3 shows the exact graph of direct paths, the indirect path via NIST OLIR, and the independent LGPD/GDPR blocks.

![Control Cross-Reference Graph](../assets/diagrams/en/17_vis_grafo_cruzamento_controles.svg)

*Figure 3: Direct paths (MITRE D3FEND, CTID NIST SP 800-53r5, and CTID CIS v8.1.2), indirect path via NIST OLIR (CSF 2.0, ISO/IEC 27001:2022, and PCI DSS), and dedicated LGPD/GDPR blocks in `src/core/controls.py`.*

### 4.1 Direct mappings, parent-technique fallback, and the 4 explicit states

The `src/core/controls.py` module queries three direct databases indexed by ATT&CK technique:

1. **MITRE D3FEND (`d3fend`):** defensive countermeasures ontology maintained by The MITRE Corporation. The server queries the official API (`/api/offensive-technique/attack/{tecnica}.json`) for all techniques in `attack.TECHNIQUES` and their parent techniques, consolidating the result in the internal `sys-inspector-d3fend-1` format. Countermeasures come from `off_to_def` links inferred via digital artifacts, classified under the **7 official D3FEND defensive tactics**: `Model`, `Harden`, `Detect`, `Isolate`, `Deceive`, `Evict`, and `Restore`.
2. **NIST SP 800-53 Rev. 5 (`ctid_80053`):** mapping published by the *Center for Threat-Informed Defense* (CTID, *Mappings Explorer*, Apache 2.0 license, version `attack-16.1` -> `nist_800_53-rev5`). The `ler_ctid()` function extracts exclusively `"mapping_type": "mitigates"` links, preserving the full `na_base` set to distinguish techniques with no published control (`non_mappable`) from techniques absent in that database version.
3. **CIS Controls v8.1.2 (`ctid_cis`):** mapping published by CTID (*Mappings Explorer*, Apache 2.0 license, version `attack-19.1` -> `cis-8.1.2`), processed with the same strict `"mitigates"` rule.

When a sub-technique (for example `T1053.003`) has no dedicated entry in the queried database, `_da_tecnica()` automatically falls back to the **parent technique** (`tecnica_mae("T1053.003") == "T1053"`) and flags `*_pela_mae = True` for transparency in the interface. Every technique cell assumes exactly one of **four explicit states**:

| Technique state | Technical meaning in `controls.cruzar()` |
| --- | --- |
| `ligado` | The database has at least one published control or countermeasure for the technique (or its parent technique, flagged by `*_pela_mae`). |
| `sem controle publicado` | The technique exists in the database (`na_base`), but the maintainer explicitly stated there is no `mitigates` link (`non_mappable`). |
| `fora da base` | Neither the technique nor its parent technique exists in the database version loaded on the server. |
| `nao avaliado` | The database was not downloaded/imported on the server or downloading that specific technique failed in D3FEND (`nao_obtidas`). |

### 4.2 Indirect mapping via NIST OLIR and CSF 2.0

**NIST OLIR** (*National Online Informative References*, published by NIST alongside the *CSF 2.0 Reference Tool*) is distributed as an official `.xlsx` workbook whose `"CSF 2.0"` sheet associates each **NIST Cybersecurity Framework (CSF) 2.0** subcategory with controls from `SP 800-53 Rev 5`, **ISO/IEC 27001:2022**, **PCI DSS** (*Payment Card Industry Data Security Standard*), and **CIS Controls v8.1**.

To link an ATT&CK technique to CSF 2.0, ISO/IEC 27001, and PCI DSS without inventing manual correspondences, `controls.py` runs a two-step chain and explicitly labels the link as **indirect** in the interface:

1. Retrieves the direct `SP 800-53 Rev. 5` controls for the technique via `ctid_80053` and normalizes each identifier with `controle_80053()` (stripping leading zeros and parenthetical enhancements, because CTID and NIST use different formats: `"AC-02"` and `"AC-02(01)"` both become `"AC-2"`).
2. Looks up the normalized identifier in the `por_80053` index of the OLIR workbook to obtain `CSF 2.0` subcategories (e.g., `PR.AA-01`) and, from them, extracts informative references for `ISO/IEC 27001`, `PCI DSS`, and `CIS Controls v8.1`, automatically discarding empty markers such as `"Mandatory Clause: None"`.

When reading the `.xlsx` workbook, `_xml_do_zip()` enforces a decompression cap `TETO_XML_XLSX = 64 MiB` (`64 * 1024 * 1024` bytes, providing generous headroom over the largest measured XML in the NIST workbook, `xl/sharedStrings.xml` at `1.27 MB`) and rejects `<!DOCTYPE` and `<!ENTITY` declarations before invoking `xml.etree.ElementTree`.

### 4.3 Dedicated LGPD and GDPR blocks and cross-reference example

**LGPD** (Brazilian General Data Protection Law, Law 13.709/2018) and **GDPR** (Regulation (EU) 2016/679) have no official mapping published from MITRE ATT&CK. Accordingly, `src/core/controls.py` delivers two separate blocks, both explicitly marked as project-maintained references (`"propria": True`):

- **`referencia_lgpd()`** (applicable when the host processes personal data): lists five provisions relevant to incident management and security: `art. 6, VIII` (prevention), `art. 46` (technical and administrative measures), `art. 48` (incident notification), `art. 48, par. 1, IV and VI` (risks and mitigating measures), and `art. 49` (systems structured for security).
- **`referencia_gdpr()`** (applicable when the host processes personal data of EU data subjects, with official EUR-Lex URL): lists three core provisions: `art. 32` (security of processing: technical and organizational measures appropriate to risk), `art. 33` (personal data breach notification to the supervisory authority within `72` hours of becoming aware), and `art. 34` (communication of a breach to the data subject when there is a high risk to their rights and freedoms).

Both also feed the dedicated `incidente` (*Inputs for incident notification*) report in the `28`-report catalog of `src/reports/` ([Reporting Engine Catalog and Architecture](reporting-engine.md)), while the three-layer view page (`src/exporters/visao_tres_camadas.py`) consolidates ATT&CK/D3FEND behavior (with official names), OVAL vulnerabilities, and OpenSCAP compliance.

**Concrete chaining example for technique `T1053.003` (Scheduled Task/Job: Cron):**

- **Direct (D3FEND):** returns countermeasures such as scheduled job analysis and file monitoring under the `Detect` / `Harden` tactics.
- **Direct (CTID SP 800-53r5):** returns controls such as `CM-07` (*Least Functionality*) and `AC-06` (*Least Privilege*).
- **Normalization (`controle_80053`):** `CM-07` -> `CM-7`, `AC-06` -> `AC-6`.
- **Indirect (NIST OLIR -> CSF 2.0 -> ISO 27001 / PCI DSS):** `CM-7` and `AC-6` reach `CSF 2.0` subcategories (such as `PR.PS-01` and `PR.AA-05`), which in turn point to corresponding `ISO/IEC 27001:2022` controls and `PCI DSS` requirements.

### 4.4 Critical analysis by framework: coverage, indirect mapping losses, and fallback

To prevent GRC teams from overestimating the reach of a host collection tool, the table below summarizes which domains of each framework receive technical evidence from Sys-Inspector and which remain outside its automated reach.

| Framework / Standard | Link type | Domains with strong or partial evidence | Domains without automated evidence |
| --- | --- | --- | --- |
| **MITRE D3FEND** | Direct (`off_to_def`) | Strong in `Detect` and `Harden`; supporting references for `Isolate` and `Evict`. | `Deceive`, `Restore`, and active execution of `Evict`/`Isolate` (passive scope `D-024`). |
| **NIST SP 800-53 Rev. 5** | Direct (CTID `mitigates`) | Host technical families: `SI` (System and Information Integrity), `AU` (Audit), `CM` (Configuration Management), `AC` (Access Control), `SC` (System and Communications Protection). | Administrative and physical families: `PL` (Planning), `PS` (Personnel Security), `PE` (Physical), `PM` (Program Management), `AT` (Awareness and Training). |
| **CIS Controls v8.1.2** | Direct (CTID) + Indirect (OLIR) + OpenSCAP | Technical controls for inventory, configuration (via `host_posture.py` and on-demand XCCDF profiles in `src/core/scap.py`), accounts, vulnerabilities, and detection (`CIS 1, 2, 4, 5, 6, 7, 8, 10`). | Vendor governance, workforce training, and penetration testing (`CIS 14, 15, 18`). |
| **NIST CSF 2.0** | Indirect (`800-53` -> OLIR) | Strong in **`DE` (Detect)** and direct triage support for **`RS` (Respond)**; partial in **`ID` (Identify)** and **`PR` (Protect)**. | **`GV` (Govern)** and **`RC` (Recover)** require organizational processes and external backup/continuity systems. |
| **ISO/IEC 27001:2022** | Indirect (`800-53` -> OLIR) | Annex A technological controls tied to monitoring, malware, vulnerabilities, configuration, and logs (`A.8.*`). | Management system clauses (4 to 10) and organizational, people, and physical controls (`A.5`, `A.6`, `A.7`). |
| **PCI DSS** | Indirect (`800-53` -> OLIR) | Technical support for file integrity, vulnerabilities, local accounts, and monitoring on Linux hosts (`Req. 2, 5, 6, 7, 8, 10, 11`). | Cardholder network segmentation (`Req. 1`), stored cardholder data protection (`Req. 3`), physical security (`Req. 9`), and policies (`Req. 12`). |
| **LGPD (Law 13.709/2018)** | Dedicated block (no ATT&CK) | Technical security measures (`art. 46`, `art. 49`) and technical risk/mitigation inputs for incident notification (`art. 48`). | Legal bases for processing, data subject rights, DPO appointment, and formal notification to ANPD. |
| **GDPR (Regulation (EU) 2016/679)** | Dedicated block (no ATT&CK) | Technical security measures (`art. 32`) and technical incident inputs (`art. 33`, `art. 34`). | Legal bases, DPO governance, DPIAs, and formal notification to the supervisory authority. |

Beyond out-of-scope domains, auditors should consider three structural limitations of the cross-referencing mechanism:

- **What is lost in indirect mapping via NIST OLIR:** `controle_80053()` normalization collapses specific enhancements into the base control (`AC-02(01)` and `AC-02(04)` both become `AC-2`), losing sub-control granularity. Additionally, ISO/IEC 27001:2022 or PCI DSS controls that lack an `SP 800-53` bridge in the NIST workbook remain outside the cross-reference, and broad `800-53` controls can cause **over-association** (pulling in CSF 2.0 subcategories only tangentially related to the finding), requiring human curation before inclusion in audit reports.
- **What is lost in parent-technique fallback (`*_pela_mae = True`):** when a sub-technique (`T1053.003` Cron) is absent from the external database and code queries the parent technique (`T1053` Scheduled Task/Job), the returned countermeasures are valid for the family but more generic than the vector observed on the host. For this reason, the interface explicitly highlights when an association came via the parent technique.
- **Why the project uses only official mappings:** maintaining custom manual tables for hundreds of controls across 6 frameworks would cause silent drift on every standard revision and induce false legal assurance. The only custom blocks maintained in code are LGPD and GDPR, clearly marked as `"propria": True`.

### 4.5 Separation between automated technical evidence, external infrastructure, and organizational control

No tool installed on servers proves regulatory compliance on its own. Figure 4 illustrates the concentric nesting of the three planes of a compliance audit, and the table below details responsibilities and concrete examples in each plane.

![The Three Planes of a Compliance Audit](../assets/diagrams/en/21_vis_tres_planos_conformidade.svg)

*Figure 4: Visual separation between automated technical evidence produced by Sys-Inspector (Plane 1), external infrastructure evidence (Plane 2), and organizational and governance controls (Plane 3).*

| Evidence plane | Owner | Concrete examples | What Sys-Inspector delivers |
| --- | --- | --- | --- |
| **1. Automated host technical evidence** | Sys-Inspector (`agent` + `server`) | Running processes, kernel modules, persistence (`systemd`/`cron`/`PAM`), `sysctl` posture, on-demand XCCDF/ARF auditing (`scap`), RPM/`dpkg` inventory + OVAL/EPSS/KEV, `SHA-256`/`RSA-PSS` custody seal, and nominal access trail (`acessos.py`). | Delivered natively on each capture and on the server, with explicit state for every collector and automated measurement of the 8 `standards.py` requirements. |
| **2. External infrastructure technical evidence** | Network, SecOps, IAM, and Backup teams | Firewall and WAF logs, NDR telemetry, external TSA timestamping (RFC 3161), external PKI logs, and backup restore tests. | Outside Sys-Inspector (except optional RFC 3161 TSA client); complements network visibility, third-party timestamping, and recovery (`CSF 2.0 RC`). |
| **3. Organizational and governance controls** | GRC, Legal, DPO, Managers, and Forensic Examiners | Security policies, business risk matrix, formal change management, staff training, official notification to ANPD/supervisory authorities (`LGPD art. 48`, `GDPR art. 33`), and formal forensic reports. | Sys-Inspector provides only the technical inputs (evidence, ATT&CK chains, and related controls); decision and signature are always human. |

### 4.6 OpenSCAP and ARF configuration auditing (`src/core/scap.py`)

In addition to behavioral cross-referencing via MITRE ATT&CK, Sys-Inspector integrates on-demand configuration assessment based on **SCAP** (*Security Content Automation Protocol*) through the closed command `scap` (`src/core/commands.py`) and module `src/core/scap.py`. When triggered by an authorized operator on the server, the agent invokes the local `oscap` binary against XCCDF profiles installed in `/usr/share/xml/scap/ssg/content` (`scap-security-guide` package, such as CIS, STIG, or ANSSI benchmarks).

To preserve low network consumption and the passive principle ([D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)), the flow obeys three strict rules:

- **Lightweight summary on the server and full ARF on the host:** the full **ARF** (*Asset Reporting Format*, typically `7 MB` to `23 MB`) report is compressed in `.xz` and kept on the host with its `SHA-256` digest recorded; only the structured rule summary (`pass`, `fail`, `notapplicable`, `notchecked`) and profile metadata travel to the server and feed drift tracking (`ScapStore`).
- **Download-only remediation:** the agent can generate remediation scripts (`bash` or `ansible`, capped at `512 KiB`) strictly for administrator review and download. Sys-Inspector **never runs automated remediation** on the host.
- **Strictly on-demand execution:** the `oscap` scan does not run inside the agent's default periodic cycle, avoiding CPU/disk contention outside a controlled window.

---

## 5. Layer 2: Vulnerability management with CVE, CWE, OVAL, CVSS, EPSS, and KEV

The second layer (`src/core/vulndb.py`) cross-references the package inventory collected by the agent (`src/collectors/packages.py`) against official vulnerability databases stored on the server. Figure 5 illustrates the complete evaluation and priority decision pipeline.

![OVAL Pipeline and Contextual Prioritization](../assets/diagrams/en/18_vis_pipeline_oval_priorizacao.svg)

*Figure 5: Three-valued OVAL evaluation pipeline, dual signature evaluation, and contextual prioritization decision tree in `src/core/vulndb.py`.*

### 5.1 Taxonomy and scales: CVE, CWE, CVSS v3.1/v4.0, EPSS, and CISA KEV

Each acronym used in vulnerability assessment fulfills a distinct role and comes from a reference organization:

1. **CVE (*Common Vulnerabilities and Exposures*, CVE Program / MITRE):** standardized public identifier (`CVE-YYYY-NNNNN`, CVE JSON 5.0 format) for a specific vulnerability. Sys-Inspector **does not embed the full `cvelistV5` repository (~280,000 records / ~3 GB)** because generic CVE records report only upstream versions and ignore security backports applied by Linux distributions, which would generate hundreds of false positives. Instead, it uses **OVAL** (*Open Vulnerability and Assessment Language*) definitions published by the distribution itself (SUSE / openSUSE, Red Hat, Oracle Linux, Ubuntu, and Debian), which test the exact `epoch:version-release` of the RPM or `dpkg` package.
2. **CWE (*Common Weakness Enumeration*, MITRE):** taxonomy of the software weakness class behind the vulnerability (e.g., `CWE-787` *Out-of-bounds Write*, `CWE-416` *Use After Free*). Because distribution OVAL feeds do not systematically carry the CWE field, `ler_kev()` in `src/core/vulndb.py` extracts the `"cwes"` field from the **CISA KEV** catalog. Consequently, CWE identifiers are available for CVEs listed in CISA KEV and remain absent for vulnerabilities outside KEV.
3. **CVSS v3.1 and CVSS v4.0 (*Common Vulnerability Scoring System*, FIRST):** standardized technical severity scoring system on a `0.0` to `10.0` scale. CVSS v3.1 evaluates Base, Temporal, and Environmental metrics; CVSS v4.0 (2023) introduces Threat and Supplemental metrics and distinguishes impact on the vulnerable system versus subsequent systems. The `vulndb.py` module reads both scores and their vectors directly from the `cvss3` and `cvss4` attributes in the SUSE OVAL feed (without recalculating the mathematical formula) and uses `max(cvss4 or 0, cvss3 or 0)` for prioritization and sorting. When rendering the `CVSS` column in the HTML report (`src/exporters/html_report.py`), the server displays `cvss4` (`v4.0`) when present or `cvss3` (`v3.1`) otherwise, with the full vector in the tooltip. The default threshold `CVSS_ALTO = 7.0` matches the official floor of the FIRST **High** range, as shown in Figure 6 and the table below. When the OVAL definition carries no CVSS score (`None`), the score defaults to `0` in comparisons, preventing automatic promotion by CVSS (the CVE can still rise to `alta` or `imediata` via KEV or EPSS).

![CVSS, EPSS Scales and Practical Priority Comparison](../assets/diagrams/en/20_vis_escalas_cvss_epss_kev.svg)

*Figure 6: Visual scale ruler for CVSS v3.1/v4.0 and EPSS with cutoffs `CVSS_ALTO = 7.0` and `EPSS_PROVAVEL = 0.1`, and practical comparison between two CVEs on the same host.*

| Official CVSS range (v3.1 and v4.0, FIRST) | Qualitative rating | Effect on Sys-Inspector prioritization (`CVSS_ALTO = 7.0`) |
| :---: | --- | --- |
| `0.0` | None | Below threshold; falls into `planejar` (unless in KEV or EPSS >= `0.1` with `em_uso`). |
| `0.1` to `3.9` | Low | Below threshold; falls into `planejar` (unless in KEV or EPSS >= `0.1` with `em_uso`). |
| `4.0` to `6.9` | Medium | Below threshold; falls into `planejar` (unless in KEV or EPSS >= `0.1` with `em_uso`). |
| `7.0` to `8.9` | High | Meets `CVSS_ALTO`: if `em_uso == True`, automatically promotes to **`alta`**. |
| `9.0` to `10.0` | Critical | Meets `CVSS_ALTO`: if `em_uso == True`, promotes to **`alta`** (or **`imediata`** with KEV/EPSS >= `0.1`). |

4. **EPSS (*Exploit Prediction Scoring System*, FIRST):** daily updated statistical model estimating, on a `0.0` to `1.0` (0% to 100%) scale, the probability that a CVE will be exploited in attacks within the next 30 days, along with its relative percentile. The default threshold `EPSS_PROVAVEL = 0.1` (10% chance in 30 days, configurable via `vulnerability.priority.epss_probable`) separates vulnerabilities with statistically significant exploitation risk from purely theoretical CVEs. For newly published CVEs not yet scored in the FIRST CSV, `epss` remains `None` (treated as `0` in comparisons, avoiding undue promotion while KEV and CVSS continue to apply).
5. **CISA KEV (*Known Exploited Vulnerabilities*, CISA, public domain CC0 1.0):** catalog maintained by the US agency CISA containing vulnerabilities with confirmed active exploitation (including the `knownRansomwareCampaignUse` field). Because it indicates confirmed active exploitation, KEV presence raises priority to **`alta`** even when the package is not in use (`em_uso = False`) and to **`imediata`** when `em_uso = True`. **What is missed by relying only on KEV:** the catalog is reactive and focused on vulnerabilities already observed by CISA, not covering zero-day vulnerabilities or uncataloged campaigns; therefore Sys-Inspector combines it with EPSS and CVSS.

### 5.2 Three-valued multi-distribution OVAL engine, `rpmvercmp` / `dpkg`, and SBOM

To accurately evaluate RPM-based and `dpkg`-based Linux distributions without backport false positives, `src/core/vulndb.py` implements five complementary mechanisms:

- **Faithful version comparators (`rpmvercmp` and `dpkg`):** faithfully reproduce the `lib/rpmvercmp.c` algorithm (over `(epoch, version, release)` tuples, handling non-ASCII separators, `~`, and `^`) and Debian/`dpkg` version comparison (`epoch:upstream-revision`), ensuring parity with the host package manager.
- **Automatic multi-distribution mapping (`produto_oval`):** maps `/etc/os-release` on the host to the corresponding OVAL feed: **SUSE / openSUSE** (`opensuse-leap`, `sles`, `sled`, `sles_sap`, `sle_hpc` 15 and 16), **Red Hat and derivatives** (`rhel-9`, plus `almalinux` and `rocky` mapped to `rhel-9`), **Oracle Linux** (`ol9`), **Ubuntu** (`ubuntu-24.04`), **Debian** (`debian-12`), and **SLE Micro** (`suse.linux.enterprise.micro.5.5`, `suse.linux.micro.6.2`). Where the vendor publishes no OVAL, `src/core/avisos_rpm.py` reads its own source and produces the same index: the repository `updateinfo.xml` for **Fedora** (`fedora-45`) and **Amazon Linux 2023** (`amzn-2023`), and the Red Hat CSAF VEX archive for **RHEL, Rocky, and AlmaLinux 10** (`rhel-10`), read in blocks and stored reduced. Products without a mapped source return an explicit status, never "zero vulnerabilities".
- **Three-valued logic (`True`, `False`, `None`):** evaluates `rpminfo_test`, `dpkginfo_test`, `rpmverifyfile_test`, `uname_test` and the running kernel version the Ubuntu OVAL calculates from it, and chained `extend_definition` references (with cycle detection), alongside `AND`/`OR` operators and `check` attributes (`at least one`, `all`, `none satisfy`). Unsupported constructs (`XOR`, `ONE`, multiple `<state>` elements in a single test, or a package lacking a signing key when OVAL requires `signature_keyid`) evaluate to `None` (`nao_avaliadas`), never a false negative "not vulnerable".
- **Dual signature evaluation (`avaliar_oval`):** the first pass follows OVAL strictly (`categoria = "vulneravel"`). For definitions that did not match on the first pass but test `signature_keyid`, a second pass relaxes only the signing key: if the installed version is vulnerable, the finding is classified as `"assinatura_diferente"` (vulnerable package signed by another key, such as a third-party repository or internal rebuild) or `"assinatura_nao_conferida"` (inventory from an older agent before signing key reporting), avoiding both hiding the risk and mixing it with official vendor packages.
- **XML/gzip parser defenses and SBOM export:** `_LeitorLimitado` and `recusar_declaracoes_xml()` enforce `TAMANHO_MAXIMO = 512 MiB` on downloads, `PRAZO_DOWNLOAD_S = 300 s`, `TETO_DESCOMPACTADO = 2 GiB` on gzip decompression, streaming reads via `ET.iterparse` with `el.clear()`, and blocking of `<!DOCTYPE` and `<!ENTITY` in UTF-8, UTF-16-LE, and UTF-16-BE (with a 32-byte overlap tail across chunks). In parallel, the package inventory feeds **SBOM** export (`src/core/sbom.py`) in **CycloneDX 1.5** and **SPDX 2.3** formats with `purl` (`pkg:rpm` and `pkg:deb`), available directly on the server via `/sbom/<uuid>` and `/pacotes/<uuid>`.

### 5.3 Contextual prioritization, in-memory exposure, and comparison with formal SSVC

The `prioridade()` function in `src/core/vulndb.py` implements a **tool-specific contextual prioritization rule** (declared in code as a tool rule, not a formal SSVC score) combining in-memory state (`em_uso`, collected via `/proc/<pid>/maps` and `/proc/<pid>/exe`), KEV, EPSS, and CVSS. The table below summarizes the four levels ordered in `ORDEM_PRIORIDADE` (`imediata`, `alta`, `planejar`, `conferir`).

| Priority | Exact rule in `vulndb.prioridade()` | Expected operational action |
| --- | --- | --- |
| `imediata` | `categoria == "vulneravel"` **AND** `em_uso == True` **AND** (`kev` present **OR** `epss >= 0.1`) | Urgent remediation: vulnerable code active in memory with confirmed exploitation or high 30-day probability. |
| `alta` | `categoria == "vulneravel"` **AND** ((`em_uso == True` **AND** `max(cvss4, cvss3) >= 7.0`, or critical, important or high severity when the source has no score) **OR** (`kev` present even without `em_uso`)) | Priority window: severe vulnerability running in memory or active exploitation cataloged by CISA. |
| `planejar` | `categoria == "vulneravel"` in all other cases, with or without a published fix (empty `corrigido_em`) | Regular patch maintenance cycle. |
| `conferir` | `categoria in ("assinatura_diferente", "assinatura_nao_conferida")` | Verify package provenance before applying or dismissing the alert (official OVAL does not cover packages signed by external keys). |

Beyond priority, `cruzar()` enriches each row with `escuta` (TCP/UDP addresses and ports opened by processes using the vulnerable package) and populates `copias_apagadas` (live processes still running binaries or libraries already replaced on disk after an update without restarting the service).

**Concrete example comparing two CVEs on the same host:**

- **CVE A (`openssl`, `em_uso: true`, `escuta: ["0.0.0.0:443"]`, `cvss3: 7.5`, `epss: 0.42`, `kev: null`):** because `em_uso` is true and `epss >= 0.1`, it receives **`imediata`** priority.
- **CVE B (`libfoo`, `em_uso: false`, `escuta: []`, `cvss3: 8.8`, `epss: 0.02`, `kev: null`):** although its CVSS `8.8` is higher than CVE A's, the package is not loaded in any live process and is not listed in KEV; it receives **`planejar`** priority.

**What is missed compared to formal SSVC:** the **SSVC** (*Stakeholder-Specific Vulnerability Categorization*, published by CERT/CC and CISA) methodology requires business attributes that do not reside in the host operating system, such as Mission Impact and perimeter Exposure beyond local listening ports (`escuta`). Without those attributes, the built-in rule treats two hosts with the same active package identically, even if one is a test server and the other supports a critical service; configurable per-host-group SSVC policy is part of the planned evolution.

---

## 6. Offline operation, database management, and import security

Every external vulnerability database (`<estado_dir>/vuln/`) and control database (`<estado_dir>/controles/`) is managed exclusively on the server via dedicated `main.py` commands, supporting both direct HTTPS downloads and manual import in air-gapped environments. The server maintains a manifest file with `sha256`, `itens`, `conteudo_de`, `obtido_em`, and `origem`, and automatically invalidates the in-memory cache (`Fontes.indice()`) whenever `sha256` changes in the manifest, allowing database updates without restarting the server daemon.

The table below lists the CLI commands available in `main.py` (exit codes: `0` success, `1` source failure, `2` incomplete argument).

| CLI command (`main.py`) | Purpose and operation |
| --- | --- |
| `sys-inspector --vuln-baixar opensuse.leap.15.6` | Downloads EPSS, CISA KEV, and the OVAL feed for the specified product(s) exclusively over `https://` (`PRAZO_DOWNLOAD_S = 300 s`, `512 MiB` cap). |
| `sys-inspector --vuln-importar <file> --vuln-tipo <oval\|epss\|kev> [--vuln-produto <prod>]` | Imports an externally downloaded file in an offline environment, validating format, decompression limits, and absence of `DOCTYPE`/`ENTITY`. |
| `sys-inspector --vuln-situacao` | Displays the current manifest of `<estado_dir>/vuln/` with item count, content date, fetch date, and origin. |
| `sys-inspector --controles-baixar` | Downloads all 4 control databases (`ctid_80053`, `ctid_cis`, `olir`, and `d3fend` queries for local techniques and their parents) exclusively over `https://`. |
| `sys-inspector --controles-importar <file> --controles-tipo <ctid_80053\|ctid_cis\|olir\|d3fend>` | Manually imports any of the 4 databases in environments without internet access. |
| `sys-inspector --controles-situacao` | Displays the current manifest of `<estado_dir>/controles/`. |

All download paths reject any URL not starting with `https://`, validate the ATT&CK technique identifier against `^T\d{4}(\.\d{3})?\Z` before assembling D3FEND URLs, and write the compressed index (`.idx.json.gz`) atomically after full input validation.

---

## 7. Positioning relative to market practices and excluded scope

Beyond formal standards, Sys-Inspector takes an explicit position relative to four reference practices in forensics and telemetry, as well as activities deliberately excluded from project scope.

### 7.1 Comparison with market practices

The table below clarifies design differences that frequently arise in technical comparisons during architecture reviews.

| Reference practice | Typical reference behavior | Sys-Inspector positioning |
| --- | --- | --- |
| **osquery** (differential mode) | Scheduled queries emit only added and removed rows between runs. | Stores the complete signed capture (custody requirement) and computes diffs afterward on the server (`src/core/snapshot_diff.py`), complemented by out-of-window security events in `hibrido` mode. |
| **Sysmon** (Linux / Windows) | Emits continuous discrete events into the OS log with individual timestamps. | The 81 eBPF probes in `src/probes/core/base_trace.bpf.c` (CO-RE) and `src/probes/base_trace.c` (BCC) capture equivalent events, while primary storage aggregates state into the capture process tree and watch records (`MAX_REGISTROS = 5,000`). |
| **Super timeline (`log2timeline`/`plaso`)** | Merges dozens of heterogeneous sources (logs, filesystems, registries) into one timeline. | The timeline screen (`src/core/events.py`) consolidates events across multiple monitored hosts, but solely from agent captures (it does not ingest external third-party logs). |
| **Bitemporality (SQL:2011 / Snodgrass)** | Records valid time (when it occurred) separately from transaction time (when it was observed). | Implemented in the two-timestamps-per-fact model: each event and finding preserves host occurrence time separately from server observation/receipt time (adjusted by `clock_offset`). |

### 7.2 Deliberately excluded scope

The capabilities below are not accidental gaps, but exclusions maintained by architectural decision documented in the [Public Architecture Decision Catalog](architecture-decisions.md).

| Excluded capability | Architecture decision and technical rationale |
| --- | --- |
| Full RAM acquisition (`LiME`) and dump analysis (`Volatility`) | [D-027](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing): incompatible with a lightweight distributed agent; the agent identifies, collects an excerpt (`4 KiB`), and emits `referral`. |
| Full network traffic capture (`PCAP`) | [D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing): the agent records connections, volumes, DNS, and TLS SNI to direct external analysis. |
| Active blocking, containment, or response (EDR) | [D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection): strictly passive scope to preserve volatile evidence and reduce operational risk. |
| Automatic filtering of test scenario findings | [D-034](architecture-decisions.md#12-d-034-minimal-coupling-with-the-test-scenario): only the `chaos_maker.sh` process name is recognized; any additional filtering would make detection validation circular. |

---

## 8. Current limitations and planned evolution

The table below summarizes the remaining technical limitations in regulatory and vulnerability coverage, followed by individual details on cause, compensating behavior, and planned evolution.

| Remaining limitation | Practical impact | Current behavior (compensation) | Planned evolution |
| --- | --- | --- | --- |
| Distributions outside the mapped set (e.g., Amazon Linux 2) | Hosts on unmapped distributions do not receive automatic OVAL cross-referencing. | `vulndb.cruzar()` explicitly reports the absence of a mapped source (never displays "zero vulnerabilities"). | Incremental expansion to additional distributions. |
| CWE available only for CVEs listed in CISA KEV | CVEs outside KEV lack CWE weakness classification on the vulnerabilities screen. | Retains CVE, CVSS v3/v4, EPSS, in-use package status, and listening ports for prioritization. | Optional CWE enrichment from a secondary source (NVD/CVE JSON 5.0 on demand). |
| Advanced OVAL constructs (`XOR`, `ONE`, multiple `<state>`) | Definitions using those specific operators are not resolved by the internal engine (while `extend_definition` and `rpmverifyfile` are supported). | Three-valued logic returns `None` and counts them under `nao_avaliadas` (no false negative). | Incremental expansion of OVAL operators as new feeds require them. |
| Custom prioritization instead of a formal SSVC tree | Does not incorporate business variables (mission impact, perimeter exposure) of the full SSVC tree. | Transparent contextual rule (`imediata`, `alta`, `planejar`, `conferir`) with configurable thresholds and approximate SSVC in the `vulnerabilidades` report. | Support for formal SSVC policy configurable per host group. |
| External RFC 3161 timestamping disabled by default | Without `custody.tsa.enabled: true`, temporal proof relies on the local `SHA-256`/`rsa-pss-sha256` chain (verified on the server) and `clock_offset`. | Enable `custody.tsa` in `config.yaml` pointing to a corporate or public TSA (with `nonce` validation and `openssl ts -verify`), or anchor externally in WORM/SIEM. | Kept optional by design to preserve 100% offline operation. |

### 8.1 Technical details of the limitations

Each item below explains the technical cause, what is missed in practice, and how to mitigate the gap in the current version:

- **Distributions outside the mapped OVAL set:** `produto_oval()` natively covers SUSE/openSUSE (`opensuse-leap`, `sles`, `sled`, `sles_sap`, `sle_hpc`), Red Hat and derivatives (`rhel-9`, `almalinux`, `rocky`), Oracle Linux (`ol9`), Ubuntu (`ubuntu-24.04`), Debian (`debian-12`), SLE Micro 5 and 6, Fedora, Amazon Linux 2023, and RHEL 10 with its rebuilds. Rocky and AlmaLinux 10 use the Red Hat data and come out as `conferir`, because their packages are rebuilt and signed with another key. Fixes of the extended RHEL 10 streams (`E2S`) are not considered. Fedora advisories that cite no CVE are left out. On distributions outside this list, the function returns `None` and the dashboard explains the reason rather than reporting zero vulnerabilities.
- **CWE restricted to the CISA KEV catalog:** because distribution OVAL feeds do not systematically include CWE identifiers, only vulnerabilities present in the CISA JSON receive the `cwes` field in `ler_kev()`. For statistical analysis by weakness class outside KEV, exported CVEs (or the SBOM at `/sbom/<uuid>`) must be cross-referenced externally with NVD or CVE JSON 5.0.
- **Unevaluated OVAL constructs:** the OVAL engine evaluates `rpminfo_test`, `dpkginfo_test`, `rpmverifyfile_test`, and `extend_definition` with `AND`/`OR` operators. If an external definition uses `XOR`, `ONE`, or multiple `<state>` elements, `_avaliar()` returns `None` and increments `nao_avaliadas`, preserving result honesty.
- **Contextual prioritization rule versus formal SSVC:** the `EPSS_PROVAVEL = 0.1` and `CVSS_ALTO = 7.0` thresholds can be tuned in `config.yaml` (`vulnerability.priority`), offering immediate control over the remediation queue without requiring manual entry of organizational attributes demanded by formal SSVC.
- **RFC 3161 timestamping (TSA):** although the chain of custody (`previous_digest`) and nominal access trail (`acessos.py`) detect any internal tampering, legal disputes or regulatory audits requiring third-party proof of prior existence benefit from enabling `custody.tsa` or periodically anchoring the cryptographic digest in an external WORM repository.

---

## 9. References

1. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving, 2002): [https://www.rfc-editor.org/rfc/rfc3227](https://www.rfc-editor.org/rfc/rfc3227)
2. **IETF RFC 3161** (Internet X.509 Public Key Infrastructure Time-Stamp Protocol, TSP, 2001): [https://www.rfc-editor.org/rfc/rfc3161](https://www.rfc-editor.org/rfc/rfc3161)
3. **ISO/IEC 27037:2012** (Guidelines for identification, collection, acquisition and preservation of digital evidence): [https://www.iso.org/standard/44381.html](https://www.iso.org/standard/44381.html)
4. **ISO/IEC 27042:2015** (Guidelines for the analysis and interpretation of digital evidence): [https://www.iso.org/standard/44406.html](https://www.iso.org/standard/44406.html)
5. **ISO/IEC 27043:2015** (Incident investigation principles and processes): [https://www.iso.org/standard/44407.html](https://www.iso.org/standard/44407.html)
6. **NIST SP 800-86** (Guide to Integrating Forensic Techniques into Incident Response, 2006): [https://csrc.nist.gov/pubs/sp/800/86/final](https://csrc.nist.gov/pubs/sp/800/86/final)
7. **NIST SP 800-92** (Guide to Computer Security Log Management, 2006): [https://csrc.nist.gov/pubs/sp/800/92/final](https://csrc.nist.gov/pubs/sp/800/92/final)
8. **NIST SP 800-61 Rev. 3** (Incident Response Recommendations and Considerations for Cybersecurity Risk Management, April 2025): [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
9. **Brazilian Code of Criminal Procedure (CPP)** (Decree-Law 3.689/1941, arts. 158-A to 158-F, as amended by Law 13.964/2019): [https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm](https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm)
10. **Brazilian General Data Protection Law (LGPD)** (Law 13.709/2018): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
11. **MITRE ATT&CK for Enterprise**: [https://attack.mitre.org/](https://attack.mitre.org/)
12. **MITRE D3FEND** (Knowledge Graph of Cybersecurity Countermeasures): [https://d3fend.mitre.org/](https://d3fend.mitre.org/)
13. **Center for Threat-Informed Defense (CTID) Mappings Explorer** (ATT&CK to NIST SP 800-53 Rev. 5 and CIS Controls v8.1.2, Apache 2.0): [https://ctid.mitre.org/mappings/](https://ctid.mitre.org/mappings/)
14. **NIST CSF 2.0 and Informative References (NIST OLIR)**: [https://www.nist.gov/cyberframework/informative-references](https://www.nist.gov/cyberframework/informative-references)
15. **CVE Program** (Common Vulnerabilities and Exposures, CVE JSON 5.0): [https://www.cve.org/](https://www.cve.org/)
16. **MITRE CWE** (Common Weakness Enumeration): [https://cwe.mitre.org/](https://cwe.mitre.org/)
17. **FIRST CVSS v3.1 and v4.0** (Common Vulnerability Scoring System): [https://www.first.org/cvss/](https://www.first.org/cvss/)
18. **SUSE Security OVAL Data** (CC-BY-4.0): [https://www.suse.com/support/security/oval/](https://www.suse.com/support/security/oval/)
19. **FIRST EPSS** (Exploit Prediction Scoring System): [https://www.first.org/epss/](https://www.first.org/epss/)
20. **CISA KEV** (Known Exploited Vulnerabilities Catalog, CC0 1.0): [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
21. **CERT/CC and CISA SSVC** (Stakeholder-Specific Vulnerability Categorization): [https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
22. **osquery** (differential and snapshot modes): [https://osquery.readthedocs.io/en/stable/deployment/logging/](https://osquery.readthedocs.io/en/stable/deployment/logging/)
23. **Plaso / log2timeline**: [https://plaso.readthedocs.io/](https://plaso.readthedocs.io/)
