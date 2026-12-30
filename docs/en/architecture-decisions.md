# Public Architecture Decision Catalog (ADR)

> Record of the architecture decisions that define the forensic scope, cryptographic integrity, evidence contract, and security behavior of Sys-Inspector.

**Language / Idioma:** English | [Português](../pt-BR/decisoes-de-arquitetura.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.3` |
| Date | 2026-12-23 |
| Status | Published (`v2.1.0`) |

## Version history

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | Publication of the Architecture Decision Catalog (ADR) for direct reference by the other official documents. |
| 1.1 | 2026-11-30 | Mario Luz | Explanation of `D-NNN` numbering convention, addition of MADR metadata (recorded date, implementation modules/tests, benefits, and accepted constraints), and bidirectional links to the documentation suite. |
| 2.0 | 2026-12-08 | Mario Luz | Update for `v2.0.0` (`a887d8a`): addition of public decisions covering Linux-only focus, exclusive delivery of custom files via configuration manager, CO-RE as the default eBPF engine (`D-051`), server-side agent signature verification + optional RFC 3161 timestamping, and `AGPL-3.0-only` / dual eBPF / upcoming releases (Open Core) Open Core licensing. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |

---

## Table of contents

1. [Numbering convention and decision summary](#1-numbering-convention-and-decision-summary)
2. [D-015: A silent agent is worse than a terminated agent](#2-d-015-a-silent-agent-is-worse-than-a-terminated-agent)
3. [D-018: Single source of version](#3-d-018-single-source-of-version)
4. [D-019: Comparable time is a forensic requirement](#4-d-019-comparable-time-is-a-forensic-requirement)
5. [D-020: Every field always visible in three explicit states](#5-d-020-every-field-always-visible-in-three-explicit-states)
6. [D-022: Finding response contract as the product backbone](#6-d-022-finding-response-contract-as-the-product-backbone)
7. [D-024: Passive forensic scope and modular detection](#7-d-024-passive-forensic-scope-and-modular-detection)
8. [D-025: Scenario generator as a calibration instrument](#8-d-025-scenario-generator-as-a-calibration-instrument)
9. [D-027: Distributed host forensics, not bench analysis](#9-d-027-distributed-host-forensics-not-bench-analysis)
10. [D-032: Targeted acquisition limited to identifying and directing](#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)
11. [D-033: HTTPS as the sole transport, with no cleartext path](#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)
12. [D-034: Minimal coupling with the test scenario](#12-d-034-minimal-coupling-with-the-test-scenario)
13. [D-038: Active custody verification and per-collector outcome](#13-d-038-active-custody-verification-and-per-collector-outcome)
14. [Decisions consolidated in v2.0.0](#14-decisions-consolidated-in-v200)

---

## 1. Numbering convention and decision summary

The `D-NNN` identifiers preserve the original numbering from the project engineering log, guaranteeing direct traceability to code comments and automated tests. Numbering is non-contiguous in this catalog because purely internal workflow or planning decisions remain outside public documentation; all decisions governing the public, forensic, and security behavior of Sys-Inspector appear here.

| ID | Date | Title | Status | Primary impact |
| --- | --- | --- | --- | --- |
| `D-015` | 2026-08-07 | A silent agent is worse than a terminated agent | Active | Prevents file descriptor leaks, FIFO hangs, and silent collection failures. |
| `D-018` | Not recorded in original history | Single source of version | Active | `src/version.py` governs code version, forensic stamp, `setup.py`, and packaging. |
| `D-019` | Not recorded in original history | Comparable time is a forensic requirement | Active | Explicit offset measurement via `chronyc` (`clock_offset`) and `corrected_ts`. |
| `D-020` | 2026-08-07 | Every field always visible in three explicit states | Active | Separates "observed value", "checked and empty", and "not measured" in UI and data. |
| `D-022` | 2026-08-13 | Finding response contract as the product backbone | Active | `Finding` requires structured `confidence`, `custody`, `evidence`, and `referral`. |
| `D-024` | Not recorded in original history | Passive forensic scope and modular detection | Active | The tool observes and preserves evidence; it does not block or run active response (EDR). |
| `D-025` | Not recorded in original history | Scenario generator as a calibration instrument | Active | `chaos_maker.sh` validates sensors on disposable lab hosts; it is not an attack framework. |
| `D-027` | Not recorded in original history | Distributed host forensics, not bench analysis | Active | Excludes full RAM capture (LiME) and dump analysis (Volatility) from the agent. |
| `D-032` | 2026-08-19 | Targeted acquisition limited to identifying and directing | Active | `Acquirer` collects hash, metadata, excerpt (`4 KiB`), and small copy (`<= 256 KiB`) under budget. |
| `D-033` | 2026-08-19 | HTTPS as the sole transport, with no cleartext path | Active | Removes plain HTTP from code; server refuses to start if TLS fails. |
| `D-034` | 2026-08-20 | Minimal coupling with the test scenario | Active | Only the `chaos_maker.sh` script name is recognized; findings must arise from genuine detection. |
| `D-038` | 2026-11-18 | Active custody verification and per-collector outcome | Active | Enforces seal verification on ingestion, independent copy hash, and `concluido`/`falhou`/`nao executado` per collector. |

## 2. D-015: A silent agent is worse than a terminated agent

- **Date:** 2026-08-07.
- **Context:** a continuously running agent exhausted the file descriptor limit (1,024) after reopening `perf` buffers on every cycle without releasing previous ones. The process stayed alive without writing captures, leading the operator to assume the host remained monitored.
- **Decision:** long-lived resources (eBPF buffers, connections, descriptors) are opened once per process; operations on third-party-controlled paths (such as acquisition targets) use non-blocking opens (`O_NONBLOCK`) and type revalidation (`fstat`), and per-capture budgets (`Acquirer`) are instantiated per cycle so the agent never goes silent over time.
- **Rejected alternatives:** ignoring open errors or raising `ulimit` would mask the defect instead of eliminating it.
- **Benefits:** critical failures terminate the service or log an explicit error in logs and UI, preserving monitoring reliability.
- **Accepted constraints:** demands stricter resource management discipline and continuous-cycle tests for every new collector.
- **Implementation:** `src/core/engine.py`, `src/core/acquisition.py`, `src/collectors/manager.py`.
- **Detailed in:** [Forensic Methodology, Section 5 (Targeted evidence acquisition)](forensic-methodology-and-capture.md).

## 3. D-018: Single source of version

- **Date:** not recorded in original history.
- **Context:** the version number appeared duplicated across dozens of headers and diverged into five simultaneous values. In documentation and forensic evidence, the exact version identifies the code that produced the capture.
- **Decision:** maintain `__version__` exclusively in `src/version.py` (with no external imports), consumed by `setup.py`, `src/core/custody.py`, server screens, and enforced by automated testing.
- **Rejected alternatives:** manual updates in each module.
- **Benefits:** every capture stamps the exact collector version that produced it, enabling later reproduction.
- **Accepted constraints:** `src/version.py` cannot import internal modules or external libraries so it remains readable during packaging.
- **Implementation:** `src/version.py`, `src/core/custody.py`, `tests/test_version_single_source.py`.
- **Detailed in:** [Forensic Methodology, Section 6.1 (Custody record)](forensic-methodology-and-capture.md).

## 4. D-019: Comparable time is a forensic requirement

- **Date:** not recorded in original history.
- **Context:** clock skew of just a few seconds between hosts reverses the causal order of events on a distributed timeline, producing a plausible yet incorrect narrative.
- **Decision:** measure clock offset on every capture via `chronyc tracking` (`src/core/clock.py`), carry `clock_offset` alongside the capture (distinguishing `measured: true` from `measured: false`), and order events and correlation rules by corrected timestamp (`corrected_ts = ts - offset`).
- **Rejected alternatives:** assuming fixed `offset = 0.0` or relying solely on server receipt time.
- **Benefits:** enables verifiable cross-host temporal correlation and explicitly exposes unsynchronized machines.
- **Accepted constraints:** depends on `chronyc` on the inspected host; in its absence, offset stays `measured: false` (never replaced by an estimate).
- **Implementation:** `src/core/clock.py`, `src/core/events.py`, `src/core/correlation.py`.
- **Detailed in:** [Forensic Methodology, Section 6.4 (Clock offset measurement)](forensic-methodology-and-capture.md).

## 5. D-020: Every field always visible in three explicit states

- **Date:** 2026-08-07.
- **Context:** hiding a field or block when empty causes readers to confuse "the tool checked and found nothing" with "the tool did not check this item".
- **Decision:** every technical field, detail block, and standard check always displays one of three distinct states: (1) observed value; (2) checked with no occurrence ("nothing found"); (3) not measured or not captured, with the explicit reason.
- **Rejected alternatives:** omitting empty rows or displaying a bare dash (`-`).
- **Benefits:** the absence of a piece of data in the report is safely interpretable and never masks a collection failure or agent version mismatch.
- **Accepted constraints:** increases visual density of detail panels, requiring collapsible grouping for non-triggered items.
- **Implementation:** `src/core/risk.py`, `src/core/custody.py`, `src/exporters/html_report.py`.
- **Detailed in:** [Forensic Methodology, Section 1 (Forensic scope)](forensic-methodology-and-capture.md) and [Analyst and Web Interface Manual](report-interface.md).

## 6. D-022: Finding response contract as the product backbone

- **Date:** 2026-08-13.
- **Context:** findings delivered only as free text or numeric scores leave unanswered whether the event is fact or heuristic, what was preserved, and what follow-up analysis is required.
- **Decision:** standardize every finding in the `Finding` class (`src/core/findings.py`) with a single severity scale (`Info` to `Critical`), origin (`source`), raw evidence (`evidence`), confidence level (`confirmed`, `probable`, `heuristic`), custody level (`none`, `metadata`, `hash`, `full`), and structured handoff (`referral`).
- **Rejected alternatives:** maintaining free-form formats per collector.
- **Benefits:** heuristics are never presented as confirmed facts, and the interface renders any new collector uniformly.
- **Accepted constraints:** every new collector must explicitly declare severity, confidence, custody, and referral before integration.
- **Implementation:** `src/core/findings.py`, `src/collectors/manager.py`.
- **Detailed in:** [Forensic Methodology, Section 7 (Finding response contract)](forensic-methodology-and-capture.md).

## 7. D-024: Passive forensic scope and modular detection

- **Date:** not recorded in original history.
- **Context:** mixing forensic collection with active blocking (killing processes, isolating networks, deleting files) destroys volatile evidence and turns the tool into an EDR, raising operational risk on critical servers.
- **Decision:** Sys-Inspector is a passive forensic collection and triage tool with modular collectors independent of the core engine. Containment actions remain under human decision, accompanied by warnings of what each action destroys.
- **Rejected alternatives:** automated response inside the agent.
- **Benefits:** lowers the risk of interfering with the investigated target and preserves memory and metadata integrity until the analyst acts.
- **Accepted constraints:** the tool does not block attacks in progress; it operates alongside EDRs and preventive controls.
- **Implementation:** `src/collectors/manager.py`, `src/controllers/daemon_controller.py`.
- **Detailed in:** [Forensic Methodology, Section 1 (Forensic scope)](forensic-methodology-and-capture.md) and [Architecture, Security, and Threat Model Dossier](security-and-auditing.md).

## 8. D-025: Scenario generator as a calibration instrument

- **Date:** not recorded in original history.
- **Context:** testing forensic sensors requires reproducing predictable signals without introducing exploits or offensive tools into the repository.
- **Decision:** `tools/chaos_maker.sh` runs exclusively on disposable laboratory hosts, planting discrete, reversible artifacts to validate sensors. Unit tests use synthetic trees (`raiz`) without depending on compromising the development host.
- **Rejected alternatives:** incorporating exploits or full offensive techniques into the repository.
- **Benefits:** enables continuous regression validation without creating operational risk artifacts.
- **Accepted constraints:** the scenario validates sensor operation; it does not replace full adversarial testing.
- **Implementation:** `tools/chaos_maker.sh`, `src/core/detection_check.py`, `src/collectors/rootkit.py`.
- **Detailed in:** [Forensic Methodology, Section 3.4 (Rootkit indicators)](forensic-methodology-and-capture.md) and [Analyst and Web Interface Manual](report-interface.md).

## 9. D-027: Distributed host forensics, not bench analysis

- **Date:** not recorded in original history.
- **Context:** full RAM capture (LiME) requires a kernel module compiled on the target and generates gigabyte-scale images incompatible with distributed store-and-forward transport; dump analysis (Volatility) belongs on the examiner's bench.
- **Decision:** keep Sys-Inspector focused on distributed multi-host triage, excluding full RAM acquisition and memory image analysis from the agent's scope.
- **Rejected alternatives:** embedding full RAM capture into the agent.
- **Benefits:** keeps the agent lightweight and deployable across larger server estates without requiring compilation of acquisition modules on hosts.
- **Accepted constraints:** requires complementary targeted acquisition (`D-032`) and structured handoff (`referral`) for bench analysis when needed.
- **Implementation:** `src/core/acquisition.py`, `src/core/findings.py`.
- **Detailed in:** [Forensic Methodology, Section 1](forensic-methodology-and-capture.md) and [Section 8.1 (Positioning against RFC 3227)](forensic-methodology-and-capture.md).

## 10. D-032: Targeted acquisition limited to identifying and directing

- **Date:** 2026-08-19.
- **Context:** after excluding bulk collection (`D-027`), the gap remained that volatile evidence could vanish before the examiner arrived.
- **Decision:** implement targeted acquisition (`src/core/acquisition.py`), disabled by default, capped by a per-capture budget (`4 MiB`), collecting in order: SHA-256 hash (declaring `hash_scope`), metadata, initial excerpt (`4 KiB`), and full copy only of small files (`<= 256 KiB`), accompanied by a structured `referral` (`analysis`, `reason`, `object`).
- **Rejected alternatives:** copying arbitrary files without a cap or omitting preservation altogether on the agent.
- **Benefits:** preserves the minimum needed to identify the artifact and direct deeper examination without saturating disk or network.
- **Accepted constraints:** artifacts over `256 KiB` do not have a full copy preserved; above `16 MiB`, the hash covers only the excerpt (`hash_scope = "excerpt"`).
- **Implementation:** `src/core/acquisition.py`, `src/collectors/memory_forensics.py`, `src/collectors/rootkit.py`.
- **Detailed in:** [Forensic Methodology, Section 5 (Targeted evidence acquisition)](forensic-methodology-and-capture.md).

## 11. D-033: HTTPS as the sole transport, with no cleartext path

- **Date:** 2026-08-19.
- **Context:** options such as `tls_enabled: false` or inferring TLS from port (`443`) allowed accidental transmission of captures and Bearer tokens in cleartext on ports such as `8080` or `8443`.
- **Decision:** completely remove cleartext HTTP transport from server and agent code. The server generates a self-signed pair on first startup when no custom certificate is configured and refuses to start if TLS fails (fail-closed).
- **Rejected alternatives:** keeping `tls_enabled` on merely as a default.
- **Benefits:** eliminates the possibility of silently reverting to cleartext due to a configuration mistake.
- **Accepted constraints:** first startup without corporate PKI shows a self-signed certificate warning in the browser until a custom certificate is installed.
- **Implementation:** `src/core/tls.py`, `src/core/outbox.py`, `src/controllers/server_controller.py`.
- **Detailed in:** [Forensic Methodology, Section 1](forensic-methodology-and-capture.md) and [Architecture, Security, and Threat Model Dossier](security-and-auditing.md).

## 12. D-034: Minimal coupling with the test scenario

- **Date:** 2026-08-20.
- **Context:** the report must warn when a capture took place while the test scenario (`chaos_maker.sh`) was running, without undermining the validity of the detection test.
- **Decision:** the only permitted coupling is recognizing the script's process name to flag the capture as a test scenario. The agent never knows the list of artifacts, paths, or PIDs generated by the scenario.
- **Rejected alternatives:** tagging or filtering out findings generated by the test script.
- **Benefits:** prevents circular proof; every finding triggered during the scenario proves genuine detection by collectors and probes.
- **Accepted constraints:** the report does not automatically separate which individual findings came from the test versus concurrent activity on the host.
- **Implementation:** `src/core/cenario.py`, `src/exporters/html_report.py`.
- **Detailed in:** [Analyst and Web Interface Manual](report-interface.md).

## 13. D-038: Active custody verification and per-collector outcome

- **Date:** 2026-11-18.
- **Context:** generating cryptographic seals without verifying them on ingestion, copying files without hashing the written copy, or silencing collector exceptions weakens the chain of custody.
- **Decision:** run automatic verification on ingestion (`conferir_na_ingestao`), compute `copy_sha256` over the bytes written to the copy (detecting `copy_mismatch`), and record the individual outcome of every collector (`concluido`, `falhou`, `nao executado`) in every capture.
- **Rejected alternatives:** validating custody only manually on demand.
- **Benefits:** chain breaks, tampering, silent key swaps, and partial collection failures become immediately visible in the capture.
- **Accepted constraints:** adds decryption and hash verification cost during server ingestion (when the analyst private key is present).
- **Implementation:** `src/core/custody.py`, `src/core/acquisition.py`, `src/collectors/manager.py`, `src/controllers/server_controller.py`.
- **Detailed in:** [Forensic Methodology, Section 3.8 (Per-collector outcome)](forensic-methodology-and-capture.md) and [Section 6.3 (Ingestion verification)](forensic-methodology-and-capture.md).

---

## 14. Decisions consolidated in v2.0.0

Starting with `v2.0.0`, five additional structural decisions govern the product, packaging, and governance:

- **Linux-only focus:** Sys-Inspector is designed exclusively for Linux, enabling depth in eBPF CO-RE/BCC, `/proc`, `auditd`/`journald`, RPM/`dpkg` integrity, multi-distribution OVAL, and OpenSCAP without diluting the architecture into cross-platform abstractions.
- **eBPF CO-RE as default engine with BCC fallback (`D-051`):** on Linux kernels `>= 5.8` with BTF (`/sys/kernel/btf/vmlinux`), the agent loads the precompiled `base_trace.bpf.o` object via `libbpf1`, dispensing with `clang`, `llvm`, and kernel headers on the monitored host; on older kernels without BTF (such as openSUSE Leap `15.3`), it uses `python3-bcc`.
- **Exclusive delivery of custom files via configuration manager:** the central server never pushes arbitrary files to agents; local YARA rules (`forensics.yara.rules_dir`), custom SCAP datastreams (`/usr/share/xml/scap/ssg/content/`), `config.yaml`, public keys, and certificates are delivered exclusively via RPM/DEB, Ansible, Salt, or Uyuni ([Infrastructure Guide](infrastructure-requirements-and-sizing.md#1-custom-file-delivery-rule-no-server-push)).
- **Server-side agent signature verification and optional RFC 3161 timestamping:** the server maintains `agent_signing_keys` (`src/core/chaves_agentes.py`, TOFU with proof of possession and `key_mismatch` blocking) to validate `rsa-pss-sha256`, and offers asynchronous external RFC 3161 timestamping (`src/core/carimbo_tempo.py`, disabled by default to preserve isolated environments).
- **`AGPL-3.0-only` licensing, dual-licensed eBPF probes, and an open core with premium modules:** the `v2.1.0` core remains fully open under `AGPL-3.0-only` (with eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`), accompanied by `CLA.md`, `TRADEMARK.md`, and `SECURITY.md` (`sys-inspector@nordico.club`); the open core continues in 3.x under the same license, and optional commercial modules (high availability, host fields and groups, and complete data output) will be installed on top of the same open core version.
