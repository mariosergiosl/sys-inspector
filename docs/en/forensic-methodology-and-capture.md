# Forensic Methodology, Capture Methods, and Chain of Custody

> Auditable technical specification of kernel instrumentation mechanisms (eBPF), static collectors, risk bitmask, directed acquisition, cryptographic chain of custody, independent verification, false positives, and methodological limitations of Sys-Inspector.

**Language / Idioma:** English | [Português](../pt-BR/metodologia-forense-e-captura.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.8` |
| Date | 2026-12-30 |
| Status | Published (`v2.1.0`) |

## Revision History

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | Initial specification based on direct inspection of the source code (`v1.4.1`) with six SVG visual diagrams (`pt-BR` and `en-US`). |
| 1.1 | 2026-11-30 | Mario Luz | Technical expansion: individual catalog of eBPF probes and kernel guards, internal collector details, `src/core/risk.py` bit table, JSON examples, offline verification, false positives, and links to the ADR Catalog. |
| 1.2 | 2026-11-30 | Mario Luz | Origin of event codes (Section 2.1) and `S1` to `S5` layers (Section 3.4); three-level explanation of the risk bitmask with `07_vis_bitmask_risco.svg` infographic and powers `2^n` (Section 4); architectural origin of each acquisition limit (Section 5); complete breakdown of severity, confidence, and custody scales (Section 7). |
| 1.3 | 2026-11-30 | Mario Luz | Exact origin, `1 << n` calculation, and immutability of bit values (Section 4); runnable step-by-step offline verification examples (Section 6.5); catalog of `Finding` emitters with concrete examples and explanatory prose in Sections 7.2 and 8.1 to 8.3. |
| 1.4 | 2026-11-30 | Mario Luz | Adjusted bit count in Section 4 and descending severity ordering; navigation map in Section 1; `UDP/53` and `TCP/443` ports, `eventos_perdidos`, numerical escalation example, MD5 in `process_tree.py`, `rule_fleet_campaign`, `acquire_file()`/`_abre_regular()`, `ASSINATURA_NAO_CONFERIDA`, inputs in Section 6.5, `HTTP 200` (`duplicate`), and `acquired_at`. |
| 1.5 | 2026-11-30 | Mario Luz | Corrected JSON path of `eventos_perdidos` in Section 2.3 (moved to the root field of the capture payload in `src/controllers/daemon_controller.py`). |
| 2.0 | 2026-12-03 | Mario Luz | Synchronized to commit `648f7fc`: CO-RE eBPF engine as default (`backend_core.py`, `base_trace.bpf.c`) with BCC fallback (`backend.py`) and expansion from 37 to **44 probes** (`execveat`, `process_vm_writev`, `kexec_file_load`, `chmod`, `fchmodat`, `io_uring_setup`, `userfaultfd`); expansion from 28 to **31 risk bits** (`2^28` to `2^30`); inclusion of the **6 detection modules** in `src/detections/` (including YARA); host pre-validation (`requisitos.py`, exit code `78`); named access log (`acessos.py`) and two timestamps per fact (bitemporality). |
| 2.1 | 2026-12-08 | Mario Luz | Synchronized to `v2.0.0` (`a887d8a`): expansion of `src/detections/` to **8 modules** (`VERSAO_DOS_MECANISMOS = "2026.12.2"`, adding `bit_setid.py` and `utilitario_renomeado.py`); server-side cryptographic verification of the agent's `rsa-pss-sha256` signature (`src/core/chaves_agentes.py`, `agent_signing_keys`, TOFU with proof of possession, and CLI `--register-agent-key`/`--approve-agent-key`/`--list-agent-keys`); optional external RFC 3161 timestamping (`src/core/carimbo_tempo.py`, `custody.tsa`, `nonce`, `openssl ts -verify`), `/custodia` screen, custody certificate, and CASE/UCO (`DigitalSignatureInfoFacet`). |
| 2.2 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.3 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.4 | 2026-12-23 | Mario Luz | Section 3.10: check against the kernel records, inferred events and `at` queues; count of the detection modules; correction about the transport of the RFC 3161 request. |
| 2.5 | 2026-12-23 | Mario Luz | Connections open before the capture and one finding per program in a temporary folder. Synchronized to `v2.1.0`: version numbers, container images and release files updated. |
| 2.6 | 2026-12-24 | Mario Luz | Section 6.3: period of the Timeline events. |
| 2.7 | 2026-12-29 | Mario Luz | Section 2.1: calls made by 32-bit programs. |
| 2.8 | 2026-12-30 | Mario Luz | Section 2: 85 probes, with `module_load`, `sched_process_exec`, the newer mount calls and those with the effect of one already observed; event codes `F` and `I`; BPF maps and limits by user; trigger rules decided by what the kernel says of the caller. Section 2.5: quota of events per user and known limits of the probes. Section 6.4: limit of the dates written by the host. Risk bits: 32, with `ns_child`. |

---

## Table of Contents

1. [Forensic Scope and Architectural Principles](#1-forensic-scope-and-architectural-principles)
2. [eBPF Kernel Instrumentation (CO-RE and BCC) and Between-Capture Surveillance](#2-ebpf-kernel-instrumentation-co-re-and-bcc-and-between-capture-surveillance)
3. [Static Collectors, Internal Mechanisms, and Correlation](#3-static-collectors-internal-mechanisms-and-correlation)
4. [Signal System and Risk Scoring](#4-signal-system-and-risk-scoring)
5. [Directed Evidence Acquisition](#5-directed-evidence-acquisition)
6. [Chain of Custody, Cryptography, Clock, Retention, and Offline Auditing](#6-chain-of-custody-cryptography-clock-retention-and-offline-auditing)
7. [Finding Answer Contract and Domain Model](#7-finding-answer-contract-and-domain-model)
8. [Order of Volatility (RFC 3227), False Positives, and Evasion Vectors](#8-order-of-volatility-rfc-3227-false-positives-and-evasion-vectors)
9. [References](#9-references)

---

## 1. Forensic Scope and Architectural Principles

Sys-Inspector performs distributed forensic collection and triage on Linux hosts. The architecture strictly separates two roles: the **agent**, running on the inspected host with outbound calls only (opening no listening port), and the **server**, responsible for receiving, verifying, storing, and rendering reports.

Four architectural principles govern the capture method and prevent triage from producing unsupported conclusions. Each principle has a full record of context, discarded alternatives, and consequences in the [Public Architecture Decision Records (ADR)](architecture-decisions.md):

- **Distributed and passive triage, without active response** ([decision D-024, passive forensic scope and modular detection](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)): the agent observes, collects, and preserves evidence without terminating processes, unloading kernel modules, or altering firewall rules, preserving the volatile state of the target until analyst intervention.
- **Identify and direct, without mass collection** ([decision D-027, distributed host forensics](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [decision D-032, directed acquisition](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)): the tool does not perform full RAM acquisition (LiME) or full network traffic capture. It collects what is required to recognize the indicator, preserve a bounded sample under a declared budget, and refer the object for in-depth analysis off the host.
- **Absence declared as data** ([decision D-020, three explicit states per field](architecture-decisions.md#5-d-020-every-field-always-visible-in-three-explicit-states)): every field, collector, and check explicitly distinguishes three states: observed value, checked with no occurrence ("nothing found"), and not measured (with the recorded reason). No collection error or disabled feature ever appears as absence of compromise.
- **Separation between observed fact and heuristic** ([decision D-022, finding answer contract](architecture-decisions.md#6-d-022-finding-response-contract-as-the-product-backbone)): every finding declares its confidence level (`confirmed`, `probable`, or `heuristic`), its custody level (`none`, `metadata`, `hash`, or `full`), and, when applicable, a structured referral for complementary analysis (`referral`).

### Three-Layer Detection Model

Detection combines three complementary layers rather than relying on fixed tool names or static hashes alone:

1. **Kernel behavioral / TTP-based detection (primary layer):** the `85` eBPF probes (`CO-RE`/`BCC`) and `18` modular detectors (`src/detections/`) observe kernel actions directly (`memfd_create` + `execveat`, `W+X` memory, `dup2` + socket reverse shells, `setuid`/`setgid` outside package managers, `setns`/`unshare` container escapes, and hidden PID divergence).
2. **Heuristic risk scoring and correlation:** the `32`-bit risk bitmask (`src/core/risk.py`), execution context (`CONTAINER`, `SSH`, `SUDO`, deleted binary on disk, renamed utility), and multi-event correlation rules across processes and captures.
3. **Signature and deterministic integrity (complementary layer):** YARA file rules (`src/detections/yara_arquivos.py`), multi-distro OVAL feeds crossed with CISA KEV and EPSS, package integrity checks (`rpmverifyfile`/`dpkg`), and `SHA-256` hashes.

![UML sequence diagram of the complete capture, custody, hybrid encryption, and server verification cycle](../assets/diagrams/en/01_uml_seq_captura_custodia.svg)

The sequence above illustrates the end-to-end capture cycle: eBPF probes feed kernel events and maps to the agent engine (`src/core/engine.py`), which assembles the process tree, clock offset (`src/core/clock.py`), and static collectors (`src/collectors/manager.py`). Before encryption, `src/core/custody.py` computes the SHA-256 cryptographic digest over canonical JSON, chains the record to the previous digest from the same agent, and signs the block with the local RSA-3072 key. Next, `src/core/crypto.py` compresses and encrypts the payload with an ephemeral AES-256-GCM key wrapped in the analyst's RSA-4096 public key. The agent persists the encrypted bundle in the local SQLite queue (`src/core/outbox.py`) and releases the local copy only after server confirmation over HTTPS (`HTTP 201` `"received"` or `HTTP 200` `"duplicate"` on idempotent retry, per [decision D-033, HTTPS as the only transport](architecture-decisions.md#11-d-033-https-as-the-sole-transport-with-no-cleartext-path)).

### 1.1 Where to Find Related Topics

This document covers forensic methodology, capture mechanisms, and chain of custody. Operational, interface, corporate security, and integration topics are distributed across the remaining official documents in the suite:

| Topic | Corresponding official document |
| --- | --- |
| Installation, `conf/config.yaml`, CLI, `systemd`, PostgreSQL, and keys | [Installation, Configuration, and Operations Guide](installation-configuration-guide.md) |
| Web dashboard operation, reading the 6 tabs, pivots, and executive report | [Analyst and Web Interface Manual](report-interface.md) |
| C4 architecture, STRIDE threat model, least privilege, RBAC, mTLS, TLS, and LGPD | [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) |
| Mapping to ATT&CK, D3FEND, NIST, ISO, CIS/OpenSCAP, PCI DSS, and OVAL/CVSS/EPSS/KEV | [Standards, Frameworks, and Vulnerability Coverage Matrix](standards-compliance.md) |
| Security teams (SOC, Blue, DFIR, Purple, Red, Green, Gray, and GRC) and use cases | [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) |
| HTTP/public API routes and SIEM/SOAR exporters (OCSF, STIX, CASE/UCO, syslog) | [Public API and SIEM/SOAR Integrations Reference](api-and-integrations.md) |
| Architectural decisions (`D-015` to `D-038`), context, and discarded alternatives | [Public Architecture Decision Records (ADR)](architecture-decisions.md) |

## 2. eBPF Kernel Instrumentation (CO-RE and BCC) and Between-Capture Surveillance

Runtime observation operates behind a unified probe-engine interface (`src/probes/backend.py` and `src/probes/selecao.py`), orchestrated by `src/core/engine.py` together with `src/core/vigilancia.py`. The **CO-RE (*Compile Once, Run Everywhere*) engine** (`src/probes/backend_core.py`, loading the precompiled `src/probes/core/base_trace.bpf.c` object via `libbpf` and kernel BTF) is the **default**, eliminating compilers and kernel headers on monitored hosts; the **BCC engine** (`src/probes/base_trace.c`, loaded by `src/probes/loader.py`) remains as a fallback for kernels without BTF. Before writing any key or database, `src/core/requisitos.py` validates that the host meets minimum requirements (Linux, Python `>= 3.6`, kernel `>= 4.1`, `root`, CO-RE or BCC engine) and exits with status code `78` when incompatible, preventing systemd restart loops.

### 2.1 Technical Catalog of the 85 eBPF Probes

Both the CO-RE object (`src/probes/core/base_trace.bpf.c`) and the fallback BCC code (`src/probes/base_trace.c`) observe the same points of the Linux kernel. The CO-RE object has **85 probes**: **41 syscall hooks** (`syscall__*`), **28 internal kernel function hooks** (`si_kp_*` and `si_kr_*`), **9 tracepoints**, and **7 `fexit` alternatives** (`si_fx_*`) of function hooks. Each alternative takes the place of its hook when the kernel allows it, so up to **78** are active at once; BCC has the same 78, without the alternatives. A call the kernel does not have (`fchmodat2` before 6.6, `mount_setattr` before 5.12, `openat2` before 5.6) is left out and recorded as absent.

**32-bit programs.** On `x86_64`, a call made by a 32-bit program, or by a 64-bit one that uses `int $0x80`, enters the kernel through another function (`__ia32_sys_*` or `__ia32_compat_sys_*`). Both engines also attach to these entries, with 43 programs (`si_32_*`) that read the 32-bit arguments and produce the same events. They are not in the count of 85 probes, because they observe the same calls. Left out: programs of the x32 ABI, turned off in most distributions; the 32-bit entries of kernels before 4.17, which have another name; and 32-bit programs on other architectures.

The **Event code** column reports the internal 1-byte identifier (`char type_id`), **defined by Sys-Inspector itself** in `src/probes/base_trace.c` and decoded by `NOME_DO_TIPO` in `src/core/vigilancia.py` (it is not an external Linux kernel code). Using a single ASCII character keeps the struct compact on the eBPF stack (512-byte limit) and drives the `si_pode_enviar()` function and `si_nivel` map in the kernel. The initial probes received mnemonic initials (`E` exec, `O` open, `R` read, `W` write, `N` network, `X` exit, `M` module, `L` listen, `A` accept, `P` ptrace, `B` bpf, `U` unlink, `K` kexec, `D` drop); later probes received distinct free ASCII letters (`S`, `G`, `Z`, `C`, `T`, `H`, `J`, `V`, `F`, `I`, `Q`, `Y`) purely to ensure uniqueness without code collision:

- **`E, S, M, P, G, Z, B, C, T, K, L, U, H, J, V, F, I` (`TIPOS_SEGURANCA`):** low-frequency security events emitted outside capture windows in `hibrido` and `continuo` modes.
- **`N, A, Q, Y`:** network, DNS, and TLS SNI events emitted outside capture windows only in `continuo` mode.
- **`R, W, O` (`TIPOS_SOMADOS`):** file reads, writes, and opens, summed per PID (never recorded event by event outside capture windows). Up to 2,000 processes per interval, with at most 500 of one user and 500 always left for root; the measures above it are counted by user.
- **`X` (internal) and `D` (drop):** `X` (`sched_process_exit`) updates process lifecycle in the engine, once per process: the end of a thread while others go on produces no event; `D` (`kfree_skb`) flags packet drops in addition to the aggregated counter in `tcp_drop_map`.
- **`aggregated`:** counters summed directly in kernel `BPF_HASH` maps per PID (`net_bytes_sent`, `net_bytes_recv`, `tcp_retrans_map`, `tcp_drop_map`), without emitting individual per-packet events to the `perf` buffer.

| Probe in `src/probes/base_trace.c` | Hook type | Event code | Extracted data and forensic purpose |
| --- | --- | :---: | --- |
| `syscall__execve` | syscall kprobe | arguments | Up to 4 arguments via `args_events`, read when the program asks for the execution. They serve for a refused request, and when the reading made after the change of program does not arrive. The request joins the execution the kernel confirms (`sched_process_exec`) by process, thread and instant; a request that has no execution within 10 seconds is counted as an attempt and does not change the command line. |
| `TRACEPOINT_PROBE(sched, sched_process_exec)` | tracepoint | `E` | PID, PPID, UID, `comm` and binary path of a program the kernel did execute, with the path copied by the kernel; captures short-lived executions that exit before `/proc` scanning. It also reads up to 8 arguments in the memory of the new program, where the kernel has already copied them (4 in BCC on a kernel before 5.2). For a script, the interpreter and the path are left out of the list. |
| `si_kp_nome_copiado`, `si_kp_memfd_copiado`, `si_kp_bind_copiado`, `si_kp_clone_copiado` | kprobe of `filename_lookup` (and of the functions that open and create files), `shmem_file_setup`, `security_socket_bind` and `kernel_clone` | of the call | Text the probe at the entry could not read, because the page of the program was not in memory: it is read from the copy the kernel made. |
| `syscall__openat` | syscall kprobe | `O` | Path opened by the process; feeds active files inside the window and sums distinct paths per PID (cap 50) in continuous mode. |
| `TRACEPOINT_PROBE(sched, sched_process_exit)` | tracepoint | `X` (internal) | Process exit, when the last thread of the process ends (`signal->live` at zero), with the exit code that `wait()` returns; preserves context of ephemeral processes in the capture tree. |
| `syscall__memfd_create` | syscall kprobe | `G` | Creation of an anonymous in-memory file descriptor (basis for fileless execution). |
| `syscall__mprotect`, `syscall__pkey_mprotect` | syscall kprobe | `Z` | Granting executable permission (`PROT_EXEC`) to memory pages at runtime, with a protection key or without one. |
| `syscall__ptrace` | syscall kprobe | `P` | Debugging or accessing memory of another PID (code injection or credential reading). A caller inside a container names the target by the number of its own PID namespace: the probe finds the number in the host, and the report shows both. Without the translation (a target that does not exist, or a kernel before 5.2 in BCC), the text says of which namespace the number is. |
| `syscall__process_vm_readv` | syscall kprobe | `P` | Direct memory read from another process without `ptrace`. |
| `syscall__bpf` | syscall kprobe | `B` | Invocation of `bpf()` by a process other than the agent itself (signal of a third-party eBPF program). |
| `si_kp_commit_creds` | kprobe | `S` | Change of the UID or of the effective UID, or only of the saved UID or of the UID used for files (`setfsuid`) of a common user to 0, with the old and the new values and with what the kernel knows of the caller: whether it was already root, whether it runs a setuid program of root, and the identity of that program (device, inode and generation); input to the `root_sem_trocador` rule. A change of capabilities or of group only does not generate the event. |
| `syscall__init_module` | syscall kprobe | `M` | Kernel module loading from an in-memory buffer. |
| `syscall__finit_module` | syscall kprobe | `M` | Kernel module loading from a file descriptor. |
| `TRACEPOINT_PROBE(module, module_load)` | tracepoint | `M` | A module the kernel accepted, before its code runs, with its name and the marks of a module without a valid signature, out of the tree or forced. It also sees a module that takes itself out of `/proc/modules` when it starts. |
| `syscall__kexec_load` | syscall kprobe | `K` | Loading a new kernel image without a full reboot (`Critical` severity). |
| `syscall__setns` | syscall kprobe | `C` | Joining another namespace (primary indicator of container escape). |
| `syscall__unshare` | syscall kprobe | `C` | Disassociating execution namespaces. |
| `syscall__clone`, `syscall__clone3` | syscall kprobe | `C` | A process created already inside a new namespace. Only calls with a `CLONE_NEW*` flag produce an event; the common creation of a process or of a thread does not. It has a signal of its own, `ns_child`, because the caller does not change namespace. |
| `syscall__mount` | syscall kprobe | `T` | Filesystem mount operation (including `MS_BIND` after namespace switch). |
| `syscall__move_mount` | syscall kprobe | `T` | Mount by the newer calls of the kernel (`fsopen`, `fsmount`, `open_tree`), with the target. The `mount` command of util-linux 2.40 and newer uses only these. |
| `syscall__mount_setattr`, `syscall__fsconfig` | syscall kprobe | `T` | Options of a mount changed, and a file system mounted again. In `fsconfig`, only the request to mount again produces an event, with the mount point found from the device. |
| `syscall__pivot_root` | syscall kprobe | `T` | Changing the root filesystem (complements `setns`/`unshare` in container escapes). |
| `si_kp_vfs_read` / `si_kr_vfs_read` | kprobe / kretprobe | `R` (aggregated) | Measures bytes read and duration via `io_start` and aggregates in `io_soma` (avoids perf buffer saturation). |
| `si_kp_vfs_write` / `si_kr_vfs_write` | kprobe / kretprobe | `W` (aggregated) | Measures bytes written and duration via `io_start` and aggregates in `io_soma`. |
| `si_kp_vfs_unlink` | kprobe | `U` | File removal, with the path in the host (anti-forensic deletion signal). The probe reads the name, up to 4 folders and the device, and the agent adds the mount point. The walk ends at the root of the host, also when it is a folder inside the file system (`btrfs` with snapshots). A path with more folders, or in a file system that is not mounted in the host, begins with `...`; a name over 127 bytes, or a folder over 31, ends with it. |
| `si_kp_vfs_rename` | kprobe | `U` | File rename, with the path the file had, read as in the removal. |
| `syscall__utimensat`, `syscall__utimes`, `syscall__utime`, `syscall__futimesat` | syscall kprobe | `H` | Access or modification timestamp alteration (`timestomping`, ATT&CK `T1070.006`). When the call has no name (`futimens`, used by `touch`), the probe reads the path from the descriptor, up to 8 folders, with `...` at the start when it is cut; the CO-RE probe crosses mount points (a separate `/home` keeps its `/home`), and the BCC probe stops at the root of the mounted file system and marks the path as cut. |
| `syscall__truncate` / `syscall__ftruncate` | syscall kprobe | `J` | Zeroing or truncating a file while preserving its inode (common in log clearing, ATT&CK `T1070.002`). `ftruncate` acts through a descriptor, and the path is read from it as in `futimens`. |
| `si_kp_do_truncate` | kprobe | `J` | A file with content emptied by its own opening (`O_TRUNC`, used by `> file` and by `cp`), with the path in the host, read as in the removal, and the size it had. A file already empty, or new, produces no event. |
| `syscall__mknodat` / `syscall__mknod` | syscall kprobe | `V` | Creation of a special file (block/character device, FIFO, or socket). |
| `si_kp_tcp_v4_connect` / `si_kp_tcp_v6_connect` | kprobe | `N` | Outbound TCP connection (IPv4 and IPv6, guarded by `IS_ENABLED(CONFIG_IPV6)`). The probe only sees a connection made during the capture; those already open are read from `/proc/<pid>/net/tcp` and `tcp6` at the end of it (`src/collectors/conexoes_abertas.py`), are shown apart in the process details and do not enter the timeline. |
| `syscall__bind` | syscall kprobe | `L` | Binding a socket to a local port (safe read from user-space pointer). |
| `si_kr_inet_csk_accept` | kretprobe | `A` | Accepted inbound TCP connection (IPv4 and IPv6). |
| `si_kp_udp_sendmsg` | kprobe | `Q` | Captures DNS queries in packets sent to `UDP/53` (`dport != 53` filter in kernel) via dedicated `dns_events` channel. The first 127 bytes are read, from up to 6 buffers, each one only up to its own size. With `UDP_SEGMENT`, where one call sends several datagrams, the names that fit in those bytes are read, and the other queries are counted. A query that could not be read whole and was left without a name is counted by user. |
| `si_kp_udpv6_sendmsg` | kprobe | `Q` | The same query sent to an IPv6 server. An IPv4 destination on an IPv6 socket (`::ffff:a.b.c.d`) is left to `si_kp_udp_sendmsg`, through which the kernel also passes, so each query is recorded once. Optional: absent on kernels without IPv6. |
| `si_kp_tcp_sendmsg` | kprobe | `Y` | Extracts the SNI (Server Name Indication) field from TLS ClientHello on connections to `TCP/443` (`dport != 443` filter in kernel) via `tls_rascunho` and `tls_events`. The first 2,044 bytes of the connection are read, in pieces with their place, and the agent joins them: the name is read also when the program sends it in several writes or after a large key. When the last piece is lost, the name is read from what arrived, and the connection without one is counted by user. |
| `TRACEPOINT_PROBE(net, net_dev_xmit)` | tracepoint | aggregated | Counts transmitted bytes per PID in `net_bytes_sent`. |
| `TRACEPOINT_PROBE(net, netif_receive_skb)` | tracepoint | aggregated | Counts received bytes per PID in `net_bytes_recv`. |
| `TRACEPOINT_PROBE(tcp, tcp_retransmit_skb)` | tracepoint | aggregated | Counts TCP retransmissions per PID in `tcp_retrans_map`. |
| `TRACEPOINT_PROBE(skb, kfree_skb)` | tracepoint | `D` / aggregated | Counts packet drops per PID in `tcp_drop_map` and emits event `D` with IPv4 header validation (`version == 4`, `ihl >= 5`). |
| `syscall__execveat` | syscall kprobe | arguments | Request to execute a program from an open file descriptor (basis for fileless execution via `memfd_create` + `AT_EMPTY_PATH`, ATT&CK `T1620`). |
| `syscall__process_vm_writev` | syscall kprobe | `P` | Direct write to another process's memory without `ptrace` (cross-process code injection). |
| `syscall__kexec_file_load` | syscall kprobe | `K` | Loading a new kernel image from an open file descriptor (complement to `kexec_load`). |
| `syscall__chmod` / `syscall__fchmodat` | syscall kprobe | `F` | File permission modification monitoring activation of `setuid`/`setgid` bits (ATT&CK `T1548.001`). |
| `syscall__io_uring_setup` | syscall kprobe | `I` | Creation of an asynchronous `io_uring` ring (can perform I/O outside traditional synchronous syscalls and is a recurring kernel exploit vector). |
| `syscall__userfaultfd` | syscall kprobe | `I` | Registration of a user-space page fault handler (primitive used in kernel exploit race conditions). |
| `si_kp_vfs_readv` / `si_kr_vfs_readv`, `si_kp_vfs_writev` / `si_kr_vfs_writev` | kprobe / kretprobe | `R`, `W` (aggregated) | Vector reads and writes (`readv`, `preadv`, `writev`, `pwritev`), used by databases; they do not go through `vfs_read` or `vfs_write`. |
| `si_kp_aio_read`, `si_kp_aio_write`, `si_kp_aio_complete_rw` | kprobe | `R`, `W` (aggregated) | AIO operations (`io_submit`): start and end are tied by the request address in the `io_async` map, because the end happens outside the process. |
| `si_kp_io_read`, `si_kp_io_write`, `si_kp_io_complete_rw`, `si_tp_io_uring_complete` | kprobe / tracepoint | `R`, `W` (aggregated) | `io_uring` operations, tied the same way. Before kernel 5.19 the tracepoint does not carry the request address, and the end is found by the ring and by the identifier the program chose (`io_uring_nome`). |
| `syscall__open`, `syscall__creat`, `syscall__openat2` | syscall kprobe | `O` | The other three ways to open a file. |
| `si_kp_io_openat` | kprobe | `O` | File opened through `io_uring`, which makes no system call to open it. The probe is on `__io_openat_prep`, which the kernel calls once for each request, also when it goes to the queue. |
| `syscall__fchmod`, `syscall__fchmodat2` | syscall kprobe | `F` | `setuid` or `setgid` turned on through a descriptor or through the call of kernel 6.6. |

**Many operations at once.** A return probe (`kretprobe`) follows a limited number of simultaneous calls. Measured on kernel 6.4 with 64 threads reading at once, only 679 of 4,352 returns were counted. With `fexit`, or with the limit of 4,096 that both engines ask for, all of them count. What the kernel could not follow is counted by function in the capture (`medidas_perdidas`), and the report names the functions left with the limit of the kernel (`retornos_no_limite`). The end of an AIO or `io_uring` operation arrives in an interrupt, where the kernel may skip a `kprobe`; the `fexit` alternatives cover that case too.

**Runs skipped by the kernel.** The kernel does not run a `kprobe` or a tracepoint on a CPU while a process reads an eBPF map there, or while another probe runs. A preemptible kernel may give that CPU to another process in the middle of the read, and the executions and files of that whole turn are not seen. Measured on kernel 7.3 under load, in 6 seconds: 6,751 runs skipped with a thread that reads a map without a stop, and none without it. The agent reads its own loss counts four times a second, and not at every turn; the other readers of the host stay. The kernel counts the skipped runs of each probe since 6.7: the capture brings the count (`passagens_puladas`) and the report shows it. An older kernel skips them without counting, and the report says that it is not known (`puladas_sem_contagem`).

**Another eBPF tool on the same host.** Each time any program attaches or detaches an `fexit` on a kernel function, the kernel swaps the trampoline of that function, and the calls already asleep inside it at that moment return without passing through the probe. Measured on kernel 6.4 with another process attaching and detaching an `fexit` on `vfs_read` in a loop: the 100 reads waiting on a pipe were missing from the latency sum in 10 of 10 runs, and none were missing without the swap. The loss is limited to the reads in progress at the instant of the swap, in the capture of that instant.

### 2.2 Kernel Version Compatibility

The code in `src/probes/base_trace.c` uses conditional compilation directives (`#if LINUX_VERSION_CODE`) validated across kernels from `5.3.18` through `6.4+` to handle internal Linux kernel signature changes without breaking BCC loading:

- **Kernels `< 5.5` vs `>= 5.5`:** switches between safe user-space and kernel-space read macros (`bpf_probe_read_user*` and `bpf_probe_read_kernel*` available from `5.5` onward).
- **Kernels `>= 5.2` and `>= 5.8`:** adapts network function signatures and internal headers.
- **Kernels `>= 5.12`:** adjusts `vfs_unlink`, `vfs_rename` and `do_truncate` signatures (introduction of `struct user_namespace` / `struct mnt_idmap`).
- **Kernels `< 6.0` vs `>= 6.0` (`SI_SO_VETOR`) and `>= 6.4`:** handles evolution of `struct iov_iter` used in DNS (`udp_sendmsg` and `udpv6_sendmsg`) and TLS SNI (`tcp_sendmsg`) extraction.
- **`#if IS_ENABLED(CONFIG_IPV6)`:** guards IPv6 structure access on kernels compiled without IPv6 support.

### 2.3 Architecture of the BPF Maps and Loss Accounting

The BPF maps, 25 in BCC and 28 in CO-RE, separate event transport, aggregated counters, and filtering control inside the kernel itself:

- **7 `BPF_PERF_OUTPUT` buffers:** `events`, `events_raros`, `events_de_root`, `args_events`, `args_de_root`, `dns_events`, and `tls_events`. `events_de_root` and `args_de_root` have the executions, the ends of process and the execution requests of root, which the events of the other users do not reach. `events_raros` has the module loads and `kexec` with permission, the modules the kernel accepted, the changes to root and the infrequent events of root, with a limit for the ones root repeats (section 2.5): a burst does not take their place. All seven channels register the `_evento_perdido` callback (`lost_cb` in `src/core/engine.py`) protected by a concurrency lock to count any event dropped by the kernel during bursts. The engine temporarily returns the counter in the surveillance dictionary and `src/controllers/daemon_controller.py` moves it (`bloco.pop("eventos_perdidos", 0)`) to the root `eventos_perdidos` field of the next capture payload, resetting the accumulator after collection. When `eventos_perdidos > 0`, the analyst knows transient `perf` buffer saturation occurred and that the absence of a specific event in that interval cannot be interpreted as inactivity.
- **9 `BPF_HASH` tables:** `io_start` and `io_start_root` (operations in progress, keyed by `u64 pid_tgid`; the ones of root are apart), `io_async` (operations that end outside the process), `io_soma` (reads and writes per process), `net_bytes_sent`, `net_bytes_recv`, `tcp_retrans_map`, `tcp_drop_map`, and `si_lugares` (places each user takes in the others). The sums are kept by PID and start of the process: a PID used again does not receive what another process did. Each map has 32,768 positions; a common user takes up to a quarter, and all of them together up to three quarters. What had no place is counted by user in `medidas_perdidas`.
- **1 LRU table:** `si_cota`, the count of events of each user in the current second (section 2.5).
- **4 `BPF_PERCPU_ARRAY` maps:** `args_rascunho`, `dns_rascunho`, `tls_rascunho` and `evento_rascunho`, used as per-CPU scratch buffers to stay within the eBPF verifier's 512-byte stack limit.
- **4 `BPF_ARRAY` maps:** `si_raros_de_root`, the count by type of the events of root in the reserved channel (section 2.5); `si_nivel` (`u32` slots), defining in the kernel which events may be emitted outside capture windows; `si_sem_lugar`, the count of what had no place at all; and `si_raiz`, the root folder of the host, which the agent shows the probes when it starts.
- **Only in CO-RE:** `accept_scratch`, the per-CPU area of the accepted connection; `io_uring_nome`, for kernels before 5.19; and `si_perdidos`, the lost events of each channel.

### 2.4 Probe Operating Modes and Trigger-Based Escalation

To eliminate silent loss of volatile events between periodic windows without generating excess volume on idle hosts, `src/core/vigilancia.py` implements three modes configurable via `daemon.probe_mode`:

| Mode (`daemon.probe_mode`) | Level in `si_nivel` outside window | Events recorded outside window | Cost and visibility |
| --- | :---: | --- | --- |
| `captura` | `0` (`NIVEL_NADA`) | No events emitted outside the window. | Lowest cost; the report explicitly states that the interval between captures was not observed. |
| `hibrido` (default) | `1` (`NIVEL_SEGURANCA`) | 17 low-frequency types (`ESMPGZBCTKLUHJVFI`): exec, credential change, kernel module, foreign memory read, `memfd`, executable memory, `bpf()`, namespace, `mount`/`pivot_root`, `kexec_load`, listening socket, unlink/rename, timestamp change, `truncate`, `mknod`, `setuid` bit, and `io_uring`/`userfaultfd`. | Balances low volume with continuous observation of critical security actions and escalation triggers. |
| `continuo` | `2` (`NIVEL_TUDO`) | The 17 hybrid types plus 4 network types (`NAQY`: outbound connection, accepted connection, DNS, and TLS SNI), as well as disk I/O and opened files (`RWO`) summed per process. | Highest continuous coverage; I/O and opened files are never stored event by event, being aggregated per PID. |

The `Vigilancia` accumulator enforces strict caps with drop accounting: `MAX_REGISTROS = 5000` individual records between two captures, `MAX_PROCESSOS_SOMADOS = 2000` aggregated processes in continuous mode, and `MAX_ARQUIVOS_POR_PROCESSO = 50`. Any excess increments `descartados` or `somados_descartados` and appears in the block collected by the next capture.

![UML activity diagram of eBPF probe modes, si_nivel filtering, and trigger-based escalation](../assets/diagrams/en/02_uml_ativ_sondas_vigilancia.svg)

In `hibrido` or `continuo` mode, each recorded event is evaluated against the trigger rules (`REGRAS` in `src/core/vigilancia.py`). Six are chosen in `daemon.escalation.rules`, and the others follow one of these. The name of the process never exempts it: what decides comes from the kernel.

1. `modulo_de_kernel`: module load (`init_module` or `finit_module`) by a caller the kernel allows. Other situations have captures of their own, so that one does not use up those of another: `modulo_automatico`, a load the kernel itself asked for (a common user can provoke it by using a protocol not in memory yet); `modulo_sem_procedencia`, a module the kernel accepted without a valid signature, out of the tree or forced; and `tentativa_de_modulo`, a call without permission. If a new module shows up in `/proc/modules` within 10 seconds of an attempt, the load is taken as confirmed and asks for a capture through the rule of root.
2. `kexec`: call to `kexec_load` or `kexec_file_load` with permission in the kernel; without it, `tentativa_de_kexec`, confirmed by `/sys/kernel/kexec_loaded`.
3. `memoria_alheia`: `ptrace` or `process_vm_readv` targeting another process.
4. `root_sem_trocador`: a process that was not root gets UID or effective UID 0, without running a setuid program of the system. The setuid programs of the system are the ones found when the agent started in `/usr/bin` and `/usr/sbin`, and in `/usr/lib`, `/usr/lib64` and `/usr/libexec` with two levels of folders inside them, without the folders where another user can write, compared by device, inode and generation. The exemption of the children of systemd is in `daemon.escalation.systemd_exemption`. When a user goes over the quota of changes to root by setuid programs (section 2.5), `setuid_acima_da_cota` asks for a capture, because the changes that were cut were not examined.
5. `executavel_inseguro`: execution of a binary from `/tmp/`, `/dev/shm/`, `/var/tmp/`, or `/run/user/`, or of a script of a temporary folder handed to an interpreter (`bash /tmp/x.sh`). The installation scripts started by the package manager of the system do not ask for a capture.
6. `conta_alterada`: execution of an account management tool (`useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`, `groupdel`, `chpasswd`, `adduser`, `deluser`, `newusers`, `vipw`, `vigr`).

When a rule fires, the `Escalada` controller schedules a full capture with a default duration of `30` seconds, subject to three guards against collection storms: minimum interval between escalations (`min_interval = 120` s), maximum captures of the same rule in a chain (`max_chain = 3`, with twice as many for the whole chain and the first capture of each rule always kept), and maximum chain window (`chain_window = 3600` s). If an escalation capture reveals at least one new finding of severity `Medium` or higher, the chain advances up to the cap; without a new finding, `encerrar_cadeia()` resets the counter. Rules that wait together are answered by one capture, which names them all. When the cap is reached, `teto_atingido` records the refusal in the capture. From then on, each refused trigger is counted by rule: the agent log has one line when the cap is reached and one with the totals when the chain ends, and the same applies to the triggers ignored during a test scenario.

**Numerical escalation timeline example:** at `t = 0 s`, an execution in `/tmp/dropper` triggers `executavel_inseguro`; the agent runs escalation `1 of 3` (`30 s`) and detects a new `High` finding, keeping the chain open. At `t = 60 s`, another trigger is held back until `min_interval` (`120 s`) elapses. At `t = 120 s`, escalation `2 of 3` runs; if no new `Medium+` finding appears, `encerrar_cadeia()` resets the counter to `0`. If new `Medium+` findings continue to appear through escalation `3 of 3` (at `t = 240 s`), a 4th request of the same rule within the same `3600 s` window is refused, recorded in `teto_atingido` and counted for the total of the log.

### 2.5 Quota of Events per User and Known Limits of the Probes

Until 2.0.3, a common user that repeated a call hundreds of thousands of times per second filled the channel of the probes, and the events of the others were lost. Each common user now has a number of events per second, counted in the kernel before the event is assembled. Root of the host, and whoever changes the user and keeps the privileges of root, has only the limit of the rare calls, described after the table. In a user namespace, who answers is the user that created it, also when there are others inside it. The BCC engine follows up to 8 levels, and whoever is deeper than that shares one single quota.

| Class | Events per second and per user | What a cut generates |
| --- | :---: | --- |
| Change to root without a setuid program and without privilege before, also when only the saved UID or the UID used for files becomes 0; module the kernel accepted | no quota | nothing is cut |
| `credencial` (other credential changes) and `setuid` (changes to root by a setuid program, with 2,000 for all users together) | 200 each | `Medium` finding |
| `rara` (memfd, `bpf`, namespaces, mounts, special files, setuid bit, `io_uring`, module and `kexec` refused, `PTRACE_ATTACH`, `PTRACE_SEIZE` and `process_vm_writev`) | 500 | `Medium` finding |
| `execucao` (programs executed) | 1,000 | `Info` finding |
| `ptrace` (other `ptrace` requests and `process_vm_readv`) | 2,000 | `Info` finding |
| `escuta` (ports bound) | 500 | `Info` finding |
| `data` (dates of files changed and files cut) | 2,000 | `Info` finding |
| Requests of execution, and DNS and TLS names (a TLS name in pieces counts each piece) | 500 each | count |
| End of process | 1,000 | count |
| Dropped packets with address and port, for the whole host | 200 | count; the sum per process goes on |
| Files opened, removals, connections and the other calls | 2,000 | count |

**Rare calls of root.** Root can repeat a call at will too, even one the kernel refuses, and filled the reserved channel: the load of a module was lost (measured on 2026-12-30, 26 to 39 loads seen out of 40). Each type of rare event of root has 100 per second in the reserved channel. What is above it goes to the common channel, up to 2,000 per second and class, so that it does not take the place of the executions of other users, and the rest is counted for root (`Info` finding). The limit follows the privilege, not the UID: root that changes its UID and keeps the capabilities does not get a new quota with each one. The change made by a setuid program, which a common user causes too, has a count of its own. No quota cuts a module the kernel accepted or a change to root without previous privilege. If whoever changes holds `CAP_SETUID` and repeats it, what is above 100 per second goes to the common channel, where it can still be lost, with the loss counted: in a loop without a pause, measured on 2026-12-30, up to 63,683 events in 7 seconds.

**Executions of root.** Within its quotas, a common user could still fill the common channel when the processors were busy and the agent read it late: measured on 2026-12-31, 213 of 219 executions of root were left without arguments. With the channels of root apart, none was lost in the same test, in both engines. An execution request without an answer is listed as refused only when no execution may have been lost: a cut of the quota leaves in doubt the requests of that user, an execution left without its request the ones of that process, and a loss in the common channel the ones of the common users, never the ones of root.

A cut appears in the capture with the user, the class and the number of events (`cortados_por_usuario`). The informative classes are the ones common use reaches: a shell loop executes 2,400 to 3,400 programs per second, and a debugger makes over 170,000 `ptrace` calls.

What these probes do not prove, or do not see:

- **A user can hide its own events of the same second** behind a burst of the same class. The cut stays in its name, without the detail of each call.
- **Root is limited only in the rare calls.** A process of root in a loop of other calls, such as the opening of files, can still fill the common channel; the loss is counted by channel in the capture. The same goes for root in a container without a user namespace.
- **The name of the process (`comm`) and the arguments are chosen by whoever executes the program.** Neither is used alone as proof.
- **Text that is not in memory at the instant of the call.** A probe cannot load a page from the disk. The agent uses the copy the kernel makes right after, for the arguments of an executed program, file paths, the name of a `memfd`, the address of a `bind` and the options of `clone3`. Where there is no such copy, or when the kernel refuses the call before copying, the report says that the text could not be read (`[?]`, `(path not readable)`), and never shows an empty text in its place. This is the case of the parameters of `finit_module`, the command line of `kexec_file_load`, the attributes of `mount_setattr` and the arguments of a refused execution request.
- **A relative path is not resolved in the probe.** The agent resolves it while the process is alive. Of a program that ended before its current folder was read, the folder of its parent is used, only when the file exists there, and the finding says so; without the file, the path stays unresolved.
- **The arguments of a program started during the capture may arrive cut.** The probe keeps up to eight arguments of 47 characters each (four in BCC on a kernel before 5.2), and `...` marks what was left out. Before the capture ends, the agent reads in `/proc` the whole line of the processes that are still alive, if it is the same process, running the same program, and the line still has what the kernel delivered at the execution. When an interpreter ended before that, its script is taken as the first file it opened after it started, apart from its own libraries and settings, and the finding says that the line was cut. That file may be data, when a `-c` was in the part not seen: such a finding stays Medium even if the file is gone, and only rises to High with outgoing connections. Of `awk`, only the file after a `-f` seen in the line counts: an `awk` that ended with the `-f` in the part not seen (four `-v` before it, for example) gives no finding, because the file it opens is almost always data.
- **The file an option tells the interpreter to execute before the program also counts** (`bash --rcfile`, `node --require`, `ruby -r`, `awk -i`, `php -d auto_prepend_file=`, `java -javaagent:` and a `.jar` in `java -cp`), written apart, together or with `=`.
- **The examination of long command lines has a limit per user.** The first 4 KiB and 64 arguments of every line are always read. Above that, each user has 16 MiB and 60,000 arguments per capture, or per minute between captures (root, and all the common users together, twice as much). A line past the limit is examined only at the beginning; the report says in how many processes, and of which users.
- **A script that this does not find:** a module looked for in a folder (`perl -I/tmp -Mx`, `ruby -I/tmp -r x`, `lua -l x`, `python3 -m x`) and a Java class in a folder, in `folder/*` or in a file of options (`java -cp /tmp X`, `java @file`), because the line does not say which file is executed; one started by `busybox sh` or by the loader `ld.so`, with the line cut; one that the interpreter opens after another file it was told to read first (`BASH_ENV`, for example), with the line cut; one named inside a cut `sh -c` text; one handed by an open descriptor (`bash < file`, `/dev/fd/3`); one whose path takes more than 255 characters to write, in a process that has already ended; and one reached by a symbolic link outside the temporary folders, because the paths are compared by their text. Between captures, a program that has already ended has only the arguments that arrived.
- **Credentials written directly in the memory of the kernel**, without `commit_creds`, do not generate the event `S`.
- **A setuid program inside a container** has another inode, and asks for a capture through `root_sem_trocador`.
- **A setuid program from outside the folders of the system** asks for a capture each time it takes root, even when it already had the effective UID of root and only dropped it for a moment.
- **A kernel built without module signatures** does not mark a module without a signature. The mark of a module out of the tree still applies.
- **A signed module that root loads through a program started by the kernel itself** counts in the captures of the automatic load. It is still recorded.

## 3. Static Collectors, Internal Mechanisms, and Correlation

During each capture window, the agent combines kernel data with read-only static collectors orchestrated by `src/collectors/manager.py` (`collect_findings()`).

### 3.1 Process Tree (`src/collectors/process_tree.py`)

Builds the full hierarchy by `PPID`, unifying processes observed in `/proc` with short-lived processes captured by eBPF probes. For each node, it records `exe_path`, command line (`cmd`), MD5 hash of the executable read from `/proc/<pid>/exe` (used solely as a fast legacy identifier in the process tree; all cryptographic custody verification and directed acquisition use SHA-256 exclusively; read once per file and limited per capture, as in [Resource Exhaustion Limits](security-and-auditing.md#53-resource-exhaustion-limits-dos-and-closed-command-queue), and when it is not calculated the report gives the reason and the size), SSH origin context, `sudo` user, `tmux` session, container identity via `cgroup` (Docker/Podman), and CPU/I/O/network metrics. Finally, it performs depth-first recursive aggregation (`aggregate_stats`), propagating alerts and network drops from children to ancestors (`tree_max_score` and `tree_has_alert`) so no signal in a child process goes unnoticed when the tree is collapsed. The start of a process is the `starttime` of `/proc/<pid>/stat`, in clock ticks since the boot (`start_ticks`): with the PID and the `boot_id` it identifies the process across captures. `start_epoch` is the same instant as a date, for the timeline; the date of the folder `/proc/<pid>` is never used, because the kernel sets it again when it drops its cache.

### 3.2 Persistence (`src/collectors/persistence.py`) and Package Provenance (`src/collectors/integrity.py`)

The persistence collector enumerates eleven independent surfaces: `_collect_systemd_units`, `_collect_cron`, `_collect_startup_scripts`, `_collect_user_shell_init`, `_collect_sudoers`, `_collect_ld_preload`, `_collect_kernel_modules`, `_collect_udev_rules`, `_collect_pam_modules`, `_collect_authorized_keys`, and `_collect_immutable_files`. Baseline items remain at `Info` severity; severity increases only on concrete indicators (execution from writable directories, world-writable permissions, hidden names, recent modification, or tampering relative to the owning package).

File provenance and integrity are verified by `src/collectors/integrity.py` with per-capture caching (`clear_cache()`) and a `10`-second timeout per query:

- **Owner identification (`package_owner`):** resolves symlinks via `os.path.realpath()` (needed for units in `/etc/systemd/system` pointing to `/usr/lib/systemd/system`), queries `rpm -qf` first, and if no RPM owner exists, tries `dpkg -S` automatically testing `usrmerge` variants (`/bin/` against `/usr/bin/`, `/sbin/`, `/lib/`, `/lib64/`).
- **Tampering verification (`verify_file` and `parse_verify_line`):** runs `rpm -Vf` exclusively when the file belongs to the RPM database (avoiding false positives on Debian/Ubuntu hosts). The parser handles the `SM5DLUGTP <type> <path>` format, including files flagged `%config` (`c`), `%doc` (`d`), `%ghost` (`g`), `%license` (`l`), `%readme` (`r`), and the `missing` state (file removed from disk). When no verifiable package manager is available, it returns `verified: None` without downgrading severity.

### 3.3 Hidden Processes and Threads (`src/collectors/hidden.py`)

The method cross-checks independent sources rather than trusting a single listing:

- **Adaptive PID range (`limite_da_faixa`):** reads `/proc/sys/kernel/pid_max` and `/proc/sys/kernel/ns_last_pid`, setting the upper bound to the largest of `65536`, `ns_last_pid + 4096`, and `maior_visivel + 4096` (capped at `pid_max`). Flooring by `maior_visivel` guarantees coverage even after PID wraparound.
- **Full task inventory (`_tarefas_conhecidas`):** reads PIDs from `/proc` and all threads in `/proc/<pid>/task/`. If `/proc` is unreadable, it returns `None` and aborts comparison without emitting false positives.
- **Direct kernel probe (`_pid_existe`):** calls `os.kill(pid, 0)` for every PID absent from `_tarefas_conhecidas`. Both success and `errno.EPERM` confirm the process exists in the kernel scheduler; only `ESRCH` indicates absence.
- **Two-round confirmation (`CONFIRMACOES = 2`):** both `find_hidden_pids()` and `find_hidden_threads()` (which compares the `Threads:` field in `/proc/<pid>/status` against `len(os.listdir("/proc/<pid>/task"))`) require the discrepancy to persist across two successive reads, filtering out processes or threads spawned or exiting during the scan. For confirmed hidden PIDs, `_detalhe(pid)` attempts direct reads of `cmdline`, `comm`, `status`, and `exe` (often still readable when hiding only hooks `/proc` directory listing).

### 3.4 Five-Layer Rootkit Indicators (`src/collectors/rootkit.py`)

Instead of relying on static signatures, the collector structures analysis into five independent layers, identified internally in `src/collectors/rootkit.py` as **`S1` through `S5`** (Sys-Inspector's own numbering for the five detection signals, not POSIX signals or external kernel codes; all functions accept a `raiz` parameter for unit tests over synthetic directory trees):

- **Layer `S1` (post-boot module load):** compares the loaded modules with those of the previous capture. A module absent there and present now, in the same `boot_id`, entered the kernel between the two, and the finding (`Low`) carries both instants. The first capture, a new boot and a previous capture made within the `300`-second startup grace period (`FOLGA_DE_BOOT_S`) are only a starting point, without findings. The load probe says which program loaded a module and when, but not which module: with one new module in the interval the link is probable; with several, the finding lists the candidates. The date of `/sys/module/<name>` proves nothing: the kernel sets it again when it drops its cache, and `root` can set any. Near the boot, the report says only that the date is compatible with it.
- **Layer `S2` (module without owning package):** locates the `.ko` file for the loaded module (using a per-capture `-`/`_` normalized index and `srcversion` match between `/sys/module/<name>/srcversion` and `modinfo`) and queries the package manager to distinguish official distribution modules from standalone or DKMS modules. Every loaded module is checked, whatever its date: one whose file no package owns, that has no file in `/lib/modules`, or that differs from its file gets a finding of its own (`Medium`). When many share a situation, one grouped finding gives the count and the probable cause of each: package of the running kernel removed, package updated, or kernel built on the host; a module in another situation keeps its own finding. A file already checked and untouched is not asked again. An agent in a container does not ask, because the packages of the image are not those of the kernel.
- **Layer `S3` (user-space hijacking via `/etc/ld.so.preload`):** reads `/etc/ld.so.preload`, checks package provenance of each listed library (including unpackaged or tampered libraries), and invokes `Acquirer` for directed sample preservation when enabled.
- **Layer `S4` (kernel `taint` flags):** reads the global mask in `/proc/sys/kernel/tainted` and each module's individual marker in `/sys/module/<name>/taint`, decoding bits per `Documentation/admin-guide/tainted-kernels.rst` (`O` out-of-tree, `E` unsigned, `P` proprietary, and related flags), alongside `srcversion` and the on-disk `.ko` SHA-256.
- **Layer `S5` (discrepancy across kernel module lists):** cross-references three independent kernel sources: `/proc/modules` (used by `lsmod`), `/sys/module` (considering only modules with `initstate`, excluding built-in modules), and `/proc/kallsyms` (symbols annotated with `[name]`). Filters out annotations belonging to `ftrace` trampolines and eBPF programs in `/proc/kallsyms` to avoid false positives caused by the agent itself. A mismatch between `/sys/module` and `/proc/modules` receives `confirmed` confidence; a mismatch originating only from `/proc/kallsyms` receives `probable`. This is the only layer capable of detecting an actively hidden kernel module.

### 3.5 Memory Forensics (`src/collectors/memory_forensics.py`)

Operates strictly read-only on `/proc/<pid>/maps` and `/proc/<pid>/exe`, without pausing the process:

- **Writable and executable regions (`find_wx_regions`):** identifies mappings with simultaneous `w` and `x` flags (`rwxp`). For processes that generate code dynamically by design (`GERADORES_DE_CODIGO`: `java`, `python`, `node`, `chrome`, `firefox`, `mono`, `dotnet`, `ruby`, `perl`, `php`, `wine`, `qemu`), the finding is retained at reduced severity with the reason explicitly declared.
- **Binary replacement or deletion (`check_executable_backing`):** compares the target of `/proc/<pid>/exe` (including the ` (deleted)` suffix) and the `inode` mapped in `/proc/<pid>/maps` against `os.stat(caminho).st_ino` on disk. When the path carries ` (deleted)` and a new file exists at the same path, the finding distinguishes active replacement (`replaced: True`) from simple deletion.
- **Libraries outside standard directories (`find_foreign_libraries`):** flags libraries loaded from outside `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/usr/local/lib`, and `/opt`, recording owner, permissions, and `Acquirer` integration.

### 3.6 Local Accounts, Kernel Posture, and Process Security (`host_posture.py` and `process_security.py`)

- **Local accounts (`host_posture.py`):** parses `/etc/passwd` and `/etc/shadow` with a `16 MiB` cap (`MAX_BASE_DE_CONTAS`), discarding any trailing truncated line and setting `truncated`. Flags duplicate UID `0`, system accounts (`UID < 1000`, excluding `root`, `sync`, `shutdown`, `halt`) with interactive shells, and empty-password accounts. For privacy, only account status (has password, locked, no password) is extracted from `/etc/shadow`; no password hash enters the capture.
- **Kernel hardening posture (`host_posture.py`):** reads 10 `sysctl` parameters (`kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.yama.ptrace_scope`, `kernel.unprivileged_bpf_disabled`, `kernel.modules_disabled`, `kernel.kexec_load_disabled`, `kernel.randomize_va_space`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `crypto.fips_enabled`), plus Kernel Lockdown, active LSMs (`AppArmor`/`SELinux`), and `/proc/cmdline`.
- **Per-process security (`process_security.py`):** reads `/proc/<pid>/environ` (`64 KiB` cap, values truncated to `300` characters) retaining **exclusively** 8 risk variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONPATH`, `PROMPT_COMMAND`, `BASH_ENV`, `HISTFILE`, `HISTSIZE`) and discarding all other variables (preventing application secret leakage). Decodes `CapEff`, `CapBnd` (bounding set, for the privileged container), `NoNewPrivs`, and `Seccomp` from `/proc/<pid>/status` for 9 high-impact capabilities (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_BPF`), assigning `High` to root-equivalent capabilities and `Low` when only network capabilities are present. A process of a common user that reached root is a `High` finding of its own (`T1068`) when the program that made the change is not one of the setuid programs of the system: the engine judges it when the kernel records the change, so it stays even if the process ends or runs another program. Limits: a setuid program in another folder, such as `/opt`, and a `sudo` that runs inside a container also give the finding. Power that comes from the setuid bit is not a finding when the program was in the system folders when the agent started, belongs to a package and has root as its effective user. The program of a process that ended before `/proc/<pid>/exe` was read is the setuid program of the system whose identity (device, inode and generation) the kernel gave at the change of user; the path that was asked for proves nothing. A child that ended before its program was read, and executed none, counts as its parent, when it was born after the last execution of the parent. When the parent is already gone, the finding is Info, and only if a setuid program of the same user, proved by the kernel, was running when the child was born. Compares all 6 namespaces (`user`, `mnt`, `net`, `pid`, `ipc`, `uts`) against PID 1 with a `30`-second cache.

### 3.7 Package, System, and Network Inventory (`packages.py` and `system_inventory.py`)

- **`packages.py`:** collects the RPM or DPKG package inventory (with cache invalidation based on package database `mtime` and recording of the signing key), maps which package files are opened or mapped by active processes (`arquivos_em_uso`), and cross-references listening sockets (`ler_sockets_em_escuta`) for server-side vulnerability prioritization.
- **`system_inventory.py`:** collects OS details, CPU model (x86_64, ARM64, s390x, POWER), memory, hierarchical disk/partition/LVM/mount topology, all FQDNs and IP addresses (including PtP/VPN tunnels), full IPv4 and IPv6 routing tables (`/proc/net/route`, `/proc/net/ipv6_route`), ARP cache (`/proc/net/arp`), and interfaces in promiscuous mode (`/sys/class/net/*/flags`, `IFF_PROMISC` bit).

### 3.8 Per-Collector Outcomes and Finding Correlation

Each collector records its result in the `desfecho` list using one of four states ([decision D-038, active verification and per-collector outcomes](architecture-decisions.md#13-d-038-active-custody-verification-and-per-collector-outcome)): `concluido`, `incompleto` (it finished, but some folder could not be listed, or a declared limit cut the reading; `nao_lidas` lists each folder; above 100 folders, or with a limit, there is no list and the reason says so; a file above the ceiling of its collector goes in the same list, and only what was found in that file stays without an answer), `falhou` (with reason truncated to 200 characters), or `nao executado` (for example, when the capture has no process tree). A folder without permission does not stop the collector, which goes on with the others. The collectors read whole files, up to ceilings far above what a common host has (2 MB per persistence file, 64 MB of `/etc/passwd`), and the evidence keeps the first 8 KB plus the line of the finding when it comes later (`matched_line`). Where a ceiling cuts, what belongs to root is read first. A cut that only shortens an inventory list (routes, neighbors, connections per process) is written in its own block, with the total.

During final assembly, `correlate_findings_with_processes()` links findings to captured processes through three paths: PID declared in `target` (`pid:NNNN`) or `evidence["pid"]`, path referenced in `evidence["reference"]` matching `exe_path` or `cmd`, and exact match between `target` and `exe_path`.

On the server, `src/core/correlation.py` combines normalized events (ordered by `corrected_ts`) through four deterministic rules:

- `rule_active_c2`: process in a writable directory or interpreter with an outbound connection and a `High` or greater risk signal.
- `rule_persistence_after_activity`: creation of a persistence mechanism within the `300`-second window (`JANELA_RELACAO`) after suspicious execution on the same host.
- `rule_fleet_campaign`: fires a `High` finding when the same path in a writable directory (`_e_caminho_gravavel`) appears in `EV_PROCESS_START` or `EV_FINDING` events across **2 or more** distinct `agent_uuid` values. Example: if `/tmp/.kworker` appears on agents `uuid-A` and `uuid-B`, the rule emits `"Mesmo artefato observado em 2 hosts"`, shifting response from local containment to searching for a common vector.
- `rule_attack_chain`: progression spanning at least `3` distinct tactics (`MIN_TATICAS_CADEIA`) ordered along the canonical 12-tactic MITRE ATT&CK sequence.

### 3.9 Pluggable Detection Modules (`src/detections/`, set `2026.12.8`)

Following the principle of modular detection decoupled from the core engine ([decision D-024](architecture-decisions.md#7-d-024-passive-forensic-scope-and-modular-detection)), `src/detections/__init__.py` discovers and runs independent modules adhering to an explicit contract (`META` with `nome`, `versao`, `descricao`, `custo` in `("captura", "ocioso")`, `precisa`, `motor_minimo`, and `emite`, plus `detectar(contexto)`). Each module carries its own version, is recorded in `collector_outcome` (`concluido`, `incompleto`, `nao executado`, `recusado`, or `falhou`), and never brings down other modules on error. The table below catalogs the **18 modules** in set `VERSAO_DOS_MECANISMOS = "2026.12.8"`.

| Module (`src/detections/`) | Cost | Emitted ATT&CK techniques | What it detects |
| --- | :---: | --- | --- |
| `bit_setid.py` | `captura` | `T1548.001` | Activation of the `setuid` or `setgid` bit (`SETID_BIT`) by a process that is not a package manager installed in a system directory. Without permission to change the mode of the file, the finding is an attempt, Low. |
| `contas_e_chaves.py` | `ocioso` | `T1136.001`, `T1098.004` | Account created, UID changed, or SSH public key added to `authorized_keys` since the previous capture, compared by file, so that a new account over an existing home is not reported as a new key (light enough to run during idle heartbeats). Up to 4 MB and 20,000 keys of each file; keys that the previous capture did not read because of that limit are reported saying so. |
| `conteiner_privilegiado.py` | `captura` | `T1611` (Medium only) | Container started with `--privileged`: a container process with `CapBnd` equal to that of PID 1 of the host and Seccomp off, which also holds when the container runs as a common user and `CapEff` is zero. One Medium finding per container, with the id and the runtime; the agent's own container is shown and named. Partial power (one high capability more in the bounding set, or only Seccomp off) is Info. |
| `setid_fora_de_pacote.py` | `captura` | `T1548.001` | File with the setuid or setgid bit already on the host and owned by no package. The scan walks the program and temporary folders without crossing file systems, skips container layers, stops at 120 seconds (partial result retried in 10 minutes) and runs once a day per host; a file already known that a partial scan did not reach stays in the report while it exists with the bit, with the date of the scan that last saw it, and the outcome stays `incompleto`, naming the limit, until a scan ends; more than 500 files kept or 50 findings also make it `incompleto`, and then the files with the powers of root are the ones kept; the folders where only root writes are read before the others, and these are read in turns, one owner at a time; at most 5,000 files with the bit are kept while the disk is read (those of root first) and the rest is counted in the outcome, as are the folders of a common user above the limit of the queue; a file already in the report that a limit left out stays while it exists with the bit; the list found is shown again in every capture until the next scan. High in a folder that common users can write (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`), Medium elsewhere. Measured on nine machines: 5 to 39 seconds with a cold disk cache (the longest with 283 thousand files), 0.3 to 2.2 seconds after. |
| `namespace_e_packet.py` | `captura` | `T1068` (High only) | Process in a user namespace other than the host's holding a raw packet socket (`AF_PACKET`), the first step of escalations through the packet socket code of the kernel. No new probe: the module reads the packet list of each net namespace in `/proc/<pid>/net/packet` once and matches the socket inodes with `/proc/<pid>/fd`. High when the process has a common user's UID on the host or changed namespace during the capture; Medium otherwise. Processes in the host user namespace (`dhclient`, `tcpdump`) stay out. Measured on a Leap 15.6 machine with `unshare -Urn` run by a common user: one High finding, 3 milliseconds for 166 processes. |
| `credenciais.py` | `captura` | `T1552.004`, `T1555`, `T1555.003` | Opening of a private key, keyring, or password store by an executable other than the credential's owning program. `scp`, `sftp`, `rsync` and `git` do not own the SSH key: they start `ssh`, which reads it. A request with no permission to read the file is an attempt, at most Medium, and so is a file with that name outside the home folder of an account. |
| `fuga_de_conteiner.py` | `captura` | `T1611` | Container-originated process performing namespace change (`setns`/`unshare`), mount (`mount`), root replacement (`pivot_root`), or kernel module load. |
| `pasta_temporaria.py` | `captura` | `T1059.004` (script handed to a shell) | Program run from `/tmp`, `/dev/shm`, `/var/tmp` or `/run/shm`: the executable is in the folder, or an interpreter received a program that is there. Medium alone and High with an outgoing connection off the host, made during the capture or already open before it, or with the file already removed; also for a process that ended during the capture. One finding per program: the commands that started it (`runuser`, `timeout`, `sh -c`) go in the evidence. Installation scripts started by the package manager stay out. |
| `primeira_execucao.py` | `captura` | Dynamic (heuristic) | Executable observed for the first time in the host's local history (state persisted in `estado_dir`). |
| `root_sem_mediador.py` | `captura` | `T1068` (High only) | Root process (real or effective UID) with the `loginuid` of a common user and no `sudo`, `su`, `pkexec` or other packaged setuid program between it and the login. `pkexec` and the others that run a command as root explain it also when the command runs in their own process, by the change the kernel recorded; a flaw in one of them that gives a root shell in this way is not told apart from its use. `sg` and `newgrp` change only the group, and do not explain a root process under them. High when the chain reaches the login service (`sshd`, `lightdm` and similar), except for what the service itself runs as root before the session (messages of `/etc/update-motd.d`, a script of PAM): when every process up to the service was born as root during the capture, with no change of user, they become a single Info finding with the list; Info when the original parent is gone, because the orphan of a legitimate `sudo` looks the same as the orphan of an escalation. When the kernel recorded the change to root by a program that is not one of the setuid programs of the system, it is High in both cases, and also for a child of `sudo`. An attack that starts in a service with no login user is not for this rule: `process_security.py` reports it. |
| `shell_reverso.py` | `captura` | `T1059.004` | Command interpreter (`sh`, `bash`, `dash`, `zsh`, `python`, `perl`, and equivalents) with standard input (`fd 0`) or standard output (`fd 1`/`fd 2`) connected to a network socket. |
| `utilitario_renomeado.py` | `captura` | `T1036.003` | System binary copied under another name and executed outside standard program directories, identified by size and `SHA-256` (non-blocking open, regular-file check on descriptor, files up to 1 GB, 30 seconds in all). |
| `yara_arquivos.py` | `captura` | Per YARA rules | Disabled by default (`forensics.yara.enabled: false`); applies `.yar`/`.yara` rules deployed locally on the host (`forensics.yara.rules_dir`, no upload via web dashboard, requires `yara-python`) solely to executables of flagged processes or binaries in writable directories, under caps `max_files = 500`, `max_mb = 100`, `timeout_s = 10`, and 120 seconds in all. |
| `nome_de_thread_do_kernel.py` | `captura` | `T1036` | Program that shows itself with the name of a kernel thread (`[kworker/u8:3]`) but has an executable. High, or Medium when the executable is in the folder of an installed program. Between brackets, only a name the kernel uses counts: some services also write their title that way. |
| `execucao_na_memoria.py` | `captura` | `T1620` | Program whose executable is an anonymous memory file (`memfd`), with nothing on disk. High, with the `SHA-256` read from `/proc/<pid>/exe`. The copy `runc` and `crun` make of themselves is left out, by content. |
| `espera_por_inspetor.py` | `captura` | no technique (performance) | Processes stopped waiting for a program that inspects the opened files (`fanotify` in blocking mode). One reading of the threads per second during the capture, only when such an inspector exists. Medium when the wait shows in 30% of the readings or in consecutive ones. An agent that inspects through a kernel module or eBPF does not leave this sign. |
| `disco_lento.py` | `captura` | no technique (performance) | Disk with an average response time of at least 20 ms and five times the median of the others of the same kind, with 20 operations or more in the capture. The evidence carries WWID, LUN and model. The failure inside the storage is not visible from the host. |
| `memoria_crescente.py` | `captura` | no technique (performance) | Memory of a program that grows between captures and falls at each new process, twice in 24 hours; or that grows for an hour or more without stopping, with the time left until the free memory ends. Only follows a program with a single process. |

Complementing the agent's chain of custody, the server maintains the `SHA-256`-chained named access log (`src/core/acessos.py`), recording timestamp, authenticated user, origin, route, and action on every capture decryption, and event records carry **two timestamps per fact** (when the event occurred and when it was observed in the capture, reducing chronological ambiguity during investigations).

### 3.10 Check Against the Kernel Records and Events Between Captures

**Process with no execution record (`src/core/reconciliacao.py`).** Each live process that started between the previous capture and this one must have the execution record the probes keep outside the window. With no record and no events dropped by the kernel, it is a Low finding. With dropped events, the check says it cannot conclude. The margin is 5 seconds on the start instant, and children created by `fork` count as explained. A process that was born and ended between two captures is not part of this check.

**Inferred events.** The server compares each capture with the previous one of the same agent and adds to the timeline what only that comparison shows. The event says it is inferred and carries the interval between the two captures, because the instant was not measured.

**Jobs of `at`.** The queues are read in `/var/spool/atjobs` (SUSE), `/var/spool/at` (Red Hat and Fedora) and `/var/spool/cron/atjobs` (Debian and Ubuntu).

## 4. Signal System and Risk Scoring

The `anomaly_score` field stored on each process **is neither a score nor a sum of severities**: it is a **bitmask** interpreted exclusively by `src/core/risk.py`. Because this integer is often misread as a conventional score, the explanation below progresses from the intuitive concept to the exact computation rule:

1. **Switchboard analogy (introductory level):** imagine a strip of 32 switches numbered in the order they were installed. Each switch turns an independent lamp on or off (a yes/no question, such as "ran from `/tmp`?" or "is the process a zombie?"). The switch number (`1`, `2`, `4`, `8`, ..., `128`, ..., `2147483648`) is **only its position on the strip**, reflecting the historical order in which the signal entered the project, and **never** the weight or severity of the alert.
2. **Binary representation and bitwise operators (technical level):** in computing, each switch occupies one binary position (`2^n`). When two signals fire together, the agent combines their positions with bitwise `OR` (`|`), producing a single compact integer for storage and database indexing. To determine which signals are active, `risk.decode(score)` tests each bit with bitwise `AND` (`score & bit`). Thus `2 | 8 = 10` (`00001010` in binary) unambiguously encodes the signals at positions `2^1` (`unsafe_exec`) and `2^3` (`deleted_exe`).
3. **Deterministic classification rule (`risk.level` in `src/core/risk.py`):**
   - Negative integers are clamped to `0` (preventing false multi-bit readings in two's complement).
   - Base severity is the **highest individual severity** among active signals.
   - **Coincidence escalation rule:** when **two or more signals** of severity `Medium` or higher (`NIVEL_MINIMO_PARA_ESCALAR`) coincide on the same process, severity rises by one step (capped at `Critical`). `Info` or `Low` signals (such as `cred_change`, `zombie`, or `net_error`) never trigger escalation.
   - **Unknown bits (`unknown_bits`):** any set bit absent from the `SINAIS` table is preserved and displayed in the interface as an unrecognized signal rather than silently dropped.

![Visual guide to the risk bitmask: why anomaly_score 10 is Critical while 128 is Info](../assets/diagrams/en/07_vis_bitmask_risco.svg)

**Where numbers like `16777216` (`pivot_root`) come from and why they are fixed:** each decimal value in the table is the mathematical result of `2` raised to the bit position (`1 << n` in binary shift). For example, `16777216` is exactly `2^24` (`1 << 24`, or `0x01000000` in hexadecimal). It was not chosen because it is "large" or to indicate severity; `pivot_root` received position `2^24` solely because bits `2^0` through `2^8` already belonged to the earliest signals (`unsafe_lib` through `immutable`), `2^9` through `2^21` were taken by the initial batch of eBPF probes (`cred_change` through `dns_query`), and `2^22` through `2^24` entered in the next batch (`tls_sni`, `mount_op`, `pivot_root`), followed by `2^25` through `2^27` (`time_change`, `file_truncated`, `special_file`). **Every constant is fixed and immutable by architectural decision:** because historical captures store the raw integer in the database, altering or reusing a bit position would break retroactive decoding of previously collected evidence.

The table below lists all **32 risk bits** defined in `src/core/risk.py` (exponents `2^0` through `2^31`, inclusive), **ordered by descending individual severity** (`Critical` down to `Info`, not ascending exponent), with their binary expression (`1 << n`), decimal value, and meaning:

| Position (`1 << n`) | Decimal value | Key | Individual severity | What the signal indicates |
| :---: | ---: | --- | :---: | --- |
| `2^20` | `1048576` | `kexec_load` | `Critical` | Replacing the running kernel via `kexec_load` without a full reboot. |
| `2^1` | `2` | `unsafe_exec` | `High` | Execution from `/tmp`, `/dev/shm`, or `/var/tmp`: the program itself, or the script handed to an interpreter. A path that is only an argument (`rm -rf /tmp/x`) does not count. |
| `2^3` | `8` | `deleted_exe` | `High` | Executable binary deleted from disk while the process is still running (`T1070.004`). |
| `2^10` | `1024` | `kmod_load` | `High` | Kernel module loading (`init_module` / `finit_module`). |
| `2^13` | `8192` | `mem_access` | `High` | Reading or accessing another process's memory (`ptrace` / `process_vm_readv`). |
| `2^15` | `32768` | `exec_mem_grant` | `High` | `mprotect` granted execution permission to a memory page. |
| `2^16` | `65536` | `bpf_use` | `High` | `bpf()` call by a process other than the agent itself. |
| `2^19` | `524288` | `ns_change` | `High` | Namespace switch (`setns` / `unshare`). |
| `2^24` | `16777216` | `pivot_root` | `High` | Root filesystem replacement (`pivot_root`). |
| `2^0` | `1` | `unsafe_lib` | `Medium` | Library loaded from outside standard system directories. |
| `2^5` | `32` | `gpu_miner` | `Medium` | Mining pattern or anomalous GPU device usage. |
| `2^8` | `256` | `immutable` | `Medium` | File with the immutable attribute (`+i`). |
| `2^28` | `268435456` | `execveat` | `Medium` | Execution from an open file descriptor (`execveat`, ATT&CK `T1620`). |
| `2^29` | `536870912` | `setid_bit` | `Medium` | Activation of `setuid` or `setgid` bit via `chmod`/`fchmodat` (ATT&CK `T1548.001`). |
| `2^2` | `4` | `net_tool` | `Low` | Network transfer or tunneling utility (`netcat` and equivalents). |
| `2^30` | `1073741824` | `kernel_primitive` | `Low` | Creation of `io_uring` or `userfaultfd` by the process. |
| `2^6` | `64` | `net_error` | `Low` | TCP retransmissions or drops in the process or subtree. |
| `2^11` | `2048` | `new_listener` | `Low` | Socket bound to a listening port via `bind()`. |
| `2^12` | `4096` | `accepted_conn` | `Low` | Inbound TCP connection accepted via `inet_csk_accept`. |
| `2^14` | `16384` | `memfd_create` | `Low` | Creation of an anonymous in-memory file descriptor. |
| `2^17` | `131072` | `file_deleted` | `Low` | File removal (`vfs_unlink`). |
| `2^18` | `262144` | `file_renamed` | `Low` | File rename (`vfs_rename`). |
| `2^23` | `8388608` | `mount_op` | `Low` | `mount()` operation performed by the process. |
| `2^25` | `33554432` | `time_change` | `Low` | File timestamp modification (`utimensat`, `T1070.006`). |
| `2^26` | `67108864` | `file_truncated` | `Low` | File zeroing or truncation (`truncate`/`ftruncate`, `T1070.002`). |
| `2^27` | `134217728` | `special_file` | `Low` | Special file creation (`mknod`/`mknodat`). |
| `2^31` | `2147483648` | `ns_child` | `Low` | Process created in a new namespace (`clone` / `clone3`). The caller stays where it was; `systemd`, container runtimes and browsers do it routinely. |
| `2^4` | `16` | `inspector` | `Info` | Process identified as an EDR/AV tool present on the host. |
| `2^7` | `128` | `zombie` | `Info` | Terminated process awaiting status collection by its parent. |
| `2^9` | `512` | `cred_change` | `Info` | UID change via `commit_creds` (common in `sudo`/`su`/services). |
| `2^21` | `2097152` | `dns_query` | `Info` | DNS query captured in a UDP packet. |
| `2^22` | `4194304` | `tls_sni` | `Info` | Server Name Indication (SNI) observed in TLS ClientHello. |

## 5. Directed Evidence Acquisition

The `src/core/acquisition.py` module implements directed acquisition (`Acquirer`), instantiated once per capture in `collect_findings()` so the byte budget never accumulates across runs ([decision D-015, preventing a silent agent](architecture-decisions.md#2-d-015-a-silent-agent-is-worse-than-a-terminated-agent) and [decision D-032, directed acquisition](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)). Acquisition ships **disabled by default** (`forensics.acquisition.enabled: false`), because enabling it writes samples onto the inspected host.

All limits in the table below are **configurable architectural defaults** in `conf/config.yaml` (`PADRAO` dictionary in `src/core/acquisition.py`), not limits imposed by the Linux kernel or external standards:

| Parameter (`forensics.acquisition`) | Default value | Origin of limit | Purpose |
| --- | ---: | --- | --- |
| `enabled` | `false` | Operational safety architectural decision | Prevents an agent upgrade from writing files on the inspected host without explicit operator authorization. |
| `excerpt_bytes` | `4,096` B (`4 KiB`) | Payload architectural decision | Sized to capture ELF headers (64 bytes), shellcode prologue, and initial readable Base64 strings without bloating store-and-forward transport. |
| `hash_max_bytes` | `16,777,216` B (`16 MiB`) | I/O protection architectural decision | Prevents the agent from reading multi-gigabyte files on target disk just to compute SHA-256; above this cap, declares `hash_scope = "excerpt"`. |
| `copy_max_bytes` | `262,144` B (`256 KiB`) | Architectural decision ([D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)) | Preserves a full copy (`CUSTODY_FULL`) of scripts, small libraries, and compact binaries without copying large artifacts on the host. |
| `capture_max_bytes` | `4,194,304` B (`4 MiB`) | Containment architectural decision ([D-015](architecture-decisions.md#2-d-015-a-silent-agent-is-worse-than-a-terminated-agent)) | Prevents a host with hundreds of findings from multiplying the per-file cap and saturating disk or network; reset on every capture. |
| `read_max_bytes` | `268,435,456` B (`256 MiB`) | I/O protection architectural decision | Counts what is read in the whole capture to compute the hashes; past it, the hash covers only the excerpt and the custody says `excerpt`. Of this budget and of `capture_max_bytes`, a common user takes at most a quarter and all common users together three quarters: the rest is kept for objects of root. |
| `dir` | `/var/lib/sys-inspector/acquired` | Project FHS convention | Isolates preserved samples in a state directory with restricted permissions (`0700`; copies at `0400`). |

![UML activity diagram of directed evidence acquisition, TOCTOU guards, budget, and hash scopes](../assets/diagrams/en/03_uml_ativ_aquisicao_dirigida.svg)

To prevent an attacker from abusing the collector itself to hang the agent (for example, placing a FIFO in `/etc/ld.so.preload` or a mapped path), file opening combines two protection layers: first, `acquire_file()` performs an early rejection via `os.stat()` and `stat.S_ISREG` before opening the path; next, `_abre_regular()` closes the TOCTOU race condition by opening the file with `os.open(..., os.O_RDONLY | os.O_NONBLOCK)` (preventing indefinite blocking if the target was swapped for a FIFO) and revalidating `stat.S_ISREG` via `os.fstat(fd)` on the open descriptor (repeated when reopening for copy).

The `_digere()` function computes SHA-256 and extracts the excerpt in a single pass, always declaring the exact hash scope in `hash_scope`:

- `full`: the entire object was read within `hash_max_bytes`, and the SHA-256 identifies the complete object.
- `excerpt`: the object exceeded `hash_max_bytes`; the SHA-256 covers only the `excerpt_bytes` excerpt.
- `prefix`: the object had unknown size (`0`, such as `/proc` entries) and reading stopped at the cap.

When a regular file fits within `copy_max_bytes` and the remaining budget, `acquire_file()` reopens the file with the same `_abre_regular()` guards, writes the copy named `<sha256[:16]>-<basename>` with mode `0400`, and computes `copy_sha256` over the bytes actually written. If the file changed on disk between the initial hash and the copy, the record sets `copy_mismatch: true`.

For flagged memory regions (such as `rwxp` regions), `acquire_memory_region()` reads directly from `/proc/<pid>/mem` between start and end addresses without injecting a kernel module or pausing the process, returning level `CUSTODY_HASH` (without a full disk copy).

## 6. Chain of Custody, Cryptography, Clock, Retention, and Offline Auditing

Capture confidentiality protects content in transit and at rest, but alone does not prove integrity, origin, or completeness of the historical series. Sys-Inspector addresses these requirements across four coordinated layers (`src/core/custody.py`, `src/core/crypto.py`, `src/core/clock.py`, and `src/core/retention.py`).

### 6.1 Custody Record and Persistent Agent Identity

Before encryption, `build_for_capture()` normalizes the payload into canonical JSON (`canonical_bytes`: passing through `json.loads(json.dumps(payload, default=str))` followed by `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`) to ensure integer PID keys yield identical bytes before encryption and after decryption. It then builds the `CustodyRecord`:

```json
{
  "digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "previous_digest": "0000000000000000000000000000000000000000000000000000000000000000",
  "algorithm": "sha256",
  "agent_uuid": "8c5d0b41-4c72-4a91-9f3a-1b8f2b1c9d01",
  "collector_version": "2.1.0",
  "captured_at": 1764496800.123,
  "captured_at_utc": "2026-11-30T10:00:00Z",
  "boot_id": "2c8a9ee1-71ba-4fe1-9df0-828b2c08c6b0",
  "machine_id": "4f3e2d1c0b9a8f7e6d5c4b3a29181716",
  "hostname": "srv-linux-01",
  "case_id": "INC-2026-041",
  "operator": "dfir-team",
  "agent_key_fingerprint": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "agent_key_event": "existing",
  "timestamp_authority": null,
  "signature": "<base64-rsa-pss-sha256>",
  "signature_algorithm": "rsa-pss-sha256"
}
```

The agent's signing identity (**RSA-3072** pair, private key created with `os.open(..., 0o600)` from the first byte via `grava_privado()`) resides in the state directory alongside the local database and `.agent_id`, surviving package reinstalls or recreation of `/etc/sys-inspector`. If a legacy pair exists in the configuration directory, `ensure_agent_identity()` copies it while preserving the same fingerprint (`IDENTITY_MIGRATED`). Creating a new key (`IDENTITY_CREATED`) emits a log alert and is explicitly recorded in the capture. `collector_version` comes exclusively from `src/version.py` ([decision D-018, single source of truth for version](architecture-decisions.md#3-d-018-single-source-of-version)).

### 6.2 Hybrid Encryption and Decompression Ceiling

In `src/core/crypto.py`, `encrypt_data()` applies `zlib` compression (level 6, `SIZ1` prefix when it reduces size) prior to authenticated encryption with an ephemeral 256-bit random key in **AES-256-GCM** (12-byte IV). The session key is wrapped with the analyst's **RSA-4096** public key using **OAEP with MGF1-SHA256**. The stored envelope contains four Base64 fields:

```json
{
  "enc_session_key": "<base64-rsa-4096-oaep-sha256(aes256_key)>",
  "iv": "<base64-12-bytes-nonce>",
  "ciphertext": "<base64-aes-256-gcm(SIZ1 + zlib(payload))>",
  "tag": "<base64-16-bytes-gcm-auth-tag>"
}
```

The agent never needs the analyst's private key, ensuring local storage without read capability on the inspected host. During server decryption (`decrypt_data()`), `descomprime_com_teto()` caps `zlib` decompression at `MAX_DESCOMPRIMIDO = 512 MiB` (`536,870,912` bytes), preventing a compromised agent from exploiting decompression bombs against server memory.

### 6.3 Ingestion Verification, Series Verification, and Tombstone Retention

![UML state diagram of agent signing identity, ingestion verification, and tombstone retention](../assets/diagrams/en/04_uml_estados_cadeia_custodia.svg)

When storing each capture, the server executes `conferir_na_ingestao()`, evaluating four independent dimensions without ever silently discarding a problematic capture:

- **Content:** `ok`, `divergente` (recomputed SHA-256 differs from `digest`), `falha ao decifrar` (server holds the private key, but decryption or GCM authentication failed), or `nao conferido (sem a chave do analista)`.
- **Chain link:** `primeira captura` (`GENESIS` with no prior capture on the server), `ok` (`previous_digest` matches the previous `digest`), `cadeia reiniciada` (`GENESIS` received when the server already holds earlier captures), `anterior nao guardada aqui`, or `quebrado`.
- **Key continuity:** `ok`, `chave nova declarada` (key change accompanied by `agent_key_event == "created"`), `trocada, com a troca assinada pela chave anterior` (`agent_key_event == "changed"`, with the statement in `agent_key_change`), `trocada sem declaracao` (silent swap flagged as an issue), or `sem impressao digital`.
- **Server-verified RSA-PSS signature (`src/core/chaves_agentes.py`):** starting in `v2.0.0`, the server maintains agent signing public keys in `agent_signing_keys` (rejecting RSA keys below `2048` bits or PEM files larger than `16 KiB`) and cryptographically verifies the `rsa-pss-sha256` signature upon ingestion. Registration occurs explicitly (`sys-inspector --mode server --register-agent-key <UUID> <PEM>`), through `init-agent`, before the first capture (`provisionamento`), or via trust on first use (`tofu`), requiring both the fingerprint in the custody record and proof of possession (valid signature with the submitted key). A key differing from the registered key **never replaces the previous one**: the capture is flagged as `key_mismatch`, the new key stays pending, and only an administrator can approve the swap (`--approve-agent-key <UUID>`, inspectable via `--list-agent-keys`). The exception is a change signed by the registered key, when that key was kept in a file: the server accepts it, records it and keeps the previous key to verify the old captures. With the key in the TPM 2.0 (`security.agent_key_store: "tpm"`), the signature is `ecdsa-p256-sha256`, and the `signature_algorithm` field of the record says which one was used.
- **Optional external RFC 3161 timestamping (`src/core/carimbo_tempo.py`):** disabled by default (`custody.tsa.enabled: false`) to avoid external network dependency in isolated environments. When enabled, the server asynchronously timestamps the `SHA-256` of the custody record already signed by the agent (covering `digest`, `previous_digest` chain, and signature). The `TimeStampReq` is built in DER with no new dependencies, does not follow redirects (TLS `1.2+` when the address is `https`; `http` is accepted too, because the request carries only the digest), enforces strict `nonce` matching in `TSTInfo` (rejecting malformed `TSTInfo` with `ErroDeCarimbo`), writes the token with mode `0600`, and supports offline verification of the `digest` and TSA signature via `openssl ts -verify`. Full status is displayed on the **Collection and Custody** tab, `/custodia`, the custody certificate (`src/reports/`), and **CASE/UCO** exports (`DigitalSignatureInfoFacet`).

To validate the complete historical series, `conferir_serie()` combines `verify_chain()` with tracking of the last known fingerprint, detecting key swaps even when intermediate records lack a fingerprint.

**Declared loss.** When the local queue of the agent passes its disk limit (`storage.max_pending_mb`), the oldest capture loses its content, first among the delivered ones the server has not confirmed as stored, but its custody record, already signed, goes to the server with the reason. The `/custodia` screen shows the capture as lost on the agent, with its findings summary, and the series stays verifiable. A gap without a declaration is still a break. The server refuses a declared loss for a capture it already stores. A capture the server receives and cannot store stays in its queue, with the content, and is tried again for about one day; stored after the following ones, it goes back to its place in the series.

The retention policy (`src/core/retention.py`) operates in two modes declared in the report:

- **`forensic`:** no payload is removed (`RetentionPolicy.apply()` returns `purged: 0`).
- **`security` (default):** applies combined caps per capture type (full: `max_age_days = 90`, `max_total_mb = 10240`, `max_per_agent = 500`; escalation: 365, 4096, 200; scenario: 30, 2048, 100; idle heartbeats: 7 days). Automatic removal is on only for idle heartbeats; the other types need `auto: true` or the `/retencao` screen. It never executes a raw `DELETE` on the `snapshots` table. The encrypted payload is replaced by the `TOMBSTONE` marker with a `purged_at` timestamp, preserving `digest`, `previous_digest`, `signature`, `agent_key_fingerprint`, and timestamps so the chain remains verifiable end to end.

The Timeline events are not part of the chain: they are taken from the captures when these arrive. In `security` mode, those received more than `retention.events_max_age_days` ago (365 days by default) are deleted; the period counts from the reception, by the clock of the server, not from the date the host wrote; in `forensic` mode, none is. Whoever needs the timeline for longer raises the period or uses `0`, which keeps them all.

### 6.4 Clock Offset Measurement

The `src/core/clock.py` module implements [decision D-019 (comparable time as a forensic requirement)](architecture-decisions.md#4-d-019-comparable-time-is-a-forensic-requirement): it queries `chronyc tracking` (`3`-second timeout) and records the offset in seconds (`offset > 0` means the host clock is ahead; `offset < 0`, behind). The corrected timestamp used in timelines and correlation is `corrected_ts = ts - offset`. Measurement explicitly distinguishes three states: measured non-zero, measured equal to `0.0` (`measured: true`), and unmeasured due to absent `chrony` (`measured: false`, `source: "unavailable"`).

The dates of the events come from the host. An offset that is impossible is refused and stated, and a late delivery keeps its date. Known limit: a host that writes an old date without declaring an offset keeps the event at the date it wrote. The retention of the timeline does not use that date, but the instant the server received the capture, so the event is not deleted early.

### 6.5 Reproducible Independent Verification Procedure (Offline Audit)

To validate evidence without trusting the server interface, the auditor gathers three inputs:

- **`payload.json`:** decrypted snapshot content, obtained on the server via `sys-inspector --decrypt-snapshot <ID>` (using the analyst's private key configured on the server; CLI operation details appear in the [Installation, Configuration, and Operations Guide](installation-configuration-guide.md)).
- **`custody.json`:** `CustodyRecord` extracted from the custody column of the same snapshot in the server database (`SQLite` or `PostgreSQL`).
- **`agent_public_key.pem`:** agent's RSA-3072 public key, obtained out-of-band from the inspected host's state directory (default `/var/lib/sys-inspector/agent_public_key.pem`, alongside the local database and `.agent_id`).

With these three inputs in hand, four independent checks fully validate the artifact:

1. **Verify the public key fingerprint:** export `agent_public_key.pem` to DER (`SubjectPublicKeyInfo`), compute SHA-256, and confirm equality with `agent_key_fingerprint`.

```python
import hashlib
from cryptography.hazmat.primitives import serialization

with open("agent_public_key.pem", "rb") as fh:
    pub = serialization.load_pem_public_key(fh.read())
der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
fingerprint = "sha256:" + hashlib.sha256(der).hexdigest()
assert fingerprint == custody["agent_key_fingerprint"]
```

2. **Recompute the canonical payload digest:** apply JSON normalization (`json.loads(json.dumps(payload, default=str))`) and serialize with `sort_keys=True`, `separators=(",", ":")`, and `ensure_ascii=False` in UTF-8; confirm equality with `custody["digest"]`.

```python
import hashlib, json

def canonical_bytes(obj):
    normalized = json.loads(json.dumps(obj, default=str))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

assert hashlib.sha256(canonical_bytes(payload)).hexdigest() == custody["digest"]
```

3. **Validate the RSA-PSS signature of the custody record:** remove exclusively `"signature"` and `"signature_algorithm"` from `CustodyRecord`, serialize the remaining dictionary with `canonical_bytes()`, and verify the Base64-decoded signature using **RSA-PSS** with `MGF1(SHA-256)` and `salt_length = PSS.MAX_LENGTH`.

```python
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

unsigned = {k: v for k, v in custody.items() if k not in ("signature", "signature_algorithm")}
sig = base64.b64decode(custody["signature"])
pub.verify(
    sig,
    canonical_bytes(unsigned),
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256(),
)
```

4. **Audit completeness of the historical series (including tombstones):** order records chronologically per agent and check chaining from `GENESIS` (`64` zeros) as well as signing key continuity.

```python
GENESIS = "0" * 64
last_fp = None
for i, rec in enumerate(records):
    expected_prev = GENESIS if i == 0 else records[i - 1]["digest"]
    assert rec["previous_digest"] == expected_prev, f"chain break at index {i}"
    fp = rec.get("agent_key_fingerprint")
    if fp and last_fp and fp != last_fp:
        assert rec.get("agent_key_event") == "created", f"undeclared key change at index {i}"
    if fp:
        last_fp = fp
```

## 7. Finding Answer Contract and Domain Model

All Sys-Inspector collectors emit normalized occurrences following the `Finding` class (`src/core/findings.py`), preventing heuristics from being presented on the same footing as verified facts. The seven `Finding`-emitting modules in version `2.1.0` are:

| Emitting module | Origin (`source`) | Concrete examples of emitted findings |
| --- | --- | --- |
| `src/collectors/persistence.py` | `persistence` | Systemd unit running from `/tmp`, world-writable `cron` entry, `sudoers` rule with `NOPASSWD`, suspicious line in `authorized_keys`. |
| `src/collectors/hidden.py` | `heuristic` | `Processo ativo ausente da listagem de /proc (PID N)` (`High`, `probable`) and `Contagem de threads divergente no PID N` (`Medium`, `heuristic`). |
| `src/collectors/rootkit.py` | `heuristic` | Module in `/sys/module` absent from `/proc/modules` (`S5`, `confirmed`), library in `/etc/ld.so.preload` outside any package (`S3`), `Kernel tainted por modulo de procedencia irregular` (`S4`). |
| `src/collectors/memory_forensics.py` | `heuristic` | `rwxp` region in compiled binary (`High`, `probable`), executable replaced on disk (`High`, `probable`), library loaded outside system directories (`Medium`). |
| `src/collectors/host_posture.py` | `heuristic` | Duplicate UID `0` account (`High`, `confirmed`), system account with interactive shell (`Medium`, `confirmed`), relaxed hardening `sysctl` (`Low`/`Medium`). |
| `src/collectors/process_security.py` | `heuristic` | `LD_PRELOAD` or `LD_AUDIT` in process environment (`High`, `confirmed`), non-root account with `CAP_SYS_ADMIN` (`High`, `confirmed`), namespace divergence from PID 1. |
| `src/core/correlation.py` | `heuristic` | `rule_active_c2`, `rule_persistence_after_activity`, `rule_fleet_campaign`, and `rule_attack_chain` (server-side conclusions derived over normalized events). |

![UML class diagram of the forensic domain model and finding answer contract](../assets/diagrams/en/05_uml_classes_modelo_evidencia.svg)

### 7.1 Unified Severity Scale (`SEVERITY_ORDER`)

Every finding and every process decoded by `risk.py` uses the same five-level scale, governing both analyst queue prioritization and which findings trigger escalation and calendar markers:

| Level (`rank`) | Technical classification criterion | Concrete examples across collectors | System behavior and expected action |
| --- | --- | --- | --- |
| **`Critical` (`4`)** | Strong evidence of active compromise, direct kernel alteration, or combination of multiple severe signals (`High` + coincidence). | `kexec_load`, severe hidden kernel module discrepancy, attack-chain correlation (`3+` tactics), deleted binary running from `/dev/shm` (`2 + 8`). | Top of queue, raises critical alert, enters escalation and calendars. Requires immediate triage and preservation before containment. |
| **`High` (`3`)** | Direct indicator of an offensive technique without common routine explanation, or root-equivalent privilege without expected mediation. | Process hidden from `/proc`, `rwxp` region in compiled binary, binary replaced on disk, unpackaged `LD_PRELOAD`, duplicate UID `0`, `CAP_SYS_ADMIN` on non-root account. | Raises immediate attention (`NIVEL_ATENCAO = High`), enters escalation and calendars. Requires urgent analyst validation. |
| **`Medium` (`2`)** | Relevant indicator that may have a legitimate operational explanation, requiring context cross-checking. | Library outside standard directories, immutable (`+i`) file in writable directory, thread count mismatch, disabled hardening parameter. | Floor for calendar change markers (delta, mismatch, warning), escalation chain continuation, and the coincidence rule in `risk.py`. |
| **`Low` (`1`)** | Routine administrative activity that also participates in early attack or anti-forensic phases. | Module loaded more than 300 s after boot, `rwxp` in JIT process (`java`/`python`), network tool (`netcat`), new listening port, `utimensat`, `truncate`, TCP errors. | Visible in captures and filters; excluded from calendar deviation markers and escalation to avoid operational noise. |
| **`Info` (`0`)** | Inventory, legitimate baseline, or contextual metadata without an isolated sign of anomaly. | Systemd units and cron jobs from intact packages, recorded DNS/SNI queries, isolated `cred_change`, `zombie` process, identified EDR/AV (`inspector`). | Serves as baseline and investigative context; omitted from calendar alert bands. |

### 7.2 Confidence (`confidence`), Custody (`custody`), and Referral (`referral`) Scales

In distributed forensic triage, severity alone does not suffice to guide decisions: a `High` finding emitted by a behavioral rule requires different handling from a `High` finding proven by a direct kernel discrepancy, just as an artifact whose full copy was preserved removes the need to return immediately to the host. The four complementary dimensions in the table below explicitly separate degree of certainty (`confidence`), what was preserved (`custody`), which external analysis closes the investigation (`referral`), and how the finding is tracked over time (`fingerprint`):

| Dimension | Allowed values | Technical meaning and assignment criteria |
| --- | --- | --- |
| **`confidence`** | `confirmed`, `probable`, `heuristic` | `confirmed`: fact directly verified on disk, `/proc`, or `/sys` (e.g., `/sys/module` vs `/proc/modules` mismatch, duplicate UID `0`). `probable`: strong coherent indicator confirmed across multiple reads, still needing external confirmation (e.g., hidden PID across two rounds, anonymous `rwxp` region). `heuristic`: behavioral rule with known false positives (e.g., thread mismatch, network utility). |
| **`custody`** | `none`, `metadata`, `hash`, `full` | `none`: nothing preserved from the object (e.g., purely volatile event or acquisition disabled). `metadata`: observed metadata only (path, permissions, owner, `mtime`, PID). `hash`: metadata + SHA-256 with declared `hash_scope` + Base64 excerpt (`<= 4 KiB`). `full`: metadata + SHA-256 + excerpt + full copy in `/var/lib/sys-inspector/acquired/` (`<= 256 KiB`, mode `0400`, with `copy_sha256`). |
| **`referral`** | `analysis`, `reason`, `object` (or empty `{}`) | All three fields are mandatory together via `make_referral()`. Present when definitive proof requires analysis outside the agent's scope (e.g., memory dump of a specific PID); empty when triage closes the finding. |
| **`fingerprint`** | SHA-256 truncated to 16 hex characters | Computed over `source\|category\|title\|target`, stable across captures for deduplication and cross-host correlation. |

Structural example of a complete `Finding` with directed acquisition and referral:

```json
{
  "fingerprint": "a4f91c2e7b08d311",
  "title": "Writable and executable memory region (PID 4182)",
  "severity": "High",
  "rank": 3,
  "source": "heuristic",
  "category": "memory",
  "target": "pid:4182",
  "description": "Compiled process holds an anonymous rwxp memory region.",
  "evidence": {
    "pid": 4182,
    "region": "7f9a1c000000-7f9a1c020000",
    "perms": "rwxp",
    "size": 131072
  },
  "technique": "T1055",
  "references": [],
  "recommendation": "Preserve process memory before any containment action.",
  "confidence": "probable",
  "custody": {
    "level": "hash",
    "acquired": true,
    "pid": 4182,
    "region": "7f9a1c000000-7f9a1c020000",
    "size": 131072,
    "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "hash_scope": "full",
    "hash_bytes": 131072,
    "excerpt_b64": "<base64-4096-bytes>",
    "excerpt_bytes": 4096,
    "truncated": true,
    "acquired_at": 1764496800
  },
  "referral": {
    "analysis": "Memory image acquisition and analysis",
    "reason": "Anonymous rwxp region may hold injected code that disappears when the process exits.",
    "object": "pid:4182 region 7f9a1c000000-7f9a1c020000"
  }
}
```

## 8. Order of Volatility (RFC 3227), False Positives, and Evasion Vectors

RFC 3227 establishes that digital evidence should be collected from the most volatile layer (which disappears in milliseconds or when a process exits) to the most persistent (disk and remote storage). The diagram below presents side by side Sys-Inspector's reach across each RFC 3227 layer and the five nested layers protecting every capture envelope on its way to the server.

![Visual anatomy of coverage by RFC 3227 volatility layer and the cryptographic custody envelope](../assets/diagrams/en/06_vis_volatilidade_envelope.svg)

### 8.1 Positioning Against RFC 3227 Layers

Sys-Inspector's coverage balances two competing goals: capturing maximum volatile process and network context at runtime (via 85 eBPF probes and `/proc` collectors) without requiring invasive full-memory dump modules or generating massive traffic. The table below details what is covered and what limitation remains in each layer:

| RFC 3227 Layer | Current coverage (`v2.1.0`) | Known technical limitation |
| --- | --- | --- |
| Registers, cache, and RAM | Flags `rwxp` regions and hidden processes; optional directed acquisition of a specific region (`/proc/<pid>/mem`) and structured referral (`referral`). | Full RAM capture (LiME) and memory image analysis (Volatility) are deliberately out of scope ([decision D-027](architecture-decisions.md#9-d-027-distributed-host-forensics-not-bench-analysis) and [decision D-032](architecture-decisions.md#10-d-032-targeted-acquisition-limited-to-identifying-and-directing)). |
| Process table, volatile network, routes, and ARP | 85 eBPF probes, process tree, IPv4/IPv6 routes, ARP cache, promiscuous interfaces, and listening sockets linked to packages. | In `captura` mode, events outside the window are not observed; in network tracepoints (`SoftIRQ`), the attributed PID may not match the originating process. |
| Temporary filesystems | Detects execution from `/tmp`, `/dev/shm`, `/var/tmp`, and `/run/user` and preserves excerpts or small copies via `Acquirer`. | Does not produce full images or full copies of these filesystems. |
| Disk and package integrity | `rpm -qf`/`rpm -Vf` checks, RPM/DPKG inventory, and budgeted directed acquisition. | Full per-file integrity checking on `dpkg` and disk imaging are not implemented in this version. |
| Clock and chain of custody | Offset via `chronyc`, canonical SHA-256 digest, server-verified RSA-3072 PSS signature (`chaves_agentes.py`), tombstone chaining, and optional RFC 3161 timestamping (`carimbo_tempo.py`). | External RFC 3161 timestamping (`custody.tsa`) ships disabled by default to preserve offline operation; without `chrony`, offset remains `measured: false`. |

### 8.2 Known False Positives Matrix (ISO/IEC 27042)

ISO/IEC 27042 requires examination and analysis methods to declare their known sources of error or ambiguity explicitly. In legitimate Linux environments, several operational mechanisms produce signals identical to those seen during incidents (such as unpackaged DKMS modules or JIT compilers using `rwxp` memory). Rather than hiding these cases, Sys-Inspector preserves the observation with calibrated severity and explanatory context:

| Module / Signal | Legitimate behavior triggering the signal | Handling implemented in the tool |
| --- | --- | --- |
| `rootkit.py` (S1: post-boot load) | USB automounting, on-demand filesystems, and drivers loaded more than 300 s after boot. | `Low` severity with module name and context, without alleging compromise. |
| `rootkit.py` (S2: unpackaged module / S4: `taint`) | DKMS modules, VirtualBox, NVIDIA drivers, or locally compiled modules. | Declares `srcversion`, SHA-256, and `taint` flag (proprietary `P` at `Info`) for inventory validation. |
| `memory_forensics.py` (W+X) | JIT compilers for Java, Python, Node.js, browsers, .NET, and QEMU. | Reduced severity with code-generator explanation, retaining the finding in the capture. |
| `risk.py` (`cred_change`, `memfd_create`, `mount_op`, `file_deleted`, `time_change`, `file_truncated`) | Routine `sudo`, `systemd`, `logrotate` (`copytruncate`), `tar`, `cp -p`, and package managers. | Classified as `Info` or `Low`, outside the coincidence escalation rule (`NIVEL_MINIMO_PARA_ESCALAR = Medium`). |
| `hidden.py` (`find_hidden_threads`) | Concurrent thread creation or termination while reading `/proc/<pid>/status` and `/proc/<pid>/task/`. | Two-round confirmation (`CONFIRMACOES = 2`) and `heuristic` confidence. |

### 8.3 Known Evasion Vectors (`v2.1.0`)

Documenting known evasion vectors accurately bounds the meaning of a clean capture: absence of alerts in Sys-Inspector proves that the monitored mechanisms did not fire, but does not rule out techniques outside the surface instrumented in this version. The vectors below delimit the scope not covered by version `2.1.0`:

| Surface | Known evasion vector | Impact on analysis |
| --- | --- | --- |
| `src/probes/core/base_trace.bpf.c` / `base_trace.c` | Programs of the x32 ABI, `mmap(PROT_EXEC)`, TLS outside TCP port `443`, and DNS outside `UDP/53` (such as TCP, DoT, or DoH). | Events of this class do not trigger a dedicated probe (whereas `execveat`, `process_vm_writev`, and `kexec_file_load` are already among the 85 probes); they may still be surfaced indirectly by static collectors (`memory_forensics.py`, `rootkit.py`). |
| `src/collectors/memory_forensics.py` | Anonymous regions transitioning from `rw-p` to `r-xp` (without being simultaneously `w` and `x`) and libraries without a `.so` extension. | Bypass static `rwxp` inspection; transition via `mprotect(PROT_EXEC)` remains observable by `syscall__mprotect` if it occurs during monitoring. |
| `src/collectors/persistence.py` | `.timer`, `.socket`, generators, `install`/`remove` directives in `modprobe.d`, and `PROGRAM=` in udev. | Persistence mechanisms restricted to these paths are not enumerated in this version. |
| `src/collectors/rootkit.py` and `hidden.py` | Non-LKM rootkits (exclusively via third-party eBPF programs or `ftrace` hooks) or a kernel rootkit intercepting both `/proc` and `kill(pid, 0)` simultaneously. | Absence of findings in `rootkit.py` or `hidden.py` does not rule out kernel compromise capable of lying to every queried interface. |
| Name of the process and command line | The process chooses both (`prctl`, `argv[0]`). | They appear in the report as the process wrote them. No rule exempts or accuses by them alone: the executable, its owner and its package decide. |
| Entry of the system call | The probe reads the arguments when the call starts; another thread can change them before the kernel reads them, and the kernel may refuse the request. | The arguments of an executed program are the ones the kernel delivered to it. A request with no permission is reported as an attempt. The other arguments are what the program asked, not proof of what the kernel did. |
| Relative path and links | The probe does not resolve `./x` nor links in the path. | While the process is alive, `/proc/<pid>/exe` and `/proc/<pid>/cwd` give the file. For a process already gone, the path is the one it asked for. |
| `utilitario_renomeado.py` | A copy with one more byte, or compiled from the source again. | The comparison is by `SHA-256`, so a changed copy does not match. `primeira_execucao.py` and `pasta_temporaria.py` still show it. |
| `shell_reverso.py` | A copy of the shell under another name, or a shell that talks to the network through another process (a pipe). | The rule looks for the known interpreters with the standard descriptors on a network socket. A renamed copy shows in `utilitario_renomeado.py`; with a pipe, the connection shows in the process that holds it. |

## 9. References

- [Public Architecture Decision Records (ADR)](architecture-decisions.md)
- IETF **RFC 3227**, *Guidelines for Evidence Collection and Archiving*: https://www.rfc-editor.org/rfc/rfc3227
- **ISO/IEC 27037:2012**, *Information technology, Security techniques, Guidelines for identification, collection, acquisition and preservation of digital evidence*: https://www.iso.org/standard/44381.html
- **ISO/IEC 27042:2015**, *Guidelines for the analysis and interpretation of digital evidence*: https://www.iso.org/standard/44406.html
- **ISO/IEC 27043:2015**, *Incident investigation principles and processes*: https://www.iso.org/standard/44407.html
- NIST **SP 800-86**, *Guide to Integrating Forensic Techniques into Incident Response*: https://csrc.nist.gov/pubs/sp/800/86/final
- NIST **SP 800-92**, *Guide to Computer Security Log Management*: https://csrc.nist.gov/pubs/sp/800/92/final
- Brazil, **Code of Criminal Procedure (Decree-Law No. 3.689/1941, arts. 158-A to 158-F, Law No. 13.964/2019)**: https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689compilado.htm
- Linux Kernel Documentation, *Tainted kernels*: https://docs.kernel.org/admin-guide/tainted-kernels.html
- Linux Kernel Documentation, *Documentation for `/proc/sys/kernel/`*: https://docs.kernel.org/admin-guide/sysctl/kernel.html
