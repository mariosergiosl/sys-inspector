# Where each combination was tested

Language / Idioma: English | [Português](../pt-BR/matriz-de-testes.md)

Each row is a combination of distribution, version, kernel, architecture and probe engine, with the date and what was
measured. A combination missing here, or listed as "not tested", is not claimed as supported.

## 1. Agent

| Distribution | Kernel | Architecture | Engine | Date | Result | What was measured |
| --- | --- | --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | 6.4 | x86_64 | CO-RE (libbpf 1.2.2) | 2026-12-01 | passed | 44 probes attached in 234 ms, 0 lost; the 7 new probes triggered by the test scenario |
| openSUSE Leap 15.6 | 6.4 | x86_64 | BCC | 2026-12-01 | passed | 37 BPF programs and 13 maps in the agent |
| openSUSE Leap 15.3 | 5.3.18 | x86_64 | BCC | 2026-12-01 | passed | no BTF: the agent falls back to BCC and logs why; the 7 new probes attached |
| openSUSE Leap 15.3 | 5.3.18 | x86_64 | CO-RE | 2026-11-30 | not supported | kernel without `/sys/kernel/btf/vmlinux` and without libbpf |
| SLES 16.0 | 6.12.0-160000.36 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-11-30 | passed | object built on 6.4, not rebuilt: 44 of 44 probes, 0 failures, 0 lost, load in 1.1 to 1.5 s |
| SLES 16.1 | not recorded | x86_64 | CO-RE | 2026-12-14 | passed | agent package of the OBS test project (`SLES_16.1` target) installed; captures delivered to the server |
| SLES 15 SP7 | not recorded | x86_64 | CO-RE | 2026-12-15 | passed | agent package of the OBS test project (`15.7` target) installed; captures delivered to the server |
| SLES 15.6 | not recorded | x86_64 | compliance (OpenSCAP) | 2026-12-01 | passed | `oscap` with the STIG profile: 167 failed rules in 28 s; ARF format |
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 333 packages through `dpkg`; capture delivered to the server |
| Ubuntu 24.04.3 | 6.8.0-151-generic | x86_64 | CO-RE (libbpf 1.3.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 695 packages through `dpkg`; capture delivered to the server |
| Rocky Linux 9.9 | 5.14.0-741.22.1.el9_9 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 335 packages through `rpm`; capture delivered to the server |
| Fedora 45 | 7.3.6-300.fc45 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 648 packages through `rpm`; capture delivered to the server |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 482 packages through `rpm`; capture delivered to the server |
| Oracle Linux 9.5 (UEK7) | 5.15.0-302.167.6.el9uek | x86_64 | CO-RE (libbpf 1.4.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 1139 packages through `rpm`; capture delivered to the server |
| AlmaLinux 10.3 | 6.12.0-264.16.1.el10_3 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 315 packages through `rpm`; capture delivered to the server |
| Leap 15.6, Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.5 (UEK7), AlmaLinux 10.3 | 6.4, 6.8, 5.14, 6.1, 5.15, 6.12 | x86_64 | CO-RE and BCC | 2026-12-29 | passed | 14 calls made by a 32-bit program and the arguments of its `execve`, recorded by both engines |
| Debian 13, Fedora 45 | 6.12, 7.3 | x86_64 | CO-RE | 2026-12-29 | passed | the same 32-bit program; BCC not measured: no kernel headers on Debian, and the BCC 0.36.1 of Fedora does not compile the headers of kernel 7.3 |
| SLES 16.1 | 6.12 | x86_64 | CO-RE | 2026-12-29 | not applicable | the kernel refuses 32-bit programs by default (`CONFIG_IA32_EMULATION_DEFAULT_DISABLED=y`) |
| Leap 15.6, Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.5 (UEK7), AlmaLinux 10.3, SLES 16.1 | 6.4, 6.8, 5.14, 6.1, 5.15, 6.12, 6.12 | x86_64 | CO-RE and BCC | 2026-12-29 | passed | end of the process only at its last thread, with the exit code of `wait()` also when the main thread ends first; DNS queries to IPv4 and IPv6 servers, each recorded once |
| Debian 13, Fedora 45 | 6.12, 7.3 | x86_64 | CO-RE | 2026-12-29 | passed | the same cases; BCC not measured, for the reasons of the 32-bit row |
| Debian 13, Ubuntu 24.04, Rocky Linux 9.9, Fedora 45, Amazon Linux 2023, Oracle Linux 9.9 (UEK), AlmaLinux 10.3, SLES 16.1 | 6.12, 6.8, 5.14, 7.3, 6.1, 5.15, 6.12, 6.12 | x86_64 | CO-RE | 2026-12-30 | passed | final probes of 2.1.0: ten test files of the probes on each machine, 0 failed |
| Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.9 (UEK), AlmaLinux 10.3, SLES 16.1 | 6.8, 5.14, 6.1, 5.15, 6.12, 6.12 | x86_64 | BCC | 2026-12-30 | passed | the same ten test files, 0 failed |
| any | | aarch64, s390x, ppc64le | | | not tested | |

On the 7 distributions measured on 2026-12-02 the agent ran as root from a shell, not as a systemd service (when these runs were made, there was no package for them yet); no SELinux denial was logged on the four in enforcing mode. Integrity checking through `dpkg --verify` was proven on Debian 13 and Ubuntu 24.04 by changing a package file and restoring it. The per-agent certificate (enrollment, delivery with the certificate only, revocation) was proven from Debian 13 against the server on openSUSE Leap 15.6.

Count of reads and writes per probe, on 2026-12-23: a test program makes a known number of operations on a virtual disk with a 20 ms delay (64 threads reading at once, vector reads and writes, AIO and `io_uring`), accepts 64 connections at once and opens files through the older calls. The CO-RE object was built on kernel 6.4 and used without rebuilding. The count was within 1 operation of the expected in the smaller cases and within about 1% in the larger ones.

| Distribution | Kernel | Engine | Result | `io_uring` |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | 6.4.0-150600.23.103 | CO-RE / BCC | passed | measured |
| openSUSE Leap 15.3 | 5.3.18-150300.59.49 | BCC | passed | measured |
| SLES 15 SP7 | 6.4.0-150700.53.52 | CO-RE / BCC | passed | measured |
| SLES 16.0 | 6.12.0-160000.35 | CO-RE | passed | measured |
| SLES 16.1 | 6.12.0-160100.8 | CO-RE | passed | measured |
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | CO-RE | passed | measured |
| Ubuntu 24.04.5 | 6.8.0-155-generic | CO-RE | passed | measured |
| Rocky Linux 9.9 | 5.14.0-741.29.1.el9_9 | CO-RE | passed | blocked by the system, not measured |
| AlmaLinux 10.3 | 6.12.0-264.22.1.el10_3 | CO-RE | passed | blocked by the system, not measured |
| Oracle Linux 9.9 (UEK) | 5.15.0-326.224.5.3.el9uek | CO-RE | passed | measured |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | CO-RE | passed | measured |
| Fedora 45 | 7.3.6-300.fc45 | CO-RE | passed | measured |

The agent container (`containers/agent/`) uses only the CO-RE engine. On 2026-12-02 the image was built with Podman 4.9.5 on openSUSE Leap 15.6 (353 MB) and ran against its own host, with capabilities instead of `--privileged`: CO-RE engine, 0 lost, the host `systemd` as PID 1, 2278 packages read from the host `rpm` database and the capture delivered to the server. On 2026-12-18 the 2.0.3 image was enrolled with the entry bundle of the server container (see section 2): provisioning on the first start, no restart, captures delivered; its `--help` lists the capabilities of `run-agent.sh` and does not mention `--privileged`.

## 2. Server

| Distribution | Database | Date | Result | What was measured |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | SQLite | 2026-12-01 | passed | full test suite and lab with two agents |
| openSUSE Leap 15.6 | SQLite | 2026-12-18 | passed | full test suite on Python 3.6: 3,293 passed, 28 skipped, 0 failed; server and agent packages 2.0.3 installed as an upgrade of the previous release, with the 5 GB database kept, dashboard login 200 and captures delivered after the upgrade |
| openSUSE Leap 15.6 | SQLite | 2026-12-31 | passed | 2.1.0 code, full test suite on Python 3.6: 6,497 passed, 84 skipped, 0 failed (the probe group repeated with no other load) |
| openSUSE Leap 15.6 | PostgreSQL | 2026-12-31 | passed | 2.1.0 code, tests that use PostgreSQL: 423 passed |
| openSUSE Leap 15.6 (container) | PostgreSQL 16.16 (openSUSE image) | 2026-11-30 | passed | six tables created in PostgreSQL, dashboard 401 without login, API 401 without token and 200 with it |
| openSUSE Leap 15.6 (container) | PostgreSQL 16 (openSUSE image) | 2026-12-18 | passed | 2.0.3 image: certificate with the names of `SI_TLS_SAN`, entry bundle written with `--bundle-out` into a folder that did not exist (created 0700), option without value and port 70000 refused with exit code 2, name outside the certificate refused, agent container enrolled with the bundle, captures delivered before and after a server restart |

The server runs on SLE and openSUSE (decision of 2026-11-30); other server distributions are not a target.

## 3. Vulnerability sources read by the server

| Source | Format | Date | Result |
| --- | --- | --- | --- |
| SUSE OVAL (Leap 15.3, Leap 15.6, SLE 15 SP6) | gzip, `rpminfo` | 2026-11-26 | passed |
| Red Hat, Oracle, Debian and Ubuntu OVAL | bzip2, `rpminfo` and `dpkginfo` | | not tested with the published file; reading covered by tests with excerpts in the same format |

## 4. Packages of the OBS release project

Each repository was installed in a container of the distribution with the commands of the installation guide (agent and server on the zypper repositories, agent on the others), followed by `sys-inspector --version`. The RPM signature was checked against the project key (`Key ID 9f8d1ac9e2beeabc`); on Debian and Ubuntu apt checked the repository signature. Packages 2.0.3 (`2.0.3~rc1`), built from the release branch in the OBS test project `home:mariosergiosl:sys-inspector:testing`, with the same targets and signing key (there `15.6` is `openSUSE_Leap_15.6` and `SLE_15_SP6` is `SLES_15_SP6`); the aarch64 cases ran under emulation on an x86_64 host. This measures the installation only: containers do not load eBPF.

| Repository | Distribution | Architecture | Date | Result |
| --- | --- | --- | --- | --- |
| `15.3` | openSUSE Leap 15.3 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `15.5` | openSUSE Leap 15.5 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `15.6` | openSUSE Leap 15.6 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `15.7` | SLES 15 SP7 (BCI 15.7) | x86_64, aarch64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `16.0` | openSUSE Leap 16.0 | x86_64, aarch64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `openSUSE_Tumbleweed` | openSUSE Tumbleweed | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `SLE_15_SP6` | SLES 15 SP6 (BCI 15.6) | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `SLES_16.0` | SLES 16.0 (BCI 16.0) | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `SLES_16.1` | SLES 16.1 (BCI 16.1) | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `Debian_13` | Debian 13 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `xUbuntu_24.04` | Ubuntu 24.04 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `RockyLinux_9` | Rocky Linux 9 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `RockyLinux_9` | Oracle Linux 9 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `AlmaLinux_10` | AlmaLinux 10 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `Fedora_45` | Fedora 45 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |
| `AmazonLinux_2023` | Amazon Linux 2023 | x86_64 | 2026-12-18 | installed, `sys-inspector 2.0.3` |

## 5. Situations simulated without the project test scenario

`chaos_maker` plants artifacts that the project knows. On 2026-12-23 the situations below were set up without it, on lab virtual machines, with harmless programs that end by themselves.

| Situation | Host | Result |
| --- | --- | --- |
| Scheduled task of the web server user that runs a hidden script from a temporary folder | Debian 13 | Critical finding |
| Command interpreter connected to an external server (reverse shell) | Debian 13 | High finding |
| Program in `/dev/shm` removed from the disk while running | Debian 13 | High finding |
| Copy of an interpreter named as a kernel process, connected to an external server before the capture | Debian 13 and openSUSE Leap 15.6 | Medium finding on Debian, with the previous version of the rule; High on openSUSE, after the fix |
| systemd service that runs a program from a temporary folder | Debian 13 | Critical finding |
| New account with UID 0 | Debian 13 | two High findings |
| `/etc/shadow` read by an ordinary program | Debian 13 | High finding |
| SSH key added to an account, setuid bit set on a file and new `sudo` rule | Debian 13 | Medium findings |
| Program run only from memory | Debian 13 | finding of its own for execution from memory, also for a program that is not a copy of a system utility |
| Ordinary program with a kernel thread name, run from a temporary folder | Debian 13 | finding of its own for the disguise, and escalation of the capture |
| Security program that delays the opening of the files of a PostgreSQL through `fanotify` | openSUSE Leap 15.6 | finding with the inspector, the database processes that wait for it and in how many readings; connections to the database went from 20 served out of 20 to none out of 30 |
| One disk with an 80 ms delay among six used together by a program | Debian 13 | slow disk finding, with 84 ms per read against 0.2 to 1.2 ms for the others; the report shows the response time of each disk; the program went from 86 to 11 queries per second |
| Program that accumulates memory and restarts itself | Debian 13 | finding of memory that grows until the restart, from the second full cycle on |

On Debian, a collection plan made one capture every 20 seconds, and the findings appeared in the first capture after each simulation.
