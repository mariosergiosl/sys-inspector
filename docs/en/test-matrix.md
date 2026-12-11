# Where each combination was tested

Language / Idioma: English | [Português](../pt-BR/matriz-de-testes.md)

> **Status:** v2.0.0 is in final testing and will be available soon. The current release is 1.4.1.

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
| SLES 15.6 | not recorded | x86_64 | compliance (OpenSCAP) | 2026-12-01 | passed | `oscap` with the STIG profile: 167 failed rules in 28 s; ARF format |
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 333 packages through `dpkg`; capture delivered to the server |
| Ubuntu 24.04.3 | 6.8.0-151-generic | x86_64 | CO-RE (libbpf 1.3.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 695 packages through `dpkg`; capture delivered to the server |
| Rocky Linux 9.9 | 5.14.0-741.22.1.el9_9 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 335 packages through `rpm`; capture delivered to the server |
| Fedora 45 | 7.3.6-300.fc45 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 648 packages through `rpm`; capture delivered to the server |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 482 packages through `rpm`; capture delivered to the server |
| Oracle Linux 9.5 (UEK7) | 5.15.0-302.167.6.el9uek | x86_64 | CO-RE (libbpf 1.4.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 1139 packages through `rpm`; capture delivered to the server |
| AlmaLinux 10.3 | 6.12.0-264.16.1.el10_3 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | passed | object built on 6.4, not rebuilt; 3 short-lived processes run during the capture seen with their arguments; 0 lost; 315 packages through `rpm`; capture delivered to the server |
| any | | aarch64, s390x, ppc64le | | | not tested | |

On the 7 distributions above the agent ran as root from a shell, not as a systemd service (there is no package for them yet); no SELinux denial was logged on the four in enforcing mode. Integrity checking through `dpkg --verify` was proven on Debian 13 and Ubuntu 24.04 by changing a package file and restoring it. The per-agent certificate (enrollment, delivery with the certificate only, revocation) was proven from Debian 13 against the server on openSUSE Leap 15.6.

The agent container (`containers/agent/`) uses only the CO-RE engine. On 2026-12-02 the image was built with Podman 4.9.5 on openSUSE Leap 15.6 (353 MB) and ran against its own host, with capabilities instead of `--privileged`: CO-RE engine, 0 lost, the host `systemd` as PID 1, 2278 packages read from the host `rpm` database and the capture delivered to the server.

## 2. Server

| Distribution | Database | Date | Result | What was measured |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | SQLite | 2026-12-01 | passed | full test suite and lab with two agents |
| openSUSE Leap 15.6 (container) | PostgreSQL 16.16 (openSUSE image) | 2026-11-30 | passed | six tables created in PostgreSQL, dashboard 401 without login, API 401 without token and 200 with it |

The server runs on SLE and openSUSE (decision of 2026-11-30); other server distributions are not a target.

## 3. Vulnerability sources read by the server

| Source | Format | Date | Result |
| --- | --- | --- | --- |
| SUSE OVAL (Leap 15.3, Leap 15.6, SLE 15 SP6) | gzip, `rpminfo` | 2026-11-26 | passed |
| Red Hat, Oracle, Debian and Ubuntu OVAL | bzip2, `rpminfo` and `dpkginfo` | | not tested with the published file; reading covered by tests with excerpts in the same format |
