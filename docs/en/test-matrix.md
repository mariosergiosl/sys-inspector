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
| SLES 15.6 | not recorded | x86_64 | compliance (OpenSCAP) | 2026-12-01 | passed | `oscap` with the STIG profile: 167 failed rules in 28 s; ARF format |
| Debian 13 | | x86_64 | | | not tested | |
| Ubuntu 24.04 | | x86_64 | | | not tested | |
| Rocky Linux 9 | | x86_64 | | | not tested | |
| Oracle Linux 9 | | x86_64 | | | not tested | |
| Fedora | | x86_64 | | | not tested | |
| Amazon Linux 2023 | | x86_64 | | | not tested | |
| any | | aarch64, s390x, ppc64le | | | not tested | |

The agent container (`containers/agent/`) uses only the CO-RE engine and has not been built or run in the lab yet.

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
