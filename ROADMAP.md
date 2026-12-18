# Project Roadmap

This document outlines the development trajectory of **Sys-Inspector** (Linux-only forensic observability, runtime telemetry and compliance platform).

## Completed (v2.0.0 to v2.0.2)

- [x] **Dual eBPF backends (CO-RE default + BCC fallback):** Prebuilt `libbpf/CO-RE` object (`base_trace.bpf.o`, `44` probes, no compiler or kernel headers on the monitored host) on kernels `>= 5.8` with BTF, automatic fallback to `python3-bcc` on older kernels without BTF, plus side-by-side comparison mode for lab validation.
- [x] **Modular detection engine (`src/detections/`, set `2026.12.2`):** Eight pluggable detectors (`bit_setid`, `contas_e_chaves`, `credenciais`, `fuga_de_conteiner`, `primeira_execucao`, `shell_reverso`, `utilitario_renomeado`, `yara_arquivos`) and `31` risk bits (`src/core/risk.py`).
- [x] **Container awareness and escape detection:** Detects container context via cgroups/namespaces (`SI_EM_CONTEINER=1` badge, container PID context) and alerts on escape primitives (`T1611`: `setns`/`unshare`, `mount`, `pivot_root`, kernel module load).
- [x] **Super-timeline and two-time model:** Paginated multi-host timeline corrected by `clock_offset`, combining captures, findings and masked `journald`/`auditd` host logs with two timestamps per fact (occurrence time vs observation time).
- [x] **OpenSCAP / ARF compliance and drift tracking:** On-demand `scap` command invoking `oscap` over local XCCDF profiles, compressed `.xz` ARF kept on host with `SHA-256`, drift comparison in `ScapStore`, remediation scripts (`bash`/`ansible`) offered for download only, and integration into the 3-layer view.
- [x] **Multi-distro OVAL vulnerability prioritization and SBOM:** Evaluates SUSE/openSUSE, Red Hat/Rocky/AlmaLinux, Oracle Linux, Ubuntu and Debian (`rpmvercmp` and `dpkg` with `extend_definition` and `rpmverifyfile`) combined with CVSS v3.1/v4.0, FIRST EPSS, CISA KEV, in-memory usage (`em_uso`), listening ports and `copias_apagadas`, plus CycloneDX 1.5 and SPDX 2.3 SBOM download.
- [x] **Role-Based Access Control (RBAC), 2FA TOTP, OIDC and mTLS:** Mandatory login everywhere (including `127.0.0.1`), three roles (`admin`, `analista`, `auditor`), encrypted RFC 6238 TOTP, OIDC Authorization Code with PKCE, per-agent mTLS on dedicated `server.agent_port` and `SHA-256` chained access audit log (`src/core/acessos.py`).
- [x] **External-grade chain of custody:** Server-side `rsa-pss-sha256` agent signature verification (`agent_signing_keys`, TOFU with proof of possession, `key_mismatch` protection, `--register-agent-key`/`--approve-agent-key`/`--list-agent-keys`), optional asynchronous RFC 3161 external timestamping (`custody.tsa`, `nonce` check, offline `openssl ts -verify`), `/custodia` view and CASE/UCO `DigitalSignatureInfoFacet`.
- [x] **Reporting Engine (`src/reports/`):** Catalog of `28` reports across management, GRC, SOC, vulnerabilities, operations, forensics and exchange groups, HTML/CSV/JSON/STIX/OCSF/CASE-UCO outputs, `/relatorios` screen and `--report` / `--report-index` CLI.
- [x] **Public API and SIEM/SOAR integrations:** Read-only REST API `/api/pub/v1/` (`Authorization: Bearer si_...`), asynchronous Syslog CEF output (RFC 5424), STIX 2.1, OCSF 1.1, CASE/UCO, Prometheus `/metrics`, PostgreSQL 16 storage, consistent `--backup`/`--restore` and `--archive-cold`.
- [x] **Internationalization, WCAG 2.2 AA accessibility and GDPR:** Complete `pt-BR` and `en-US` UI catalog, automated WCAG 2.2 AA contrast verification (`>= 4.5:1`), official MITRE D3FEND names, GDPR block alongside LGPD in `src/core/controls.py`.
- [x] **License and project governance:** `AGPL-3.0-only` core (`GPL-2.0-only OR AGPL-3.0-only` for eBPF kernel probes), `CLA.md`, `TRADEMARK.md`, `SECURITY.md`, `.github/FUNDING.yml`, official contact `sys-inspector@nordico.club`, CI security pipeline (Bandit, `pip-audit`, CycloneDX + Sigstore, OWASP ZAP).
- [x] **Packaging and publication** *(v2.0.0 to v2.0.2, 2026-12-17)*: RPM and DEB packages built and signed with GPG on the openSUSE Build Service for 15 targets (openSUSE Leap `15.3`, `15.5`, `15.6` and `16.0`, openSUSE Tumbleweed, SLES `15 SP6`, `15 SP7`, `16.0` and `16.1`, Debian `13`, Ubuntu `24.04`, Rocky Linux `9`, AlmaLinux `10`, Fedora `45` and Amazon Linux `2023`), PyPI package, server and agent OCI images on GHCR and Docker Hub, and GitHub release with the manuals, the CycloneDX SBOM, `SHA256SUMS` and its GPG signature. `v2.0.0` was published on GitHub and OBS but not on PyPI (invalid license classifier); `v2.0.1` fixed the classifier and `v2.0.2` aligned the documentation and the release files.

## Completed (v1.0.0 to v1.4.1)

- [x] **Explicit three-state fields and calendars** *(v1.4.1)*: Zero bare dashes, global and per-host 24-hour calendars, structured `Encaminhamento para analise` (`referral`).
- [x] **Persistent signing identity and idle mode** *(v1.3.0 to v1.4.0)*: Signing identity preserved across redeploys, `idle_mode` with fixed-size heartbeat and escalation triggers.
- [x] **Single execution path and mandatory HTTPS** *(v1.1.0 to v1.2.0)*: Unified agent/server architecture (`--mode daemon --once` for one-off capture), plaintext HTTP removed, directed acquisition (`4 MiB` cap) and rootkit/anti-forensic collectors.
- [x] **Distributed pull-only architecture and correlation** *(v1.0.0)*: Store-and-forward encrypted outbox, audited command queue, four correlation rules and role-separated packaging (`base`, `agent`, `server`, `scenarios`).

## Planned (Post-v2.0.2)

- [ ] **Native Kubernetes support:** Complete `kubepods` cgroup parsing for `containerd` and `CRI-O`, optional read-only Kubernetes API metadata enrichment (`Pod`, `Namespace`, `Deployment`, `ServiceAccount`), and official `DaemonSet` + Helm Chart with minimal Linux capabilities (without `--privileged`).
- [ ] **Commercial Open Core modules and turnkey appliance:**
  - Optional enterprise modules (multi-node high availability behind load balancer, 500+ concurrent agent capacity validation, multi-tenancy and bidirectional connectors for active MISP, ticketing and SOAR) under an Open Core / commercial license model.
  - **Local LLM-assisted triage module:** Model-agnostic integration via OpenAI-compatible HTTP API (`llama.cpp`/`llama-server`, `vLLM`, `Ollama`) for air-gapped finding evaluation and next-action suggestions without leaving the customer network, keeping automated notes strictly separated from the signed chain of custody; available both as a software module (bring your own local LLM) and as a turnkey dedicated hardware appliance.
  - The `v2.0.2` core remains fully open under `AGPL-3.0-only` and focused exclusively on Linux.
- [ ] **Optional hardware key protection (TPM 2.0)** for agent signing keys and formal stakeholder-specific SSVC policy trees per host group.
- [ ] **GPU monitoring expansion:** Attach to NVIDIA driver tracepoints to detect unauthorized crypto-mining.
