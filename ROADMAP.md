# Project Roadmap

Major milestones of **Sys-Inspector**, the Linux-only forensic observability, runtime telemetry and compliance platform. The details of each version are in [CHANGELOG.md](CHANGELOG.md).

## Completed

| Version | Date | Milestone |
| --- | --- | --- |
| `v1.0` | 2026-08 | Pull-only architecture of agents and server, encrypted captures and event correlation |
| `v1.1` to `v1.2` | 2026-08 to 2026-09 | Single execution path and HTTPS as the only transport |
| `v1.3` to `v1.4` | 2026-09 to 2026-10 | Persistent signing identity, idle mode, explicit field states and calendars |
| `v2.0` | 2026-12 | CO-RE eBPF engine, modular detection, chain of custody with agent signatures, compliance and vulnerability prioritization, reporting engine, access profiles with 2FA, OIDC and mTLS, public API, packages for 15 targets and container images |
| `v2.1` | 2026-12 | Server capacity measured with 500 simulated agents, optional agent signing key in the TPM 2.0, custody, settings and exports screens, collection plans and TAXII 2.1 |

## Planned

### Open core (2.1.x)

After `v2.1`, the open core receives security updates, fixes and compatibility with new systems. New features go to the commercial version, starting at 3.0.

### Commercial modules (3.0)

- [ ] **High availability**
- [ ] **Host fields and groups**
- [ ] **Native Kubernetes support**
- [ ] **Local LLM-assisted triage and turnkey appliance**
- [ ] **Complete data output for SIEM, SOAR and ticketing tools, with an integration guide**

The core remains open under `AGPL-3.0-only` and focused on Linux. Enterprise modules may be offered under a commercial license.
