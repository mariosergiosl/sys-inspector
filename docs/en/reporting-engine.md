# Reporting Engine Catalog and Architecture

> Complete specification of the `src/reports/` module introduced in `v2.0.0`: generation architecture, output formats (HTML, formula-safe CSV, JSON with cryptographic digest, and exchange attachments), complete catalog of all 28 reports mapped by group, audience, standards, and filters, operation in the `/relatorios` screen, and CLI automation (`--report` and `--report-index`).

**Language / Idioma:** English | [Português](../pt-BR/motor-de-relatorios.md)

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
| 2.0 | 2026-12-08 | Mario Luz | Creation of the official Reporting Engine documentation (`src/reports/`) for `v2.0.0` (`a887d8a`), cataloging all 28 `CATALOGO` items, output formats, security/custody guarantees, and `--report` / `--report-index` CLI usage. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |

## Related documents

The table below connects this catalog to the other documents in the suite.

| Document | Relationship to this catalog |
| --- | --- |
| [Analyst and Web Interface Manual](report-interface.md) | Describes navigation through `/relatorios` and the per-host pages referenced by individual reports. |
| [Standards, Frameworks, and Vulnerabilities Coverage Matrix](standards-compliance.md) | Details the standards (NIST, CIS, ISO, PCI DSS, LGPD, GDPR, RFC 3227, CPP, OVAL, OpenSCAP) cited across the 28 reports. |
| [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) | Shows how each team (Blue, Red, Gray, Executive, GRC, Ops, and Forensics) consumes reports in daily routines. |
| [Public API and SIEM/SOAR Integrations Reference](api-and-integrations.md) | Complements the exchange reports (`stix`, `ocsf`, `case_uco`) with the REST API and Syslog CEF. |

---

## Table of contents

1. [Engine architecture (`src/reports/`) and security guarantees](#1-engine-architecture-srcreports-and-security-guarantees)
2. [Output formats and export protection](#2-output-formats-and-export-protection)
3. [Complete catalog of the 28 reports (`CATALOGO`)](#3-complete-catalog-of-the-28-reports-catalogo)
4. [Command-line usage (`--report` and `--report-index`)](#4-command-line-usage---report-and---report-index)
5. [References](#5-references)

---

## 1. Engine architecture (`src/reports/`) and security guarantees

The reporting engine strictly separates catalog definition, data querying, intermediate model, and output rendering across five dedicated modules:

- **`src/reports/catalogo.py`:** declares the single `CATALOGO` registry with `28` items, each specifying `chave`, `titulo`, `grupo` (`gestao`, `grc`, `soc`, `vuln`, `ops`, `pericia`, `troca`), `filtros`, `decifra` (whether the report needs to decrypt payloads or runs solely over cleartext indexes), `normas`, `times`, and `para_que`.
- **`src/reports/fontes.py`:** implements collection and aggregation queries over SQLite or PostgreSQL, honoring filters by agent, labels (`ambiente`, `criticidade`, `dono`), time window (`desde`, `ate`), and OpenSCAP profile (`perfil`).
- **`src/reports/modelo.py`:** normalized structure of sections, indicators, and tables passed to formatters.
- **`src/reports/saidas.py`:** renders final outputs (`html`, `csv`, `json`, and `stix`, `ocsf`, `case_uco` attachments) with `SHA-256` cryptographic digest computation.
- **`src/reports/indice.py` and `src/controllers/tela_relatorios.py`:** maintain the cleartext index (enabling fast trend and overview reports without decrypting hundreds of captures) and serve the `/relatorios` interface with the same WCAG 2.2 AA accessible CSS (`estilo_comum.py`).

**Three security and governance rules applied to every report:**

1. **Explicit, audited decryption:** reports with `decifra = False` operate solely on metadata and cleartext indexes (working even when the server does not hold the analyst private key); reports with `decifra = True` log every opening into the chained nominal trail of `src/core/acessos.py`.
2. **RBAC access control:** any authenticated role (`auditor`, `analista`, `admin`) can generate read-only reports, with no access to destructive commands.
3. **Output integrity:** every generated artifact carries a verifiable `SHA-256` digest, and every CSV table passes through formula-injection protection (`celula_segura_csv`).

---

## 2. Output formats and export protection

The table below summarizes the formats supported by `src/reports/saidas.py`.

| Format (`--report-format`) | Recommended use | Guarantees implemented |
| --- | --- | --- |
| `html` (default) | Human reading, executive presentation, offline archiving, and printing | Self-contained file with WCAG 2.2 AA CSS (`estilo_comum.py`), enforcing `TETO_LINHAS_HTML` to keep the browser responsive. |
| `csv` | Spreadsheets, BI, and external cross-referencing | UTF-8 with `BOM` for spreadsheet compatibility, neutralization of cells starting with `=`, `+`, `-`, `@` (`celula_segura_csv`), and source-language strings (without translating collected data). |
| `json` | Automation, scripts, and structured archiving | Normalized structure with generation metadata, applied filters, and `SHA-256` cryptographic digest. |
| Attachments (`stix`, `ocsf`, `case_uco`) | Technical exchange | Available on `troca` group reports (`stix` in STIX 2.1, `ocsf` in OCSF 1.1 JSON Lines, `case_uco` in CASE/UCO JSON-LD with `DigitalSignatureInfoFacet`). |

---

## 3. Complete catalog of the 28 reports (`CATALOGO`)

The `28` items in `src/reports/catalogo.py` span seven functional groups. Four single-host items (`executivo`, `comparacao`, `tres_camadas`, and `pericial`) redirect to the host's dedicated route; the other `24` are generated directly by the multi-host engine in `/relatorios` and via `--report`.

| # | Key | Group | Title | Decrypts | Primary teams | Associated standards and frameworks |
| :---: | --- | --- | --- | :---: | --- | --- |
| 01 | `panorama` | `gestao` | Executive risk overview | No | Gray Team, Executive | NIST CSF 2.0, ISO/IEC 27001, CIS v8 |
| 02 | `placar` | `gestao` | Scoreboard by group, owner, and environment | No | Gray Team, Executive | NIST CSF 2.0, ISO/IEC 27001 |
| 03 | `executivo` | `gestao` | Single-capture executive report (`/executivo/<uuid>`) | Yes | Executive | NIST SP 800-86, RFC 3227 |
| 04 | `conformidade` | `grc` | Multi-host OpenSCAP compliance and drift | No | Red Team, Gray Team, GRC | OpenSCAP XCCDF, CIS Benchmarks, DISA STIG |
| 05 | `controles` | `grc` | Matrix of touched controls | No | Gray Team, GRC | MITRE ATT&CK, NIST SP 800-53, CIS v8, CSF 2.0, ISO/IEC 27001, PCI DSS, LGPD, GDPR |
| 06 | `acessos` | `grc` | Evidence access audit | No | Gray Team, GRC | RFC 3227, ISO/IEC 27001 A.8.15, NIST SP 800-92, CPP art. 158 |
| 07 | `software` | `grc` | Multi-host software inventory and SBOM | Yes | Gray Team, GRC | CycloneDX 1.5, SPDX 2.3, NTIA SBOM, ISO/IEC 27001 |
| 08 | `endurecimento` | `grc` | Kernel hardening and local accounts | Yes | Blue, Red, Gray Team, GRC | CIS Benchmarks, NIST SP 800-53, PCI DSS |
| 09 | `incidente` | `grc` | Inputs for incident notification | Yes | Gray Team, GRC | LGPD, GDPR, ISO/IEC 27043 |
| 10 | `correlacao` | `soc` | Cross-host correlation and campaigns | No | Blue Team | MITRE ATT&CK, NIST SP 800-86 |
| 11 | `attck` | `soc` | ATT&CK heatmap and D3FEND countermeasures | No | Blue Team, Red Team | MITRE ATT&CK, MITRE D3FEND |
| 12 | `comparacao` | `soc` | Comparison of two captures (`/history/<uuid>`) | Yes | Blue Team | NIST SP 800-86, ISO/IEC 27042 |
| 13 | `tres_camadas` | `soc` | Three-layer view (`/normas/<uuid>`) | Yes | Blue Team, Gray Team | MITRE ATT&CK, CVE, OpenSCAP, NIST SP 800-53, CIS v8, RFC 3227 |
| 14 | `persistencia` | `soc` | Persistence, rootkits, privileges, and memory across hosts | No | Blue Team, Red Team | MITRE ATT&CK |
| 15 | `stix` | `troca` | Multi-host STIX (`stix` attachment) | Yes | Blue Team | OASIS STIX 2.1 |
| 16 | `vulnerabilidades` | `vuln` | Runtime-based vulnerability prioritization (with approximate SSVC) | Yes | Blue Team, Red Team | OVAL, CVE, CVSS, FIRST EPSS, CISA KEV, SSVC |
| 17 | `reiniciar` | `vuln` | Services needing restart after update | Yes | Blue Team | ISO/IEC 27001 A.8.8 |
| 18 | `integridade` | `vuln` | Package integrity and supply chain | Yes | Blue Team | ISO/IEC 27001 A.8.9, NIST SP 800-53 SI-7 |
| 19 | `evolucao` | `vuln` | Vulnerability trends over time | No | Blue Team | NIST CSF 2.0, CIS v8 |
| 20 | `saude` | `ops` | Agent health and coverage | No | Blue Team, Ops | NIST SP 800-92, RFC 3227 |
| 21 | `recursos` | `ops` | Host resource trends (CPU and memory) | No | Ops | Operational (capacity) |
| 22 | `operacao` | `ops` | Server operation and retention | No | Ops | NIST SP 800-92 |
| 23 | `comandos` | `ops` | Remote commands and scenario calibration | No | Blue, Red, Gray Team, Ops | ISO/IEC 27042 |
| 24 | `pericial` | `pericia` | Single-capture forensic report (`/agent/<uuid>`) | Yes | Forensics | RFC 3227, ISO/IEC 27037, ISO/IEC 27042, NIST SP 800-86, CPP art. 158 |
| 25 | `custodia` | `pericia` | Series chain-of-custody certificate | No | Gray Team, Forensics | RFC 3227, ISO/IEC 27037, CPP art. 158 |
| 26 | `linha_do_tempo` | `pericia` | Adjusted forensic timeline | No | Gray Team, Forensics | RFC 3227, NIST SP 800-86, ISO/IEC 27042 |
| 27 | `ocsf` | `troca` | OCSF events (`ocsf` attachment, JSON Lines) | No | Blue Team | OCSF 1.1 |
| 28 | `case_uco` | `troca` | CASE/UCO provenance (`case_uco` attachment, JSON-LD) | No | Gray Team, Forensics | CASE/UCO (`DigitalSignatureInfoFacet`) |

---

## 4. Command-line usage (`--report` and `--report-index`)

All reports generated by the engine can be automated in scheduled routines or administrative scripts via `main.py`:

```bash
# List all 28 available catalog keys
sudo sys-inspector --mode server --report-list

# Rebuild or update the cleartext reporting index
sudo sys-inspector --mode server --report-index

# Generate executive overview in HTML filtered by environment and criticality
sudo sys-inspector --mode server --report panorama \
  --report-format html \
  --report-filter ambiente=servidores \
  --report-filter criticidade=alta \
  --report-output /tmp/panorama.html

# Export custody certificate in JSON and provenance in CASE/UCO
sudo sys-inspector --mode server --report custodia --report-format json --report-output /tmp/custodia.json
sudo sys-inspector --mode server --report case_uco --report-format case_uco --report-output /tmp/proveniencia.jsonld
```

---

## 5. References

- **CASE / UCO (Cyber-investigation Analysis Standard Expression):** <https://caseontology.org/>
- **OWASP CycloneDX 1.5:** <https://cyclonedx.org/specification/overview/>
- **SPDX 2.3 (ISO/IEC 5962:2021):** <https://spdx.github.io/spdx-spec/v2.3/>
- **MITRE ATT&CK Enterprise:** <https://attack.mitre.org/>
- **MITRE D3FEND:** <https://d3fend.mitre.org/>
- **NIST SP 800-53 Rev. 5:** <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>
- **CIS Critical Security Controls v8.1:** <https://www.cisecurity.org/controls>
- **LGPD (Brazilian Law 13.709/2018):** <https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm>
- **GDPR (Regulation EU 2016/679):** <https://eur-lex.europa.eu/eli/reg/2016/679/oj>
