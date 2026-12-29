# Analyst and Web Interface Manual

> Complete operational guide to the Sys-Inspector `v2.1.0` web dashboard screens, covering unified navigation, internationalization (`pt-BR` and `en-US`), WCAG 2.2 AA accessibility, host triage, tabbed forensic report reading, timeline, capture comparison, OpenSCAP compliance, cryptographic custody, reporting engine, and administration.

**Language / Idioma:** English | [Português](../pt-BR/interface-do-relatorio.md)

| Field | Value |
| --- | --- |
| Project | Sys-Inspector (`AGPL-3.0-only`; eBPF probes under `GPL-2.0-only OR AGPL-3.0-only`) |
| Author | Mario Luz |
| Codebase version | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Document version | `2.3` |
| Date | 2026-12-23 |
| Status | Published (`v2.1.0`) |

## Revision History

| Version | Date | Author | Changes |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Initial Analyst and Web Interface Manual synchronized with `v2.0.0` (`a887d8a`), including unified top bar (`estilo_comum.py`), WCAG 2.2 AA, full i18n (`pt-BR`/`en-US`), `/custodia`, `/relatorios`, `/saude`, `/fontes`, `/retencao`, the OpenSCAP Compliance view, and explicit placeholders for `v2.0.0` screenshots. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Custody screen for all hosts, Settings and Reference machine; Calendar tabs, host / day / hour / capture path, go to date and time, 10-minute bands, inferred events, vulnerability with no fixed version and finding titles in the language of the screen. Synchronized to `v2.1.0`: version numbers, container images and release files updated. |

## Related Documents

The table below points to the technical details underlying the information shown in the web interface.

| Document | Relationship to this manual |
| --- | --- |
| [Forensic Methodology, Capture Methods, and Chain of Custody](forensic-methodology-and-capture.md) | Explains the origin of the 31 risk bits, the 18 detection modules, confidence/custody levels, and signature/TSA verification. |
| [Standards, Frameworks, and Vulnerability Coverage Matrix](standards-compliance.md) | Details OVAL/EPSS/KEV prioritization rules, the four regulatory mapping states, and compliance boundaries. |
| [Reporting Engine Catalog and Architecture](reporting-engine.md) | Complete catalog of the 28 items accessible at `/relatorios` and via `--report`. |
| [Security Teams, Roles, and Use Cases Guide](teams-and-use-cases.md) | Shows how each team uses these screens in the operational cycle. |

---

## Table of Contents

1. [Access, Language (`pt-BR` / `en-US`), WCAG 2.2 AA Accessibility, and Top Bar](#1-access-language-pt-br--en-us-wcag-22-aa-accessibility-and-top-bar)
2. [Main Hosts Screen (Manager)](#2-main-hosts-screen-manager)
3. [Host Report (`/agent/{uuid}`) and Reading Contract](#3-host-report-agentuuid-and-reading-contract)
4. [Executive View (`/executivo/{uuid}`), 3-Layer View (`/normas/{uuid}`), and Packages/SBOM (`/pacotes/{uuid}`)](#4-executive-view-executivouuid-3-layer-view-normasuuid-and-packagessbom-pacotesuuid)
5. [Timeline (`/timeline`), Calendar (`/calendario`), History (`/history/{uuid}`), and Diff (`/diff/`)](#5-timeline-timeline-calendar-calendario-history-historyuuid-and-diff-diff)
6. [OpenSCAP Compliance, Custody (`/custodia`), and Reporting Engine (`/relatorios`)](#6-openscap-compliance-custody-custodia-and-reporting-engine-relatorios)
7. [Operational and Administrative Screens (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)](#7-operational-and-administrative-screens-saude-fontes-retencao-log-conta-admin)
8. [v2.1.0 Screenshots](#8-v210-screenshots)

---

## 1. Access, Language (`pt-BR` / `en-US`), WCAG 2.2 AA Accessibility, and Top Bar

Dashboard access always happens over HTTPS with mandatory login at `/login` (local user with strong password `>= 12` characters and optional TOTP second factor, or corporate OIDC login button). Every server page shares a common stylesheet and unified top bar (`src/exporters/estilo_comum.py`), with three cross-cutting guarantees introduced in `v2.0.0`:

- **Full internationalization (`PT` / `EN`):** all labels, menus, alerts, auxiliary screens, and the host report come from a single catalog in `pt-BR` and `en-US` (switchable via the `PT`/`EN` selector in the top bar, `si_lang` cookie, `?lang=` query parameter, or `Accept-Language` header). Data collected from hosts is never translated, and CSV/JSON exports preserve raw values.
- **WCAG 2.2 AA accessibility:** minimum `4.5:1` contrast checked by automated tests across all literal colors and CSS variables (`var(--...)`) in `src/`, keyboard navigation, and closing help tooltips with the `Escape` key.
- **Three explicit states per data item ([D-020](architecture-decisions.md#5-d-020-every-field-always-visible-in-three-explicit-states)):** no table cell displays an empty dash; every field states the observed value, `"nada encontrado"` (nothing found), or the reason for absence (`"nao capturado"`, `"sem captura"`, `"sem base"`).

![Login screen v2.1.0](../Capturas/v2.1.0/en/00_login_cartao.png)

---

## 2. Main Hosts Screen (Manager)

The root route (`/`) lists all known agents with text filters, tags (`ambiente`, `criticidade`, `dono`), alert state, an option to hide inactive agents, and clickable column sorting. Key operational features include:

- **Collapse/expand all hosts:** a single arrow next to `Hostname / UUID` toggles between compact view (one row per host with full severity badges) and detailed view.
- **Context badges:** show the active eBPF engine (`CO-RE` or `BCC`), container execution (`SI_EM_CONTEINER=1`), last contact status, and maximum observed severity (only `Medium` or higher findings trigger an alert).
- **Waiting key notice:** when an agent shows up with another signing key, the Manager shows a notice with the link to the **Custody** screen, and the **Custody** menu item shows how many are waiting.
- **Command queue and actions:** allows queuing the five closed commands (`collect`, `scap`, `cadence`, `restart`, and `chaos` according to RBAC role), with a warning before queuing for a silent agent, step-by-step progress (*stepper*), and individual or batch cancellation.

![Hosts screen v2.1.0 (silent agents and contact state)](../Capturas/v2.1.0/en/01_hosts.png)

---

## 3. Host Report (`/agent/{uuid}`) and Reading Contract

Right below the menu is the title with the host, followed by the path **host / day / hour / capture**, where each part is a link.

When opening a host, the navigation bar lets the analyst switch between previous, next, and latest captures (`capture N of M`), displaying the capture type (`completa`, `cenario de teste`, or `ociosa`) and the download button for the **standalone HTML report** (produced without the navigation bar for offline forensic archiving).

The same bar has:

- **Go to date and time:** opens the capture closest to the given moment.
- **Compare:** opens the comparison with the previous capture.
- **Before the scenario:** compares a test scenario capture with the last capture before it.
- **Reference machine:** compares the host with a chosen capture of another machine (section 5).

The titles of the findings and of the events show in the language of the screen. The stored data does not change: the translation is for display only, and the export keeps the original text.

The report structures the investigation into dedicated tabs and follows the reading strip **Findings -> Processes -> ATT&CK**:

1. **Findings:** list ordered by severity (`Critical` to `Info`), each item carrying a confidence badge (`confirmed`, `probable`, `heuristic`), custody level (`none`, `metadata`, `hash`, `full`), bidirectional pivot to the process in the tree, pivot to the MITRE ATT&CK technique, and an **Analysis referral** block (`referral`) when the finding requires benchtop collection.
2. **Process Tree:** resizable columns, sticky header with two-axis scrolling, recursive alert propagation from children to ancestors, `[SSH]`, `[SUDO]`, `[UNSAFE]`, `[NET ERR]` badges, and a detailed panel decoding the 31 risk bits.
3. **Vulnerabilities (OVAL):** cross-references installed packages against multi-distribution OVAL feeds, CVSS v3.1/v4.0 (with vector tooltip), EPSS, and CISA KEV, grouped by contextual priority (`imediata`, `alta`, `planejar`, `conferir`), highlighting `em_uso`, `escuta` listening ports, and `copias_apagadas` (services requiring restart). A vulnerable package with no published fix shows as "no fixed version", up to 1,000 rows on the page; the rest is counted there and fully listed in the vulnerability report.
4. **Collection and Custody:** displays the 8 measured requirements (`standards.py`), `rsa-pss-sha256` signature status verified against `agent_signing_keys`, RFC 3161 timestamp status (`custody.tsa`), clock offset (`clock_offset`), and individual outcomes for each collector and detection module.
5. **Controls and Standards:** lists MITRE D3FEND countermeasures (with official names), direct controls (NIST SP 800-53r5, CIS v8.1.2), indirect mappings via NIST OLIR (CSF 2.0, ISO/IEC 27001:2022, PCI DSS), and dedicated **LGPD** and **GDPR** sections.

![Host Report: Findings tab v2.1.0](../Capturas/v2.1.0/en/07_relatorio_achados.png)

![Host Report: Process Tree tab v2.1.0](../Capturas/v2.1.0/en/08_relatorio_processos.png)

![Host Report: Collection and Custody tab v2.1.0](../Capturas/v2.1.0/en/10_relatorio_custodia.png)

---

## 4. Executive View (`/executivo/{uuid}`), 3-Layer View (`/normas/{uuid}`), and Packages/SBOM (`/pacotes/{uuid}`)

Three complementary per-host pages serve specific audiences without requiring navigation through the full process tree:

- **Executive View (`/executivo/<uuid>`):** management summary of a capture in clear language for fast decision-making.
- **3-Layer View (`/normas/<uuid>`, `src/exporters/visao_tres_camadas.py`):** combines observed behavior (MITRE ATT&CK/D3FEND), execution-prioritized vulnerabilities (OVAL/EPSS/KEV), and host **OpenSCAP** compliance results on a single page.
- **Packages and SBOM (`/pacotes/<uuid>` and `/sbom/<uuid>`):** displays the complete package inventory (RPM or `dpkg`), versions, signatures, and associated processes, offering direct SBOM download in **CycloneDX 1.5** and **SPDX 2.3** JSON.

![Three-Layer View v2.1.0](../Capturas/v2.1.0/en/15_visao_tres_camadas.png)

![Packages and SBOM v2.1.0](../Capturas/v2.1.0/en/16_pacotes_sbom.png)

---

## 5. Timeline (`/timeline`), Calendar (`/calendario`), History (`/history/{uuid}`), and Diff (`/diff/`)

For temporal investigation and threat hunting across multiple servers:

Both views are tabs of a single menu item, **Calendar**, and keep the host filter when switching between them.

- **Timeline (`/timeline`):** paginated stream consolidating events and findings across all hosts (including `journald`/`auditd` logs from the window when enabled), ordered by `clock_offset`-corrected timestamp and displaying two timestamps per fact. Each open hour shows up to 20,000 events, in 10-minute bands. An event marked as inferred was not measured at an instant: it comes from comparing two consecutive captures (a process that ended, that changed its command line or executable, a finding that stopped showing) and shows the interval between them. When the collector of the finding did not finish the reading in the newer capture, the event says "finding not checked", with the reason, and not that it is gone. When only some folders could not be read, this holds only for a finding inside one of them; the others are still new or gone. The finding that waits for a complete reading is kept only in the memory of the server: if the server restarts in that interval, the disappearance of that finding does not become an event of the timeline. The comparison of two complete captures, one from before and one from after, still shows that it is gone.
- **Calendar (`/calendario`):** global and per-host monthly view with a 24-hour strip per day, grouping consecutive identical captures, with a clear legend of colors and markers.
- **History (`/history/<uuid>`) and Diff (`/diff/`):** compares two complete captures from the same host, separating the processes that appeared, vanished or changed (executable, owner, parent process or command line) from the new findings and the ones that stopped appearing. A finding whose collector did not finish the reading in one of the two captures goes in a section of its own, with the reason: it is not possible to say whether it is gone or new. Everything opens its detail: the capture, the section, the process in the tree of the capture where it exists, and the finding. The filters hide kernel threads and what has no risk.
- **Reference machine (`/referencia/<uuid>`):** compares the host with a capture of another machine, chosen by the analyst. Who chose it, when, and the digest of the capture are kept and checked. One row per kind of data (packages, listening ports by program, enabled services, local accounts and scheduled tasks), with the count and the list of what differs.

![Timeline v2.1.0](../Capturas/v2.1.0/en/02_timeline.png)

![Per-Host Calendar v2.1.0](../Capturas/v2.1.0/en/03_calendario.png)

![Capture Comparison v2.1.0](../Capturas/v2.1.0/en/25_host_diff.png)

---

## 6. OpenSCAP Compliance, Custody (`/custodia`), and Reporting Engine (`/relatorios`)

Three central screens consolidated in `v2.0.0` serve auditing, digital forensics, and governance:

- **OpenSCAP Compliance (on the host page):** displays a visual summary of rules (`pass`, `fail`, `notapplicable`), table of failed rules, XCCDF profile selector, compact drift calculation between runs (`ScapStore`), a clear warning when the host's SCAP content belongs to another OS version, and download buttons for remediation scripts (`bash`/`ansible`, named with host, date, and UUID, never executed by the tool).
- **Custody (`/custodia`, Custody menu item):** one row per agent. Those that showed up with another signing key come first, with both fingerprints and the **Approve** and **Refuse** buttons (administrator only). A refused key does not ask for approval again, and its captures stay marked. The host name opens its chain.
- **Chain of custody of the host (`/custodia/<uuid>`):** presents the consolidated chain-of-custody status per host (`GENESIS`, `previous_digest` links, `rsa-pss-sha256` signature integrity against `agent_signing_keys`, pending keys or `key_mismatch` flags, and RFC 3161 timestamp status).
- **Reporting Engine (`/relatorios`):** interactive catalog of the **28 reports** grouped by purpose (Management, GRC, SOC, Vulnerabilities, Operations, Forensics, and Exchange), with filters by agent, tags (`ambiente`, `criticidade`, `dono`), time range (`desde`/`ate`), and SCAP profile, generating output in **HTML**, **CSV**, **JSON**, or exchange attachments (**STIX 2.1**, **OCSF 1.1**, **CASE/UCO**).

![OpenSCAP Compliance v2.1.0](../Capturas/v2.1.0/en/18_conformidade_geral.png)

![Chain of Custody v2.1.0](../Capturas/v2.1.0/en/17_custodia_host.png)

![Reports Portal v2.1.0](../Capturas/v2.1.0/en/14_relatorios_portal.png)

---

## 7. Operational and Administrative Screens (`/saude`, `/fontes`, `/retencao`, `/log`, `/conta`, `/admin/*`)

The table below summarizes the auxiliary operational and administrative screens, respecting the authenticated user's RBAC role.

| Route | Minimum role | Operational purpose |
| --- | :---: | --- |
| `/saude` | `auditor` | Server health, last agent contact in columns, with the capture delivery of each host (delay and captures lost before delivery), ingestion queue, SIEM drop metrics (`siem_events_dropped_total`), and link to `/metrics`. |
| `/fontes` | `auditor` | Status, dates, item counts, and disk paths of vulnerability (`vuln/`) and control (`controles/`) databases. |
| `/log` | `auditor` | Auditable history of the command queue with state filtering directly in the database. |
| `/cenarios` | `analista` | Calibration results of test scenarios (`chaos_maker`) grouped by track, comparing expected versus detected markers and techniques. |
| `/planos` | `auditor` views, `analista` creates and cancels | Collection plan: captures scheduled for a while or once a day, with the estimate of space and load, progress per host and lost captures. |
| `/exportacao` | `auditor` | Every format to download, for one host or for all, and the state of each automatic output. |
| `/retencao` | `admin` | Storage usage by capture type (`full`, `chaos`, `idle`), retention policy adjustment, and on-demand tombstone (`TOMBSTONE`) cleanup. |
| `/configuracoes` | `admin` | RFC 3161 timestamp, retention, export destinations and alerts: value in force, effect of each option, check before applying, confirmation with the password, history and undo. It also shows what only changes in the server file and how. See section 5.4 of the [Installation Guide](installation-configuration-guide.md#54-settings-screen). |
| `/conta` | All | Password change, **TOTP** 2FA activation/deactivation (with SVG QR code), and creation/revocation of personal tokens (`si_...`) for the `/api/pub/v1/` public API. |
| `/admin/usuarios` | `admin` | User creation, role editing (`admin`, `analista`, `auditor`), account locking, and session revocation. |
| `/admin/certificados` | `admin` | Issuance of one-time mTLS enrollment tokens (optionally bound to one agent UUID; an agent already registered needs a bound token), viewing active agent certificates, and tracking renewals. |

![Server Health v2.1.0](../Capturas/v2.1.0/en/22_saude.png)

![User Account v2.1.0](../Capturas/v2.1.0/en/23_conta.png)

---

## 8. v2.1.0 Screenshots

The screenshots linked above are stored in `docs/Capturas/v2.1.0/en/` (with `pt-BR` parity in `docs/Capturas/v2.1.0/pt-BR/`) at `1280x800` resolution, using exclusively lab data and the `v2.1.0` WCAG 2.2 AA theme.
