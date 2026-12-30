# Public API and SIEM/SOAR Integrations Reference

> Complete specification of Sys-Inspector `v2.1.0` integration interfaces: read-only public REST API (`/api/pub/v1/`), asynchronous Syslog CEF output (RFC 5424), STIX 2.1 threat intelligence export, OCSF 1.1 events (JSON Lines), CASE/UCO forensic provenance (JSON-LD with `DigitalSignatureInfoFacet`), SBOM (CycloneDX 1.5 and SPDX 2.3), Prometheus metrics (`/metrics`), and sanitized alerts.

**Language / Idioma:** English | [Português](../pt-BR/api-e-integracoes.md)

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
| 2.0 | 2026-12-08 | Mario Luz | Creation of the Public API and Integrations Reference for `v2.0.0` (`a887d8a`), covering `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`), SBOM, Prometheus `/metrics`, and external alerts. |
| 2.1 | 2026-12-17 | Mario Luz | Synchronized to `v2.0.2`: same features as `v2.0.0`; version numbers, OBS targets, container images and release files updated. |
| 2.2 | 2026-12-18 | Mario Luz | Synchronized to `v2.0.3`: option checks of the container entrypoints and the agents entry bundle fixed; version numbers, container images and release files updated. |
| 2.3 | 2026-12-23 | Mario Luz | Synchronized to `v2.1.0`: version numbers, container images and release files updated. |

## Related documents

The table below guides consultation of complementary documents covering security, reporting, and networking.

| Document | Relationship to this reference |
| --- | --- |
| [Reporting Engine Catalog and Architecture](reporting-engine.md) | Details the `stix`, `ocsf`, and `case_uco` exchange reports within the 28 items of `src/reports/`. |
| [Architecture, Security, and Threat Model Dossier](security-and-auditing.md) | Documents the RBAC model, access log (`acessos.py`), mandatory TLS, and HTTP controls applied to the APIs. |
| [Infrastructure, Requirements, Networking, Directories, and Sizing Guide](infrastructure-requirements-and-sizing.md) | Lists ports (`8080`/`8443`, `514`, `443`) and secret file paths (`siem.ca_file`, `notify.telegram_token_file`). |

---

## Table of contents

1. [Read-only public REST API (`/api/pub/v1/`)](#1-read-only-public-rest-api-apipubv1)
2. [Syslog CEF output for SIEM (RFC 5424)](#2-syslog-cef-output-for-siem-rfc-5424)
3. [Exchange exporters: STIX 2.1, OCSF 1.1, CASE/UCO, and SBOM](#3-exchange-exporters-stix-21-ocsf-11-caseuco-and-sbom)
4. [Prometheus metrics (`/metrics`)](#4-prometheus-metrics-metrics)
5. [Sanitized external alerts (Telegram and Webhook)](#5-sanitized-external-alerts-telegram-and-webhook)
6. [Limits and planned evolution (upcoming releases (Open Core))](#6-limits-and-planned-evolution-upcoming-releases-open-core)
7. [References](#7-references)

---

## 1. Read-only public REST API (`/api/pub/v1/`)

Implemented in `src/controllers/api_publica.py`, the public API exposes JSON data exclusively over HTTPS (`TLS >= 1.2`) in **read-only** mode. There is no public endpoint for triggering commands or changing configuration.

### 1.1 Authentication, RBAC, and access auditing

- **Personal token:** every request requires the `Authorization: Bearer si_<token>` header. Tokens are created and revoked by the user on the `/conta` page and inherit the full RBAC role (`auditor`, `analista`, or `admin`) of the owning account.
- **Limits per user:** 20 valid tokens, 300 requests per minute over all the tokens of the user, and two readings of `/findings` at a time. Above them the answer is `429`, with `Retry-After` in seconds. One user does not spend the share of another.
- **Mandatory nominal trail:** every query that decrypts capture content (such as `/captures/<id>` and `/findings`) writes a `SHA-256`-chained entry to `src/core/acessos.py`, identical to web dashboard reads.
- **Protection limits:** `LIMITE_PADRAO = 50`, `LIMITE_MAXIMO = 500`, `HOSTS_POR_CONSULTA = 50` (prevents bulk decryption in a single call), and `JANELA_PADRAO = 86400` seconds (`24` hours).

### 1.2 Available endpoints

The table below specifies the four routes under `/api/pub/v1/`.

| Method and Route | Query parameters | JSON response |
| --- | --- | --- |
| `GET /api/pub/v1/hosts` | None | List of known hosts, UUID, labels, last contact, and status of the latest capture. |
| `GET /api/pub/v1/captures` | `agent`, `since`, `until`, `limit` (`<= 500`) | Capture metadata for the requested time window (without decrypting payloads). |
| `GET /api/pub/v1/captures/<id>` | None | Metadata and normalized list of findings for the specific capture (records access in `acessos.py`). |
| `GET /api/pub/v1/findings` | `agent`, `min_severity` (`Info`, `Low`, `Medium`, `High`, `Critical`) | Findings from the latest capture of each filtered host (up to `50` hosts per query; records access in `acessos.py`). |

**Example query using `curl`:**

```bash
curl -sS --cacert /etc/sys-inspector/server_cert.pem \
  -H "Authorization: Bearer si_SEU_TOKEN" \
  "https://127.0.0.1:8443/api/pub/v1/findings?min_severity=High"
```

---

## 2. Syslog CEF output for SIEM (RFC 5424)

Implemented in `src/core/saida_cef.py` and disabled by default (`siem.enabled: false`), this output forwards findings in **CEF** (*Common Event Format*) over Syslog RFC 5424 to corporate SIEMs (QRadar, ArcSight, Splunk, Wazuh, Graylog, Sentinel via collector).

Configuration resides in the `siem:` block of `/etc/sys-inspector/config-server.yaml`:

```yaml
siem:
  enabled: true
  host: "siem.exemplo.interno"
  port: 514
  protocol: "tls"          # udp, tcp or tls
  min_severity: "Medium"   # Low, Medium, High or Critical
  repeat_window: 3600      # deduplication of the same finding on the same host (s)
  facility: "local4"
  ca_file: "/etc/sys-inspector/siem-ca.pem"
  verify_tls: true
```

Delivery runs on a dedicated asynchronous queue (`1,000` events in memory) so it never blocks agent ingestion. When the SIEM is unreachable, the server applies exponential backoff from `5 s` up to `300 s` and tracks overflow drops in the `siem_events_dropped_total` metric (exposed on `/metrics` and on the `/saude` page).

### 2.1 Outputs with a queue in the database (`exports:`)

> Available from `2.1.0` on.

The `exports:` section sends new findings to several destinations at the same time. Each capture with a new finding enters a queue in the database once, and each destination keeps its own place in it: a stopped destination delays only itself, and restarting the server loses nothing. The queue keeps only the identification of the finding; the content stays encrypted in the capture and is opened at sending time.

| `type` | What it receives | Own fields |
| --- | --- | --- |
| `webhook` | Signed JSON, one request per capture | `url`, `secret_file` |
| `splunk` | OCSF events through the HTTP Event Collector | `url`, `secret_file` (token), `index`, `sourcetype` |
| `elastic` | OCSF events through the `_bulk` API | `url`, `secret_file` (API key), `index` |
| `otlp` | OpenTelemetry log records (OTLP over HTTP, in JSON) | `url`, `secret_file` and `secret_header`, if the collector asks |
| `email` | Summary, with the capture address | `host`, `port`, `security` (`starttls` or `tls`), `username`, `secret_file`, `from`, `to` |
| `syslog` | LEEF 2.0 (QRadar) or CEF | `host`, `port`, `protocol`, `format` (`leef` or `cef`), `facility` |
| `gelf` | Graylog GELF messages, over HTTP | `url` |
| `taxii` | Nothing is sent: the other program fetches from `/taxii2/` | `title`, `keep_days` |

All of them accept `name` (mandatory and unique), `min_severity` (default `High`), `ca_file` and `enabled`. The `conf/config.yaml` file has an example of each.

- **Transport:** HTTPS or TLS with the certificate checked. HTTP without TLS is accepted only to the same machine (`127.0.0.1`), where a local collector usually is. Syslog over `udp` or `tcp` goes in clear text; prefer `tls`.
- **New attempt:** after `5 s`, doubling up to `300 s`, or the time the destination asks for in `Retry-After`. What was not delivered in `max_age_hours` (`72`) is dropped and counted.
- **At least once delivery:** if the answer is lost, the finding goes again with the same identifier (`<capture>-<fingerprint>`), so the destination can discard the repeated one. Elasticsearch does it by itself.
- **Content:** webhook, e-mail and TAXII carry title, severity, technique and capture address. Splunk, Elasticsearch, OpenTelemetry, syslog and GELF also carry the description and the target, which may contain host paths.
- **Follow-up:** **Exports** screen (`/exportacao`) and `sysinspector_export_*` metrics, per destination.

### 2.2 Checking the signed webhook

The body follows the `sys-inspector.findings.v1` schema: `host`, `agent_id`, `capture_id`, `capture_url`, `time`, `count`, `text` and `findings[]`, each with `id`, `severity`, `title`, `technique`, `category`, `source` and `confidence`. The `X-SysInspector-Signature` header has `sha256=` and the HMAC-SHA256 of `<X-SysInspector-Timestamp>.<body>`. The receiver checks the signature, refuses a time older than five minutes and refuses a signature already seen:

```python
import hashlib
import hmac
import time


def accepted(headers, body, secret, seen):
    moment = headers["X-SysInspector-Timestamp"]
    right = "sha256=" + hmac.new(secret, moment.encode() + b"." + body, hashlib.sha256).hexdigest()
    received = headers["X-SysInspector-Signature"]
    if not hmac.compare_digest(right, received) or abs(time.time() - int(moment)) > 300 or received in seen:
        return False
    seen.add(received)
    return True
```

### 2.3 TAXII 2.1 collection

With a `type: taxii` destination, the server publishes at `/taxii2/` a read-only collection with the findings in STIX 2.1. Access uses the same API token, by `Bearer` or as the HTTP Basic password (the user name is ignored), because Basic is the scheme TAXII clients have in common. A finding seen again becomes a new version of the same object, and only the last one is kept, for `keep_days` (`90`).

```bash
curl -sS --cacert /etc/sys-inspector/server_cert.pem -u "taxii:si_YOUR_TOKEN" \
  -H "Accept: application/taxii+json;version=2.1" \
  "https://127.0.0.1:8443/taxii2/findings/collections/"
```

---

## 3. Exchange exporters: STIX 2.1, OCSF 1.1, CASE/UCO, and SBOM

In addition to the REST API and Syslog CEF, Sys-Inspector `v2.1.0` exports standardized artifacts via the dashboard, reporting engine (`src/reports/`), and CLI (`--report`):

| Standard | File format | Module / Route or CLI | Primary purpose |
| --- | --- | --- | --- |
| **OASIS STIX 2.1** | JSON (`bundle`) | `src/exporters/stix.py` / `--report stix --report-format stix` | Exchange of indicators and multi-host findings for TIP platforms (MISP, OpenCTI). |
| **OCSF 1.1** | JSON Lines (`.jsonl`) | `src/reports/` / `--report ocsf --report-format ocsf` | Structured event ingestion into modern SIEMs and security data lakes. |
| **CASE / UCO** | JSON-LD | `src/reports/` / `--report case_uco --report-format case_uco` | Forensic provenance of captures, `SHA-256` digests, verified signatures, and RFC 3161 timestamps (`DigitalSignatureInfoFacet`) for DFIR tools. |
| **SBOM (CycloneDX 1.5 / SPDX 2.3)** | JSON with `purl` | `src/core/sbom.py` / `/sbom/<uuid>` and `/pacotes/<uuid>` | Per-host software inventory (`pkg:rpm` and `pkg:deb`) for vulnerability management and supply chain tracking. |

---

## 4. Prometheus metrics (`/metrics`)

The `src/core/metricas.py` module exposes operational metrics in **Prometheus** text format (also compatible with OpenTelemetry Collector) on the `GET /metrics` route of the HTTPS server. Published indicators include:

- Agent status (active, inactive, alerts by severity).
- Ingestion queue health, processed captures, and rejected captures; in the queue metric, `state` is `pending`, `done`, `failed`, `exhausted` (not stored) or `exhausted_stored` (stored, with a step pending).
- SIEM queue health (`siem_events_dropped_total`).
- Counters for the asynchronous RFC 3161 timestamping queue (when `custody.tsa.enabled: true`).

The same consolidated view appears in human-readable form on the `/saude` page.

---

## 5. Sanitized external alerts (Telegram and Webhook)

The `src/core/notify.py` module sends immediate notifications to Telegram or HTTPS webhooks whenever a capture records a finding at or above `notify.min_severity` (`High` by default). For privacy and security:

- **Strict sanitization:** external messages always omit process command lines, environment variables, file excerpts, and raw payloads, sending only host, severity, finding title, and a link to `network.public_url`.
- **Secrets in dedicated files (`0600`):** the Telegram token and chat ID are preferably read from dedicated files (`notify.telegram_token_file` and `notify.telegram_chat_file`) outside `config.yaml`.

---

## 6. Limits and planned evolution (upcoming releases (Open Core))

In `v2.1.0`, all external integrations follow open standards in **unidirectional or read-only** mode (read-only REST API, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO, SBOM, and Prometheus). A complete data output for SIEM, SOAR, and ticketing tools, with an integration guide, is planned as an optional module in **upcoming releases (Open Core)**.

---

## 7. References

- **RFC 5424 (The Syslog Protocol):** <https://datatracker.ietf.org/doc/html/rfc5424>
- **OASIS STIX 2.1 Specification:** <https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html>
- **Open Cybersecurity Schema Framework (OCSF 1.1):** <https://schema.ocsf.io/>
- **CASE / UCO (Cyber-investigation Analysis Standard Expression):** <https://caseontology.org/>
- **OWASP CycloneDX 1.5 Specification:** <https://cyclonedx.org/specification/overview/>
- **SPDX 2.3 Specification (ISO/IEC 5962:2021):** <https://spdx.github.io/spdx-spec/v2.3/>
- **Prometheus Exposition Formats:** <https://prometheus.io/docs/instrumenting/exposition_formats/>
