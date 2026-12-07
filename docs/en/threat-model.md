# Sys-Inspector threat model (STRIDE)

Language / Idioma: English | [Português](../pt-BR/modelo-de-ameacas.md)

Threats to the tool itself, organized by STRIDE (spoofing, tampering, repudiation, information disclosure, denial of
service and elevation of privilege), with the control in the code and what remains open. Applies to version 2.0.0.

## 1. Components and trust boundaries

- **Agent**: runs as root on the inspected host, loads eBPF probes and reads `/proc`, `/etc` and the package
  databases. Everything it reads comes from a host that may be compromised.
- **Server**: receives the encrypted captures, stores them in SQLite or PostgreSQL and serves the dashboard over HTTPS.
- **Analyst**: uses the dashboard in a browser and keeps the private key that decrypts the captures.
- **Identity provider** (optional): supplies the user identity through OIDC.

There are three boundaries: inspected host and agent, agent and server (network), browser and server (network).

## 2. Threats and controls

| Category | Threat | Control | Open |
| --- | --- | --- | --- |
| Spoofing | Fake agent delivers a capture on behalf of another | Per-agent certificate with the uuid in the SAN, checked against the request body (`hibrido` and `mtls` modes); allowed agents list | In `token` mode, whoever has the token speaks for any agent |
| Spoofing | Fake server receives the captures | Mandatory HTTPS, `verify_tls` on by default, server CA delivered by `init-agent` | With `verify_tls: false` the agent does not check who is on the other end |
| Spoofing | Login with a stolen password | Per-user second factor (TOTP); OIDC with the provider MFA | Second factor is not mandatory |
| Tampering | Capture changed in transit or in the database | Capture encrypted and signed by the agent, canonical digest, per-agent chain checked at ingestion | The database operator can delete captures; the chain shows the gap, it does not prevent it |
| Tampering | Access log changed | SHA-256 chained rows, triggers that refuse `UPDATE` and `DELETE`, full check on demand | A database administrator can drop the trigger; the full check reports it |
| Repudiation | Analyst denies opening a capture or queuing a command | Every decryption, login, refusal and administration action goes to the access log with user, role, address and browser; the command queue `requested_by` is the session user | No external timestamp |
| Disclosure | Dashboard read without login | Login always required, also on `127.0.0.1`; server-side session, `HttpOnly`, `Secure`, `SameSite=Lax` cookie, strict CSP | None known |
| Disclosure | Secrets on the server disk | Token and passwords in 0600 files (`*_file`), TOTP secret encrypted with a key outside the database, agent CA key 0600, PostgreSQL password only in `pgpass` | The analyst private key on the server decrypts everything; running without it on the server is supported and is the strongest mode |
| Disclosure | Username discovered by response time | A missing user costs the same hash as a wrong password | None known |
| Denial of service | Burst of captures takes the server down | Ingestion queue with slots granted by the server, body limit per route | No per-address rate limit on the dashboard |
| Denial of service | Emergency account locked by a third party | Wrong attempts lock only the source address for that account | None known |
| Denial of service | Malformed host text breaks the capture | Readers tested with random input (`tests/test_entrada_hostil.py`); no `stat` on network mounts | Covers the readers, not every collector |
| Elevation | Auditor or analyst runs a risky action | Roles checked on every request, before routing; test scenario, restart and retention only for admin | None known |
| Elevation | Third-party page triggers an action on the logged-in dashboard | Actions only by `POST` with origin check (`Sec-Fetch-Site`, `Origin`, `Referer`); `SameSite=Lax` cookie | None known |
| Elevation | Agent runs an arbitrary command from the server | Closed command list on the agent; the OpenSCAP fix is never executed | A compromised server can request captures and the test scenario |

## 3. Automated checks

- Static analysis (Bandit) and dependencies with known vulnerabilities (pip-audit) on every push.
- CycloneDX SBOM of the installed project and signed build provenance of the packages on every version.
- Dynamic scan of the dashboard (OWASP ZAP baseline).
- Hostile input tests on the host text readers and on XML.

The workflow is `.github/workflows/security.yml`.
