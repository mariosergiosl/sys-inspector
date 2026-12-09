# Dashboard Security (Authentication & HTTPS)

> **Updated on 2026-12-02.** The dashboard now has several users with roles, and login is always required,
> also on `127.0.0.1`. HTTPS is still the only transport (decision D-033).

The server dashboard requires login on every screen and is **always** served over HTTPS. The settings are in the
`network.auth` section of `conf/config.yaml` (or `/etc/sys-inspector/config-server.yaml`); users live in the server database
and are managed on the **Account > Users** screen.

## Login and roles

The guard sits **before routing**, not inside each route: a new route is protected by default. It checks the session
and then whether the user role may use the route.

| Role | May |
| --- | --- |
| auditor | view screens and reports and the access log |
| analista | view screens and reports and request capture, cadence, priority, compliance and manage the queue |
| admin | everything, including test scenario, agent restart, retention, users and agent certificates |

`network.auth.analyst_can_run_destructive: true` gives the analista role the test scenario and agent restart.

- **Server-side session**: the browser keeps only a random identifier in the `si_sessao` cookie (`HttpOnly`,
  `Secure`, `SameSite=Lax`); the database keeps its hash. The session expires on inactivity
  (`session_idle_minutes`, 30) and on age (`session_max_hours`, 8), and ends when the user role changes, when the
  password is changed or when the account is disabled.
- **Password**: PBKDF2-SHA256 hash, in the same format as `tools/gen_password.py`; at least 12 characters.
- **Second factor**: 6-digit code (TOTP, RFC 6238) turned on by the user on **Account**. The secret is encrypted in
  the database, with the key in a 0600 file (`secret_key_path`), and the same code is never accepted twice.
- **Wrong attempts**: a wrong password or code counts the same; after `max_attempts` errors the account is locked for
  `lockout_minutes`. The local emergency account is never locked as a whole: the lock applies only to the address
  the attempts came from, so nobody outside can lock it.
- **Same answer for everything**: missing user, wrong password, wrong code and locked account show the same sentence,
  and a missing user costs the same hash computation as a wrong password.
- **Scripts**: `curl -u user:password` (HTTP Basic) works for a local user without a second factor; without a valid
  credential the answer is 401, with no browser challenge.
- **Actions**: everything that changes state goes by `POST` and only when the request comes from the dashboard itself
  (`Sec-Fetch-Site`, `Origin` or `Referer` check). Each queued command records the user who asked for it.

### First start

- With `network.auth.username` and `password_hash` (the old single-user login), that user becomes the local
  emergency admin, with the same password.
- Without them, the server creates the `admin` user with a random password written to `dashboard-password`, next to
  the server certificate (mode 0600, never in the log). The password must be changed on the first login.
- `network.auth.enabled: false` no longer turns anything off: the server logs a warning and requires login.
- The last active local admin cannot be disabled or demoted.

### Login through the corporate identity provider (OIDC)

`network.auth.oidc` turns on the **Sign in with the corporate provider** button (Keycloak, Dex, Entra ID and others;
LDAP and Active Directory come through them, without the password passing through Sys-Inspector). The flow is the
authorization code with PKCE; the `id_token` signature is checked against the provider keys, together with issuer,
client, validity and `nonce`; the client does not follow redirects out of HTTPS. The role comes from the groups
(`groups_claim` and `role_map`); without a mapped group the login is refused unless `default_role` says otherwise.

```yaml
    network:
      auth:
        oidc:
          enabled: true
          issuer: "https://idp.example/realms/forensics"
          client_id: "sys-inspector"
          client_secret_file: "/etc/sys-inspector/oidc-secret"
          redirect_uri: "https://server:8443/auth/oidc/callback"
          role_map: {admin: [si-admin], analista: [si-analista], auditor: [si-auditor]}
```

### API tokens and metrics

The read-only API (`/api/pub/v1`) and `/metrics` accept only a token sent as
`Authorization: Bearer <token>`; the session cookie does not work there.
Tokens are created and revoked on the Conta screen and shown once. An admin
revokes all tokens of a user from the users screen; deactivating or
reactivating a user revokes them, and a user with a forced password change
cannot use them. More than 20 refused attempts from one address in 60 s
answer 429.

### Access log

Opening or downloading a capture, signing in, signing out, a wrong password and every action on users and agent
certificates go to the same SHA-256 chained log, with user, role, address, browser and result. The database refuses
`UPDATE` and `DELETE` on that table. The **Account > Access log** screen (admin and auditor) filters by type and
checks the whole chain on demand.

## HTTPS: the only transport, with no switch to turn it off

**`tls_enabled` no longer exists.** The plaintext transport was removed from the
code, not merely disabled by default (D-033).

```yaml
    network:
      ssl_cert: "/etc/sys-inspector/server_cert.pem"
      ssl_key: "/etc/sys-inspector/server_key.pem"
```

Behaviour:

- If both files exist they are used as they are (your own PKI / corporate CA).
- If either is missing, a self-signed RSA-2048 pair is generated automatically on
  first start. The browser warns about the unknown issuer, which is expected.
  **This is why defaulting TLS on does not break the first run.**
- The generated certificate is issued to the host FQDN and lists, as subject
  alternative names, the short name, the FQDN, `localhost`, `127.0.0.1`, `::1`,
  the host addresses and the names in `server.tls_san`. It carries the key
  usages of a server certificate and is valid for 398 days. To issue a new one
  (new address, name added to `server.tls_san`, expiry), run
  `main.py --mode server --regen-tls-cert`: the previous pair is kept with a
  date suffix, and the server uses the new one after a restart. Two runs in the
  same second keep both previous pairs (numbered suffix), and when the new pair
  cannot be issued the previous one goes back in place, so the server is never
  left without a certificate.
- If TLS cannot be enabled, the server **refuses to start**. It does not fall
  back to plaintext: a server that does not start is a visible problem in thirty
  seconds, while one serving in the clear believing itself encrypted can last for
  months.

### Why the option was removed rather than inverted

The previous default was worse than it looked. In the agent, the transport was
decided by the **port number** (`use_tls = server_port == 443`): any other port
(8080, the common case in a lab or on an internal network) made the agent
speak plaintext without telling anyone, carrying the capture and the
`Authorization: Bearer <token>` header with it.

While a switch exists there are three ways back, none of them hypothetical: the
misconfiguration, the example copied from an old document, and the "just this
network, just for today" that becomes permanent.

### What remains a choice

Certificate **verification** (`daemon.verify_tls`, on the agent), because it
depends on infrastructure not every environment has: a CA that signs the
server's certificate. Turning it off protects against passive eavesdropping and
**not** against an active interceptor, and that difference changes how much that
agent's report is worth, so it is written to the **log**, every time, not just
to a config file.

## Recommendation

For a dashboard reachable beyond `localhost`, turn on the second factor of the local accounts, use OIDC when there is
a corporate provider, and give each person the smallest role that covers their work.
