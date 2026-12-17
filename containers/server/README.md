# Sys-Inspector Server Container (v2.0.0)

**Language / Idioma:** English | [Português](README.pt-BR.md)

OCI container deployment for the **Sys-Inspector** central server with **PostgreSQL 16** (`registry.opensuse.org/opensuse/postgres:16`), compatible with **Podman** (including *rootless* mode and SELinux `:Z` volume labels) and **Docker**.

## Official Images

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-server:2.0.0`
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-server:2.0.0`

## Quick Start (Podman or Docker)

1. Create the PostgreSQL secret directory and password file (never commit `segredo/`):

```bash
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
```

2. Start the server and PostgreSQL 16 stack:

```bash
podman compose up -d
# or:
docker compose up -d
```

3. On SELinux enforcing hosts (RHEL, Rocky, AlmaLinux, Fedora), ensure bind-mounted volumes use the `:Z` suffix so the non-root container user (`siserver`, UID `990`) can read and write cleanly.

4. Access the dashboard at `https://127.0.0.1:8443` and retrieve the initial `admin` password from `/etc/sys-inspector/dashboard-password` inside the `si-config` volume (`0600`; password change is required at first login).

## Persistent Volumes

| Volume | Mount point | Purpose |
| --- | --- | --- |
| `si-config` | `/etc/sys-inspector` | `config.yaml`, TLS certificate/key, analyst key pair, tokens and `dashboard-password` |
| `si-data` | `/var/lib/sys-inspector` | Local state, caches, OVAL/EPSS/KEV databases and cold archive exports |
| `si-pg` | `/var/lib/pgsql/data` | PostgreSQL 16 database storage |

## References

- Installation and Operations Manual: [docs/en/installation-configuration-guide.md](../../docs/en/installation-configuration-guide.md)
- Infrastructure and Sizing Guide: [docs/en/infrastructure-requirements-and-sizing.md](../../docs/en/infrastructure-requirements-and-sizing.md)
