# Sys-Inspector Server Container (v2.0.3)

**Language / Idioma:** English | [Português](README.pt-BR.md)

OCI container deployment for the **Sys-Inspector** central server with **PostgreSQL 16** (`registry.opensuse.org/opensuse/postgres:16`), compatible with **Podman** (including *rootless* mode and SELinux `:Z` volume labels) and **Docker**.

## Official Images

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-server:2.0.3` (also `latest`)
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-server:2.0.3` (also `latest`)

Both are built from `containers/server/Containerfile`, for `linux/amd64`. The compose file names the server image
`sys-inspector-server` and builds it from the repository only when no image with that name exists.

## Quick Start (Podman or Docker)

1. Create the PostgreSQL secret directory and password file (never commit `segredo/`):

```bash
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
```

2. Start the server and PostgreSQL 16 stack, with the published image:

```bash
podman pull ghcr.io/mariosergiosl/sys-inspector-server:2.0.3
podman tag ghcr.io/mariosergiosl/sys-inspector-server:2.0.3 sys-inspector-server
podman compose up -d
```

   Or build the image from the repository:

```bash
podman compose up -d --build
# or:
docker compose up -d --build
```

3. On SELinux enforcing hosts (RHEL, Rocky, AlmaLinux, Fedora), ensure bind-mounted volumes use the `:Z` suffix so the non-root container user (`siserver`, UID `990`) can read and write cleanly.

4. Access the dashboard at `https://127.0.0.1:8443` and retrieve the initial `admin` password from `/etc/sys-inspector/dashboard-password` inside the `si-config` volume (`0600`; password change is required at first login).

## Enrolling Agents

The agents reach the server by a host name or IP that must be in the server
certificate. The certificate is created on the first start, so set
`SI_TLS_SAN` (comma-separated names and IPs, without spaces) on that start:

```bash
SI_TLS_SAN=192.0.2.10,inspector.example.org podman compose up -d
```

With the stack already started, the certificate keeps the names it was born
with: remove the `si-config` volume before the first start that sets
`SI_TLS_SAN`, or pass the server CA with `--ca` below.

Agents on other hosts also need the port published on an interface they
reach. In `docker-compose.yml`, replace `"127.0.0.1:8443:8443"` with
`"8443:8443"` (or with the address of that interface) only after the first
dashboard login and password change.

Write the entry bundle of the agents inside the server container, then copy it
to the host:

```bash
# Container of the compose service "server"
C=$(podman ps --filter label=com.docker.compose.service=server --format '{{.Names}}')
podman exec "$C" sys-inspector-server-entrypoint \
    --bundle-out /var/lib/sys-inspector/agent-bundle.tar.gz --server-name 192.0.2.10
podman cp "$C":/var/lib/sys-inspector/agent-bundle.tar.gz /root/agent-bundle.tar.gz
chmod 0600 /root/agent-bundle.tar.gz
```

- `--server-name` is the name or IP the agents use; it is refused when it is
  not in the certificate.
- `--server-port` is the port the agents reach, when the compose publishes
  another one (default `8443`).
- `--ca` passes another CA file to the agents, for a certificate replaced by
  one of your own CA.

The bundle carries the agents token (file `0600`): copy it to each host only by
a protected channel (`scp`) and delete it after use. On the host to inspect, the
agent installed by package takes it with `sys-inspector init-agent --bundle`,
and the agent container with `containers/agent/run-agent.sh -b` (see
[containers/agent/README.md](../agent/README.md)).

## Persistent Volumes

| Volume | Mount point | Purpose |
| --- | --- | --- |
| `si-config` | `/etc/sys-inspector` | `config.yaml` (server role; the package install names it `config-server.yaml`), TLS certificate/key, analyst key pair, tokens and `dashboard-password` |
| `si-data` | `/var/lib/sys-inspector` | Local state, caches, OVAL/EPSS/KEV databases and cold archive exports |
| `si-pg` | `/var/lib/pgsql/data` | PostgreSQL 16 database storage |

## References

- Installation and Operations Manual: [docs/en/installation-configuration-guide.md](../../docs/en/installation-configuration-guide.md)
- Infrastructure and Sizing Guide: [docs/en/infrastructure-requirements-and-sizing.md](../../docs/en/infrastructure-requirements-and-sizing.md)
