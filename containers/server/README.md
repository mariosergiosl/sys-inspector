# Sys-Inspector server container

Language / Idioma: English | [Português](README.pt-BR.md)

Container image of the **server role only**: it receives the encrypted captures
from the agents and serves the HTTPS dashboard. The agent is not containerized:
it loads eBPF probes and reads the host `/proc`, so it runs on the host.

## Build

From the repository root:

```bash
podman build -f containers/server/Containerfile -t sys-inspector-server .
```

Docker works the same way (`docker build ...`).

## Run

```bash
podman run -d --name sys-inspector-server -p 127.0.0.1:8443:8443 \
    -v si-config:/etc/sys-inspector -v si-data:/var/lib/sys-inspector \
    sys-inspector-server
```

- `/etc/sys-inspector` holds the configuration, the analyst key pair and the TLS
  certificate; `/var/lib/sys-inspector` holds the database. Keep both volumes:
  without the private key the stored captures cannot be decrypted.
- On the first start, without `/etc/sys-inspector/config.yaml`, the entrypoint
  writes it from `config.yaml.template` with a random ingestion token in
  `server.auth_token`. The token is never printed to the log; read it with
  `podman exec sys-inspector-server grep auth_token /etc/sys-inspector/config.yaml`.
- The dashboard asks for a login from the first start: user `admin`, random
  password written to `/etc/sys-inspector/dashboard-password` (mode 0600, never
  in the log). Read it with
  `podman exec sys-inspector-server cat /etc/sys-inspector/dashboard-password`.
  To set another password, generate the hash with
  `podman exec -it sys-inspector-server python3 tools/gen_password.py` and put it
  in `network.auth.password_hash`.
- The example publishes the port on `127.0.0.1` only. Agents on other hosts need
  the port on an interface they reach: publish it there (`-p <host-ip>:8443:8443`)
  only with the dashboard login in place.
- HTTPS is the only transport: a self-signed certificate is generated on the
  first start, and the server refuses to start if TLS cannot be enabled.
- The process runs as an unprivileged user (`siserver`, uid 990).

## With PostgreSQL (docker-compose)

`docker-compose.yml` starts the server with a PostgreSQL 16 container, from the
openSUSE image (`registry.opensuse.org/opensuse/postgres:16`), as the server. The
database is reachable only on the compose network (no published port), and its
password is a compose secret read from `segredo/pg_password.txt`, next to the file,
never from the environment or from the server configuration.

```bash
cd containers/server
install -d -m 0700 segredo
head -c 24 /dev/urandom | base64 | tr -d '/+=' > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
docker compose up -d --build        # or: podman-compose up -d --build
```

- On the first start the entrypoint writes `storage.type: postgresql` and
  `storage.postgresql_dsn` to `config.yaml`, and on every start writes
  `/var/lib/sys-inspector/pgpass` (mode 0600) from the secret, so a changed
  password applies on restart.
- The folder `segredo/` (mode 0700) is what keeps the other accounts of the host
  away from the password; the file is 0644 because the two container users
  (`postgres`, uid 499, and `siserver`, uid 990) read it through the bind mount,
  which does not pass through the folder permission.
- `segredo/` is in `.dockerignore` and `.gitignore`, so it never enters the image
  nor the repository.
- Without `SI_POSTGRESQL_DSN` (plain `podman run` above) the image keeps SQLite.
- Validated in a lab environment with podman-compose 1.0.6: schema created by
  the server, login required, a capture delivered by an agent stored in the
  PostgreSQL container.

## Point an agent to it

In the agent `config.yaml`, block `daemon`: `server_ip` and `server_port`
(8443) of the container host, `auth_token` with the same token, and
`verify_tls: false` while the certificate is self-signed. With a certificate
signed by your CA in `/etc/sys-inspector` (`server_cert.pem` and
`server_key.pem`), trust the CA on the agent host and use `verify_tls: true`
with `server_ip` set to the name in the certificate (see the main README).

## Vulnerability and control data

The server crosses the captures with data it stores in the data volume. Download
or import it inside the container, with the container configuration:

```bash
podman exec sys-inspector-server python3 main.py --mode server \
    --config /etc/sys-inspector/config.yaml --vuln-baixar opensuse.leap.15.6
podman exec sys-inspector-server python3 main.py --mode server \
    --config /etc/sys-inspector/config.yaml --controles-baixar
```

The **Fontes** screen of the dashboard lists what is stored.
