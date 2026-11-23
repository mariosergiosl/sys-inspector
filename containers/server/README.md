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
podman run -d --name sys-inspector-server -p 8443:8443 \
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
- HTTPS is the only transport: a self-signed certificate is generated on the
  first start, and the server refuses to start if TLS cannot be enabled.
- The process runs as an unprivileged user (`siserver`, uid 990).

## Point an agent to it

In the agent `config.yaml`, block `daemon`: `server_ip` and `server_port`
(8443) of the container host, `auth_token` with the same token, and
`verify_tls: false` while the certificate is self-signed.
