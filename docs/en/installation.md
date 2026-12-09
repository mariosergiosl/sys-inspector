# Installation by role

Language / Idioma: [English](installation.md) | [Português](../pt-BR/instalacao.md)

Sys-Inspector has two roles. The **agent** captures on the inspected host and needs eBPF. The **server** receives
the captures, keeps the custody chain and serves the dashboard; it needs no eBPF and no kernel headers. For a single
machine, install both on the same host.

## Index

1. [Packages](#1-packages)
2. [Analyst keys](#2-analyst-keys)
3. [Server](#3-server)
4. [Server certificate](#4-server-certificate)
5. [Agent](#5-agent)
6. [Checks after installing](#6-checks-after-installing)

## 1. Packages

RPM (openSUSE and SLE, OBS repository `home:mariosergiosl:sys-inspector`):

| Package | Role | Pulls in |
| --- | --- | --- |
| `sys-inspector` | common to both | `python3-cryptography`, `python3-PyYAML` |
| `sys-inspector-agent` | agent | `libbpf1`, `binutils`; recommends `python3-bcc`, `kernel-devel` |
| `sys-inspector-server` | server | `python3-Werkzeug`; suggests `python3-psycopg2` |
| `sys-inspector-scenarios` | test scenarios (Chaos Maker) | `iproute2` for `tc` |

```bash
zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/15.6/home:mariosergiosl:sys-inspector.repo
zypper refresh
zypper install sys-inspector-server      # on the server
zypper install sys-inspector-agent       # on each inspected host
```

The repository key fingerprint is `7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC`.

PyPI (any distribution with Python 3.6 or newer): `pip install sys-inspector`. The agent still needs the probe
engine from the distribution: CO-RE (kernel with BTF, `/sys/kernel/btf/vmlinux`, and `libbpf1` 1.0 or newer) or BCC
(`python3-bcc` plus the headers of the running kernel).

The units are `sys-inspector.service` (agent, `--mode daemon`) and `sys-inspector-server.service` (server,
`--mode server`). Each role has its own file and database: `/etc/sys-inspector/config-agent.yaml` (`agent.db`) and
`/etc/sys-inspector/config-server.yaml` (`server.db`), so both roles can run on the same machine.

## 2. Analyst keys

Captures are encrypted on the agent with the analyst public key and only the holder of the private key decrypts
them. Generate the pair once, on the machine that will hold the private key:

```bash
generate_keys.py --output-dir /etc/sys-inspector
```

Installed from the package, the script writes to `/etc/sys-inspector` by default (folder 0750, private key 0600);
in a source tree (`python3 tools/generate_keys.py`), to `conf/`. Copy the keys to the paths below.

- `security.public_key_path`: on every agent and on the server.
- `security.private_key_path`: only where reports are rendered (the server). Never copy it to an agent.

## 3. Server

1. Set the agent credential in `/etc/sys-inspector/config-server.yaml`, section `server`: `auth_token_file` pointing to a
   file with mode 0600 that holds the token. To rotate it without cutting agents off, use `auth_token_previous_file`
   and `auth_token_previous_until`.
2. Optional: `allowed_agents` with the accepted agent UUIDs; `agent_auth_mode` `hibrido` or `mtls` with
   `agent_port`, for agent certificates instead of the shared token.
3. Dashboard port: `network.bind_port` (8080 by default).
4. Start it:

```bash
systemctl enable --now sys-inspector-server.service
```

The first login and the user screens are described in [dashboard_security.md](dashboard_security.md).

## 4. Server certificate

HTTPS is the only transport; if TLS cannot start, the server refuses to start. Two ways:

**Certificate signed by your CA (recommended).** Generate the key and the request on the server, so the key never
leaves it. The CA signs it with the server name, the host name and the address in the SAN and with the `serverAuth`
extended usage. Install the pair at `server.ssl_cert` and `server.ssl_key` and restart the server.

```bash
openssl req -new -newkey rsa:3072 -sha256 -nodes \
    -keyout /etc/sys-inspector/server_key.pem -out /root/server.csr \
    -subj "/CN=sys-inspector.example.lab" \
    -addext "subjectAltName=DNS:sys-inspector.example.lab,IP:192.0.2.10"
```

Check from an agent that the chain and the name match (`Verify return code: 0 (ok)`):

```bash
openssl s_client -connect sys-inspector.example.lab:8080 -verify_hostname sys-inspector.example.lab </dev/null
```

On Windows workstations used to open the dashboard, the CA is imported into the trusted root store; Windows asks for
confirmation in a dialog window, both to import and to remove a certificate.

**Self-signed (no CA).** Without the files, a self-signed pair is generated on the first start, valid for 398 days,
with the host names and addresses and the names in `server.tls_san`. To issue a new one (new name or address,
expiry), run the command below and restart; the previous pair is kept with a date suffix.

```bash
sys-inspector --mode server --regen-tls-cert
```

## 5. Agent

1. Copy the analyst public key to `security.public_key_path`.
2. In `/etc/sys-inspector/config-agent.yaml`, section `daemon`: `server_ip` with the name in the server certificate,
   `server_port` (the `agent_port` of the server, when set), `auth_token_file` with the same token (mode 0600) and
   `verify_tls: true`.
3. Trust the CA that signed the server certificate in the system store. On SLE and openSUSE:

```bash
cp /root/ca-empresa.pem /etc/pki/trust/anchors/
update-ca-certificates
```

4. With `agent_auth_mode` `hibrido` or `mtls` on the server, put the one-time token from the `/admin/certificados`
   screen in `enroll_token_file`: the agent generates its key, enrolls and empties the file.
5. Start it:

```bash
systemctl enable --now sys-inspector.service
```

With `verify_tls: false` (self-signed certificate without a CA) the traffic is still encrypted, but the agent does
not check who answers, and it logs that on every start.

A single capture with no server, to try the tool: `sys-inspector --mode daemon --once`.

## 6. Checks after installing

| Check | How | Expected |
| --- | --- | --- |
| Server running | `systemctl is-active sys-inspector-server.service` | `active` |
| TLS chain | `openssl s_client ... -verify_hostname <name>` from the agent | `0 (ok)` |
| Agent delivering | agent log (`journalctl -u sys-inspector.service`) | delivery lines with no TLS error |
| Agent on the dashboard | Hosts screen | agent listed as online |
