# Disposable Vagrant Lab (`sys-inspector`)

This directory brings up two openSUSE Leap 15.6 virtual machines on a local private network to test `sys-inspector` end to end without modifying the host workstation:

- **`si-server`** (`192.168.56.10`): server listening over HTTPS on port `8443`, forwarded to `127.0.0.1:8443` on the host.
- **`si-agent`** (`192.168.56.11`): agent running the eBPF CO-RE backend (with BCC fallback if BTF is unavailable), provisioned automatically via `init-agent --bundle`.

No secrets (tokens, passwords, or private keys) are committed here: `init-server` generates random credentials at boot and writes the onboarding bundle into `.lab-state/` (gitignored).

## Prerequisites

- Vagrant (`>= 2.3`)
- VirtualBox or libvirt/KVM

## Starting the lab

From `examples/lab-vagrant/` inside the repository:

```bash
vagrant up
```

When running from another directory, point `SI_REPO_DIR` to the repository root:

```bash
SI_REPO_DIR=/path/to/sys-inspector vagrant up
```

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `SI_DB` | `sqlite` | Server database backend: `sqlite` (fast boot) or `postgresql`. |
| `SI_VAGRANT_BOX` | `opensuse/Leap-15.6.x86_64` | Vagrant box used for both VMs. |
| `SI_SERVER_IP` | `192.168.56.10` | Private IP address of the server VM. |
| `SI_AGENT_IP` | `192.168.56.11` | Private IP address of the agent VM. |
| `SI_REPO_DIR` | `../..` | Path to the `sys-inspector` repository mounted read-only inside the VMs. |

## Accessing the dashboard and running tests

1. Read the generated initial password on the server VM:
   ```bash
   vagrant ssh si-server -c "sudo cat /etc/sys-inspector/dashboard-password"
   ```
2. Open `https://127.0.0.1:8443` in your browser and sign in as `admin`.
3. Trigger a detection test scenario from the dashboard or directly inside the agent VM (the lab agent is provisioned with `daemon.allow_scenarios: true`; elsewhere scenarios are off by default):
   ```bash
   vagrant ssh si-agent -c "sudo bash /usr/share/sys-inspector/tools/chaos_maker.sh --all --duration 60"
   ```

## Teardown

```bash
vagrant destroy -f
```
