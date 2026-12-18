# Sys-Inspector agent container

Language / Idioma: English | [Português](README.pt-BR.md)

Container image of the agent role. The agent inspects the **host**, not the
container: it runs in the host PID and network namespaces, with the capabilities
`BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_RESOURCE` and `DAC_READ_SEARCH`
(or `--privileged` with `run-agent.sh -P`), and reads the host files mounted
read-only on the same paths.

The image carries only the CO-RE probe engine (libbpf and the compiled object).
The BCC engine compiles against the headers of the running kernel, which a
portable image does not have; on a host without BTF (no
`/sys/kernel/btf/vmlinux`) or with a kernel older than 5.8, install the agent
package on the host.

## Published image

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-agent:2.0.2` (also `latest`)
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-agent:2.0.2` (also `latest`)

Built from this `Containerfile`, for `linux/amd64`. `run-agent.sh -i <image>` runs it
instead of a local build:

```bash
containers/agent/run-agent.sh -i ghcr.io/mariosergiosl/sys-inspector-agent:2.0.2 -b /root/agent-bundle.tar.gz
```

## Build

From the repository root:

```bash
podman build -f containers/agent/Containerfile -t sys-inspector-agent .
```

The first stage compiles the CO-RE object with the BTF of the build host kernel.
Without `/sys/kernel/btf/vmlinux` there, copy a `vmlinux.h` into
`src/probes/core/` before the build.

## Run

On the server, write the entry bundle of the agents:

```bash
sys-inspector init-server --bundle-out /root/agent-bundle.tar.gz --server-name <server-name>
```

With the server container, the bundle is written inside it and copied out with
`podman cp`: see "Enrolling Agents" in [containers/server/README.md](../server/README.md).

On the host to inspect, with the bundle copied:

```bash
containers/agent/run-agent.sh -b /root/agent-bundle.tar.gz
```

- On the first start the entrypoint copies the default configuration to the
  `/config` volume and runs `init-agent` with the bundle: server, token (0600),
  server certificate and analyst public key stay in `/config`.
- `/var/lib/sys-inspector` keeps the local database and the send queue.
- The configuration lives in `/config`, not in `/etc`: the container `/etc` is
  the host one, mounted read-only.
- `-n` prints the `podman run` command without running it; `-e docker` uses
  Docker.

## What is mounted from the host

Read-only, on the same path: `/etc`, `/boot`, `/lib/modules`, `/usr/lib/modules`,
`/usr/lib/systemd/system`, `/var/lib/rpm`, `/usr/lib/sysimage/rpm`, `/var/lib/dpkg`,
`/var/log`, `/var/spool/cron`, `/home`, `/root`, `/tmp`, `/var/tmp`, `/dev/shm` and
`/usr/share/xml/scap` (OpenSCAP content). A path missing on the host is skipped.

Read-write, because the CO-RE engine loads the probes through them:
`/sys/kernel/btf`, `/sys/kernel/debug`, `/sys/kernel/tracing` and `/sys/fs/bpf`.

## Limits

- The test scenario (`chaos_maker`) does not run in the container: it plants
  files on the host, and the host paths are mounted read-only.
- The commands the collectors call (`rpm`, `ss`, `ip`, `oscap`) are the image
  ones (openSUSE Leap 15.6), reading the host databases. On a host of another
  distribution, reading the package database depends on the image `rpm`
  understanding the host format.
- The entrypoint refuses to start without `--pid=host` (the agent would see only
  its own container) and without the kernel BTF.
