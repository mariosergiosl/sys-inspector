# Contêiner do agente do Sys-Inspector

Language / Idioma: [English](README.md) | Português

Imagem de contêiner do papel de agente. O agente inspeciona o **host**, não o
contêiner: roda nos espaços de PID e de rede do host, com as capacidades `BPF`,
`PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_RESOURCE` e `DAC_READ_SEARCH` (ou com
`--privileged`, pelo `run-agent.sh -P`), e lê os arquivos do host montados só
para leitura nos mesmos caminhos.

A imagem traz só o motor CO-RE das sondas (libbpf e o objeto compilado). O motor
BCC compila contra os cabeçalhos do kernel em uso, que uma imagem portável não
tem; em host sem BTF (kernel sem `/sys/kernel/btf/vmlinux`) ou com kernel anterior
ao 5.8, instale o pacote do agente no host.

## Imagem publicada

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-agent:2.0.3` (também `latest`)
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-agent:2.0.3` (também `latest`)

Construída a partir deste `Containerfile`, para `linux/amd64`. O `run-agent.sh -i <imagem>`
a executa no lugar de uma construção local:

```bash
containers/agent/run-agent.sh -i ghcr.io/mariosergiosl/sys-inspector-agent:2.0.3 -b /root/agent-bundle.tar.gz
```

## Construir

A partir da raiz do repositório:

```bash
podman build -f containers/agent/Containerfile -t sys-inspector-agent .
```

O primeiro estágio compila o objeto CO-RE com o BTF do kernel da máquina de
construção. Sem `/sys/kernel/btf/vmlinux` nela, copie um `vmlinux.h` para
`src/probes/core/` antes de construir.

## Rodar

No servidor, gere o pacote de entrada dos agentes:

```bash
sys-inspector init-server --bundle-out /root/agent-bundle.tar.gz --server-name <nome-do-servidor>
```

Com o contêiner do servidor, o pacote é gerado dentro dele e copiado com
`podman cp`: ver "Cadastro de agentes" em [containers/server/README.pt-BR.md](../server/README.pt-BR.md).

No host a inspecionar, com o pacote copiado:

```bash
containers/agent/run-agent.sh -b /root/agent-bundle.tar.gz
```

- Na primeira subida, o script de entrada copia a configuração padrão para o
  volume `/config` e roda o `init-agent` com o pacote: servidor, token (0600),
  certificado do servidor e chave pública do analista ficam em `/config`.
- `/var/lib/sys-inspector` guarda o banco local e a fila de envio.
- A configuração fica em `/config`, não em `/etc`: o `/etc` do contêiner é o do
  host, montado só para leitura.
- `-n` mostra o comando `podman run` sem executar; `-e docker` usa o Docker.

## O que é montado do host

Só leitura, no mesmo caminho: `/etc`, `/boot`, `/lib/modules`, `/usr/lib/modules`,
`/usr/lib/systemd/system`, `/var/lib/rpm`, `/usr/lib/sysimage/rpm`, `/var/lib/dpkg`,
`/var/log`, `/var/spool/cron`, `/home`, `/root`, `/tmp`, `/var/tmp`, `/dev/shm` e
`/usr/share/xml/scap` (conteúdo do OpenSCAP). Caminho que não existe no host é
pulado.

Leitura e escrita, porque o motor CO-RE carrega as sondas por eles:
`/sys/kernel/btf`, `/sys/kernel/debug`, `/sys/kernel/tracing` e `/sys/fs/bpf`.

## Limites

- O cenário de teste (`chaos_maker`) não roda no contêiner: ele planta arquivos
  no host, e os caminhos do host estão montados só para leitura.
- Os comandos que os coletores chamam (`rpm`, `ss`, `ip`, `oscap`) são os da
  imagem (openSUSE Leap 15.6), lendo os bancos do host. Em host de outra
  distribuição, a leitura do banco de pacotes depende de o `rpm` da imagem
  entender o formato do host.
- O script de entrada recusa subir sem `--pid=host` (o agente veria só o próprio
  contêiner) e sem o BTF do kernel.
