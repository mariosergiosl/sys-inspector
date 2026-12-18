# Contêiner do Servidor Sys-Inspector (v2.0.3)

**Language / Idioma:** [English](README.md) | Português

Implantação em contêiner OCI para o servidor central do **Sys-Inspector** com **PostgreSQL 16** (`registry.opensuse.org/opensuse/postgres:16`), compatível com **Podman** (incluindo modo *rootless* e rótulo `:Z` em SELinux) e **Docker**.

## Imagens oficiais

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-server:2.0.3` (também `latest`)
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-server:2.0.3` (também `latest`)

As duas são construídas a partir de `containers/server/Containerfile`, para `linux/amd64`. O compose dá à imagem do
servidor o nome `sys-inspector-server` e só a constrói a partir do repositório quando não existe imagem com esse nome.

## Início rápido (Podman ou Docker)

1. Crie a pasta de segredo do PostgreSQL e o arquivo de senha (nunca versione `segredo/`):

```bash
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
```

2. Suba o servidor e o PostgreSQL 16 com a imagem publicada:

```bash
podman pull ghcr.io/mariosergiosl/sys-inspector-server:2.0.3
podman tag ghcr.io/mariosergiosl/sys-inspector-server:2.0.3 sys-inspector-server
podman compose up -d
```

   Ou construa a imagem a partir do repositório:

```bash
podman compose up -d --build
# ou:
docker compose up -d --build
```

3. Em hosts com SELinux em modo *enforcing* (RHEL, Rocky, AlmaLinux, Fedora), use o rótulo `:Z` nos volumes montados para permitir leitura e escrita pelo usuário não-root do contêiner (`siserver`, UID `990`).

4. Acesse o painel em `https://127.0.0.1:8443` e consulte a senha inicial do usuário `admin` em `/etc/sys-inspector/dashboard-password` dentro do volume `si-config` (`0600`; a troca de senha é exigida no primeiro login).

## Cadastro de agentes

Os agentes chegam ao servidor por um nome ou IP que precisa constar do
certificado do servidor. O certificado é criado na primeira inicialização, então
defina `SI_TLS_SAN` (nomes e IPs separados por vírgula, sem espaços) nessa
inicialização:

```bash
SI_TLS_SAN=192.0.2.10,inspector.example.org podman compose up -d
```

Com a pilha já iniciada, o certificado mantém os nomes com que nasceu: remova o
volume `si-config` antes da primeira inicialização com `SI_TLS_SAN`, ou entregue a
CA do servidor com `--ca`, abaixo.

Agentes em outros hosts precisam também da porta publicada numa interface que
eles alcancem. No `docker-compose.yml`, troque `"127.0.0.1:8443:8443"` por
`"8443:8443"` (ou pelo endereço dessa interface) só depois do primeiro login no
painel e da troca de senha.

Gere o pacote de entrada dos agentes dentro do contêiner do servidor e copie-o
para o host:

```bash
# Contêiner do serviço "server" do compose
C=$(podman ps --filter label=com.docker.compose.service=server --format '{{.Names}}')
podman exec "$C" sys-inspector-server-entrypoint \
    --bundle-out /var/lib/sys-inspector/agent-bundle.tar.gz --server-name 192.0.2.10
podman cp "$C":/var/lib/sys-inspector/agent-bundle.tar.gz /root/agent-bundle.tar.gz
chmod 0600 /root/agent-bundle.tar.gz
```

- `--server-name` é o nome ou IP que os agentes usam; é recusado quando não
  consta do certificado.
- `--server-port` é a porta que os agentes alcançam, quando o compose publica
  outra (padrão `8443`).
- `--ca` entrega aos agentes outro arquivo de CA, para certificado trocado por
  um da sua própria CA.

O pacote leva o token dos agentes (arquivo `0600`): copie-o para cada host só por
canal protegido (`scp`) e apague-o depois do uso. No host a inspecionar, o
agente instalado por pacote o recebe com `sys-inspector init-agent --bundle`, e o
contêiner do agente com `containers/agent/run-agent.sh -b` (ver
[containers/agent/README.pt-BR.md](../agent/README.pt-BR.md)).

## Volumes persistentes

| Volume | Ponto de montagem | Finalidade |
| --- | --- | --- |
| `si-config` | `/etc/sys-inspector` | `config.yaml` (papel de servidor; a instalação por pacote o chama de `config-server.yaml`), certificado/chave TLS, par de chaves do analista, tokens e `dashboard-password` |
| `si-data` | `/var/lib/sys-inspector` | Estado local, caches, bases OVAL/EPSS/KEV e arquivamento frio |
| `si-pg` | `/var/lib/pgsql/data` | Dados persistentes do PostgreSQL 16 |

## Referências

- Manual de Instalação e Operação: [docs/pt-BR/manual-instalacao-configuracao.md](../../docs/pt-BR/manual-instalacao-configuracao.md)
- Guia de Infraestrutura e Dimensionamento: [docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md](../../docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md)
