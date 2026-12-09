# Contêiner do Servidor Sys-Inspector (v2.0.0)

**Language / Idioma:** [English](README.md) | Português

Implantação em contêiner OCI para o servidor central do **Sys-Inspector** com **PostgreSQL 16** (`registry.opensuse.org/opensuse/postgres:16`), compatível com **Podman** (incluindo modo *rootless* e rótulo `:Z` em SELinux) e **Docker**.

## Imagens oficiais

- **GHCR:** `ghcr.io/mariosergiosl/sys-inspector-server:2.0.0`
- **Docker Hub:** `docker.io/mariosergiosl/sys-inspector-server:2.0.0`

## Início rápido (Podman ou Docker)

1. Crie a pasta de segredo do PostgreSQL e o arquivo de senha (nunca versione `segredo/`):

```bash
install -d -m 0700 segredo
python3 -c "import secrets; print(secrets.token_urlsafe(24))" > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
```

2. Suba o servidor e o PostgreSQL 16:

```bash
podman compose up -d
# ou:
docker compose up -d
```

3. Em hosts com SELinux em modo *enforcing* (RHEL, Rocky, AlmaLinux, Fedora), use o rótulo `:Z` nos volumes montados para permitir leitura e escrita pelo usuário não-root do contêiner (`siserver`, UID `990`).

4. Acesse o painel em `https://127.0.0.1:8443` e consulte a senha inicial do usuário `admin` em `/etc/sys-inspector/dashboard-password` dentro do volume `si-config` (`0600`; a troca de senha é exigida no primeiro login).

## Volumes persistentes

| Volume | Ponto de montagem | Finalidade |
| --- | --- | --- |
| `si-config` | `/etc/sys-inspector` | `config.yaml`, certificado/chave TLS, par de chaves do analista, tokens e `dashboard-password` |
| `si-data` | `/var/lib/sys-inspector` | Estado local, caches, bases OVAL/EPSS/KEV e arquivamento frio |
| `si-pg` | `/var/lib/pgsql/data` | Dados persistentes do PostgreSQL 16 |

## Referências

- Manual de Instalação e Operação: [docs/pt-BR/manual-instalacao-configuracao.md](../../docs/pt-BR/manual-instalacao-configuracao.md)
- Guia de Infraestrutura e Dimensionamento: [docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md](../../docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md)
