# Contêiner do servidor do Sys-Inspector

Language / Idioma: [English](README.md) | Português

Imagem de contêiner **só do papel de servidor**: recebe as capturas cifradas
dos agentes e serve o painel em HTTPS. O agente tem imagem própria, que roda
privilegiada contra o host: ver `containers/agent/README.pt-BR.md`.

## Construir

A partir da raiz do repositório:

```bash
podman build -f containers/server/Containerfile -t sys-inspector-server .
```

Com Docker é igual (`docker build ...`).

## Rodar

```bash
podman run -d --name sys-inspector-server -p 127.0.0.1:8443:8443 \
    -v si-config:/etc/sys-inspector -v si-data:/var/lib/sys-inspector \
    sys-inspector-server
```

- `/etc/sys-inspector` guarda a configuração, o par de chaves do analista e o
  certificado TLS; `/var/lib/sys-inspector` guarda o banco. Mantenha os dois
  volumes: sem a chave privada as capturas guardadas não podem ser decifradas.
- Na primeira subida, sem `/etc/sys-inspector/config.yaml`, o script de entrada
  o escreve a partir do `config.yaml.template`, com um token de ingestão
  aleatório em `server.auth_token`. O token nunca vai para o log; leia com
  `podman exec sys-inspector-server grep auth_token /etc/sys-inspector/config.yaml`.
- O painel pede login desde a primeira subida: usuário `admin`, senha aleatória
  gravada em `/etc/sys-inspector/dashboard-password` (modo 0600, nunca no log).
  Leia com
  `podman exec sys-inspector-server cat /etc/sys-inspector/dashboard-password`.
  Para trocar a senha, gere o hash com
  `podman exec -it sys-inspector-server python3 tools/gen_password.py` e ponha em
  `network.auth.password_hash`.
- O exemplo publica a porta só em `127.0.0.1`. Agentes em outros hosts precisam
  da porta numa interface que eles alcancem: publique nela
  (`-p <ip-do-host>:8443:8443`) só com o login do painel ativo.
- HTTPS é o único transporte: um certificado autoassinado é gerado na primeira
  subida, e o servidor não sobe se o TLS não puder ser ativado.
- O processo roda como usuário sem privilégio (`siserver`, uid 990).

## Com PostgreSQL (docker-compose)

O `docker-compose.yml` sobe o servidor com um contêiner de PostgreSQL 16, da
imagem do openSUSE (`registry.opensuse.org/opensuse/postgres:16`), como o servidor. O
banco só é alcançável pela rede do compose (sem porta publicada), e a senha é
um segredo do compose lido de `segredo/pg_password.txt`, ao lado do arquivo, nunca do
ambiente nem da configuração do servidor.

```bash
cd containers/server
install -d -m 0700 segredo
head -c 24 /dev/urandom | base64 | tr -d '/+=' > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
docker compose up -d --build        # ou: podman-compose up -d --build
```

- Na primeira subida o entrypoint grava `storage.type: postgresql` e
  `storage.postgresql_dsn` no `config.yaml`, e a cada subida grava
  `/var/lib/sys-inspector/pgpass` (modo 0600) a partir do segredo, para que uma
  senha trocada valha no reinício.
- É a pasta `segredo/` (modo 0700) que impede as outras contas do host de ler a
  senha; o arquivo fica 0644 porque os dois usuários dos contêineres
  (`postgres`, uid 499, e `siserver`, uid 990) o leem pela montagem, que não
  passa pela permissão da pasta.
- A pasta `segredo/` está no `.dockerignore` e no `.gitignore`, e nunca entra na
  imagem nem no repositório.
- Sem `SI_POSTGRESQL_DSN` (o `podman run` acima), a imagem continua no SQLite.
- Validado em ambiente de laboratório com o podman-compose 1.0.6: esquema
  criado pelo servidor, login exigido, captura entregue por um agente e gravada
  no contêiner de PostgreSQL.

## Apontar um agente para ele

No `config.yaml` do agente, bloco `daemon`: `server_ip` e `server_port` (8443)
do host do contêiner, `auth_token` com o mesmo token, e `verify_tls: false`
enquanto o certificado for autoassinado. Com certificado assinado pela sua CA em
`/etc/sys-inspector` (`server_cert.pem` e `server_key.pem`), confie na CA no host
do agente e use `verify_tls: true` com `server_ip` igual ao nome do certificado
(ver o README principal).

## Dados de vulnerabilidade e de controles

O servidor cruza as capturas com dados que ele guarda no volume de dados. Baixe
ou importe dentro do contêiner, com a configuração do contêiner:

```bash
podman exec sys-inspector-server python3 main.py --mode server \
    --config /etc/sys-inspector/config.yaml --vuln-baixar opensuse.leap.15.6
podman exec sys-inspector-server python3 main.py --mode server \
    --config /etc/sys-inspector/config.yaml --controles-baixar
```

A tela **Fontes** do dashboard lista o que está guardado.
