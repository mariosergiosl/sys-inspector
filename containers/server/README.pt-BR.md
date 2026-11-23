# Contêiner do servidor do Sys-Inspector

Language / Idioma: [English](README.md) | Português

Imagem de contêiner **só do papel de servidor**: recebe as capturas cifradas
dos agentes e serve o painel em HTTPS. O agente não vai para contêiner: ele
carrega sondas eBPF e lê o `/proc` do host, então roda no host.

## Construir

A partir da raiz do repositório:

```bash
podman build -f containers/server/Containerfile -t sys-inspector-server .
```

Com Docker é igual (`docker build ...`).

## Rodar

```bash
podman run -d --name sys-inspector-server -p 8443:8443 \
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
- HTTPS é o único transporte: um certificado autoassinado é gerado na primeira
  subida, e o servidor não sobe se o TLS não puder ser ativado.
- O processo roda como usuário sem privilégio (`siserver`, uid 990).

## Apontar um agente para ele

No `config.yaml` do agente, bloco `daemon`: `server_ip` e `server_port` (8443)
do host do contêiner, `auth_token` com o mesmo token, e `verify_tls: false`
enquanto o certificado for autoassinado.
