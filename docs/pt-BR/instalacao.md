# Instalação por papel

Language / Idioma: [English](../en/installation.md) | [Português](instalacao.md)

O Sys-Inspector tem dois papéis. O **agente** captura no host inspecionado e precisa de eBPF. O **servidor** recebe
as capturas, guarda a cadeia de custódia e serve o painel; não precisa de eBPF nem de cabeçalhos do kernel. Para uma
máquina só, instale os dois no mesmo host.

## Índice

1. [Pacotes](#1-pacotes)
2. [Chaves do analista](#2-chaves-do-analista)
3. [Servidor](#3-servidor)
4. [Certificado do servidor](#4-certificado-do-servidor)
5. [Agente](#5-agente)
6. [Conferências depois de instalar](#6-conferências-depois-de-instalar)
7. [Bases de dados do servidor](#7-bases-de-dados-do-servidor)
8. [Migração da 1.4.1](#8-migração-da-141)

## 1. Pacotes

RPM (openSUSE e SLE, repositório do OBS `home:mariosergiosl:sys-inspector`):

| Pacote | Papel | Traz junto |
| --- | --- | --- |
| `sys-inspector` | comum aos dois | `python3-cryptography`, `python3-PyYAML` |
| `sys-inspector-agent` | agente | `libbpf1`, `binutils`; recomenda `python3-bcc`, `kernel-devel` |
| `sys-inspector-server` | servidor | `python3-Werkzeug`; sugere `python3-psycopg2` |
| `sys-inspector-scenarios` | cenários de teste (Chaos Maker) | `iproute2`, para o `tc` |

```bash
zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/15.6/home:mariosergiosl:sys-inspector.repo
zypper refresh
zypper install sys-inspector-server      # no servidor
zypper install sys-inspector-agent       # em cada host inspecionado
```

A impressão digital da chave do repositório é `7CF0 5795 053C F397 8E00 948E 9F8D 1AC9 E2BE EABC`.

PyPI (qualquer distribuição com Python 3.6 ou mais novo): `pip install sys-inspector`. O agente continua precisando
do motor de sondas da distribuição: CO-RE (kernel com BTF, `/sys/kernel/btf/vmlinux`, e `libbpf1` 1.0 ou mais novo)
ou BCC (`python3-bcc` e os cabeçalhos do kernel em execução).

As units são `sys-inspector.service` (agente, `--mode daemon`) e `sys-inspector-server.service` (servidor,
`--mode server`). Cada papel tem o seu arquivo e o seu banco: `/etc/sys-inspector/config-agent.yaml` (`agent.db`) e
`/etc/sys-inspector/config-server.yaml` (`server.db`), para os dois papéis poderem rodar na mesma máquina.

## 2. Chaves do analista

As capturas são cifradas no agente com a chave pública do analista, e só quem tem a chave privada as decifra. Gere o
par uma vez, na máquina que vai guardar a chave privada:

```bash
generate_keys.py --output-dir /etc/sys-inspector
```

Instalado pelo pacote, o script grava em `/etc/sys-inspector` por padrão (pasta em 0750, chave privada em 0600);
na árvore de código (`python3 tools/generate_keys.py`), em `conf/`. Copie as chaves para os caminhos abaixo.

- `security.public_key_path`: em todos os agentes e no servidor.
- `security.private_key_path`: só onde os relatórios são gerados (o servidor). Nunca copie para um agente.

## 3. Servidor

1. Defina a credencial dos agentes em `/etc/sys-inspector/config-server.yaml`, seção `server`: `auth_token_file` apontando
   para um arquivo com permissão 0600 que contém o token. Para trocar o token sem desligar os agentes, use
   `auth_token_previous_file` e `auth_token_previous_until`.
2. Opcional: `allowed_agents` com os UUIDs aceitos; `agent_auth_mode` `hibrido` ou `mtls` com `agent_port`, para
   certificado por agente no lugar do token compartilhado.
3. Porta do painel: `network.bind_port` (8080 por padrão).
4. Inicie:

```bash
systemctl enable --now sys-inspector-server.service
```

O primeiro login e as telas de usuários estão em [seguranca_dashboard.md](seguranca_dashboard.md).

## 4. Certificado do servidor

HTTPS é o único transporte; se o TLS não sobe, o servidor não sobe. Há dois caminhos:

**Certificado assinado pela CA da empresa (recomendado).** Gere a chave e o pedido no próprio servidor, para a chave
nunca sair dele. A CA assina com o nome do servidor, o nome da máquina e o endereço no SAN e com o uso estendido
`serverAuth`. Instale o par em `server.ssl_cert` e `server.ssl_key` e reinicie o servidor.

```bash
openssl req -new -newkey rsa:3072 -sha256 -nodes \
    -keyout /etc/sys-inspector/server_key.pem -out /root/server.csr \
    -subj "/CN=sys-inspector.example.lab" \
    -addext "subjectAltName=DNS:sys-inspector.example.lab,IP:192.0.2.10"
```

Confira, a partir de um agente, que a cadeia e o nome batem (`Verify return code: 0 (ok)`):

```bash
openssl s_client -connect sys-inspector.example.lab:8080 -verify_hostname sys-inspector.example.lab </dev/null
```

Nas estações Windows usadas para abrir o painel, a CA é importada no repositório de autoridades raiz confiáveis; o
Windows pede confirmação numa janela, tanto para importar quanto para remover um certificado.

**Autoassinado (sem CA).** Sem os arquivos, um par autoassinado é gerado no primeiro início, válido por 398 dias,
com os nomes e endereços da máquina e os nomes de `server.tls_san`. Para emitir outro (nome ou endereço novo,
vencimento), rode o comando abaixo e reinicie; o par anterior fica guardado com sufixo de data.

```bash
sys-inspector --mode server --regen-tls-cert
```

## 5. Agente

1. Copie a chave pública do analista para `security.public_key_path`.
2. Em `/etc/sys-inspector/config-agent.yaml`, seção `daemon`: `server_ip` com o nome que está no certificado do servidor,
   `server_port` (o `agent_port` do servidor, quando definido), `auth_token_file` com o mesmo token (permissão 0600)
   e `verify_tls: true`.
3. Confie na CA que assinou o certificado do servidor, no repositório do sistema. No SLE e no openSUSE:

```bash
cp /root/ca-empresa.pem /etc/pki/trust/anchors/
update-ca-certificates
```

4. Com `agent_auth_mode` `hibrido` ou `mtls` no servidor, ponha em `enroll_token_file` o token de uso único da tela
   `/admin/certificados`: o agente gera a própria chave, se registra e esvazia o arquivo.
5. Inicie:

```bash
systemctl enable --now sys-inspector.service
```

Com `verify_tls: false` (certificado autoassinado, sem CA) o tráfego continua cifrado, mas o agente não confere quem
responde, e registra isso no log a cada início.

Uma captura só, sem servidor, para experimentar: `sys-inspector --mode daemon --once`.

## 6. Conferências depois de instalar

| Conferência | Como | Esperado |
| --- | --- | --- |
| Servidor no ar | `systemctl is-active sys-inspector-server.service` | `active` |
| Cadeia TLS | `openssl s_client ... -verify_hostname <nome>` a partir do agente | `0 (ok)` |
| Agente entregando | log do agente (`journalctl -u sys-inspector.service`) | linhas de entrega sem erro de TLS |
| Agente no painel | tela Hosts | agente listado como ligado |

## 7. Bases de dados do servidor

O servidor cruza as capturas com bases públicas de vulnerabilidade (OVAL, EPSS, KEV) e de controles (CTID, NIST
OLIR, D3FEND). O cruzamento acontece só no servidor: os agentes não precisam de instalação nem de download para elas.
O pacote não traz as bases; sem elas, as abas de vulnerabilidades e de controles do relatório mostram "não avaliado".

Baixe no servidor, que precisa de acesso à internet. O valor `hosts` traz o OVAL de cada host registrado e atualiza
os que já estão guardados:

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar
```

Produtos podem ser pedidos pelo nome (`--vuln-baixar opensuse.leap.15.6 rhel-9`). Sem acesso à internet, importe o
arquivo baixado em outra máquina com `--vuln-importar <arquivo> --vuln-tipo <tipo>` e
`--controles-importar <arquivo> --controles-tipo <tipo>`. A tela Fontes do painel mostra o que está guardado, o
produto de cada host e o comando com os que faltam.

| Distribuição do host | Produto OVAL | Publicado por |
| --- | --- | --- |
| openSUSE Leap 15.x | `opensuse.leap.15.6` (a versão do host) | SUSE |
| SLES 15 SPx | `suse.linux.enterprise.15-sp6` (o SP do host) | SUSE |
| SLES 16.x | `suse.linux.enterprise.16.0`, `suse.linux.enterprise.16.1` | SUSE |
| RHEL, Rocky Linux, AlmaLinux 8 e 9 | `rhel-8`, `rhel-9` | Red Hat |
| Oracle Linux | `ol9` | Oracle |
| Debian | `debian-13` | Debian |
| Ubuntu | `ubuntu-24.04` | Canonical |
| RHEL, Rocky Linux, AlmaLinux 10; Fedora; Amazon Linux 2023 | sem fonte mapeada | |

A Red Hat publica o OVAL só até o RHEL 9, e Fedora e Amazon Linux 2023 ainda não têm fonte OVAL mapeada: nesses hosts a aba de vulnerabilidades mostra "não
avaliado", mesmo com as bases baixadas.

A atualização diária (`sys-inspector-feeds.timer`, uma vez por dia, com atraso aleatório de até 2 horas) vem no
pacote do servidor e é ligada na instalação nova; na atualização do pacote o timer fica como estava. Com ela, o
servidor acessa a internet uma vez por dia. Servidor isolado da internet desliga o timer e importa as bases offline
(`--vuln-importar` e `--controles-importar`):

```bash
sudo systemctl disable --now sys-inspector-feeds.timer
```

Para atualizar na hora, vulnerabilidades e controles:

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --vuln-baixar hosts --controles-baixar
```

Somente controles:

```bash
sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml --controles-baixar
```

## 8. Migração da 1.4.1

Na 2.0.0 cada papel tem o seu arquivo e o seu banco: `/etc/sys-inspector/config-agent.yaml` (`agent.db`) e
`/etc/sys-inspector/config-server.yaml` (`server.db`). O `config.yaml` da 1.4.1 deixa de ser lido: na atualização o
RPM o guarda como `config.yaml.rpmsave` (quando foi alterado) e o Debian o mantém no lugar, e a instalação avisa
quando o encontra. O serviço sobe com o arquivo novo e um banco vazio.

1. Pare o serviço: `systemctl stop sys-inspector.service` (no servidor, também `sys-inspector-server.service`).
2. Copie para o arquivo novo os valores ajustados no antigo: na seção `daemon` do agente, `server_ip`, `server_port`,
   `auth_token_file`, `verify_tls` e `ca_cert`; na seção `server` do servidor, `auth_token_file` e o que mais tiver
   sido alterado. `diff /etc/sys-inspector/config.yaml.rpmsave /etc/sys-inspector/config-agent.yaml` mostra a
   diferença.
3. O histórico do banco antigo (`/var/lib/sys-inspector/sys_inspector.db`) não é migrado: para continuar com ele,
   aponte `storage.sqlite_path` do arquivo novo para o banco antigo; para começar limpo, guarde-o fora da pasta.
4. Inicie o serviço de novo.
