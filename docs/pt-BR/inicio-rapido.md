# Guia de Início Rápido

> Passo a passo condensado para testar o Sys-Inspector `v2.1.0` em poucos minutos em Linux, escolhendo entre execução pontual sem servidor (`--once`), instalação direta servidor + agente (`init-server`/`init-agent`) ou pilha em contêiner com PostgreSQL 16.

**Language / Idioma:** [English](../en/quick-start.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.3` |
| Data | 2026-12-23 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 2.0 | 2026-12-08 | Mario Luz | Criação do Guia de Início Rápido para a `v2.0.0` (`a887d8a`), cobrindo execução pontual (`--once`), provisionamento `init-server`/`init-agent`, contêiner com PostgreSQL 16 e conferência inicial do painel. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |

## Documentos relacionados

A tabela abaixo orienta o aprofundamento após o primeiro teste bem-sucedido.

| Documento | Quando consultar |
| --- | --- |
| [Manual de Instalação, Configuração e Operação](manual-instalacao-configuracao.md) | Implantação completa nos 15 alvos do OBS, mTLS, OIDC, TSA RFC 3161, backup e arquivamento frio. |
| [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md) | Portas de firewall, URLs externas oficiais, pacotes por papel, regra de entrega de arquivos personalizados e cálculo de disco. |
| [Manual do Analista e da Interface Web](interface-do-relatorio.md) | Leitura do painel, árvore de processos, linha do tempo, custódia e relatórios. |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Uso dos 28 relatórios em `/relatorios` e via `--report`. |

---

## 1. Pré-requisitos mínimos

O Sys-Inspector executa exclusivamente em **Linux**. Para o teste rápido, confira os três requisitos abaixo:

- **Kernel Linux `>= 5.8` com BTF** (`/sys/kernel/btf/vmlinux`) e `libbpf1` para o motor padrão **CO-RE** (sem necessidade de compilador nem cabeçalhos de kernel). Em kernels mais antigos sem BTF (como openSUSE Leap `15.3`), instale `python3-bcc` e os cabeçalhos do kernel.
- **Python `3.6+`** com `cryptography` e `PyYAML` (no servidor, também `Werkzeug`).
- **Privilégio `root` (`sudo`)** no host monitorado para anexar as `68` sondas eBPF e ler `/proc`.

---

## 2. Caminho A: Captura pontual local sem servidor (2 minutos)

Ideal para experimentar a coleta em uma única máquina Linux sem subir servidor web nem trocar chaves:

1. Instale o pacote pelo repositório OBS da sua distribuição (ou `pip install sys-inspector` em ambiente de teste).
2. Execute um único ciclo de captura:

```bash
sudo sys-inspector --mode daemon --once
```

3. Ao concluir o ciclo, o agente grava a captura cifrada localmente em `/var/lib/sys-inspector/sys_inspector.db` e o relatório local em `/var/log/sys-inspector/reports/`.

---

## 3. Caminho B: Servidor e agente com `init-server` e `init-agent` (5 minutos)

Para subir o painel HTTPS e conectar o primeiro host monitorado usando os assistentes embutidos da `v2.1.0`:

1. **Inicialize o servidor central** (em openSUSE Leap `15.6` ou SLES `15`/`16`):

```bash
sudo sys-inspector init-server
```

O assistente gera o par de chaves do analista (`public_key.pem` e `private_key.pem` em `0600`), o certificado TLS autoassinado (`398` dias, com o nome e endereços do host no SAN) e preenche o `/etc/sys-inspector/config-server.yaml` (`config.yaml` na imagem de contêiner e na instalação pelo código-fonte).

2. **Suba o servidor:**

```bash
sudo sys-inspector --mode server
```

Na primeira subida sem `password_hash` prévio, o servidor cria a conta `admin` com senha aleatória gravada exclusivamente em `/etc/sys-inspector/dashboard-password` (permissão `0600`, nunca impressa em log).

3. **Inicialize e suba o agente** (no mesmo host ou em outro servidor Linux):

```bash
sudo sys-inspector init-agent --server https://<IP_DO_SERVIDOR>:8080
sudo sys-inspector --mode daemon
```

4. **Acesse o painel:** abra `https://<IP_DO_SERVIDOR>:8080` no navegador, autentique-se com `admin` e a senha de `/etc/sys-inspector/dashboard-password` e conclua a troca obrigatória de senha no primeiro acesso.

---

## 4. Caminho C: Servidor em contêiner com PostgreSQL 16

Para subir o servidor central com PostgreSQL 16 (`registry.opensuse.org/opensuse/postgres:16`) em rede isolada usando Docker ou Podman Compose:

```bash
cd containers/server
install -d -m 0700 segredo
head -c 24 /dev/urandom | base64 | tr -d '/+=' > segredo/pg_password.txt
chmod 0644 segredo/pg_password.txt
docker compose up -d --build
```

O painel fica disponível em `https://127.0.0.1:8443` com o banco PostgreSQL acessível apenas na rede interna do Compose (`TCP/5432`).

---

## 5. Primeiros passos pós-instalação

Após confirmar que o primeiro agente aparece na tela **Hosts**:

1. **Baixe as bases oficiais no servidor** (opcional; em ambientes sem internet, use `--vuln-importar` e `--controles-importar`):

```bash
sudo sys-inspector --mode server --vuln-baixar opensuse.leap.15.6
sudo sys-inspector --mode server --controles-baixar
```

2. **Verifique a chave de assinatura do agente:** confirme a impressão digital registrada em `agent_signing_keys` com `sudo sys-inspector --mode server --list-agent-keys`.
3. **Gere o primeiro relatório consolidado:** acesse `/relatorios` no painel ou execute `sudo sys-inspector --mode server --report panorama --report-output /tmp/panorama.html`.
4. **Próximo passo recomendado:** consulte o [Manual de Instalação, Configuração e Operação](manual-instalacao-configuracao.md) para configurar mTLS (`server.agent_port`), segundo fator TOTP, OIDC corporativo, retenção e rotina de backup.

---

## 6. Referências

- **Manual de Instalação, Configuração e Operação:** [manual-instalacao-configuracao.md](manual-instalacao-configuracao.md)
- **openSUSE Build Service (OBS):** <https://build.opensuse.org/package/show/home:mariosergiosl:sys-inspector/sys-inspector>
- **Repositório oficial e Releases (`SHA256SUMS`):** <https://github.com/mariosergiosl/sys-inspector/releases>
- **PyPI (`sys-inspector`):** <https://pypi.org/project/sys-inspector/>
