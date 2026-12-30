# Referência de API Pública e Integrações SIEM/SOAR

> Especificação completa das interfaces de integração do Sys-Inspector `v2.1.0`: API REST pública somente leitura (`/api/pub/v1/`), saída assíncrona Syslog CEF (RFC 5424), exportação de inteligência STIX 2.1, eventos OCSF 1.1 (JSON Lines), proveniência forense CASE/UCO (JSON-LD com `DigitalSignatureInfoFacet`), SBOM (CycloneDX 1.5 e SPDX 2.3), métricas Prometheus (`/metrics`) e alertas higienizados.

**Language / Idioma:** [English](../en/api-and-integrations.md) | Português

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
| 2.0 | 2026-12-08 | Mario Luz | Criação da Referência de API Pública e Integrações para a `v2.0.0` (`a887d8a`), cobrindo `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`), SBOM, Prometheus `/metrics` e alertas externos. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |

## Documentos relacionados

A tabela abaixo orienta a consulta aos documentos complementares sobre segurança, relatórios e rede.

| Documento | Relação com esta referência |
| --- | --- |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Detalha os relatórios de intercâmbio `stix`, `ocsf` e `case_uco` dentro dos 28 itens de `src/reports/`. |
| [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) | Documenta o modelo RBAC, registro de acessos (`acessos.py`), TLS obrigatório e controles HTTP aplicados às APIs. |
| [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md) | Lista portas (`8080`/`8443`, `514`, `443`) e caminhos de arquivos de segredo (`siem.ca_file`, `notify.telegram_token_file`). |

---

## Índice

1. [API REST pública somente leitura (`/api/pub/v1/`)](#1-api-rest-pública-somente-leitura-apipubv1)
2. [Saída Syslog CEF para SIEM (RFC 5424)](#2-saída-syslog-cef-para-siem-rfc-5424)
3. [Exportadores de intercâmbio: STIX 2.1, OCSF 1.1, CASE/UCO e SBOM](#3-exportadores-de-intercâmbio-stix-21-ocsf-11-caseuco-e-sbom)
4. [Métricas Prometheus (`/metrics`)](#4-métricas-prometheus-metrics)
5. [Alertas externos higienizados (Telegram e Webhook)](#5-alertas-externos-higienizados-telegram-e-webhook)
6. [Limites e evolução planejada (próximas versões (Open Core))](#6-limites-e-evolução-planejada-próximas-versões-open-core)
7. [Referências](#7-referências)

---

## 1. API REST pública somente leitura (`/api/pub/v1/`)

Implementada em `src/controllers/api_publica.py`, a API pública expõe dados em JSON exclusivamente sobre HTTPS (`TLS >= 1.2`) e em modo **somente leitura**. Não existe endpoint público para disparo de comandos ou alteração de configuração.

### 1.1 Autenticação, RBAC e auditoria de acesso

- **Token pessoal:** toda requisição exige cabeçalho `Authorization: Bearer si_<token>`. Os tokens são criados e revogados pelo próprio usuário na tela `/conta` e herdam integralmente o perfil RBAC (`auditor`, `analista` ou `admin`) da conta dona do token.
- **Limites por usuário:** 20 tokens válidos, 300 consultas por minuto somando todos os tokens do usuário, e duas leituras de `/findings` ao mesmo tempo. Acima disso a resposta é `429`, com `Retry-After` em segundos. Um usuário não gasta a parte de outro.
- **Trilha nominal obrigatória:** toda consulta que decifra conteúdo de captura (como `/captures/<id>` e `/findings`) grava entrada encadeada por `SHA-256` em `src/core/acessos.py`, idêntica às leituras pelo painel web.
- **Limites de proteção:** `LIMITE_PADRAO = 50`, `LIMITE_MAXIMO = 500`, `HOSTS_POR_CONSULTA = 50` (impede decifragem em massa em uma única chamada) e `JANELA_PADRAO = 86400` segundos (`24` horas).

### 1.2 Endpoints disponíveis

A tabela abaixo especifica as quatro rotas de `/api/pub/v1/`.

| Método e Rota | Parâmetros de consulta | Resposta JSON |
| --- | --- | --- |
| `GET /api/pub/v1/hosts` | Nenhum | Lista de hosts conhecidos, UUID, etiquetas, último contato e situação da última captura. |
| `GET /api/pub/v1/captures` | `agent`, `since`, `until`, `limit` (`<= 500`) | Metadados das capturas no período informado (sem decifrar payloads). |
| `GET /api/pub/v1/captures/<id>` | Nenhum | Metadados e lista normalizada de achados (*findings*) da captura específica (registra acesso em `acessos.py`). |
| `GET /api/pub/v1/findings` | `agent`, `min_severity` (`Info`, `Low`, `Medium`, `High`, `Critical`) | Achados da última captura de cada host filtrado (até `50` hosts por consulta; registra acesso em `acessos.py`). |

**Exemplo de consulta com `curl`:**

```bash
curl -sS --cacert /etc/sys-inspector/server_cert.pem \
  -H "Authorization: Bearer si_SEU_TOKEN" \
  "https://127.0.0.1:8443/api/pub/v1/findings?min_severity=High"
```

---

## 2. Saída Syslog CEF para SIEM (RFC 5424)

Implementada em `src/core/saida_cef.py` e desligada por padrão (`siem.enabled: false`), encaminha achados em formato **CEF** (*Common Event Format*) sobre Syslog RFC 5424 para SIEMs corporativos (QRadar, ArcSight, Splunk, Wazuh, Graylog, Sentinel via collector).

A configuração reside no bloco `siem:` de `/etc/sys-inspector/config-server.yaml`:

```yaml
siem:
  enabled: true
  host: "siem.exemplo.interno"
  port: 514
  protocol: "tls"          # udp, tcp ou tls
  min_severity: "Medium"   # Low, Medium, High ou Critical
  repeat_window: 3600      # deduplicacao do mesmo achado no mesmo host (s)
  facility: "local4"
  ca_file: "/etc/sys-inspector/siem-ca.pem"
  verify_tls: true
```

O envio ocorre em fila assíncrona dedicada (`1.000` eventos em memória) para nunca bloquear a ingestão de agentes. Quando o SIEM fica indisponível, o servidor aplica backoff exponencial de `5 s` até `300 s` e contabiliza descartes por transbordo na métrica `siem_events_dropped_total` (exibida em `/metrics` e na tela `/saude`).

### 2.1 Saídas com fila no banco (`exports:`)

> Disponível a partir da `2.1.0`.

A seção `exports:` envia os achados novos a vários destinos ao mesmo tempo. Cada captura com achado novo entra uma vez numa fila no banco, e cada destino guarda o próprio lugar nela: um destino parado atrasa só a si mesmo, e reiniciar o servidor não perde nada. A fila guarda só a identificação do achado; o conteúdo continua cifrado na captura e é aberto na hora do envio.

| `type` | O que recebe | Campos próprios |
| --- | --- | --- |
| `webhook` | JSON assinado, um pedido por captura | `url`, `secret_file` |
| `splunk` | Eventos OCSF pelo HTTP Event Collector | `url`, `secret_file` (token), `index`, `sourcetype` |
| `elastic` | Eventos OCSF pela API `_bulk` | `url`, `secret_file` (chave de API), `index` |
| `otlp` | Registros OpenTelemetry (OTLP por HTTP, em JSON) | `url`, `secret_file` e `secret_header`, se o coletor pedir |
| `email` | Resumo, com o endereço da captura | `host`, `port`, `security` (`starttls` ou `tls`), `username`, `secret_file`, `from`, `to` |
| `syslog` | LEEF 2.0 (QRadar) ou CEF | `host`, `port`, `protocol`, `format` (`leef` ou `cef`), `facility` |
| `gelf` | Mensagens GELF do Graylog, por HTTP | `url` |
| `taxii` | Nada é enviado: o outro programa busca em `/taxii2/` | `title`, `keep_days` |

Todos aceitam `name` (obrigatório e único), `min_severity` (padrão `High`), `ca_file` e `enabled`. O arquivo `conf/config.yaml` traz um exemplo de cada.

- **Transporte:** HTTPS ou TLS com o certificado conferido. HTTP sem TLS só é aceito para a própria máquina (`127.0.0.1`), onde costuma ficar um coletor local. O syslog em `udp` ou `tcp` vai em texto claro; prefira `tls`.
- **Nova tentativa:** depois de `5 s`, dobrando até `300 s`, ou o tempo que o destino pedir em `Retry-After`. O que não foi entregue em `max_age_hours` (`72`) é descartado e contado.
- **Entrega ao menos uma vez:** se a resposta se perder, o achado vai de novo com o mesmo identificador (`<captura>-<impressão digital>`), para o destino descartar o repetido. O Elasticsearch faz isso sozinho.
- **Conteúdo:** webhook, e-mail e TAXII levam título, gravidade, técnica e endereço da captura. Splunk, Elasticsearch, OpenTelemetry, syslog e GELF levam também a descrição e o alvo, que podem conter caminhos do host.
- **Acompanhamento:** tela **Exportação** (`/exportacao`) e métricas `sysinspector_export_*`, por destino.

### 2.2 Conferência do webhook assinado

O corpo segue o esquema `sys-inspector.findings.v1`: `host`, `agent_id`, `capture_id`, `capture_url`, `time`, `count`, `text` e `findings[]`, cada um com `id`, `severity`, `title`, `technique`, `category`, `source` e `confidence`. O cabeçalho `X-SysInspector-Signature` traz `sha256=` e o HMAC-SHA256 de `<X-SysInspector-Timestamp>.<corpo>`. Quem recebe confere a assinatura, recusa hora com mais de cinco minutos e recusa a assinatura já vista:

```python
import hashlib
import hmac
import time


def aceito(cabecalhos, corpo, segredo, vistas):
    instante = cabecalhos["X-SysInspector-Timestamp"]
    certa = "sha256=" + hmac.new(segredo, instante.encode() + b"." + corpo, hashlib.sha256).hexdigest()
    recebida = cabecalhos["X-SysInspector-Signature"]
    if not hmac.compare_digest(certa, recebida) or abs(time.time() - int(instante)) > 300 or recebida in vistas:
        return False
    vistas.add(recebida)
    return True
```

### 2.3 Coleção TAXII 2.1

Com um destino `type: taxii`, o servidor publica em `/taxii2/` uma coleção só de leitura com os achados em STIX 2.1. O acesso usa o mesmo token da API, por `Bearer` ou como senha do HTTP Basic (o nome de usuário é ignorado), porque o Basic é o esquema que os clientes TAXII têm em comum. Um achado visto de novo vira versão nova do mesmo objeto, e só a última é guardada, por `keep_days` (`90`).

```bash
curl -sS --cacert /etc/sys-inspector/server_cert.pem -u "taxii:si_SEU_TOKEN" \
  -H "Accept: application/taxii+json;version=2.1" \
  "https://127.0.0.1:8443/taxii2/findings/collections/"
```

---

## 3. Exportadores de intercâmbio: STIX 2.1, OCSF 1.1, CASE/UCO e SBOM

Além da API REST e do Syslog CEF, o Sys-Inspector `v2.1.0` exporta artefatos padronizados via painel, motor de relatórios (`src/reports/`) e linha de comando (`--report`):

| Padrão | Formato de arquivo | Módulo / Rota ou CLI | Finalidade principal |
| --- | --- | --- | --- |
| **OASIS STIX 2.1** | JSON (`bundle`) | `src/exporters/stix.py` / `--report stix --report-format stix` | Intercâmbio de indicadores e achados de múltiplos hosts para plataformas TIP (MISP, OpenCTI). |
| **OCSF 1.1** | JSON Lines (`.jsonl`) | `src/reports/` / `--report ocsf --report-format ocsf` | Ingestão estruturada de eventos em SIEMs modernos e *data lakes* de segurança. |
| **CASE / UCO** | JSON-LD | `src/reports/` / `--report case_uco --report-format case_uco` | Proveniência forense de capturas, resumos `SHA-256`, assinaturas verificadas e carimbos RFC 3161 (`DigitalSignatureInfoFacet`) para ferramentas DFIR. |
| **SBOM (CycloneDX 1.5 / SPDX 2.3)** | JSON com `purl` | `src/core/sbom.py` / `/sbom/<uuid>` e `/pacotes/<uuid>` | Inventário de software por host (`pkg:rpm` e `pkg:deb`) para gestão de vulnerabilidades e cadeia de suprimentos. |

---

## 4. Métricas Prometheus (`/metrics`)

O módulo `src/core/metricas.py` expõe métricas operacionais no formato de texto do **Prometheus** (compatível também com OpenTelemetry Collector) na rota `GET /metrics` do servidor HTTPS. Entre os indicadores publicados estão:

- Estado dos agentes (ativos, inativos, alertas por severidade).
- Saúde da fila de ingestão, capturas processadas e rejeitadas; na métrica da fila, `state` vale `pending`, `done`, `failed`, `exhausted` (não gravada) ou `exhausted_stored` (gravada, com etapa pendente).
- Saúde da fila do SIEM (`siem_events_dropped_total`).
- Contadores da fila assíncrona de carimbo de tempo RFC 3161 (quando `custody.tsa.enabled: true`).

A mesma visão consolidada aparece em formato legível para humanos na tela `/saude`.

---

## 5. Alertas externos higienizados (Telegram e Webhook)

O módulo `src/core/notify.py` envia notificações imediatas para Telegram ou webhooks HTTPS quando uma captura registra achado a partir da severidade de `notify.min_severity` (`High` por padrão). Por privacidade e segurança:

- **Higienização estrita:** mensagens externas omitem sempre linha de comando de processos, variáveis de ambiente, recortes de arquivos e payloads brutos, enviando apenas host, severidade, título do achado e link para `network.public_url`.
- **Segredos em arquivo próprio (`0600`):** o token e o identificador de chat do Telegram são lidos preferencialmente de arquivos dedicados (`notify.telegram_token_file` e `notify.telegram_chat_file`) fora do `config.yaml`.

---

## 6. Limites e evolução planejada (próximas versões (Open Core))

Na `v2.1.0`, todas as integrações externas seguem padrões abertos em modo **unidirecional ou somente leitura** (API REST de leitura, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO, SBOM e Prometheus). Uma saída completa de dados para ferramentas de SIEM, SOAR e chamados, com guia de integração, está planejada como módulo opcional nas **próximas versões (Open Core)**.

---

## 7. Referências

- **RFC 5424 (The Syslog Protocol):** <https://datatracker.ietf.org/doc/html/rfc5424>
- **OASIS STIX 2.1 Specification:** <https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html>
- **Open Cybersecurity Schema Framework (OCSF 1.1):** <https://schema.ocsf.io/>
- **CASE / UCO (Cyber-investigation Analysis Standard Expression):** <https://caseontology.org/>
- **OWASP CycloneDX 1.5 Specification:** <https://cyclonedx.org/specification/overview/>
- **SPDX 2.3 Specification (ISO/IEC 5962:2021):** <https://spdx.github.io/spdx-spec/v2.3/>
- **Prometheus Exposition Formats:** <https://prometheus.io/docs/instrumenting/exposition_formats/>
