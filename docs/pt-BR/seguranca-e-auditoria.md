# Dossiê de Arquitetura, Segurança e Modelo de Ameaças

> Referência de arquitetura (C4 e implantação), fronteiras de confiança, menor privilégio, transporte criptográfico, controles de aplicação, modelo de ameaças STRIDE, privacidade sob LGPD, cadeia de suprimentos e perguntas frequentes de revisão técnica (InfoSec, AppSec e GRC).

**Language / Idioma:** [English](../en/security-and-auditing.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.6` |
| Data | 2026-12-29 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | Primeira versão consolidada do dossiê de arquitetura, segurança, modelo de ameaças STRIDE, privacidade (LGPD) e guia de revisão técnica InfoSec/GRC para a versão `1.4.1`. |
| 1.1 | 2026-11-30 | Mario Luz | Explicação de origem de C4, fronteiras `TB-1` a `TB-4` e STRIDE; substituição da imagem de tabela STRIDE por tabela Markdown nativa; inclusão de 4 diagramas de fluxo/arquitetura; detalhamento de fórmulas de limites, versões, cadeia de suprimentos, limitações individuais, expansão da Seção 10 (16 perguntas) e Seção 11 de Referências. |
| 1.2 | 2026-11-30 | Mario Luz | Inclusão do diagrama `15_uml_estados_fila_comandos_backoff.svg` na Seção 5.3; remoção de expressões autoafirmativas e rótulos artificiais na Seção 9; renomeação da Seção 10 para *Perguntas frequentes de revisão técnica (InfoSec, AppSec e GRC)*. |
| 2.0 | 2026-12-03 | Mario Luz | Atualização integral ao código `648f7fc`: RBAC multiusuário (`admin`/`analista`/`auditor`) com TOTP (RFC 6238) e OIDC com PKCE (`autenticacao.py`, `oidc.py`), mTLS por agente (`mtls.py`), registro de acessos encadeado por SHA-256 (`acessos.py`), certificado autoassinado de `398` dias com SAN do host e `--regen-tls-cert`, contêiner do agente CO-RE (`containers/agent/`), PostgreSQL openSUSE, comando `scap` na fila fechada, download de SBOM (`/sbom/<uuid>`), provisionamento (`init-server`/`init-agent`) e pipeline `.github/workflows/security.yml` (Bandit, `pip-audit`, CycloneDX + Sigstore, OWASP ZAP). |
| 2.1 | 2026-12-08 | Mario Luz | Sincronização para `v2.0.0` (`a887d8a`): verificação de assinatura `rsa-pss-sha256` do agente no servidor (`chaves_agentes.py`, `agent_signing_keys`, TOFU com prova de posse), carimbo RFC 3161 opcional (`carimbo_tempo.py`, `custody.tsa`), API pública `/api/pub/v1/`, Syslog CEF (`siem.*`), Prometheus `/metrics`, `--backup`/`--archive-cold`, governança de licença (`AGPL-3.0-only`, eBPF `GPL-2.0-only OR AGPL-3.0-only`, `CLA.md`, `TRADEMARK.md`, `SECURITY.md`, contato `sys-inspector@nordico.club`, Open Core em próximas versões (Open Core)) e assinatura GPG no OBS. |
| 2.2 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.4 | 2026-12-23 | Mario Luz | Limites de tempo das conexões na seção 5.3 e seção 5.4, alteração de configuração pelo painel. Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.5 | 2026-12-24 | Mario Luz | Prazo dos eventos da Linha do tempo na linha de temporalidade e eliminação. |
| 2.6 | 2026-12-29 | Mario Luz | Limite do token compartilhado e recomendação de mTLS; prazo do corpo das requisições, limites de conexões e de tentativas de login; renovação e revogação de certificados. |

## Documentos relacionados

A tabela abaixo situa este dossiê dentro da suíte documental do Sys-Inspector, indicando qual documento responde a dúvidas fora do escopo de arquitetura e segurança.

| Documento | Relação com este dossiê |
| --- | --- |
| [Guia de Início Rápido](inicio-rapido.md) | Passo a passo condensado para subir o primeiro servidor e agente em poucos minutos. |
| [Manual de Instalação, Configuração e Operação](manual-instalacao-configuracao.md) | Cobre procedimentos de implantação por papel, chaves, certificados mTLS/TLS, backup, arquivamento frio e atualização. |
| [Manual do Analista e da Interface Web](interface-do-relatorio.md) | Guia operacional das telas web, acessibilidade WCAG 2.2 AA, i18n (`pt-BR`/`en-US`), filtros e investigação de capturas. |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Detalha as 68 sondas eBPF (CO-RE e BCC), os 18 módulos de detecção (`2026.12.8`), a aquisição dirigida, a assinatura verificada no servidor, o carimbo RFC 3161 e a escala de risco. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Mapeia os controles técnicos descritos neste dossiê para MITRE ATT&CK, D3FEND, NIST SP 800-53r5, CSF 2.0, ISO/IEC 27001/27037, PCI DSS, LGPD, GDPR, OpenSCAP/ARF e OVAL/CVSS/EPSS/KEV. |
| [Referência de API Pública e Integrações SIEM/SOAR](api-e-integracoes.md) | Especifica `/api/pub/v1/`, Syslog CEF, STIX 2.1, OCSF 1.1, CASE/UCO (`DigitalSignatureInfoFacet`) e Prometheus `/metrics`. |
| [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md) | Registra o contexto, alternativas descartadas e trade-offs das decisões de arquitetura (`D-015` em diante) citadas ao longo deste dossiê. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Conecta cada controle de arquitetura e segurança às rotinas de SOC, Blue Team, DFIR, Purple Team, Red Team, Green Team, Gray Team e Auditores/GRC. |
| [Guia de Infraestrutura, Requisitos, Rede, Diretórios e Dimensionamento](infraestrutura-requisitos-e-dimensionamento.md) | Mapeia portas, endereços web externos oficiais, pacotes dos 15 alvos do OBS, previsão de espaço em disco e diretórios de arquivos personalizados. |
| [Catálogo e Arquitetura do Motor de Relatórios](motor-de-relatorios.md) | Documenta os 28 itens de `src/reports/` (`CATALOGO`), formatos HTML/CSV/JSON/anexos e linha de comando `--report`. |

---

## Índice

1. [Propósito e postura de segurança](#1-propósito-e-postura-de-segurança)
2. [Arquitetura C4 e fronteiras de confiança](#2-arquitetura-c4-e-fronteiras-de-confiança)
3. [Implantação, separação de papéis e menor privilégio](#3-implantação-separação-de-papéis-e-menor-privilégio)
4. [Transporte obrigatório sobre HTTPS e criptografia](#4-transporte-obrigatório-sobre-https-e-criptografia)
5. [Controles de segurança da aplicação e do protocolo](#5-controles-de-segurança-da-aplicação-e-do-protocolo)
6. [Modelo de ameaças STRIDE](#6-modelo-de-ameaças-stride)
7. [Privacidade, minimização de dados e LGPD](#7-privacidade-minimização-de-dados-e-lgpd)
8. [Cadeia de suprimentos, dependências e empacotamento](#8-cadeia-de-suprimentos-dependências-e-empacotamento)
9. [Limitações conhecidas e evolução planejada](#9-limitações-conhecidas-e-evolução-planejada)
10. [Perguntas frequentes de revisão técnica (InfoSec, AppSec e GRC)](#10-perguntas-frequentes-de-revisão-técnica-infosec-appsec-e-grc)
11. [Referências](#11-referências)

---

## 1. Propósito e postura de segurança

O Sys-Inspector é uma ferramenta de coleta, triagem e preservação forense distribuída para servidores Linux. Este dossiê fornece a base técnica para revisão arquitetural e aprovação por equipes de Segurança da Informação (InfoSec), Segurança de Aplicações (AppSec), Governança, Risco e Conformidade (GRC) e engenharia de infraestrutura.

A postura de segurança da versão `2.1.0` apoia-se em cinco premissas estruturais:

1. **Observação passiva, sem resposta ativa (decisão de arquitetura):** conforme o princípio de escopo forense passivo e detecção modular ([D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)), o agente não encerra processos, não isola interfaces de rede e não altera arquivos de sistema. Reduzir o poder de escrita do agente reduz simultaneamente o risco operacional em servidores críticos e a superfície de abuso caso o plano de controle seja comprometido.
2. **Direção única de tráfego (*pull-only*, boa prática de segmentação):** o servidor central nunca abre conexão TCP ou UDP em direção a um host inspecionado. O agente não mantém porta de escuta aberta, elimina a necessidade de regras de entrada em firewalls corporativos e opera integralmente atrás de NAT (*Network Address Translation*).
3. **Falha fechada nos controles críticos (boa prática de segurança):** o servidor recusa iniciar caso o TLS (*Transport Layer Security*) falhe ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)); exige autenticação obrigatória no painel (inclusive em `127.0.0.1`, sem modo aberto), recusando sessões sem perfil válido ou login OIDC sem grupo mapeado; e recusa comandos fora da lista fechada de cinco ações previstas (`collect`, `chaos`, `restart`, `cadence`, `scap`).
4. **Cifra antes do disco com separação de chaves (*Zero-Knowledge*, decisão de arquitetura):** o agente cifra cada captura com a chave pública RSA-4096 do analista antes de gravar no banco SQLite local e nunca recebe a chave privada do analista. No servidor central, a chave privada do analista é opcional: sem ela, o servidor atua como cofre cego de envelopes cifrados.
5. **Nenhum envio de arquivos do servidor aos agentes (separação de gerenciamento de configuração):** regras YARA locais (`forensics.yara.rules_dir`), datastreams SCAP personalizados (`/usr/share/xml/scap/ssg/content/`), `config.yaml`, chaves públicas e certificados são entregues aos hosts exclusivamente pelo gerenciador de configuração da organização (RPM/DEB, Ansible, Salt ou Uyuni), nunca pelo painel do servidor (detalhamento no [Guia de Infraestrutura](infraestrutura-requisitos-e-dimensionamento.md#1-regra-de-entrega-de-arquivos-personalizados-sem-envio-pelo-servidor)).

---

## 2. Arquitetura C4 e fronteiras de confiança

Para comunicar a arquitetura de forma escalonada entre públicos distintos (gestores de risco/GRC e engenheiros de segurança), este dossiê adota o modelo **C4** (*Context, Containers, Components, Code*), metodologia criada por Simon Brown (`c4model.com`). Os dois primeiros níveis (Contexto e Contêineres) são combinados na Figura 1 com a notação de **Fronteiras de Confiança** (`TB`, do inglês *Trust Boundary*), conceito padrão de modelagem de ameaças (Microsoft SDL e OWASP Threat Modeling) que marca os pontos onde mudam o nível de privilégio, o controle administrativo ou o domínio de rede. A numeração `TB-1` a `TB-4` é a convenção deste dossiê para os quatro domínios do sistema.

![Arquitetura C4 e Fronteiras de Confiança](../assets/diagrams/pt-BR/08_c4_contexto_conteineres_fronteiras.svg)

*Figura 1: Diagrama C4 de Contexto e Contêineres com delimitação das quatro fronteiras de confiança (`TB-1` a `TB-4`) e direção exclusiva de tráfego do agente para o servidor.*

### 2.1 Descrição das fronteiras de confiança

Toda travessia entre fronteiras exige validação explícita na entrada do domínio receptor, conforme descrito abaixo:

- **TB-1 (Host Linux inspecionado):** executa `sys-inspector --mode daemon` (`src/controllers/daemon_controller.py`), operado pela equipe de infraestrutura ou DFIR (*Digital Forensics and Incident Response*). Concentra o maior privilégio do sistema (`root` com `LimitMEMLOCK=infinity`) porque precisa carregar programas eBPF (*extended Berkeley Packet Filter*) no kernel e ler descritores privilegiados em `/proc`. Para compensar esse privilégio, não abre nenhuma porta de escuta, não instala servidor web, recusa conexão direta a banco PostgreSQL (`main.py` aceita `storage.type: postgresql` apenas no modo `server`) e nunca armazena a chave privada do analista.
- **TB-2 (Rede corporativa em trânsito):** atravessada exclusivamente por requisições `HTTPS` (`TLS >= 1.2`) originadas pelo agente (`src/core/outbox.py`) com destino ao servidor central. O transporte em texto claro (`HTTP`) foi removido do código ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)). Além do TLS, o corpo forense trafega dentro de um envelope híbrido `AES-256-GCM` + `RSA-4096-OAEP-SHA256`, mantendo confidencialidade ponta a ponta mesmo se o TLS terminar em um proxy reverso intermediário.
- **TB-3 (Servidor central e banco de dados):** executa `sys-inspector --mode server` (`src/controllers/server_controller.py`). Recebe capturas, enfileira na tabela `ingest_queue` (`src/core/ingest.py`), drena para o banco definitivo (`SQLite` local ou `PostgreSQL 16`), verifica a cadeia de custódia (`conferir_na_ingestao`) e serve o painel web. No modelo em contêiner (`containers/server/Containerfile`), roda sob conta sem privilégios (`siserver`, UID `990`, shell `/sbin/nologin`) com `umask 077`. O PostgreSQL opera em rede privada interna do Compose sem porta publicada no host.
- **TB-4 (Operação humana e alertas externos):** abrange o navegador HTTPS do analista (autenticado via HTTP Basic com hash PBKDF2-SHA256 e protegido contra CSRF) e os canais externos de aviso (`Telegram` ou `Webhook` em `src/core/notify.py`). Os alertas externos são desligados por padrão (`notify.enabled: false`) e enviam apenas severidade, título truncado e link de retorno, nunca linha de comando, caminho de arquivo ou conteúdo de evidência.

### 2.2 Fluxo de comunicação pull-only

O módulo `src/core/outbox.py` declara quatro constantes de rota versionadas sob `/api/v1/`: `PATH_SLOT` (`/api/v1/queue/request`), `PATH_INGEST` (`/api/v1/ingest`), `PATH_COMMANDS` (`/api/v1/commands`) e `PATH_COMMAND_RESULT` (`/api/v1/commands/result`). No fluxo operacional normal da versão `2.1.0`, **três rotas permanecem ativas**: a coleta de comandos viaja acoplada na resposta de `/api/v1/queue/request` (evitando um segundo temporizador no agente), enquanto a constante `PATH_COMMANDS` permanece reservada no módulo sem uso separado pelo servidor.

A Figura 2 detalha a sequência completa de mensagens iniciadas exclusivamente pelo agente e pelo analista, incluindo a liberação local condicionada à confirmação de persistência definitiva no servidor.

![Sequência do Protocolo Pull-Only](../assets/diagrams/pt-BR/10_uml_seq_fluxo_pull_only.svg)

*Figura 2: Diagrama UML 2.5 de sequência do protocolo pull-only entre agente, servidor HTTPS, banco de filas e analista.*

A tabela abaixo resume o contrato de cada rota ativa do protocolo agente-servidor.

| Rota | Método | Quem inicia | Finalidade e dados trocados |
| --- | --- | --- | --- |
| `/api/v1/queue/request` | `POST` | Agente | Informa `agent_uuid`, quantidade de capturas pendentes, identidade do host (`hostname`, `fqdn`, `ip_addresses`, `os_info`, `capabilities`, `clock_offset`) e lista `confirm_digests` (até 500 digests). Na mesma resposta, o servidor devolve `slots` concedidos, `stored_digests` confirmados no banco definitivo e `commands` enfileirados pelo analista. |
| `/api/v1/ingest` | `POST` | Agente | Envia uma captura contendo `bundle` (envelope criptográfico), `custody` (selo assinado), `metrics`, `findings_summary` (apenas contagens por severidade), `capture_type` (`full`, `chaos` ou `idle`) e metadados `host`. O servidor responde `201 {"status": "received"}` ou `200 {"status": "duplicate"}`. |
| `/api/v1/commands/result` | `POST` | Agente | Devolve `id`, `ok` (booleano) e `result` (truncado em 2.000 caracteres) de um comando entregue anteriormente. O servidor aceita o fechamento somente se o `agent_uuid` autenticado for o proprietário daquele comando e o estado atual for `SENT` (ou `FAILED` por expiração), devolvendo `409` caso contrário. |

A combinação de confirmação de armazenamento (`stored_digests`) com coleta de ordens (`commands`) na mesma ida e volta garante que o agente só remova capturas locais após persistência confirmada no banco definitivo do servidor (e não apenas na fila `ingest_queue`), eliminando o risco de perda dupla se o servidor falhar entre o recebimento HTTP e a gravação em disco.

**Exemplo de troca JSON entre agente e servidor:**

```json
// 1. Requisicao do agente: POST /api/v1/queue/request
// Cabecalhos: Authorization: Bearer <token>, X-Agent-Id: 7f2c9a10-...
{
  "agent_uuid": "7f2c9a10-4b3e-4d1c-9a21-8e5d0c123456",
  "pending": 2,
  "host": {
    "hostname": "app-srv-01",
    "fqdn": "app-srv-01.corp.interno",
    "ip_address": "10.20.30.40",
    "os_info": "SUSE Linux Enterprise Server 15 SP6",
    "cycle_seconds": 30,
    "capture_every": 3600,
    "idle_mode": false,
    "clock_offset": -0.0012,
    "clock_measured": true
  },
  "confirm_digests": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3..."]
}

// 2. Resposta do servidor: HTTP 200 OK
{
  "granted": true,
  "slots": 2,
  "retry_after": 0,
  "priority": 50,
  "stored_digests": ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3..."],
  "commands": [
    {"id": 42, "command": "collect", "params": {}}
  ]
}
```

---

## 3. Implantação, separação de papéis e menor privilégio

A separação de privilégios no Sys-Inspector segue o princípio de menor privilégio (boa prática de segurança de sistemas) em quatro planos complementares: divisão de pacotes por papel, conta de execução do sistema operacional, permissões de sistema de arquivos na criação do arquivo e isolamento de chaves criptográficas. A Figura 3 apresenta o diagrama UML 2.5 de implantação para os três nós previstos.

![Diagrama UML 2.5 de Implantação e Menor Privilégio](../assets/diagrams/pt-BR/09_uml_implantacao_topologias.svg)

*Figura 3: Diagrama UML 2.5 de implantação detalhando a separação de dependências, contas de execução, permissões de disco e posicionamento de chaves entre host inspecionado, servidor central e banco PostgreSQL.*

### 3.1 Separação de dependências por papel (`sys-inspector.spec` e `Containerfile`)

O empacotamento RPM (`sys-inspector.spec`, versão `2.1.0`, compatível com Python `3.6` a `3.14`) divide a instalação em um pacote base mínimo e três subpacotes funcionais, enquanto `main.py` carrega cada controlador sob demanda (`load_controller`), de modo que o servidor nunca importa código eBPF e o agente nunca carrega servidor web. A tabela abaixo compara o conjunto exato de dependências instaladas e excluídas em cada artefato. O subpacote RPM `sys-inspector-server` e a imagem de contêiner exigem `python3-Werkzeug` diretamente; o Flask não é usado.

| Pacote / Imagem (`v2.1.0`) | Dependências instaladas | O que fica explicitamente fora | Justificativa de segurança |
| --- | --- | --- | --- |
| `sys-inspector` (base RPM) | `python3` (`3.6` a `3.14`), `python3-cryptography`, `python3-PyYAML` | `bcc`, `kernel-devel`, `Flask`, `Werkzeug` | Núcleo comum sem dependências de kernel nem de interface web. |
| `sys-inspector-agent` (RPM) | Base + `libbpf1`, `binutils`, `/usr/bin/chaos_maker.sh` (recomenda `python3-bcc` e `kernel-devel` para kernels sem BTF) | `Flask`, `Jinja2`, `Werkzeug`, `psycopg2` | Evita instalar cadeia web no host sob investigação, onde não existe porta de escuta. |
| `sys-inspector-server` (RPM) | Base + `python3-Werkzeug` (`python3-psycopg2` opcional) | `python3-bcc`, `kernel-devel`, `binutils` | Evita compiladores e cabeçalhos de kernel no servidor central de ingestão. |
| Contêiner `sys-inspector-server` | `registry.opensuse.org/opensuse/leap:15.6` com `python3`, `python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug`, `python3-psycopg2` | `bcc`, `kernel-devel`, `gcc`, `llvm`, ferramentas de rede | Imagem mínima montada com `zypper --no-recommends` e limpeza de cache `zypper clean -a`, sem `pip install` externo. |
| Contêiner `sys-inspector-agent` | Build em 2 estágios (`leap:15.6`): estágio final com `python3`, `python3-cryptography`, `python3-PyYAML`, `libbpf1`, `binutils`, `iproute2`, `openscap-utils` e objeto pré-compilado `base_trace.bpf.o` | `clang`, `llvm`, `bpftool`, `kernel-devel`, `Flask`, `chaos_maker.sh` | Executa motor CO-RE sem compilador na imagem final; monta caminhos do host como somente leitura e isola estado em `/config` e `/var/lib/sys-inspector` (`0700`). |
| Contêiner banco (opcional) | `registry.opensuse.org/opensuse/postgres:16` | Porta externa no host | Banco relacional na mesma base openSUSE do servidor, isolado em rede interna Compose (`docker-compose.yml`, volume `/var/lib/pgsql/data`). |

### 3.2 Contas de execução e justificativa de privilégios

Cada componente executa sob o menor privilégio compatível com sua função técnica, separando estritamente a necessidade de acesso ao kernel no agente da execução desprivilegiada do servidor em contêiner. A tabela abaixo detalha a conta de execução, os limites de sistema e o motivo técnico de cada papel na versão `2.1.0`.

| Componente | Conta de execução | Privilégios / Limites | Motivo técnico e limite residual |
| --- | --- | --- | --- |
| Agente (`sys-inspector.service`) | `root` (UID `0`) | `LimitMEMLOCK=infinity` | Restrição técnica do kernel Linux: obrigatório para anexar sondas eBPF (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` em kernels anteriores ao 5.8), inspecionar `/proc/<pid>/mem`, `/proc/<pid>/environ` e ler metadados de `/etc/shadow`. |
| Servidor em contêiner (`Containerfile`) | `siserver` (UID `990`) | `/sbin/nologin`, `umask 077`, porta `8443` não privilegiada | Menor privilégio integral: não executa como `root`, não tem shell interativo e grava qualquer arquivo futuro (banco, chave, `pgpass`) sem leitura por grupo ou outros. |
| Servidor via RPM (`sys-inspector-server.service`) | `root` (estado atual `v2.1.0`) | Sem `LimitMEMLOCK` | A unidade systemd do RPM ainda declara `User=root`. Para implantações que exigem servidor sem privilégio no host, recomenda-se o contêiner `siserver` (UID `990`) ou sobrescrever `User=` via drop-in systemd apontando a porta para `>= 1024`. |
| Atualização das bases (`sys-inspector-feeds.service`, temporizador diário) | `root` (RPM) | Executa `--vuln-baixar hosts --controles-baixar` | Única parte do servidor que baixa dados da internet (OVAL, EPSS, KEV, controles) e interpreta XML e JSON externos. Os analisadores XML recusam `DOCTYPE` e entidades; o limite residual é a conta `root`, já que a atualização só grava nas bases do servidor. Desligar o temporizador nos servidores que importam as bases por arquivo. |
| Banco PostgreSQL (`docker-compose.yml`) | `postgres` (UID `999`) | Porta `5432` apenas na rede interna Compose | Nenhuma porta exposta na interface do host; marcado como saudável apenas após `pg_isready -h 127.0.0.1` confirmar aceitação sobre TCP. |

### 3.3 Permissões de disco e criação segura de segredos

Toda chave privada gravada pelo Sys-Inspector (`server_key.pem`, chave RSA-3072 do agente e `private_key.pem` do analista) passa pela função `grava_privado()` em `src/core/crypto.py`, que executa `os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)` seguido de `os.fchmod(fd, 0o600)`.

**Origem e justificativa técnica:** o padrão convencional de abrir um arquivo com `open()` e chamar `os.chmod(caminho, 0o600)` depois cria uma janela de condição de corrida (*TOCTOU*, *Time-of-Check to Time-of-Use*) entre a criação (herdando o `umask`, frequentemente `0644`) e a restrição de permissão. Criar o descritor diretamente com `0o600` nasce fechado desde o primeiro byte, e `os.fchmod()` fecha também um arquivo pré-existente que possuísse permissão ampla.

A tabela abaixo lista as permissões de sistema de arquivos aplicadas pelo código e pelo empacotamento para cada arquivo sensível.

| Caminho | Modo | Proprietário | Conteúdo e proteção |
| --- | --- | --- | --- |
| `/etc/sys-inspector/public_key.pem` | `0644` | `root` / `siserver` | Chave pública RSA-4096 do analista (única chave do analista presente no agente). |
| `/etc/sys-inspector/private_key.pem` | `0600` | `root` / `siserver` | Chave privada RSA-4096 do analista (somente no servidor ou estação offline; nunca nos agentes). |
| `/etc/sys-inspector/server_key.pem` | `0600` | `root` / `siserver` | Chave privada TLS do servidor, gravada via `grava_privado()`. |
| `/etc/sys-inspector/server_cert.pem` | `0644` | `root` / `siserver` | Certificado X.509 público do servidor. |
| `/etc/sys-inspector/config.yaml` (contêiner) | `0600` | `siserver` | Contém `server.auth_token` e `password_hash`; criado sob `umask 077` no primeiro arranque. |
| `/etc/sys-inspector/dashboard-password` (contêiner) | `0600` | `siserver` | Senha inicial aleatória (`secrets.token_urlsafe(18)`) gerada no primeiro arranque, nunca impressa no log. |
| `/var/lib/sys-inspector/` | `0750` | `root:root` / `siserver` | Banco SQLite, `.agent_id` e chave de assinatura RSA-3072 do agente (`0600`). |
| `/var/lib/sys-inspector/acquired/` | `0700` | `root:root` | Cópias preservadas pela aquisição dirigida (desligada por padrão); cada cópia gravada em modo `0400` (somente leitura). |
| `/var/lib/sys-inspector/pgpass` (contêiner) | `0600` | `siserver` | Arquivo `.pgpass` específico por `host:porta:banco:usuario` (sem curingas `*`), regenerado a cada subida a partir de `/run/secrets/pg_password`. |
| `containers/server/segredo/` (host) | `0700` | operador | Diretório restrito no host que isola `pg_password.txt` (`0644` para permitir leitura pelo bind mount pelos UIDs `999` e `990` dentro dos contêineres sem abrir o diretório para outras contas do host). |

---

## 4. Transporte obrigatório sobre HTTPS e criptografia

A proteção de dados em trânsito e em repouso utiliza duas camadas criptográficas independentes: TLS na camada de transporte e cifra híbrida com assinatura digital na camada de aplicação. Essa separação garante que, mesmo quando um proxy reverso corporativo encerra o TLS para balanceamento ou inspeção de cabeçalhos, o conteúdo forense permanece cifrado e assinado ponta a ponta. A Figura 4 ilustra o aninhamento entre essas camadas.

![Duas Camadas Criptográficas Independentes](../assets/diagrams/pt-BR/12_vis_camadas_cripto_transporte.svg)

*Figura 4: Aninhamento das duas camadas criptográficas independentes (túnel externo TLS >= 1.2 e envelope híbrido interno AES-256-GCM + RSA-4096-OAEP + selo RSA-3072-PSS).*

### 4.1 HTTPS obrigatório e recusa a texto claro (`D-033`)

Conforme a decisão de arquitetura sobre transporte único ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)), não existe chave `tls_enabled` no servidor nem ramo `http://` no agente (`src/core/outbox.py` constrói sempre `"https://%s:%s"`).

- **Versão mínima de TLS (RFC 8996):** a função `tls_minimo_12()` (`src/core/tls.py`) impõe `TLSv1.2` como piso nos dois lados (servidor e agente), usando `context.minimum_version = ssl.TLSVersion.TLSv1_2` em Python 3.7+ e `ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1` em Python 3.6.
- **Ordem de resolução de certificado no servidor:** `caminhos_tls()` (`src/controllers/server_controller.py`) lê `server.ssl_cert`/`server.ssl_key`, depois `network.ssl_cert`/`network.ssl_key` e, na ausência de ambos, assume `/etc/sys-inspector/server_cert.pem` e `/etc/sys-inspector/server_key.pem`.
- **Autoassinatura de primeiro arranque e rotação (`--regen-tls-cert`):** se um dos arquivos não existir, `ensure_self_signed_cert()` (`src/core/tls.py`) gera automaticamente um par RSA-2048 assinado com SHA-256, validade máxima de **`398` dias** (aderente à política de navegadores modernos), `BasicConstraints(ca=False, critical=True)`, usos de chave de servidor e extensão `SubjectAlternativeName` (SAN) emitida para o FQDN do host, incluindo nome curto, FQDN, `localhost`, `127.0.0.1`, `::1`, endereços do host e entradas adicionais declaradas em `server.tls_san`. Se ambos os arquivos já existirem (PKI corporativa), são preservados sem alteração. O comando `--regen-tls-cert` gera um par novo preservando o par anterior com sufixo de data.
- **Autenticação mútua de agentes por certificado de cliente (`mTLS`, `src/core/mtls.py`):** além do modo `token`, o servidor suporta os modos `hibrido` e `mtls`, mantendo uma CA interna de agentes (`Sys-Inspector Agent CA`, validade de 1.825 dias, chave `0600`). O agente gera sua própria chave privada (que nunca sai do host), envia um CSR (*Certificate Signing Request*) com token de registro de uso contado atomicamente no banco e recebe certificado exclusivo de cliente (`90` dias por padrão) com `SAN URI urn:sys-inspector:agent:<uuid>`. A API mTLS opera em porta dedicada (`server.agent_port`), separada do painel web para não exigir certificado de cliente aos navegadores. O certificado anterior passa a valer só pela janela de transição configurada quando o novo é usado pela primeira vez. A revogação atinge todos os certificados do agente ainda dentro da validade. Em `hibrido`, o token compartilhado é recusado para o agente que tem certificado válido. Com só um dos dois arquivos da CA, o servidor não inicia.
- **Falha fechada:** se `_wrap_tls()` falhar por qualquer motivo (permissão, chave corrompida, certificado incompatível), `ServerController.run()` registra erro `CRITICAL`, fecha o socket e encerra o processo com exceção `RuntimeError`. O servidor jamais degrada para HTTP.
- **Verificação de certificado no agente (`daemon.verify_tls`):** ligada por padrão (`true`). Desligar (`false`) destina-se apenas a certificados autoassinados em laboratório e mantém a cifragem TLS, mas registra um aviso explícito `[OUTBOX] TLS sem verificacao de certificado` a cada inicialização, deixando claro que a opção protege contra escuta passiva e não contra interceptador ativo.

### 4.2 Parâmetros criptográficos

Todos os algoritmos abaixo são delegados à biblioteca `cryptography` (OpenSSL), sem implementação criptográfica própria. Na tabela, **AEAD** designa *Authenticated Encryption with Associated Data* (cifra autenticada que valida integridade antes de entregar texto claro), **OAEP** designa *Optimal Asymmetric Encryption Padding*, **MGF1** designa *Mask Generation Function 1*, **PSS** designa *Probabilistic Signature Scheme*, **PBKDF2** designa *Password-Based Key Derivation Function 2* e **CSPRNG** designa *Cryptographically Secure Pseudorandom Number Generator*.

| Função de segurança | Algoritmo e tamanho de chave | Parâmetros e módulo | Origem e classificação |
| --- | --- | --- | --- |
| Transporte HTTPS | TLS 1.2 ou superior; cert. autoassinado RSA-2048 + SHA-256 | `src/core/tls.py`, `days=398`, SAN completo do host + `server.tls_san` | Norma externa (IETF RFC 8996 deprecia TLS 1.0/1.1; limite de `398` dias de navegadores atuais) + decisão [D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro). |
| Identidade mTLS de agentes | CA interna RSA-2048 (`1.825` dias) + cert. de cliente (`90` dias) | `src/core/mtls.py`, `SAN URI urn:sys-inspector:agent:<uuid>` | Boa prática de autenticação mútua por máquina em porta separada (`server.agent_port`), sem que a chave privada do agente saia do host. |
| Confidencialidade da captura (dados) | `AES-256-GCM` (AEAD) | Chave de sessão aleatória de 256 bits por captura; IV de 12 bytes (96 bits); tag de 128 bits (`src/core/crypto.py`) | Norma externa (NIST SP 800-38D): garante sigilo e detecta qualquer bit adulterado no ciphertext antes da descompressão `zlib`. |
| Envelope da chave de sessão | `RSA-4096` com `OAEP-SHA256` (`MGF1-SHA256`) | `src/core/crypto.py` | Norma externa (IETF RFC 8017): encapsulamento assimétrico imune a ataques de oráculo de preenchimento (substitui PKCS#1 v1.5). |
| Assinatura de custódia do agente | `RSA-3072` com `RSA-PSS-SHA256` (`MGF1-SHA256`, `MAX_LENGTH`), ou P-256 com `ECDSA-SHA256` quando a chave fica no TPM 2.0 | `src/core/crypto.py`, `src/core/chave_tpm.py`, `src/core/custody.py` | Norma externa (IETF RFC 8017) + decisão de separação de identidade: permite ao agente assinar origem sem possuir a chave privada de leitura do analista. |
| Integridade e encadeamento | `SHA-256` sobre JSON canônico (`sort_keys=True`, `separators=(",",":")`) | `src/core/custody.py` | Norma externa (FIPS 180-4) + decisão [D-038](decisoes-de-arquitetura.md#13-d-038-conferência-ativa-de-custódia-e-desfecho-por-coletor): cadeia encadeada por `previous_digest` partindo de `GENESIS` (`"0" * 64`). |
| Hash de senha do painel | `PBKDF2-HMAC-SHA256` (via `werkzeug.security`) | `tools/gen_password.py`, `containers/server/entrypoint.sh` | Boa prática OWASP Password Storage: derivação lenta com sal aleatório por senha; nunca armazena senha em claro no `config.yaml`. |
| Geração de token e senha inicial | `secrets.token_hex(32)` (256 bits) e `secrets.token_urlsafe(18)` (144 bits) | `containers/server/entrypoint.sh` | Boa prática criptográfica: CSPRNG do sistema operacional (`/dev/urandom` via módulo padrão `secrets`). |

---

## 5. Controles de segurança da aplicação e do protocolo

Além da criptografia de transporte e de envelope, toda requisição recebida pelo servidor (`src/controllers/server_controller.py`) atravessa um pipeline sequencial de defesa em camadas antes de tocar o banco de dados ou enfileirar qualquer ação. A Figura 5 sintetiza as sete barreiras aplicadas em ordem estrita.

![Pipeline de Defesa em Camadas das Requisições HTTP](../assets/diagrams/pt-BR/13_vis_pipeline_defesa_http.svg)

*Figura 5: Pipeline sequencial de defesa em camadas aplicado às requisições HTTP de painel e de API no servidor central (`src/controllers/server_controller.py`).*

### 5.1 Autenticação, RBAC, OIDC, mTLS e registro nominal de acessos

As credenciais humanas e as credenciais de máquina são segregadas em mecanismos independentes, evitando que credenciais de agente concedam acesso ao painel de leitura ou que sessões humanas interfiram na ingestão:

1. **Login multiusuário, perfis (RBAC) e TOTP (`src/core/autenticacao.py`):** o painel exige autenticação obrigatória em todas as interfaces (inclusive `127.0.0.1`, sem modo aberto), conferida antes do roteamento em toda requisição. O controle de acesso baseado em papéis (**RBAC**, *Role-Based Access Control*) define três perfis fixos: **`auditor`** (`ver`, `ver_acessos`, `propria_conta`), **`analista`** (`ver`, `comandar`, `propria_conta`) e **`admin`** (`ver`, `ver_acessos`, `comandar`, `comando_de_risco`, `gerir_usuarios`, `propria_conta`). Rotas de alto impacto (`/cmd/chaos/`, `/cmd/restart/`, `/cmdretencao`) exigem `admin`; rotas de gestão (`/admin/usuarios`, `/admin/certificados`) exigem `gerir_usuarios`. O login local impõe senha mínima de `12` caracteres, hash com tempo constante contra enumeração de usuário (`_HASH_FICTICIO`), segundo fator **TOTP (RFC 6238, passo `30 s`)** com segredo cifrado em `AES-GCM` em arquivo `0600` fora do banco e bloqueio de reuso do mesmo código. Senhas e códigos errados travam a conta só para o endereço de onde vieram (`max_attempts`, `lockout_minutes`), e conhecer um nome de usuário não basta para deixar a pessoa sem acesso; quando muitos endereços tentam o mesmo nome, as respostas dele atrasam até `5 s`, exista o nome ou não. Troca de perfil, troca de senha ou desativação derrubam imediatamente sessões abertas.
2. **OpenID Connect (OIDC) com PKCE (`src/core/oidc.py`):** suporta provedores corporativos (Keycloak, Dex, Microsoft Entra ID) usando fluxo *Authorization Code* com **PKCE (RFC 7636)**, descoberta `/.well-known/openid-configuration`, verificação criptográfica de `id_token` (`RS256/384/512` e `ES256/384/512`), validação de `iss`/`aud`/`exp`/`nbf`/`nonce`/`sub`, bloqueio de redirecionamentos fora do HTTPS e estado de uso único por `600 s`. O perfil RBAC deriva dos grupos do provedor; sem grupo mapeado, o login falha fechado.
3. **Autenticação de agentes (`token`, `hibrido` ou `mtls`) e `server.allowed_agents`:** além do token Bearer comparado com `hmac.compare_digest` e da lista de permissão `server.allowed_agents` (`HTTP 403`), o servidor suporta certificados de cliente por agente (`src/core/mtls.py`) em porta dedicada (`server.agent_port`) com `SAN URI urn:sys-inspector:agent:<uuid>`.
4. **Registro nominal de acessos encadeado (`src/core/acessos.py`):** toda decifragem de captura no servidor (relatório em tela ou arquivo, executivo, visão em 3 camadas, pacotes, SBOM, detalhe de processo, comparação e linha do tempo) grava instante, usuário, origem, rota e ação em registros encadeados por `SHA-256`, auditáveis em `/admin/acessos` e conferidos automaticamente em `standards.py` (RFC 3227 4.2 e CPP art. 158-E § 3º).

### 5.2 Defesas contra vulnerabilidades web (XSS, CSRF, Injeção e Clickjacking)

Os controles abaixo correspondem às classes de vulnerabilidade da OWASP Top 10 e OWASP Cheat Sheet Series, distribuídos nos módulos do servidor e do bootstrap.

| Classe de vulnerabilidade | Controle implementado | Referência no código |
| --- | --- | --- |
| **Injeção e XSS (*Cross-Site Scripting*) via identificadores** | `SAFE_ID_PATTERN = re.compile(r'^[A-Za-z0-9\-]{1,64}\Z')` (`id_valido`) | Allowlist estrita aplicada a todo UUID vindo da URL, query string (`destino_do_log`) e corpo JSON de ingestão. Usa `\Z` (e não `$`) para impedir quebras de linha finais (`\n`) que poderiam injetar cabeçalhos `Location`. Em caso de recusa (`_recusa_id`), devolve `HTTP 400` com mensagem fixa sem nunca ecoar o valor recebido. |
| **XSS armazenado no relatório HTML** | `_esc()` em `src/exporters/html_report.py` e `server_controller.py` | Todos os dados controlados pelo host (nomes de processo, linhas de comando, hostnames, evidências e títulos) passam por escape HTML antes da renderização. Códigos de retorno de ação (`AVISOS_DA_ACAO`) usam dicionário fechado, nunca texto livre da URL. |
| **CSRF (*Cross-Site Request Forgery*) nas ações do painel** | `pedido_da_propria_origem()` + obrigatoriedade de `POST` (`ACOES_DO_PAINEL`) | As cinco rotas de mutação (`/cmd/`, `/cmdcancel/`, `/cmdclear/`, `/priority/`, `/cmdcadencia/`) exigem `POST` e validam `Sec-Fetch-Site` em `("same-origin", "none")`; na ausência desse cabeçalho, exigem `Origin` ou `Referer` com `netloc` idêntico ao cabeçalho `Host`. Sem nenhum dos três, a requisição é recusada. Impede que uma página externa acione comandos enquanto o navegador mantém credencial Basic em cache. |
| **Cabeçalhos de segurança HTTP** | `CABECALHOS_SEGURANCA` em `ServerHTTPHandler.end_headers()` | Emitidos automaticamente em **toda** resposta HTTP do servidor (sucesso ou erro): `Content-Security-Policy` (`default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` e `Strict-Transport-Security: max-age=31536000`. |
| **Injeção SQL** | Camada única `src/core/sqldb.py` | Todos os módulos usam marcadores posicionais (`?` no SQLite, traduzidos para `%s` fora de literais/comentários no PostgreSQL). Nomes dinâmicos de tabela/coluna em manutenção de esquema passam por `_nome_valido()` (apenas alfanumérico e `_`). |
| **Desserialização insegura YAML** | `yaml.safe_load` em `src/utils/config_loader.py` e `src/utils/cadencia.py` | Nunca utiliza `yaml.load` irrestrito; recusa documentos cuja raiz não seja mapeamento (`dict`). |
| **SSRF (*Server-Side Request Forgery*) e redirecionamento em alertas** | `webhook_aceito()` e `_SemRedirecionamento` em `src/core/notify.py` | Webhooks aceitam apenas esquemas `http` e `https` com `netloc` não vazio (recusam `file:`, `ftp:`) e bloqueiam redirecionamentos HTTP (`301`/`302`/`307`/`308`) para impedir desvio do corpo de alerta para endereços internos. |
| **Sequestro de `$PATH` no bootstrap** | Caminhos absolutos fixos em `main.py` | Ao localizar `setup_env.sh`, `main.py` testa exclusivamente o diretório do código e `/usr/bin/setup_env.sh`, evitando `shutil.which()` sob `root`. |

### 5.3 Limites contra exaustão de recursos (DoS) e fila fechada de comandos

Para evitar que rajadas legítimas após quedas de rede ou cargas maliciosas esgotem memória, disco ou filas do servidor, o projeto impõe tetos explícitos em ambos os lados. **Backpressure** (contrapressão) designa o mecanismo pelo qual o receptor (servidor) regula a taxa de envio dos emissores (agentes) conforme sua própria capacidade de drenagem. A Figura 6 ilustra lado a lado a máquina de estados da fila fechada de comandos (`src/core/commands.py`) e a dinâmica de contrapressão com backoff exponencial (`src/core/ingest.py` e `src/core/outbox.py`).

![Fila Fechada de Comandos e Controle de Fluxo](../assets/diagrams/pt-BR/15_uml_estados_fila_comandos_backoff.svg)

*Figura 6: Máquina de estados da fila fechada de comandos (`agent_commands`) à esquerda e mecanismos de backpressure e backoff exponencial à direita.*

A tabela abaixo declara a classificação (boa prática, cálculo derivado ou decisão de engenharia), a fórmula e o comportamento de cada constante implementada.

| Constante / Parâmetro | Valor padrão | Localização | Classificação, cálculo e justificativa técnica |
| --- | --- | --- | --- |
| `MAX_CORPO_BYTES` | `268.435.456` (`256 MiB`) | `server_controller.py` | **Decisão de engenharia (defesa de memória):** capturas comprimidas e cifradas ocupam poucos megabytes; o teto `256 * 1024 * 1024` impede que um `Content-Length` negativo, inválido ou de gigabytes force alocação ilimitada em `rfile.read()`. |
| Tempo do *handshake* TLS, do cabeçalho e fila de conexões | `10 s`, `60 s` e `128` | `server_controller.py` | **Decisão de engenharia (conexão parada):** o *handshake* tem 10 segundos e a linha do pedido com os cabeçalhos tem 60 segundos no total. Uma conexão que não envia nada é encerrada sem prender o painel nem a entrega dos agentes. O corpo que o servidor recusa é lido e descartado até `64 MiB` ou 10 segundos, para que o agente receba a resposta. |
| `MAX_DESCOMPRIMIDO` | `536.870.912` (`512 MiB`) | `crypto.py` | **Boa prática (defesa contra bomba `zlib`):** `descomprime_com_teto()` interrompe a descompressão assim que a saída atinge `512 MiB` sem `eof`, impedindo exaustão de RAM mesmo dentro de um envelope autenticado. |
| `DEFAULT_SLOTS` e teto de backlog | `10` vagas; pausa em `backlog >= 200` | `ingest.py` | **Cálculo derivado de backpressure:** `backlog >= max_slots * 20` (`10 * 20 = 200`) devolve `granted: false, retry_after` de `15` a `30` segundos, fixo por agente para que não voltem todos juntos. Com fila aberta, o espaço que resta nela é dividido entre os agentes que esperam e o que pede: `max(1, (200 - backlog) // (waiting + 1))` vagas, impedindo que um host com grande acúmulo monopolize o servidor. |
| `BACKOFF_BASE` e `BACKOFF_MAX` | `5 s` a `300 s` | `outbox.py` | **Boa prática contra tempestade de reconexões (*thundering herd*):** fórmula `delay = min(5 * (2 ** (failures - 1)), 300)`, produzindo a sequência exata `5 s, 10 s, 20 s, 40 s, 80 s, 160 s, 300 s` (teto de 5 minutos) a cada falha consecutiva, zerando no primeiro sucesso. |
| `PAYLOAD_DESCARTADO` | `'{"_purged": true}'` | `ingest.py` | **Decisão de engenharia (controle de disco):** após gravar na tabela definitiva, o payload da fila `ingest_queue` é substituído pelo marcador de descarte, mantendo o rastro de auditoria sem duplicar o armazenamento. |
| `ALLOWED` (fila de comandos) | `collect`, `chaos`, `restart`, `cadence`, `scap` | `commands.py` | **Decisão de segurança (menor privilégio):** lista fechada de 5 ações auditáveis (`chaos` e `restart` restritos ao perfil `admin`); o servidor não consegue ordenar execução de shell arbitrário no agente nem mesmo se o painel for comprometido. |
| `MAX_PENDING_PER_AGENT` | `10` comandos | `commands.py` | **Decisão operacional:** impede enfileiramento em rajada (em incidente anterior, ~30 ordens se acumularam sem controle); somado à recusa de duplicata (`DuplicateCommand`) quando já existe comando igual em `PENDING` ou `SENT`. |
| `DEFAULT_TTL` / `STUCK_LIMIT` / `RETRY_AFTER` | `3.600 s` / `600 s` / `420 s` | `commands.py` | **Cálculo derivado:** `RETRY_AFTER = 420 s` equivale à duração máxima prevista do cenário de teste (`300 s`) mais `120 s` de folga para evitar reentrega durante execução legítima; `STUCK_LIMIT = 600 s` encerra ordens sem retorno; `DEFAULT_TTL = 3.600 s` descarta ordens vencidas antes da entrega. |
| `FAIXAS` (MD5 do executável) | `256 MiB` por arquivo; por captura e por usuário, `32 MiB` para arquivos até `1 MiB`, `64 MiB` até `16 MiB` e `256 MiB` acima disso | `md5_do_executavel.py` | **Decisão de engenharia (leitura pelo agente):** um arquivo só é lido de novo quando mudam o dispositivo, o inode, o tamanho ou as datas. Arquivo grande não usa o limite dos pequenos, nem um usuário o limite de outro; executável apagado, em memória ou em pasta insegura tem um limite separado, do mesmo tamanho. Todos os usuários comuns juntos têm o dobro do limite de um. Executável em montagem de rede ou FUSE é lido com prazo de `2 s`, e uma captura espera no máximo `4 s` por elas para cada usuário e `8 s` para todos os usuários comuns juntos. **O que um usuário ainda consegue fazer:** gastar o próprio limite, com programas grandes ou uma montagem lenta, e deixar outro programa seu sem o MD5 naquela captura. O processo continua no relatório, com caminho, linha de comando e achados, e a linha do MD5 traz o motivo; a captura seguinte tenta de novo se o programa ainda estiver em execução. |
| `Tetos` (conteúdo de uma captura) | Por usuário comum: `4.000` processos, mais `1.000` com sinal de detecção; `20.000` nomes de arquivo, `20.000` endereços e nomes de rede; `4 MiB` de linhas de comando. Por processo: `1.000` itens em cada lista (`5.000` se for de root), `32 KiB` de linha de comando e `20.000` descritores | `tetos_da_captura.py` | **Decisão de engenharia (memória do agente e tamanho da captura):** root tem um limite separado, com o dobro do tamanho; todos os usuários comuns juntos têm o dobro do limite de um, e cada um tem sempre `1/20` garantido. O UID de um namespace de usuário (`/etc/subuid`) conta para a conta dona dele. Arquivo de credencial tem lugar próprio e entra mesmo com a lista cheia. O que não coube é contado no processo e no resultado do coletor `processes`; da linha de comando cortada ficam o tamanho e o SHA-256 do texto inteiro. Cada módulo de detecção mostra até `50` achados de processos de um usuário comum, os mais graves primeiro, e lê até `256 MiB` dos programas dele em memória; root não tem limite de achados. |
| Limites por usuário comum dos outros coletores | `500.000` linhas de mapas de memória para os pacotes em uso e `500.000` para as conferências de memória; `200` unidades do systemd por conta; `5 s` para as conexões abertas dos namespaces de rede dele (`20 s` para todos); `50` valores de variáveis de injeção de biblioteca | `packages.py`, `memory_forensics.py`, `persistence.py`, `conexoes_abertas.py`, `process_security.py` | **Decisão de engenharia (tempo do agente):** root não tem esse limite, e o que ficou de fora aparece no desfecho do coletor ou no achado. As consultas ao gerenciador de pacotes têm `120 s` na captura inteira; acima disso a procedência sai como sem resposta, nunca como arquivo sem pacote. |
| `MAX_REGISTROS` (registros entre capturas) | `5.000`, com reserva por usuário | `vigilancia.py` | **Decisão de engenharia (memória do agente):** `1.000` lugares são garantidos ao root e `1.000` aos registros sem gatilho dos demais usuários, em partes iguais entre os presentes (até `64`; os outros dividem uma parte). Os `3.000` restantes são de quem chegar. Garantia sem uso fica disponível e volta quando o dono precisa. Com o espaço cheio, sai um registro do usuário que mais ocupa acima da própria garantia: primeiro um sem gatilho, depois um da regra em que ele mais ocupa. Endereço de um espaço de nomes de usuário (`/etc/subuid`) conta para a conta dona. O servidor aplica a mesma regra à linha do tempo, e o relatório diz quantos ficaram de fora, por regra e por UID. |
| `MAX_POR_CAPTURA` (linha do tempo) | `5.000` registros e `5.000` linhas de log do host por captura | `events.py` | **Decisão de engenharia (carga do servidor):** o servidor tem um teto próprio, porque um agente pode mandar mais do que deveria. Os registros com gatilho e as linhas de log mais graves ficam primeiro; a linha do tempo traz um evento com quantos ficaram de fora. |
| `CADENCIA_MINIMA` / `CADENCIA_MAXIMA` | `0` ou `60 s` a `604.800 s` (7 dias) | `cadencia.py` | **Cálculo derivado (`7 * 24 * 3600`):** validação dupla (servidor e agente) antes da gravação atômica de `config.yaml` com `fsync` + `os.replace()` e preservação do modo de permissão original. |
| `DURACAO_CENARIO_MIN` / `MAX` | `30 s` a `3.600 s` (padrão `90 s`) | `daemon_controller.py` | **Decisão operacional:** `90 s` cobre ~20 s de montagem do cenário + janela de captura + margem de observação; o teto de 1 hora impede artefatos esquecidos em hosts de teste. |

### 5.4 Alteração de configuração pelo painel

Quem controla uma sessão de administrador não pode trocar o destino da evidência nem encurtar a retenção em silêncio. A tela Configurações (`src/core/config_painel.py`) aplica estes controles:

| Risco | Controle |
| --- | --- |
| Sessão esquecida aberta ou roubada | Senha e segundo fator pedidos de novo em cada alteração, com o mesmo travamento por tentativas do login; pedido vindo de outro site é recusado. |
| Segredo levado para fora | O segredo nunca é digitado nem mostrado. Só arquivos `export-*` da pasta do servidor podem ser escolhidos, e um arquivo usado com um endereço não segue para outro. |
| Servidor usado para alcançar a rede interna (SSRF) | Endereço da própria máquina e de enlace local recusados, também quando o nome resolve para eles; `https` obrigatório nos destinos web; `settings_screen.allowed_hosts` restringe a lista. O nome é resolvido na conferência: quem precisa de garantia contra troca posterior no DNS usa a lista e o filtro de saída da rede. |
| Perda de evidência | Retenção menor espera 24 horas e pode ser cancelada; o resumo, a assinatura e o carimbo ficam. |
| Mudança do próprio controle de acesso | Login, OIDC, porta, TLS, credencial dos agentes, banco, chaves e pastas não mudam pela tela. |
| Falta de rastro | Uma linha por opção no registro de acessos encadeado, com valor anterior e novo. |

---

## 6. Modelo de ameaças STRIDE

O modelo de ameaças adota a metodologia **STRIDE** (*Spoofing*, *Tampering*, *Repudiation*, *Information Disclosure*, *Denial of Service* e *Elevation of Privilege*), desenvolvida pela Microsoft e sistematizada por Adam Shostack (*Threat Modeling: Designing for Security*, 2014). A escolha do STRIDE permite revisar sistematicamente cada propriedade de segurança (autenticidade, integridade, não-repúdio, confidencialidade, disponibilidade e autorização) ao longo das quatro fronteiras de confiança (`TB-1` a `TB-4`).

A tabela abaixo consolida o mapeamento entre categorias STRIDE, fronteiras impactadas, vetores concretos de ataque, controles da versão `2.1.0` e riscos residuais com suas mitigações operacionais.

| Categoria STRIDE | Fronteiras afetadas | Vetor de ameaça concreto | Controle implementado (`v2.1.0`) | Risco residual e mitigação |
| --- | --- | --- | --- | --- |
| **S: Spoofing** (Falsificação) | `TB-2`, `TB-3`, `TB-4` | Agente não autorizado envia capturas; agente comprometido tenta fechar comando de outro host; força bruta no login do painel. | Token Bearer + `hmac.compare_digest`; lista `server.allowed_agents` (`HTTP 403`); fechamento de comando restrito ao `agent_uuid` proprietário (`HTTP 409`); senha com `PBKDF2-SHA256`, trava da conta e limite de tentativas por endereço, e atraso das respostas quando muitos endereços tentam o mesmo usuário. Em `hibrido`, o token compartilhado é recusado para o agente com certificado válido. | Com o token compartilhado, quem o tem em um host entrega capturas e retira comandos em nome do `agent_uuid` de outro: quando um host não confia no outro, usar `server.agent_auth_mode: mtls`, em que o servidor confere o `agent_uuid` com o certificado. |
| **T: Tampering** (Adulteração) | `TB-1`, `TB-2`, `TB-3` | Alteração de captura em disco ou trânsito; exclusão silenciosa de histórico; CSRF em rotas de ação; XSS ou injeção SQL no painel. | Assinatura `RSA-PSS-SHA256` + cadeia `previous_digest`; `conferir_na_ingestao()`; retenção por lápide `TOMBSTONE`; CSRF (`Sec-Fetch-Site`/`Origin`) + `POST`; `_esc()` + `SAFE_ID_PATTERN`; SQL parametrizado. | Chave de assinatura reside no host inspecionado: comprometimento de `root` permite assinar capturas *futuras*, não alterar capturas já entregues ao servidor. |
| **R: Repudiation** (Repúdio) | `TB-1`, `TB-3`, `TB-4` | Negar solicitação de comando, troca silenciosa de chave do agente ou remoção de evidência histórica. | `agent_commands` registra `requested_by`, timestamps e `CANCELLED` sem apagar; `custody` grava `agent_key_fingerprint` e `agent_key_event`; `RetentionPolicy` usa `TOMBSTONE`. | Basic Auth com conta única (RBAC multiusuário previsto); logs locais exigem encaminhamento para SIEM ou `journald` centralizado. |
| **I: Information Disclosure** (Vazamento) | `TB-1`, `TB-2`, `TB-3`, `TB-4` | Escuta passiva na rede; leitura indevida de banco ou backups; senha vazada em logs de erro; exposição de evidências em alertas externos. | HTTPS único (`TLS >= 1.2`, sem HTTP); cifra híbrida `AES-256-GCM` + `RSA-4096-OAEP`; `grava_privado()` (`0600`) e `umask 077`; `destino_sem_senha()`/`sem_segredo()`; alertas sem `cmdline` nem caminhos. | `verify_tls: false` em laboratório expõe a interceptador ativo (registrado em log); metadados de triagem trafegam fora do envelope (protegidos por TLS). |
| **D: Denial of Service** (Indisponibilidade) | `TB-1`, `TB-2`, `TB-3` | Tempestade de entregas após queda; bomba `zlib`; `Content-Length` gigante; fila de comandos entupida; travamento em FIFO/pipe nomeado. | Backpressure (`grant_slots`, pausa em `backlog >= 200`); backoff `5 s`..`300 s`; `MAX_CORPO_BYTES = 256 MiB`; `MAX_DESCOMPRIMIDO = 512 MiB`; `MAX_PENDING_PER_AGENT = 10`; `O_NONBLOCK` + `S_ISREG`. | `ThreadingHTTPServer` sem limitação de taxa por IP no painel; publicar atrás de proxy reverso em redes amplas. |
| **E: Elevation of Privilege** (Elevação) | `TB-1`, `TB-3` | Execução arbitrária de shell no agente via servidor; servidor comprometido ler kernel; sequestro de `$PATH` ou desserialização YAML. | Lista fechada de 4 comandos (`collect`, `chaos`, `restart`, `cadence`); contêiner `siserver` UID `990` sem `bcc`/`root`; caminhos fixos para `setup_env.sh`; `yaml.safe_load`. | Agente exige `root` para eBPF e `/proc`; unidade systemd do servidor RPM ainda usa `User=root` (contêiner usa UID `990`). |

### 6.1 Análise detalhada por categoria

Cada categoria abaixo apresenta cenários concretos de ataque, explica como o controle implementado interrompe a cadeia de exploração e delimita o risco residual.

- **Spoofing (Falsificação de identidade):** se um invasor na rede corporativa tentar injetar capturas falsas em `/api/v1/ingest`, a requisição é rejeitada em `ServerHTTPHandler._authorized()` (`HTTP 401`) sem o token Bearer; mesmo com o token, um `agent_uuid` fora de `server.allowed_agents` recebe `HTTP 403` com registro `[SECURITY]`. Na devolução de comandos (`/api/v1/commands/result`), um agente comprometido não consegue fechar uma ordem destinada a outro host porque `CommandQueue.report()` inclui `AND agent_uuid = ?`, devolvendo `HTTP 409`. No painel humano, a comparação de usuário usa tempo constante (`hmac.compare_digest`) e a senha passa por `PBKDF2-SHA256`.
- **Tampering (Adulteração de dados ou estado):** qualquer modificação de um único bit no envelope cifrado causa falha imediata na verificação da tag GCM de 128 bits antes da descompressão; qualquer alteração no JSON canônico ou na sequência histórica rompe `digest`, `previous_digest` ou a assinatura `RSA-PSS-SHA256`, acusada automaticamente por `conferir_na_ingestao()`. No plano web, uma página externa maliciosa tentando disparar `/cmd/restart/<uuid>` enquanto o operador está autenticado é bloqueada pela exigência de `POST` e por `pedido_da_propria_origem()` (`Sec-Fetch-Site`/`Origin`/`Referer`).
- **Repudiation (Repúdio de ações):** ordens enfileiradas na tabela `agent_commands` preservam autoria (`requested_by`), carimbos de criação, entrega e conclusão, e cancelamentos mudam o estado para `CANCELLED` sem `DELETE`. Trocas de identidade criptográfica do agente ficam gravadas em `custody.agent_key_event` (`existing`, `migrated`, `created`) e `agent_key_fingerprint`. A retenção no servidor substitui o payload antigo por `TOMBSTONE`, preservando os elos criptográficos.
- **Information Disclosure (Vazamento de informação):** o tráfego de rede nunca ocorre em texto claro ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)). Cópias do banco de dados expõem apenas envelopes cifrados `AES-256-GCM` + `RSA-4096-OAEP`. A cópia de segurança do servidor (`--backup`) é diferente: guarda em claro, dentro do `.tar.gz` `0600`, a chave privada do analista, a chave TLS, a senha do painel e o token do agente, e deve ser guardada como segredo. Falhas de conexão PostgreSQL ou entrega Telegram têm credenciais removidas por `destino_sem_senha()`, `ocultar_senha()` e `sem_segredo()` antes da gravação em log. Alertas externos omitem linhas de comando e caminhos de arquivo.
- **Denial of Service (Negação de serviço):** o servidor regula a vazão de toda a base de agentes por concessão de vagas (`grant_slots`), pausando a ingestão quando o backlog atinge `200` entradas (`retry_after` de `15` a `30` segundos), enquanto os agentes espaçam tentativas em backoff exponencial até `300 s`. No host inspecionado, a aquisição dirigida rejeita arquivos especiais (FIFO, sockets, dispositivos) via `S_ISREG` + `O_NONBLOCK` + revalidação `fstat`, evitando bloqueio do laço de coleta ([D-015](decisoes-de-arquitetura.md#2-d-015-o-agente-que-emudece-é-pior-que-o-agente-que-encerra)).
- **Elevation of Privilege (Elevação de privilégio):** mesmo em caso de comprometimento total do servidor web, o invasor não dispõe de mecanismo para enviar comandos arbitrários aos agentes: apenas as quatro ações previstas (`collect`, `chaos`, `restart`, `cadence`) passam pela validação dupla em `commands.py` e `daemon_controller.py`. O comando `chaos` só executa o `chaos_maker.sh` fixo do pacote do agente, e um agente com `daemon.allow_scenarios: false` o recusa.

---

## 7. Privacidade, minimização de dados e LGPD

Embora o Sys-Inspector colete telemetria técnica de infraestrutura e segurança, ambientes Linux corporativos inevitavelmente contêm identificadores indiretos ligados a pessoas naturais, como nomes de contas de usuário (`/etc/passwd`), UIDs, endereços IP de sessões SSH e argumentos de linha de comando. A arquitetura incorpora controles técnicos de minimização desde a coleta, conforme ilustrado na Figura 7.

![Pipeline de Minimização de Dados e Privacidade LGPD](../assets/diagrams/pt-BR/11_vis_fluxo_privacidade_lgpd.svg)

*Figura 7: Pipeline de minimização de dados demonstrando o que é descartado na origem, o que trafega como metadado de triagem sob TLS e o que é selado no envelope criptográfico Zero-Knowledge.*

### 7.1 Minimização de dados pessoais e segredos na coleta

Cinco barreiras implementadas diretamente no código reduzem a coleta de dados pessoais e bloqueiam o vazamento de segredos operacionais antes que qualquer dado saia do host inspecionado:

1. **Descarte de hashes de senha (`src/collectors/host_posture.py`):** ao avaliar contas locais, o coletor lê `/etc/shadow` apenas para checar flags de postura (como senha vazia ou conta sem bloqueio), nunca armazena nem transmite o hash criptográfico da senha.
2. **Lista fechada de variáveis de ambiente (`src/collectors/process_security.py`):** variáveis de ambiente de processos frequentemente carregam segredos de aplicação (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`, tokens JWT). O coletor lê `/proc/<pid>/environ` (limitado a `64 KiB`) e retém **exclusivamente 8 variáveis** relevantes para injeção ou ocultação de execução (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONPATH`, `PROMPT_COMMAND`, `BASH_ENV`, `HISTFILE`, `HISTSIZE`), descartando todas as demais na origem.
3. **Ausência de coleta massiva de conteúdo (`D-027` e `D-032`):** o agente não captura imagens integrais de RAM, não grava tráfego de rede (PCAP) e não lê arquivos de dados de usuários ou bancos de negócio. A aquisição dirigida de artefatos suspeitos (`src/core/acquisition.py`) nasce **desligada por padrão** (`forensics.acquisition.enabled: false`) e, quando ativada, limita-se a recorte de `4 KiB` e cópias de arquivos até `256 KiB` sob orçamento global de `4 MiB` por captura.
4. **Higienização de alertas externos (`src/core/notify.py`):** notificações enviadas a Telegram ou webhooks omitirão sempre linhas de comando, argumentos, caminhos de arquivo e evidências brutas; em capturas de escalada, informa-se apenas o nome da regra disparadora (`origem[:160]`).
5. **Sanitização de segredos em logs (`sqldb.py` e `notify.py`):** falhas de conexão com PostgreSQL passam por `destino_sem_senha()` e `ocultar_senha()`, removendo credenciais tanto da sintaxe `usuario:senha@` quanto do parâmetro `password=`; falhas de entrega Telegram passam por `sem_segredo()`, mascarando o token do bot antes de gravar no log.

### 7.2 Enquadramento sob a LGPD (Lei 13.709/2018)

Para apoiar a análise do Encarregado pelo Tratamento de Dados Pessoais (DPO) e da área jurídica, a tabela abaixo correlaciona os dispositivos aplicáveis da LGPD aos mecanismos técnicos implementados no código.

| Princípio / Dispositivo LGPD | Como o Sys-Inspector atende tecnicamente |
| --- | --- |
| **Finalidade e necessidade (Art. 6, I e III)** | Coleta estritamente delimitada a telemetria forense e postura de segurança; hashes de senha e variáveis de ambiente fora das 8 chaves de segurança são descartados na origem. |
| **Segurança e prevenção (Art. 6, VII e VIII; Art. 46)** | Cifra híbrida `AES-256-GCM` + `RSA-4096-OAEP` antes da gravação em disco; transporte exclusivamente `HTTPS` (`TLS >= 1.2`); modo Zero-Knowledge permite manter o servidor central sem a chave privada de leitura. |
| **Temporalidade e eliminação (Art. 15 e Art. 16)** | `RetentionPolicy` (`src/core/retention.py`) em modo `security` remove capturas acima dos limites de cada tipo (completa: 90 dias, `10.240 MiB`, 500 por agente; escalada: 365 dias, `4.096 MiB`, 200; cenário: 30 dias, `2.048 MiB`, 100). A remoção automática é opcional e vem desligada nesses três tipos (`auto: false`): com o `config.yaml` padrão, só os batimentos ociosos (7 dias) são removidos sem ação do operador, e os demais aguardam a tela `/retencao` ou `auto: true`. A remoção apaga o payload cifrado e mantém a lápide (`TOMBSTONE`), para preservar a integridade da cadeia de auditoria. Os eventos da Linha do tempo com mais de 365 dias (`retention.events_max_age_days`) saem sem ação do operador. |
| **Prestação de contas (Art. 6, X)** | Trilha auditável de comandos (`agent_commands`), registro de identidade criptográfica (`custody`) e desfecho explícito por coletor ([D-038](decisoes-de-arquitetura.md#13-d-038-conferência-ativa-de-custódia-e-desfecho-por-coletor)). |

---

## 8. Cadeia de suprimentos, dependências e empacotamento

A segurança da cadeia de suprimentos de software (*Software Supply Chain Security*, estruturada pelo **NIST SP 800-218 SSDF**, *Secure Software Development Framework*, e pelo framework **SLSA**, *Supply-chain Levels for Software Artifacts*) avalia como um projeto reduz o risco de comprometimento desde o código-fonte até a execução no host. A Figura 8 mapeia os seis elos da cadeia do Sys-Inspector, separando os controles já ativos na versão `2.1.0` da evolução planejada.

![Cadeia de Suprimentos e Controles por Elo](../assets/diagrams/pt-BR/14_vis_cadeia_suprimentos.svg)

*Figura 8: Mapeamento dos seis elos da cadeia de suprimentos do Sys-Inspector, diferenciando controles ativos na versão `2.1.0` e evoluções planejadas.*

### 8.1 Controles por elo na versão `2.1.0`

1. **Elo 1 (Código-fonte e governança):** código mantido em repositório Git único com política privada de relato de vulnerabilidades (`SECURITY.md`, via *GitHub Private Vulnerability Reporting*), uso obrigatório de `yaml.safe_load` e caminhos absolutos fixos no bootstrap (`main.py`), eliminando execução por `$PATH` sob `root`.
2. **Elo 2 (Minimização de dependências diretas e transitivas):** o agente e o servidor utilizam exclusivamente a biblioteca padrão do Python para transporte HTTP/HTTPS (`urllib.request`, `http.server`), notificações (`notify.py`) e cadeia de custódia (`custody.py`). O conjunto de bibliotecas de terceiros resume-se a 3 a 4 pacotes nativos da distribuição Linux (`python3-cryptography`, `python3-PyYAML`, `python3-Werkzeug` e `python3-psycopg2` opcional no servidor), reduzindo drasticamente a exposição a ataques de dependências transitivas e *typosquatting*.
3. **Elo 3 (Isolamento de build e pipelines de CI/Segurança):** o arquivo `.dockerignore` bloqueia explicitamente a entrada de segredos (`containers/server/segredo/`), chaves (`conf/private_key.pem`, `conf/public_key.pem`), bancos locais (`data`, `conf/*.db`), `.git` e testes no contexto de montagem da imagem. O pipeline de qualidade (`.github/workflows/ci.yml`) executa `pytest`, `flake8` sobre o repositório inteiro e `pylint` com nota mínima `9.5`. O pipeline dedicado de segurança (`.github/workflows/security.yml`) executa **SAST** (*Static Application Security Testing*) com `bandit` (falhando em severidade alta com confiança média ou superior), **SCA** (*Software Composition Analysis*) com `pip-audit`, geração de **SBOM CycloneDX** do projeto + `SHA256SUMS` com atestação de proveniência assinada via **Sigstore** (`actions/attest-build-provenance@v2`) em tags `v*`, e **DAST** (*Dynamic Application Security Testing*) com **OWASP ZAP baseline** contra `/login`.
4. **Elo 4 (Empacotamento RPM e imagens de contêiner):** o `Containerfile` do servidor parte da imagem oficial `registry.opensuse.org/opensuse/leap:15.6`, instala apenas pacotes RPM assinados via `zypper --no-recommends` (sem `pip install`) e executa como `siserver` (UID `990`). O `Containerfile` do agente (`containers/agent/Containerfile`) usa build em dois estágios para compilar `base_trace.bpf.o` (CO-RE) e entregar uma imagem final sem `clang`/`llvm`/`bpftool`, com o sistema de arquivos do host montado somente leitura. O `sys-inspector.spec` separa dependências em subpacotes por papel (`agent`, com o cenário de teste `chaos_maker.sh`, e `server`), e `src/core/provisionamento.py` oferece `init-server` e `init-agent` para implantação reproduzível.
5. **Elo 5 (Canais de distribuição e ausência de atualização automática remota):** o Sys-Inspector não possui mecanismo de *auto-update* remoto que baixe e execute código sem intervenção humana; atualizações seguem exclusivamente o processo de gestão de mudanças do operador (repositórios RPM/OBS assinados por GPG, GitHub Releases com `SHA256SUMS` e atestação Sigstore, imagens OCI com digests imutáveis ou PyPI).
6. **Elo 6 (Verificação no host e SBOM dos sistemas monitorados):** em hosts RPM, a integridade dos binários instalados é auditada via `rpm -Vf /usr/bin/sys-inspector` (e `dpkg --verify` em Debian/Ubuntu). Para inventário de software dos hosts monitorados, `src/core/sbom.py` gera **SBOM** (*Software Bill of Materials*) em **CycloneDX 1.5** e **SPDX 2.3 JSON** com identificadores **Package URL (`purl`)** (`pkg:rpm/...` e `pkg:deb/...`), disponível para download direto na interface web (`/sbom/<uuid>` e página `/pacotes/<uuid>`).

### 8.2 Evolução planejada de cadeia de suprimentos

Os controles centrais de NIST SSDF (SP 800-218) e SLSA já estão ativos em `.github/workflows/security.yml` (SAST com Bandit, SCA com `pip-audit`, DAST com OWASP ZAP baseline, SBOM CycloneDX, `SHA256SUMS` e atestação Sigstore `attest-build-provenance`), complementados na v2.1.0 pela assinatura **GPG** dos pacotes RPM e DEB no openSUSE Build Service (OBS) e pela assinatura GPG do arquivo `SHA256SUMS` nas releases do GitHub.

Em termos de governança jurídica e de licenciamento, o projeto adota **AGPL-3.0-only** para o núcleo da `v2.1.0` (com as sondas eBPF de kernel sob licença dupla **`GPL-2.0-only OR AGPL-3.0-only`** para compatibilidade com o verificador do kernel Linux), `CLA.md` (individual e corporativo), `TRADEMARK.md`, `SECURITY.md`, `.github/FUNDING.yml` e contato oficial **`sys-inspector@nordico.club`**. A partir da **próximas versões (Open Core)**, módulos opcionais de grande escala (alta disponibilidade, campos e grupos de hosts e saída completa de dados) seguem modelo **Open Core** / licença comercial, mantendo o núcleo da `v2.1.0` integralmente aberto sob `AGPL-3.0-only` e com foco exclusivo em **Linux**.

---

## 9. Limitações conhecidas e evolução planejada

Para suportar decisões informadas em ambientes corporativos, a tabela abaixo resume as limitações arquiteturais remanescentes na versão `2.1.0` (versão `2.1.0`), seguidas do detalhamento técnico individual de cenário, camadas compensatórias, mitigação imediata e evolução planejada.

| Limitação atual (`648f7fc`) | Impacto principal | Mitigação imediata recomendada | Evolução planejada |
| --- | --- | --- | --- |
| Unidade systemd do servidor RPM executa como `root` | Maior privilégio que o necessário fora do modelo em contêiner. | Implantar o servidor via contêiner (`siserver`, UID `990`) ou drop-in systemd com usuário dedicado e porta `>= 1024`. | Conta de sistema dedicada `siserver` no subpacote RPM. |
| Limite de conexões por endereço, sem limite de taxa de pedidos | Uma rede inteira de endereços ainda pode ocupar as `512` conexões de uma porta. | Vincular `network.bind_address` a `127.0.0.1` ou VLAN de gerência atrás de proxy reverso com rate-limit. | Porta própria para os agentes (`server.agent_port`), com contagem separada da do painel. |
| Conteúdo inline no CSP (`'unsafe-inline'`) | Relatório HTML autônomo exige CSS e JS embutidos no mesmo arquivo. | Mantido com `default-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'` e escape `_esc()`. | Nonces por resposta nas telas dinâmicas do servidor. |
| Chave de assinatura do agente reside no host monitorado | Comprometimento de `root` no host permite assinar capturas *futuras* (não alterar passadas já entregues). | Combinar mTLS (`mtls.py`), encaminhamento rápido ao servidor e conferência de `agent_key_fingerprint`. | `security.agent_key_store: "tpm"` impede levar a chave para outra máquina; o `root` ainda pode pedir assinaturas enquanto estiver no host. |
| Ausência de integração LDAP direta | Diretórios corporativos precisam de ponte OIDC (Keycloak, Dex, Entra ID) em vez de bind LDAP direto. | Usar o fluxo OIDC com PKCE (`src/core/oidc.py`) integrado ao provedor corporativo, evitando tráfego de senha pelo servidor. | Mantido por desenho: OIDC substitui LDAP direto sem expor credenciais. |

### 9.1 Detalhamento técnico das limitações

Cada item abaixo descreve o cenário concreto de manifestação, o que continua protegido pelas demais camadas e a medida operacional aplicável hoje:

- **Unidade systemd do servidor RPM executa como `root`:** enquanto o contêiner oficial executa sob `siserver` (UID `990`), `systemd/sys-inspector-server.service` ainda declara `User=root`. *O que permanece protegido:* o processo servidor não carrega módulos eBPF, não tem `LimitMEMLOCK` e não instala `bcc` nem cabeçalhos de kernel. *Mitigação hoje:* preferir a implantação em contêiner (`containers/server/`) ou criar drop-in systemd definindo usuário dedicado e porta `>= 1024`.
- **Limite de conexões por endereço, sem limite de taxa de pedidos:** cada porta aceita `512` conexões simultâneas, no máximo `64` do mesmo endereço (`network.max_connections` e `network.max_connections_per_address`), e recusa as demais na hora. Há mais `16` lugares por endereço, e `128` ao todo, só para conexão que sai de porta abaixo de 1024, que no host do agente só root pode usar: o agente recusado tenta de novo por uma dessas portas, e um usuário comum que ocupe os `64` lugares não impede a entrega daquele host. Não vale para agente atrás de NAT ou proxy que troque a porta de origem, nem em host com `net.ipv4.ip_unprivileged_port_start` abaixo de 1024. Muitos endereços juntos ainda podem ocupar todas. *O que permanece protegido:* o cabeçalho tem `60 s`; o corpo tem `10 s` nos formulários e `30 s` na entrega de captura, mais o tempo que os bytes recebidos levariam a `1 KiB/s`, e o que para de chegar é encerrado; o tamanho de corpo (`256 MiB`) e a descompressão (`512 MiB`) são limitados; o login tem limite de tentativas por endereço antes do cálculo da senha e trava a conta para o endereço das senhas erradas; a fila de ingestão aplica backpressure (`backlog >= 200`). *Mitigação hoje:* separar os agentes em `server.agent_port`, que tem contagem própria, e publicar o painel só na rede de gerência ou atrás de proxy reverso com limite de taxa.
- **Conteúdo inline no CSP (`'unsafe-inline'`):** necessário porque o relatório HTML foi desenhado para ser salvo e aberto offline como arquivo único autônomo. *O que permanece protegido:* carregamento de recursos externos (`default-src 'self'`), enquadramento em iframes (`frame-ancestors 'none'`, `X-Frame-Options: DENY`) e redirecionamento de formulários (`form-action 'self'`) são bloqueados, e todo texto oriundo do host passa por `_esc()`.
- **Chave de assinatura do agente no host monitorado:** a chave privada RSA-3072 do agente fica em `/var/lib/sys-inspector/` (`0600`). Um invasor com `root` no host pode forjar capturas posteriores ao comprometimento, mas não altera retroativamente capturas já entregues ao servidor nem falsifica a identidade de outro agente com mTLS ativo.
- **Ausência de LDAP direto:** o suporte corporativo a diretórios ocorre via OIDC com PKCE (`src/core/oidc.py`), evitando que senhas de diretório trafeguem pelo servidor do Sys-Inspector.

---

## 10. Perguntas frequentes de revisão técnica (InfoSec, AppSec e GRC)

Esta seção funciona como guia prático de respostas diretas às 16 perguntas recorrentes em avaliações técnicas de infraestrutura, segurança da informação e governança (não correspondendo a um formulário normativo específico), indicando em cada item a referência correspondente no código-fonte.

| # | Pergunta frequente em revisão técnica | Resposta técnica (`v2.1.0`) | Referência no código |
| :---: | --- | --- | --- |
| 1 | **O agente abre alguma porta de escuta no servidor monitorado?** | Não. Zero portas TCP ou UDP abertas. Toda comunicação parte do agente para o servidor (`pull-only`). | `src/core/outbox.py`, `src/core/commands.py` |
| 2 | **O agente pode encerrar processos, bloquear rede ou modificar arquivos de negócio?** | Não. O escopo é estritamente passivo ([D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)). Os únicos 5 comandos aceitos da fila são `collect`, `chaos` (apenas em laboratório, exige `admin`), `restart` (do próprio daemon, exige `admin`), `cadence` e `scap` (execução somente leitura de auditoria OpenSCAP). | `src/core/commands.py`, `src/utils/cadencia.py`, `src/core/scap.py` |
| 3 | **Qual a proteção dos dados em trânsito?** | Exclusivamente `HTTPS` com `TLS >= 1.2` obrigatório nos dois lados; não existe opção de HTTP em texto claro ([D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)). O conteúdo forense viaja adicionalmente cifrado em `AES-256-GCM` + `RSA-4096-OAEP`. | `src/core/tls.py`, `src/core/outbox.py`, `src/core/crypto.py` |
| 4 | **Se um servidor monitorado for comprometido, o invasor consegue ler capturas anteriores?** | Não. As capturas são cifradas com a chave pública do analista antes de tocar o disco local. A chave privada do analista nunca é instalada nos agentes. | `src/core/crypto.py` (`ensure_crypto_environment`), `src/controllers/daemon_controller.py` |
| 5 | **O agente coleta senhas, hashes de `/etc/shadow` ou variáveis de ambiente com credenciais?** | Não. Hashes de `/etc/shadow` são descartados na leitura e `/proc/<pid>/environ` passa por allowlist fechada de apenas 8 variáveis de segurança de execução. | `src/collectors/host_posture.py`, `src/collectors/process_security.py` |
| 6 | **Como a integridade das evidências é garantida contra adulteração?** | Cada captura recebe selo `SHA-256` sobre JSON canônico, encadeado via `previous_digest` e assinado com `RSA-3072` (`rsa-pss-sha256`), verificado criptograficamente no servidor contra `agent_signing_keys` (`chaves_agentes.py`, com TOFU exigindo prova de posse e bloqueio de `key_mismatch`), podendo ainda receber carimbo externo RFC 3161 opcional (`carimbo_tempo.py`, verificável com `openssl ts -verify`). | `src/core/custody.py`, `src/core/chaves_agentes.py`, `src/core/carimbo_tempo.py` |
| 7 | **O servidor precisa rodar como `root` ou ter privilégios de kernel?** | Não. No contêiner oficial, o servidor executa como usuário sem privilégios `siserver` (UID `990`, `/sbin/nologin`, `umask 077`), sem `bcc`, sem cabeçalhos de kernel e com PostgreSQL isolado em rede privada. | `containers/server/Containerfile`, `containers/server/entrypoint.sh`, `containers/server/docker-compose.yml` |
| 8 | **Como credenciais de banco e do painel são armazenadas?** | A senha do painel é armazenada como hash `PBKDF2-SHA256`. A senha do PostgreSQL entra via Compose secret (`/run/secrets/pg_password`) em arquivo `pgpass` modo `0600` (nunca em `config.yaml`, variável de ambiente ou logs). | `containers/server/entrypoint.sh`, `src/core/sqldb.py`, `tools/gen_password.py` |
| 9 | **Como o servidor lida com retenção e descarte de dados (LGPD)?** | `RetentionPolicy` suporta modo `security` (expurgo por idade, tamanho ou cota por agente substituindo o payload por lápide `TOMBSTONE`) e modo `forensic` (preservação integral sem remoção automática). | `src/core/retention.py` |
| 10 | **Existe geração de SBOM dos hosts monitorados?** | Sim. O servidor exporta SBOM em CycloneDX 1.5 e SPDX 2.3 JSON com `purl` diretamente pela rota `/sbom/<uuid>` e pela página de pacotes `/pacotes/<uuid>`. | `src/core/sbom.py`, `src/collectors/packages.py`, `src/exporters/pagina_pacotes.py` |
| 11 | **Qual é o impacto de CPU, memória e disco do agente no host monitorado?** | Os recursos são limitados por desenho: modo `hibrido` coleta apenas eventos de segurança de baixa frequência fora da janela de captura (teto de `5.000` registros em memória); `idle_mode: true` espaça capturas pesadas por `capture_every` (`60 s` a 7 dias); aquisição dirigida desligada por padrão (orçamento máximo de `4 MiB` por captura quando ligada); banco local SQLite limitado por `storage.max_snapshots` (padrão de `100` capturas no agente sem servidor) e `storage.max_pending_mb` (padrão de `1024 MB` de capturas à espera da entrega ou da confirmação). | `src/core/vigilancia.py`, `src/core/acquisition.py`, `conf/config.yaml` |
| 12 | **O que acontece se o servidor central ficar fora do ar ou houver queda de rede?** | O agente opera em modelo *store-and-forward*: grava localmente no SQLite cifrado, aplica backoff exponencial (`5 s` a `300 s`) e retoma o envio sob controle de vagas (`grant_slots`) quando a rede voltar, deduplicando por `digest` (`HTTP 200 duplicate`). Só purga capturas locais após `stored_digests` confirmar persistência definitiva. A captura que o servidor recebeu e não conseguiu gravar é tentada de novo por ele, com espera de `30 s` a `1 h`, em até `30` tentativas; esgotadas, a tela Saúde a mostra e o alerta sai. | `src/core/outbox.py`, `src/core/ingest.py` |
| 13 | **Qual é a matriz de portas e regras de firewall necessária?** | **Host monitorado (Agente):** 0 portas de entrada; 1 porta de saída `TCP/443` (ou porta configurada em `daemon.server_port`, ex.: `8443`) para o servidor. **Servidor central:** 1 porta de entrada HTTPS (`8443` no contêiner, `8080` padrão em `config.yaml`) acessível pelos agentes e analistas; saída opcional `TCP/443` para Telegram/Webhook apenas se `notify.enabled: true`. **PostgreSQL:** `TCP/5432` apenas na rede interna Compose. | `conf/config.yaml`, `containers/server/docker-compose.yml`, `src/core/notify.py` |
| 14 | **Como funciona a rotação de tokens, senhas e certificados?** | `server.auth_token` e `daemon.auth_token` são atualizados no `config.yaml` (o agente recarrega o arquivo automaticamente sem reiniciar via `reload_config_if_changed()`). Senha do painel é regenerada por `tools/gen_password.py`. Certificados TLS corporativos substituem `server_cert.pem`/`server_key.pem` com reinício do servidor. A senha do PostgreSQL no contêiner é reaplicada no `pgpass` a cada subida via `write_pgpass`. | `src/controllers/daemon_controller.py`, `tools/gen_password.py`, `containers/server/entrypoint.sh` |
| 15 | **A ferramenta executa atualização automática remota de código?** | Não. O Sys-Inspector não possui *auto-update* remoto nem baixa executáveis da internet em tempo de execução. Toda atualização ocorre exclusivamente por pacote RPM, imagem OCI ou release controlada pela equipe de operações. | `sys-inspector.spec`, `containers/server/Containerfile`, `src/core/commands.py` |
| 16 | **Qual é a política de relato e tratamento de vulnerabilidades?** | Relatos de segurança são recebidos de forma privada pelo recurso *GitHub Private Vulnerability Reporting* na aba *Security* do repositório ou pelo contato oficial `sys-inspector@nordico.club`, sem exposição pública antes da correção, conforme documentado em `SECURITY.md`. | `SECURITY.md`, `TRADEMARK.md`, `CLA.md` |

---

## 11. Referências

1. **C4 Model for Visualising Software Architecture** (Simon Brown): [https://c4model.com/](https://c4model.com/)
2. **STRIDE Threat Modeling** (Microsoft Learn / Adam Shostack, *Threat Modeling: Designing for Security*, 2014): [https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
3. **OWASP Threat Modeling Process e Cheat Sheet Series** (CSRF, Password Storage, HTTP Headers): [https://cheatsheetseries.owasp.org/](https://cheatsheetseries.owasp.org/)
4. **IETF RFC 8996** (Deprecating TLS 1.0 and TLS 1.1, 2021): [https://datatracker.ietf.org/doc/html/rfc8996](https://datatracker.ietf.org/doc/html/rfc8996)
5. **IETF RFC 8017** (PKCS #1: RSA Cryptography Specifications Version 2.2, OAEP e PSS, 2016): [https://datatracker.ietf.org/doc/html/rfc8017](https://datatracker.ietf.org/doc/html/rfc8017)
6. **NIST SP 800-38D** (Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode, AES-GCM): [https://csrc.nist.gov/publications/detail/sp/800-38d/final](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
7. **NIST SP 800-218** (Secure Software Development Framework, SSDF v1.1): [https://csrc.nist.gov/publications/detail/sp/800-218/final](https://csrc.nist.gov/publications/detail/sp/800-218/final)
8. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving): [https://datatracker.ietf.org/doc/html/rfc3227](https://datatracker.ietf.org/doc/html/rfc3227)
9. **Lei Geral de Proteção de Dados Pessoais (LGPD)** (Lei nº 13.709/2018, Brasil): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
10. **OWASP CycloneDX 1.5 Specification** (SBOM): [https://cyclonedx.org/specification/overview/](https://cyclonedx.org/specification/overview/)
11. **SPDX 2.3 Specification** (ISO/IEC 5962:2021 / Linux Foundation): [https://spdx.github.io/spdx-spec/v2.3/](https://spdx.github.io/spdx-spec/v2.3/)
12. **Package URL (`purl`) Specification**: [https://github.com/package-url/purl-spec](https://github.com/package-url/purl-spec)
13. **SLSA (Supply-chain Levels for Software Artifacts)**: [https://slsa.dev/](https://slsa.dev/)
14. **OpenSSF Best Practices Badge Program**: [https://www.bestpractices.dev/](https://www.bestpractices.dev/)
