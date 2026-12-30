# Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades

> Especificação completa do que o Sys-Inspector cobre, cobre parcialmente, não cobre ou exclui deliberadamente em relação a normas forenses e de resposta a incidentes (RFC 3227, NIST SP 800-86, NIST SP 800-92, NIST SP 800-61 Rev. 3, ISO/IEC 27037/27042/27043, CPP arts. 158-A a 158-F), matrizes de ameaças e controles (MITRE ATT&CK, MITRE D3FEND, NIST SP 800-53 Rev. 5, NIST CSF 2.0, CIS Controls v8.1.2, ISO/IEC 27001:2022, PCI DSS, LGPD, GDPR) e gestão de vulnerabilidades (CVE, CWE, OVAL, CVSS v3.1/v4.0, EPSS e CISA KEV).

**Language / Idioma:** [English](../en/standards-compliance.md) | Português

| Campo | Valor |
| --- | --- |
| Projeto | Sys-Inspector (`AGPL-3.0-only`; sondas eBPF sob `GPL-2.0-only OR AGPL-3.0-only`) |
| Autor | Mario Luz |
| Versão do código-base | `2.1.0` (`src/version.py`, tag `v2.1.0`) |
| Versão do documento | `2.5` |
| Data | 2026-12-29 |
| Status | Publicado (`v2.1.0`) |

## Controle de versões

| Versão | Data | Autor | Alterações |
| --- | --- | --- | --- |
| 1.0 | 2026-11-30 | Mario Luz | Consolidação das três camadas de enriquecimento normativo no servidor (`standards.py`, `vulndb.py` e `controls.py`), catálogo MITRE ATT&CK local (`attack.py`), operação offline de bases externas, limites técnicos, 3 diagramas vetoriais em `pt-BR` e referências oficiais. |
| 1.1 | 2026-11-30 | Mario Luz | Origem interna dos 8 identificadores de `REQUISITOS_DE_COLETA`; análise prática das lacunas forenses e NIST SP 800-61 Rev. 3; cobertura por tática ATT&CK; matriz crítica por framework e separação dos três planos de evidência; subseção sobre CVE, CWE (via CISA KEV), escalas CVSS v3.1/v4.0, EPSS e KEV. |
| 1.2 | 2026-11-30 | Mario Luz | Inclusão de 3 novos elementos visuais em `pt-BR` (gráfico ATT&CK, diagrama dos três planos de conformidade e infográfico de escalas CVSS/EPSS/KEV) e detalhamento da exibição de CVSS em `src/exporters/html_report.py`. |
| 2.0 | 2026-12-03 | Mario Luz | Sincronização ao commit `648f7fc`: registro nominal de acessos encadeado por SHA-256 (`acessos.py` / `_medir_acesso` agora `atendido`), dois tempos por fato (bitemporalidade), expansão do catálogo MITRE ATT&CK de 26 para **34 técnicas** + matriz automática `cobertura.py` e catálogo Atomic, integração **OpenSCAP/ARF** (`src/core/scap.py`), **OVAL multi-distribuição** (SUSE/openSUSE, Red Hat, AlmaLinux, Rocky, Oracle Linux, Ubuntu e Debian `dpkg`, com `extend_definition` e `rpmverifyfile`) e download de SBOM na interface (`/sbom/<uuid>`). |
| 2.1 | 2026-12-08 | Mario Luz | Sincronização para `v2.0.0` (`a887d8a`): assinatura `rsa-pss-sha256` verificada no servidor (`chaves_agentes.py`, `agent_signing_keys`) e carimbo de tempo externo **RFC 3161** opcional (`carimbo_tempo.py`, `custody.tsa`, `nonce`, `openssl ts -verify`, `DigitalSignatureInfoFacet` em CASE/UCO); inclusão do bloco próprio **GDPR** (`referencia_gdpr()` em `controls.py`); **8 módulos de detecção** (`2026.12.2`); D3FEND com nomes oficiais; OpenSCAP integrado a `visao_tres_camadas.py` e catálogo de **28 relatórios** (`src/reports/`). |
| 2.2 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. O termo usado para o local de testes passou a ser "laboratório". |
| 2.4 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.5 | 2026-12-29 | Mario Luz | Correção das citações do código. |

## Documentos relacionados

A tabela abaixo orienta a navegação entre os documentos da suíte do Sys-Inspector para questões fora do escopo de mapeamento normativo e vulnerabilidades.

| Documento | Relação com esta matriz |
| --- | --- |
| [Metodologia Forense, Métodos de Captura e Cadeia de Custódia](metodologia-forense-e-captura.md) | Detalha as 80 sondas eBPF (CO-RE e BCC), os coletores de espaço de usuário, os 18 módulos de detecção, a aquisição dirigida e a cadeia criptográfica que alimentam os fatos avaliados neste documento. |
| [Dossiê de Arquitetura, Segurança e Modelo de Ameaças](seguranca-e-auditoria.md) | Apresenta a arquitetura C4, fronteiras de confiança, RBAC/TOTP/OIDC, mTLS, trilha de acesso encadeada, modelo STRIDE, privacidade sob LGPD e cadeia de suprimentos. |
| [Catálogo Público de Decisões de Arquitetura (ADR)](decisoes-de-arquitetura.md) | Registra o contexto e os trade-offs das decisões (`D-019`, `D-020`, `D-024`, `D-025`, `D-027`, `D-032`, `D-033`, `D-034`, `D-038`) que delimitam o escopo de conformidade. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Mapeia como SOC, Blue Team, DFIR/Peritos, Purple Team, Red Team, Green Team, Gray Team e Auditores/GRC/DPO consomem essas evidências e normas na rotina operacional. |

---

## Índice

1. [Arquitetura em três camadas e legenda de cobertura](#1-arquitetura-em-três-camadas-e-legenda-de-cobertura)
2. [Camada 1: Coleta forense, custódia, resposta a incidentes e legislação](#2-camada-1-coleta-forense-custódia-resposta-a-incidentes-e-legislação)
3. [Catálogo local MITRE ATT&CK Enterprise](#3-catálogo-local-mitre-attck-enterprise)
4. [Camada 3: Mapeamento para controles defensivos e frameworks](#4-camada-3-mapeamento-para-controles-defensivos-e-frameworks)
5. [Camada 2: Gestão de vulnerabilidades com CVE, CWE, OVAL, CVSS, EPSS e KEV](#5-camada-2-gestão-de-vulnerabilidades-com-cve-cwe-oval-cvss-epss-e-kev)
6. [Operação offline, gestão de bases e segurança da importação](#6-operação-offline-gestão-de-bases-e-segurança-da-importação)
7. [Posicionamento frente a práticas de mercado e escopo excluído](#7-posicionamento-frente-a-práticas-de-mercado-e-escopo-excluído)
8. [Limitações atuais e evolução planejada](#8-limitações-atuais-e-evolução-planejada)
9. [Referências](#9-referências)

---

## 1. Arquitetura em três camadas e legenda de cobertura

O Sys-Inspector separa estritamente a **coleta de fatos no host** do **enriquecimento normativo no servidor central**. O agente nunca acessa a internet, nunca baixa bases externas e não embute tabelas voláteis de vulnerabilidades ou frameworks de terceiros: ele envia fatos objetivos (custódia, desvio de relógio, desfecho de coletores, achados com técnica MITRE ATT&CK e inventário de pacotes com estado de uso e portas em escuta). O servidor realiza o cruzamento sob demanda em três camadas independentes, conforme ilustrado na Figura 1.

![Arquitetura em Três Camadas de Enriquecimento](../assets/diagrams/pt-BR/16_vis_arquitetura_tres_camadas_normas.svg)

*Figura 1: Separação entre envio de fatos pelo agente (sem acesso à internet) e enriquecimento em três camadas no servidor central (`standards.py`, `vulndb.py` e `controls.py`).*

Todo resultado exibido pelas três camadas constitui **evidência técnica da captura**, nunca atestado automático de conformidade legal ou regulatória. Conforme o princípio de três estados explícitos ([D-020](decisoes-de-arquitetura.md#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)), a ausência de uma base externa ou de um dado na captura resulta sempre em estado explícito de `"nao medido"` ou `"nao avaliado"`, jamais em lista vazia que possa ser interpretada como ausência de risco.

A legenda abaixo define o significado exato das quatro marcas de cobertura utilizadas nas matrizes deste documento.

| Marca | Significado |
| --- | --- |
| **Coberto** | Implementado na versão `2.1.0`, com módulo, função ou mecanismo citado na mesma linha. |
| **Parcial** | Implementado em parte; o limite exato, o que se perde e o que permanece em aberto estão declarados na seção. |
| **Não coberto** | Não implementado na versão `2.1.0`; quando previsto em evolução futura, isso é explicitado. |
| **Fora de escopo** | Excluído deliberadamente por decisão de arquitetura do projeto (`D-024`, `D-027`, `D-032` ou `D-034`). |

---

## 2. Camada 1: Coleta forense, custódia, resposta a incidentes e legislação

A primeira camada (`src/core/standards.py`) avalia automaticamente cada captura contra requisitos objetivos de coleta, integridade e preservação provenientes de sete referências normativas e legais: **IETF RFC 3227** (*Guidelines for Evidence Collection and Archiving*, 2002), **ISO/IEC 27037:2012** (*Identification, collection, acquisition and preservation of digital evidence*), **ISO/IEC 27042:2015** (*Analysis and interpretation of digital evidence*), **ISO/IEC 27043:2015** (*Incident investigation principles and processes*), **NIST SP 800-86** (*Guide to Integrating Forensic Techniques into Incident Response*, 2006), **NIST SP 800-92** (*Guide to Computer Security Log Management*, 2006) e o **Código de Processo Penal brasileiro (CPP), arts. 158-A a 158-F** (Decreto-Lei 3.689/1941, redação da Lei 13.964/2019). Na matriz de cobertura (Seção 2.2), posiciona-se adicionalmente o papel do Sys-Inspector frente ao **NIST SP 800-61 Rev. 3** (*Incident Response Recommendations and Considerations for Cybersecurity Risk Management*, abril de 2025).

### 2.1 Os 8 requisitos medidos automaticamente por captura (`avaliar_coleta`)

Os oito identificadores exibidos na tabela abaixo (`identificacao`, `relogio`, `integridade`, `volatilidade`, `coletores`, `metodo`, `alteracao` e `acesso`) **não são códigos oficiais de nenhuma norma externa**: são chaves internas criadas pelo projeto na constante `REQUISITOS_DE_COLETA` (`src/core/standards.py`). Eles foram definidos para condensar em oito fatos objetivamente mensuráveis em uma única captura os pontos onde as sete normas forenses e o CPP convergem (identidade do ativo, sincronia temporal, integridade encadeada, coleta do mais volátil ao menos volátil, registro de falhas de coleta, rastreabilidade do método, preservação do alvo e trilha de acesso).

A função `avaliar_coleta(data)` executa oito funções de medição independentes sobre uma captura decifrada, retornando sempre um de quatro estados: `atendido`, `atencao`, `com problema` ou `nao medido` ([D-020](decisoes-de-arquitetura.md#5-d-020-todo-campo-sempre-visível-em-três-estados-explícitos)). Falhas inesperadas em qualquer função convertem-se em `nao medido` com o motivo registrado, sem interromper a geração do relatório.

| Chave interna (`REQUISITOS_DE_COLETA`) | Fato avaliado na captura | Critério de `atendido`, `com problema` e `nao medido` | Dispositivo normativo vinculado no código |
| --- | --- | --- | --- |
| `identificacao` | Identificação do equipamento e da sessão (`_medir_identificacao`) | `atendido` quando `agent_uuid` e `hostname`/`fqdn` estão presentes (anexa `machine_id` e `boot_id` quando existem); `com problema` se faltar um dos dois; `nao medido` se ambos estiverem ausentes. | ISO/IEC 27037 (identificação de evidência digital), RFC 3227 (Seção 4.1: onde, quando e por quem) |
| `relogio` | Instante da captura e desvio do relógio do host (`_medir_relogio`) | `atendido` quando `clock_measured` é verdadeiro e `abs(clock_offset) <= LIMITE_DESVIO_S` (`1.0 s`, decisão de engenharia sobre [D-019](decisoes-de-arquitetura.md#4-d-019-tempo-comparável-é-requisito-pericial)); `com problema` quando `abs(clock_offset) > 1.0 s`; `nao medido` quando `clock_measured` é falso ou `clock_offset` não é numérico. | RFC 3227 (Seções 2 e 3.2: diferença para UTC e *clock drift*), NIST SP 800-92 (sincronia de tempo) |
| `integridade` | Integridade e cadeia de custódia (`_medir_integridade`) | `atendido` quando `custody.conferir_na_ingestao` conclui sem `problemas`, com `conteudo == "ok"` e `elo in ("ok", "primeira captura")`; `com problema` se houver qualquer item em `problemas`; `nao medido` se não houver registro de custódia, se a conferência não ocorreu ou se a chave privada do analista estava ausente no servidor. Declara sempre `assinatura: nao conferida` no servidor. | RFC 3227 (Seções 3.2 e 4.1: checksum, assinatura e cadeia de custódia), CPP art. 158-A, ISO/IEC 27037, NIST SP 800-92 |
| `volatilidade` | Ordem de volatilidade e perdas registradas (`_medir_volatilidade`) | `atendido` quando tabela de processos (`processes`) e estado de rede (`routes`, `arp` ou `interfaces`) estão presentes e `eventos_perdidos == 0`; `com problema` se `eventos_perdidos > 0`; `nao medido` se faltar processos ou rede. | RFC 3227 (Seção 2.1: do mais volátil ao menos volátil), NIST SP 800-86 (fase de coleta) |
| `coletores` | Desfecho de cada coletor e limites da aquisição (`_medir_coletores`) | `atendido` quando `collector_outcome` está presente e todos os coletores têm `situacao == "concluido"` ([D-038](decisoes-de-arquitetura.md#13-d-038-conferência-ativa-de-custódia-e-desfecho-por-coletor)); `atencao` se algum coletor não executou ou não conseguiu listar alguma pasta (`incompleto`); `com problema` se algum coletor falhou; `nao medido` se a captura não traz `collector_outcome`. | RFC 3227 (Seção 3.2: documentar cada passo), ISO/IEC 27037, NIST SP 800-86 (coleta e exame) |
| `metodo` | Registro do método: versão, caso e operador (`_medir_metodo`) | `atendido` quando `collector_version` está registrado no selo de custódia ([D-018](decisoes-de-arquitetura.md#3-d-018-fonte-única-de-versão)), anexando `case_id` e `operator` quando preenchidos; `nao medido` se `collector_version` estiver ausente. | ISO/IEC 27042 (informação suficiente para escrutínio independente), ISO/IEC 27043, CPP art. 158-B, V |
| `alteracao` | Mínima alteração do host inspecionado (`_medir_alteracao`) | `com problema` quando `capture_type == "chaos"` ou `scenario_observed` é verdadeiro (host alterado propositalmente pelo cenário de laboratório); caso contrário `nao medido`, declarando que a não escrita é propriedade do projeto ([D-025](decisoes-de-arquitetura.md#8-d-025-gerador-de-cenário-como-instrumento-de-calibração)) sem medição individual por captura. | RFC 3227 (Seção 2: minimizar alterações na coleta), CPP art. 158-B, II (evitar alteração do estado das coisas) |
| `acesso` | Registro de quem acessou a evidência (`_medir_acesso`) | `atendido` no servidor quando `src/core/acessos.py` registra usuário, origem, rota e ação em cadeia íntegra de `SHA-256`; `com problema` se a cadeia de acessos estiver adulterada; `nao medido` apenas para relatórios gerados fora do servidor. | RFC 3227 (Seção 4.2: acesso restrito e documentado), CPP art. 158-E, § 3º (identificação de quem acessou o vestígio) |

**Exemplo concreto de saída de `avaliar_coleta(data)` para uma captura íntegra:**

```json
[
  {
    "id": "relogio",
    "fato": "Instante da captura e desvio do relogio do host",
    "estado": "atendido",
    "detalhe": "instante 2026-11-30T10:15:02Z; desvio medido de -0.002 s",
    "refs": [
      {"norma": "RFC3227", "nome": "RFC 3227", "local": "2", "trecho": "Note the difference between the system clock and UTC"}
    ]
  },
  {
    "id": "acesso",
    "fato": "Registro de quem acessou a evidencia",
    "estado": "nao medido",
    "detalhe": "o servidor ainda nao registra quem abriu ou baixou esta captura (C-184)",
    "refs": [
      {"norma": "CPP158", "nome": "CPP, arts. 158-A a 158-F", "local": "art. 158-E, par. 3"}
    ]
  }
]
```

### 2.2 Matriz de cobertura frente às normas forenses e de resposta a incidentes

A tabela abaixo resume o posicionamento estrutural da versão `2.1.0` em relação às normas forenses, de gestão de logs e de resposta a incidentes (incluindo o NIST SP 800-61 Rev. 3).

| Norma / Legislação | Requisito ou fase principal | Situação | Referência no código e escopo |
| --- | --- | --- | --- |
| **RFC 3227** | Registradores, cache de CPU e dump integral de RAM | **Fora de escopo** | Excluído por [D-027](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar); o agente aponta regiões suspeitas e emite `referral` para análise de laboratório. |
| **RFC 3227** | Tabela de processos, rotas IPv4/IPv6, cache ARP e modo promíscuo | **Coberto** | `src/collectors/process_tree.py`, sondas eBPF em `src/probes/core/base_trace.bpf.c` e leitura de `/proc/net/route`, `/proc/net/ipv6_route`, `/proc/net/arp` e `/sys/class/net/*/flags` em `src/collectors/system_inventory.py`. |
| **RFC 3227** | Sistemas de arquivos temporários e disco | **Parcial** | Detecta execução em `/tmp`, `/dev/shm`, `/var/tmp` e `/run/shm`; aquisição dirigida coleta hash, metadados, recorte de `4 KiB` e cópia até `256 KiB` (`src/core/acquisition.py`). Imagem de disco é fora de escopo. |
| **RFC 3227** | Registro remoto, topologia e desvio de relógio | **Coberto** (desvio **Parcial** sem `chronyc`) | Entrega HTTPS (`src/core/outbox.py`, [D-033](decisoes-de-arquitetura.md#11-d-033-https-como-transporte-único-sem-caminho-em-texto-claro)); `get_net_info()`/`get_hw_info()`; `src/core/clock.py` via `chronyc tracking` ([D-019](decisoes-de-arquitetura.md#4-d-019-tempo-comparável-é-requisito-pericial)). |
| **NIST SP 800-86** | Coleta e Exame (normalização e triagem) | **Coberto** | Sondas eBPF + modos `captura`/`hibrido`/`continuo` (`src/core/vigilancia.py`) + coletores estáticos + entidade `Finding` normalizada (`src/core/findings.py`, [D-022](decisoes-de-arquitetura.md#6-d-022-contrato-de-resposta-do-achado-como-eixo-do-produto)). |
| **NIST SP 800-86** | Análise (correlação) e Apresentação | **Parcial** | `src/core/correlation.py` correlaciona achados com runtime, campanhas entre hosts e cadeias ATT&CK; linha do tempo em `src/core/events.py` e relatório HTML autônomo (`src/exporters/html_report.py`). Sem bitemporalidade completa nem exportação PDF/Markdown nativa no painel. |
| **NIST SP 800-92** | Centralização, proteção contra adulteração e retenção | **Coberto** (log contínuo **Parcial**) | Store-and-forward HTTPS, cifra híbrida `AES-256-GCM` + `RSA-4096-OAEP`, assinatura `RSA-3072-PSS` e retenção por lápide `TOMBSTONE` (`src/core/retention.py`). Unidade primária é a captura periódica, não fluxo contínuo de log. |
| **NIST SP 800-61 Rev. 3** | Detecção, análise/triagem e preservação de evidências | **Coberto** | O agente e o servidor alimentam detecção contínua (`hibrido`/`continuo`), escalada automática por gatilho (`vigilancia.py`), triagem por severidade e preservação criptográfica de evidências (`custody.py`). |
| **NIST SP 800-61 Rev. 3** | Contenção, erradicação e recuperação | **Fora de escopo** | Por decisão arquitetural ([D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)), bloqueio, encerramento de processos e recuperação permanecem sob decisão humana, apoiados pelo bloco `referral` e pelas contramedidas D3FEND. |
| **ISO/IEC 27037 / 27042 / 27043** | Identificação, integridade, continuidade de identidade e reprodutibilidade | **Coberto** | UUID persistente, FQDNs/IPs, `hash_scope` explícito (`full`/`excerpt`/`prefix`), cadeia `previous_digest`, `agent_key_fingerprint`, `agent_key_event` (`existing`/`migrated`/`created`), dois tempos por fato (bitemporalidade), `collector_version` e `collector_outcome`. |
| **CPP arts. 158-A a 158-F** | História cronológica do vestígio, acondicionamento e registro de acesso | **Coberto** (carimbo externo RFC 3161 **Coberto, opcional**) | História cronológica e integridade sustentadas por `custody.py`, assinatura verificada no servidor (`chaves_agentes.py`), `retention.py` (`TOMBSTONE`), `acquisition.py` (`copy_sha256`), registro nominal de acessos encadeado por `SHA-256` (`src/core/acessos.py`, `art. 158-E, § 3º`) e carimbo de tempo externo RFC 3161 opcional (`src/core/carimbo_tempo.py`, `custody.tsa`, verificável offline com `openssl ts -verify`). |

### 2.3 Análise prática das lacunas forenses (o que se perde e por que não cobre)

Para cada item marcado como **Parcial** ou **Fora de escopo** acima, o impacto concreto para o perito ou equipe de resposta a incidentes e a justificativa técnica estão detalhados abaixo:

- **Dump integral de memória RAM e imagem de disco (RFC 3227):** *o que se perde* é o acesso a artefatos que existem exclusivamente no heap de processos (chaves criptográficas em memória, payloads decifrados apenas em RAM, histórico de comandos não gravados em disco) e a arquivos apagados recuperáveis apenas em setores não alocados de disco. *Por que não cobre:* decisão arquitetural ([D-027](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar)), pois adquirir gigabytes de RAM/disco inviabilizaria um agente leve em dezenas ou centenas de servidores. *Compensação:* a aquisição dirigida preserva recortes de `4 KiB` e hashes, enquanto o campo `referral` direciona o perito para coleta de laboratório (LiME/Volatility ou imagem forense) apenas nos hosts sinalizados.
- **Armazenamento por captura periódica versus fluxo contínuo de log (NIST SP 800-92):** *o que se perde* é o registro granular de eventos de altíssima frequência (como milhares de leituras de arquivo por segundo) fora da janela de captura no modo `hibrido`, ou eventos excedentes caso o teto de `5.000` registros de `vigilancia.py` sature antes do próximo ciclo. *Por que não cobre:* o Sys-Inspector foi desenhado como observador forense periódico com vigilância seletiva, não como coletor de logs de alto volume concorrente de `rsyslog`/`auditd`. *Compensação:* usar `probe_mode: hibrido` (padrão) com escalada automática para incidentes, monitorar o campo raiz `eventos_perdidos` e manter o encaminhamento nativo de `journald`/`auditd` para o SIEM corporativo.
- **Exportação nativa em PDF/Markdown pelo painel (NIST SP 800-86):** *o que se perde* é a conveniência de gerar PDF ou Markdown diretamente por botão no servidor. *Por que não cobre:* o servidor prioriza o relatório HTML autônomo (assinável, autocontido e operável offline), além de exportação JSON e SBOM (`CycloneDX`/`SPDX`). *Compensação:* o relatório HTML autônomo pode ser arquivado integralmente com verificação de integridade ou impresso em PDF pelo navegador do analista quando exigido pelo fluxo documental.
- **Carimbo de tempo externo RFC 3161 opcional (`custody.tsa`):** implementado em `src/core/carimbo_tempo.py` e desligado por padrão (`custody.tsa.enabled: false`) para não criar dependência de rede externa em ambientes isolados. Quando desligado, a prova temporal apoia-se na cadeia local `SHA-256`/`rsa-pss-sha256` (verificada no servidor via `chaves_agentes.py`) e em `clock_offset`; quando habilitado, o servidor carimba o registro assinado em fila assíncrona sobre TLS `1.2+` com validação de `nonce` e verificação offline via `openssl ts -verify`, exportado também em CASE/UCO (`DigitalSignatureInfoFacet`).

---

## 3. Catálogo local MITRE ATT&CK Enterprise

**MITRE ATT&CK** (*Adversarial Tactics, Techniques, and Common Knowledge*) é a base pública mantida pela The MITRE Corporation que organiza táticas e técnicas observadas em intrusões. O Sys-Inspector embarca um catálogo local com **35 técnicas e sub-técnicas** da matriz *Enterprise* em `src/core/attack.py` (`TECHNIQUES`), de modo que todo relatório HTML permaneça legível em ambientes isolados (*air-gapped*) ou anexado a dossiês offline, oferecendo ainda link direto (`technique_url()`) para a página oficial do MITRE quando há conectividade.

O catálogo cobre essas 35 técnicas porque elas representam a superfície diretamente observável dentro de um host Linux por meio das **80 sondas eBPF** de kernel (CO-RE e BCC: execução inclusive via `execveat`, módulos, memória alheia, rede básica, atributos/remoção/setuid de arquivos e primitivas de kernel), dos coletores estáticos de `/proc` e sistema de arquivos (persistência, integridade de pacotes, postura de contas e `sysctl`) e dos **18 módulos de detecção plugáveis** (`src/detections/`, conjunto `2026.12.8`: contas e chaves SSH, acesso a credenciais/chaves/navegadores, fuga de contêiner, primeira execução, shell reverso e regras YARA locais configuradas no host via `forensics.yara.rules_dir`). Em complemento, `src/core/cobertura.py` gera via linha de comando ou CI a matriz de cobertura automática correlacionando cada técnica emitida no código ao manifesto de cenários de teste (`detection_check.ARTEFATOS` e testes compatíveis com *Atomic Red Team*), permitindo auditoria contínua de regressão de detecções. A Figura 2 visualiza a distribuição pelas 14 táticas da matriz *Enterprise*.

![Distribuição das 35 Técnicas por Tática MITRE ATT&CK](../assets/diagrams/pt-BR/19_vis_cobertura_taticas_attck.svg)

*Figura 2: Gráfico de barras horizontais da distribuição das 35 técnicas de `src/core/attack.py` pelas 14 táticas da matriz MITRE ATT&CK Enterprise, destacando as 6 táticas fora do sensor de host.*

A tabela abaixo detalha a distribuição das 35 técnicas locais pelas 14 táticas da matriz MITRE ATT&CK Enterprise (uma técnica pode pertencer a mais de uma tática na taxonomia oficial).

| Tática MITRE ATT&CK Enterprise | Técnicas no catálogo local (`attack.py`) | Cobertura observável no host Linux |
| --- | :---: | --- |
| **Defense Evasion** | 17 | Alta: rootkits, mascaramento e renomeação de utilitários (`T1036.003`), injeção de processo, carregamento reflexivo em memória (`T1620`), anti-forense (`timestomp`, `truncate`, `unlink`), `chattr`, `setuid`/`setgid` (`T1548.001`), desativação de controles `sysctl`, `ld.so.preload`. |
| **Privilege Escalation** | 16 | Alta: fuga de contêiner (`T1611`), `setuid`/`setgid` (`T1548.001`), capabilities POSIX, `sudo`/`doas`, injeção de processo, persistência executada como `root`, `ld.so.preload`. |
| **Persistence** | 13 | Alta: `systemd`, `cron`/`at`, scripts de boot/shell, `authorized_keys`, criação de conta local, módulos de kernel, `PAM`, `ld.so.preload`, `udev`. |
| **Credential Access** | 6 | Ampliada: leitura de `/etc/shadow` (`T1003.008`), chaves privadas SSH/GnuPG (`T1552.004`), chaveiros do sistema (`T1555`), bancos de senhas de navegadores (`T1555.003`), interface em modo promíscuo (`T1040`) e adulteração de `PAM` (`T1556.003`). |
| **Execution** | 3 | Seletiva: tarefas agendadas (`T1053` e `T1053.003`) e interpretadores de shell / shell reverso (`T1059.004`). |
| **Initial Access** | 2 | Indireta: abuso de contas locais válidas (`T1078` e `T1078.003`). |
| **Command and Control** | 1 | Seletiva: protocolos de camada de aplicação (`T1071`, correlação de conexões e DNS/TLS SNI). |
| **Discovery** | 1 | Seletiva: captura passiva de rede em modo promíscuo (`T1040`). |
| **Reconnaissance, Resource Development, Lateral Movement, Collection, Exfiltration, Impact** | 0 | Fora do catálogo local na versão `2.1.0` (ver análise na Seção 3.1). |

Nomes e táticas na tabela completa abaixo permanecem nos termos oficiais em inglês da taxonomia MITRE para preservar compatibilidade com ferramentas SIEM (*Security Information and Event Management*) e com as bases externas de controles; a descrição operacional curta é mantida em português no catálogo.

| ID ATT&CK | Nome oficial (MITRE ATT&CK Enterprise) | Tática(s) | Comportamento associado no Sys-Inspector |
| --- | --- | --- | --- |
| `T1003.008` | OS Credential Dumping: `/etc/passwd` and `/etc/shadow` | Credential Access | Leitura de `/etc/shadow` por processos não autorizados ou exposição de credenciais locais. |
| `T1014` | Rootkit | Defense Evasion | Processos ocultos, divergências entre `/proc/modules`, `/sys/module` e `/proc/kallsyms`, módulos fora de pacote ou kernel marcado (*tainted*). |
| `T1036` | Masquerading | Defense Evasion | Processo assumindo nome ou localização semelhante a binário legítimo do sistema. |
| `T1036.003` | Rename System Utilities | Defense Evasion | Utilitário do sistema copiado sob outro nome e executado para evadir regras baseadas no nome original do binário. |
| `T1037` | Boot or Logon Initialization Scripts | Persistence, Privilege Escalation | Scripts de inicialização no boot ou logon (`rc.local`, `/etc/profile.d`). |
| `T1040` | Network Sniffing | Credential Access, Discovery | Interface de rede em modo promíscuo capturando tráfego destinado a outros hosts. |
| `T1053` | Scheduled Task/Job | Execution, Persistence, Privilege Escalation | Mecanismos genéricos de agendamento (`at`, timers) que relançam carga periodicamente. |
| `T1053.003` | Scheduled Task/Job: Cron | Execution, Persistence, Privilege Escalation | Entradas suspeitas em `crontab`, `/etc/anacrontab`, `/etc/cron.*` ou spools de usuário. |
| `T1055` | Process Injection | Defense Evasion, Privilege Escalation | Leitura/escrita em memória alheia (`process_vm_readv`/`process_vm_writev`, `ptrace`), execução via `memfd_create` ou regiões anônimas executáveis (`rwxp`). |
| `T1059.004` | Command and Scripting Interpreter: Unix Shell | Execution | Comandos executados por interpretador de shell com descritores redirecionados para socket de rede (shell reverso, módulo `shell_reverso`). |
| `T1068` | Exploitation for Privilege Escalation | Privilege Escalation | Processo root da sessão de um usuário comum sem `sudo`, `su` ou outro programa setuid de pacote entre os pais (módulo `root_sem_mediador`, regra AM-001-L1). |
| `T1070.002` | Indicator Removal: Clear Linux or Mac System Logs | Defense Evasion | Truncamento de arquivos de log (`truncate`/`ftruncate`) para apagar rastros sem remover o arquivo. |
| `T1070.004` | Indicator Removal: File Deletion | Defense Evasion | Remoção do próprio executável ou artefato logo após execução (`(deleted)` em `/proc/<pid>/exe`, `unlink`). |
| `T1070.006` | Indicator Removal: Timestomp | Defense Evasion | Alteração artificial de datas de acesso ou modificação (`utimensat`) quebrando a cronologia de arquivos. |
| `T1071` | Application Layer Protocol | Command and Control | Comunicação de comando e controle sobre protocolos comuns de aplicação (correlação de conexões e DNS/TLS SNI). |
| `T1078` | Valid Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Uso de credenciais legítimas do sistema sem binário malicioso dedicado. |
| `T1078.003` | Valid Accounts: Local Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | Contas locais sem senha, contas de serviço com shell interativo ou anomalias em contas locais. |
| `T1098.004` | Account Manipulation: SSH Authorized Keys | Persistence | Adição de chaves públicas em `~/.ssh/authorized_keys` para acesso remoto silencioso (módulo `contas_e_chaves`). |
| `T1136.001` | Create Account: Local Account | Persistence | Criação de conta local, como segunda conta com UID `0` (módulo `contas_e_chaves`). |
| `T1222.002` | File and Directory Permissions Modification: Linux | Defense Evasion | Alteração de atributos estendidos (como flag imutável via `chattr`) para resistir a remoção ou inspeção. |
| `T1543.002` | Create or Modify System Process: Systemd Service | Persistence, Privilege Escalation | Unidades systemd criadas ou alteradas fora de pacotes da distribuição. |
| `T1546.004` | Event Triggered Execution: Unix Shell Configuration Modification | Privilege Escalation, Persistence | Comandos plantados em `.bashrc`, `.profile` ou equivalentes de inicialização de shell. |
| `T1547` | Boot or Logon Autostart Execution | Persistence, Privilege Escalation | Mecanismos genéricos de autoexecução na subida do sistema ou sessão (como regras `udev`). |
| `T1547.006` | Boot or Logon Autostart Execution: Kernel Modules and Extensions | Persistence, Privilege Escalation | Carregamento persistente de módulos de kernel (`/etc/modules-load.d`, `init_module`/`finit_module`). |
| `T1548` | Abuse Elevation Control Mechanism | Privilege Escalation, Defense Evasion | Capabilities POSIX de alto impacto em processos de contas comuns ou elevação sem trocador padrão. |
| `T1548.001` | Abuse Elevation Control Mechanism: Setuid and Setgid | Privilege Escalation, Defense Evasion | Ativação do bit `setuid` ou `setgid` via `chmod`/`fchmodat` (bit `2^29 setid_bit`), criando via de retorno a privilégios elevados. |
| `T1548.003` | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation, Defense Evasion | Regras permissivas de `sudo` ou `doas` (`NOPASSWD`, ausência de restrição de comando ou binário em caminho gravável). |
| `T1552.004` | Unsecured Credentials: Private Keys | Credential Access | Leitura de chaves privadas SSH ou GnuPG por processo não autorizado (módulo `credenciais`). |
| `T1555` | Credentials from Password Stores | Credential Access | Leitura de chaveiros do sistema ou do ambiente gráfico onde residem senhas e tokens salvos (módulo `credenciais`). |
| `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | Leitura de bancos de credenciais salvas por navegadores no host (módulo `credenciais`). |
| `T1556.003` | Modify Authentication Process: Pluggable Authentication Modules | Credential Access, Defense Evasion, Persistence | Adulteração de pilhas PAM (*Pluggable Authentication Modules*) em `/etc/pam.d/`. |
| `T1562.001` | Impair Defenses: Disable or Modify Tools | Defense Evasion | Desativação de controles do kernel (`sysctl` de ASLR, `yama.ptrace_scope`, `kptr_restrict`, Lockdown/LSM). |
| `T1574.006` | Hijack Execution Flow: Dynamic Linker Hijacking | Persistence, Privilege Escalation, Defense Evasion | Injeção de bibliotecas compartilhadas via `/etc/ld.so.preload`, `LD_PRELOAD` ou `LD_AUDIT`. |
| `T1611` | Escape to Host | Privilege Escalation | Processo em contêiner alcançando o host por troca de namespace, montagem do sistema de arquivos do host, nova raiz ou carga de módulo de kernel (módulo `fuga_de_conteiner`). |
| `T1620` | Reflective Code Loading | Defense Evasion | Carregamento e execução de código diretamente da memória via `memfd_create` seguido de `execveat` (bit `2^28 execveat`), sem gravar binário em disco. |

### 3.1 O que fica fora do catálogo ATT&CK e o que se perde

Como o Sys-Inspector é um sensor de host Linux, toda atividade fora do escopo do sistema operacional local permanece invisível para ele caso não exista integração com controles de rede e de aplicação:

- **Fases pré-comprometimento e acesso inicial externo (*Reconnaissance*, *Resource Development*, phishing e exploração de aplicações web):** o agente não analisa e-mails, tráfego HTTP de entrada em WAF (*Web Application Firewall*) nem logs de aplicação (SQLi, SSRF em servidores web). Ele só detecta o incidente quando a exploração produz um efeito observável no sistema operacional (como execução de shell, persistência ou conexão de saída).
- **Movimentação lateral em hosts sem agente e plano de controle em nuvem:** acessos entre máquinas onde o agente não está instalado ou abuso de APIs de nuvem (IAM, S3, Kubernetes control plane) ficam fora da visibilidade do Sys-Inspector.
- **Exfiltração fora de `TCP/443` e `UDP/53` e coleta de dados de negócio (*Collection*, *Exfiltration*, *Impact*):** o agente mede volumes enviados por processo, mas extrai metadados de destino apenas em DNS (`UDP/53`) e TLS SNI (`TCP/443`), sem inspecionar o conteúdo transferido. Criptografia em massa de dados de negócio (ransomware em banco de dados) ou exfiltração por túneis ICMP/portas arbitrárias exige correlação complementar com NDR (*Network Detection and Response*) e SIEM.

---

## 4. Camada 3: Mapeamento para controles defensivos e frameworks

A terceira camada (`src/core/controls.py`) responde à pergunta operacional do analista e da equipe de governança: *dado que a captura observou uma técnica ATT&CK, quais contramedidas técnicas e quais controles normativos correspondem a ela?*

Por decisão de projeto, o Sys-Inspector utiliza **exclusivamente mapeamentos oficiais publicados pelos mantenedores de cada base** (sem tabelas autorais inventadas), baixados sob demanda ou importados offline para `<estado_dir>/controles/`. A Figura 3 apresenta o grafo exato dos caminhos diretos, do caminho indireto via NIST OLIR e dos blocos independentes da LGPD e do GDPR.

![Grafo de Cruzamento de Controles](../assets/diagrams/pt-BR/17_vis_grafo_cruzamento_controles.svg)

*Figura 3: Caminhos diretos (MITRE D3FEND, CTID NIST SP 800-53r5 e CTID CIS v8.1.2), caminho indireto via NIST OLIR (CSF 2.0, ISO/IEC 27001:2022 e PCI DSS) e blocos próprios da LGPD e do GDPR em `src/core/controls.py`.*

### 4.1 Mapeamentos diretos, fallback para técnica-mãe e os 4 estados explícitos

O módulo `src/core/controls.py` consulta três bases diretas indexadas por técnica ATT&CK:

1. **MITRE D3FEND (`d3fend`):** ontologia de contramedidas defensivas mantida pela The MITRE Corporation. O servidor consulta a API oficial (`/api/offensive-technique/attack/{tecnica}.json`) para todas as técnicas de `attack.TECHNIQUES` e suas técnicas-mãe, consolidando o resultado no formato interno `sys-inspector-d3fend-1`. As contramedidas vêm das ligações `off_to_def` inferidas através dos artefatos digitais, classificadas nas **7 táticas defensivas oficiais** do D3FEND: `Model`, `Harden`, `Detect`, `Isolate`, `Deceive`, `Evict` e `Restore`.
2. **NIST SP 800-53 Rev. 5 (`ctid_80053`):** mapeamento publicado pelo *Center for Threat-Informed Defense* (CTID, *Mappings Explorer*, licença Apache 2.0, versão `attack-16.1` -> `nist_800_53-rev5`). A função `ler_ctid()` extrai exclusivamente ligações do tipo `"mapping_type": "mitigates"`, preservando o conjunto completo `na_base` para distinguir técnicas sem controle publicado (`non_mappable`) de técnicas ausentes naquela versão da base.
3. **CIS Controls v8.1.2 (`ctid_cis`):** mapeamento publicado pelo CTID (*Mappings Explorer*, licença Apache 2.0, versão `attack-19.1` -> `cis-8.1.2`), processado pela mesma regra estrita de ligações `"mitigates"`.

Quando uma sub-técnica (por exemplo `T1053.003`) não possui entrada própria na base consultada, `_da_tecnica()` tenta automaticamente a **técnica-mãe** (`tecnica_mae("T1053.003") == "T1053"`) e sinaliza `*_pela_mae = True` para transparência na interface. Cada célula técnica assume exatamente um de **quatro estados explícitos**:

| Estado da técnica | Significado técnico em `controls.cruzar()` |
| --- | --- |
| `ligado` | A base possui ao menos um controle ou contramedida publicado para a técnica (ou para sua técnica-mãe, sinalizado por `*_pela_mae`). |
| `sem controle publicado` | A técnica consta na base (`na_base`), mas o mantenedor declarou explicitamente não haver ligação `mitigates` (`non_mappable`). |
| `fora da base` | Nem a técnica nem sua técnica-mãe existem na versão da base carregada no servidor. |
| `nao avaliado` | A base não foi baixada/importada no servidor ou o download daquela técnica específica falhou no D3FEND (`nao_obtidas`). |

### 4.2 Mapeamento indireto via NIST OLIR e CSF 2.0

O **NIST OLIR** (*National Online Informative References*, publicado pelo NIST junto à *CSF 2.0 Reference Tool*) é fornecido como planilha `.xlsx` oficial cuja aba `"CSF 2.0"` associa cada subcategoria do **NIST Cybersecurity Framework (CSF) 2.0** a controles do `SP 800-53 Rev 5`, **ISO/IEC 27001:2022**, **PCI DSS** (*Payment Card Industry Data Security Standard*) e **CIS Controls v8.1**.

Para ligar uma técnica ATT&CK a CSF 2.0, ISO/IEC 27001 e PCI DSS sem inventar correspondências manuais, `controls.py` executa um encadeamento em dois passos e informa na interface que o vínculo é **indireto**:

1. Obtém os controles `SP 800-53 Rev. 5` diretos da técnica via `ctid_80053` e normaliza cada identificador com `controle_80053()` (removendo zeros à esquerda e aprimoramentos entre parênteses, porque o CTID e o NIST usam grafias diferentes: `"AC-02"` e `"AC-02(01)"` convertem-se em `"AC-2"`).
2. Cruza o identificador normalizado no índice `por_80053` da planilha OLIR para obter as subcategorias `CSF 2.0` (ex.: `PR.AA-01`) e, a partir delas, extrai as referências informativas de `ISO/IEC 27001`, `PCI DSS` e `CIS Controls v8.1`, descartando automaticamente marcadores vazios do tipo `"Mandatory Clause: None"`.

Na leitura da planilha `.xlsx`, `_xml_do_zip()` aplica teto de descompressão `TETO_XML_XLSX = 64 MiB` (`64 * 1024 * 1024` bytes, com margem ampla sobre o maior XML medido na planilha do NIST, `xl/sharedStrings.xml` com `1,27 MB`) e recusa declarações `<!DOCTYPE` e `<!ENTITY` antes de invocar `xml.etree.ElementTree`.

### 4.3 Blocos próprios de LGPD e GDPR e exemplo de cruzamento

A **LGPD** (Lei Geral de Proteção de Dados Pessoais, Lei nº 13.709/2018) e o **GDPR** (Regulamento (UE) 2016/679) não possuem mapeamento oficial publicado a partir do MITRE ATT&CK. Por isso, `src/core/controls.py` entrega dois blocos separados, ambos marcados explicitamente como referência própria (`"propria": True`):

- **`referencia_lgpd()`** (aplicável `"quando o host trata dados pessoais"`): lista cinco dispositivos pertinentes à gestão de incidentes e segurança: `art. 6, VIII` (prevenção), `art. 46` (medidas técnicas e administrativas), `art. 48` (comunicação de incidente), `art. 48, § 1º, IV e VI` (riscos e medidas mitigadoras) e `art. 49` (sistemas estruturados para segurança).
- **`referencia_gdpr()`** (aplicável `"quando o host trata dados pessoais de titulares na União Europeia"`, URL oficial EUR-Lex): lista três dispositivos centrais: `art. 32` (segurança do tratamento: medidas técnicas e organizativas adequadas ao risco), `art. 33` (notificação de violação de dados pessoais à autoridade de controle em até `72` horas após o conhecimento) e `art. 34` (comunicação da violação ao titular quando houver risco elevado aos seus direitos e liberdades).

Ambos alimentam também o relatório dedicado `incidente` (*Insumos para comunicação de incidente*) no catálogo de `28` relatórios de `src/reports/` ([Catálogo do Motor de Relatórios](motor-de-relatorios.md)), enquanto a página de visão em três camadas (`src/exporters/visao_tres_camadas.py`) consolida comportamento ATT&CK/D3FEND (com nomes oficiais), vulnerabilidades OVAL e conformidade OpenSCAP.

**Exemplo concreto de encadeamento para a técnica `T1053.003` (Scheduled Task/Job: Cron):**

- **Direto (D3FEND):** retorna contramedidas como análise de tarefas agendadas e monitoramento de arquivos na tática `Detect` / `Harden`.
- **Direto (CTID SP 800-53r5):** retorna controles como `CM-07` (*Least Functionality*) e `AC-06` (*Least Privilege*).
- **Normalização (`controle_80053`):** `CM-07` -> `CM-7`, `AC-06` -> `AC-6`.
- **Indireto (NIST OLIR -> CSF 2.0 -> ISO 27001 / PCI DSS):** `CM-7` e `AC-6` alcançam subcategorias `CSF 2.0` (como `PR.PS-01` e `PR.AA-05`), que por sua vez apontam para controles correspondentes de `ISO/IEC 27001:2022` e requisitos de `PCI DSS`.

### 4.4 Análise crítica por framework: cobertura, perdas no mapeamento indireto e fallback

Para evitar que equipes de GRC superestimem o alcance de uma ferramenta de coleta em host, a tabela abaixo resume quais domínios de cada framework recebem evidência técnica pelo Sys-Inspector e quais permanecem fora do seu alcance automático.

| Framework / Norma | Tipo de vínculo | Domínios com evidência forte ou parcial | Domínios sem evidência automática |
| --- | --- | --- | --- |
| **MITRE D3FEND** | Direto (`off_to_def`) | Forte em `Detect` e `Harden`; referências de apoio para `Isolate` e `Evict`. | `Deceive`, `Restore` e execução ativa de `Evict`/`Isolate` (escopo passivo `D-024`). |
| **NIST SP 800-53 Rev. 5** | Direto (CTID `mitigates`) | Famílias técnicas de host: `SI` (System and Information Integrity), `AU` (Audit), `CM` (Configuration Management), `AC` (Access Control), `SC` (System and Communications Protection). | Famílias administrativas e físicas: `PL` (Planning), `PS` (Personnel Security), `PE` (Physical), `PM` (Program Management), `AT` (Awareness and Training). |
| **CIS Controls v8.1.2** | Direto (CTID) + Indireto (OLIR) + OpenSCAP | Controles técnicos de inventário, configuração (via `host_posture.py` e perfis XCCDF sob demanda em `src/core/scap.py`), contas, vulnerabilidades e detecção (`CIS 1, 2, 4, 5, 6, 7, 8, 10`). | Governança de fornecedores, treinamento de pessoas e testes de penetração (`CIS 14, 15, 18`). |
| **NIST CSF 2.0** | Indireto (`800-53` -> OLIR) | Forte em **`DE` (Detect)** e apoio direto à triagem de **`RS` (Respond)**; parcial em **`ID` (Identify)** e **`PR` (Protect)**. | **`GV` (Govern)** e **`RC` (Recover)** exigem processos organizacionais e sistemas de backup/continuidade externos. |
| **ISO/IEC 27001:2022** | Indireto (`800-53` -> OLIR) | Controles tecnológicos do Anexo A ligados a monitoramento, malware, vulnerabilidades, configuração e logs (`A.8.*`). | Cláusulas de sistema de gestão (4 a 10) e controles organizacionais, de pessoas e físicos (`A.5`, `A.6`, `A.7`). |
| **PCI DSS** | Indireto (`800-53` -> OLIR) | Apoio técnico a integridade de arquivos, vulnerabilidades, contas locais e monitoramento em hosts Linux (`Req. 2, 5, 6, 7, 8, 10, 11`). | Segmentação de rede de dados de cartão (`Req. 1`), proteção de dados armazenados do titular (`Req. 3`), segurança física (`Req. 9`) e políticas (`Req. 12`). |
| **LGPD (Lei 13.709/2018)** | Bloco próprio (sem ATT&CK) | Medidas técnicas de segurança (`art. 46`, `art. 49`) e insumos técnicos de risco e mitigação para comunicação de incidente (`art. 48`). | Bases legais de tratamento, direitos do titular, nomeação de DPO e comunicação formal à ANPD. |
| **GDPR (Regulamento (UE) 2016/679)** | Bloco próprio (sem ATT&CK) | Medidas técnicas de segurança (`art. 32`) e insumos técnicos de incidente (`art. 33`, `art. 34`). | Bases legais, governança do DPO, DPIAs e comunicação formal à autoridade de controle. |

Além dos domínios fora de escopo, três limitações estruturais do mecanismo de cruzamento devem ser consideradas pelo auditor:

- **O que se perde no mapeamento indireto via NIST OLIR:** a normalização `controle_80053()` colapsa aprimoramentos específicos para o controle-base (`AC-02(01)` e `AC-02(04)` viram ambos `AC-2`), perdendo granularidade de subcontrole. Além disso, controles de ISO/IEC 27001:2022 ou PCI DSS que não possuam ponte via `SP 800-53` na planilha do NIST ficam fora do cruzamento, e controles amplos do `800-53` podem gerar **super-associação** (trazendo subcategorias CSF 2.0 que apenas tangenciam o achado), exigindo curadoria humana antes de constarem em relatórios de auditoria.
- **O que se perde no fallback para técnica-mãe (`*_pela_mae = True`):** quando uma sub-técnica (`T1053.003` Cron) não existe na base externa e o código consulta a técnica-mãe (`T1053` Scheduled Task/Job), as contramedidas retornadas são válidas para a família, mas mais genéricas que o vetor observado no host. Por isso a interface destaca explicitamente quando a associação veio pela técnica-mãe.
- **Por que o projeto usa apenas mapeamentos oficiais:** manter tabelas manuais próprias para centenas de controles de 6 frameworks geraria deriva silenciosa a cada revisão normativa e induziria falsa segurança jurídica. Os únicos blocos próprios mantidos no código são os da LGPD e do GDPR, claramente marcados como `"propria": True`.

### 4.5 Separação entre evidência técnica automática, infraestrutura externa e controle organizacional

Nenhuma ferramenta instalada em servidores comprova conformidade normativa sozinha. A Figura 4 ilustra o encaixe concêntrico dos três planos de uma auditoria de conformidade, e a tabela a seguir detalha responsabilidades e exemplos concretos em cada plano.

![Os Três Planos de uma Auditoria de Conformidade](../assets/diagrams/pt-BR/21_vis_tres_planos_conformidade.svg)

*Figura 4: Separação visual entre a evidência técnica automática produzida pelo Sys-Inspector (Plano 1), a evidência de infraestrutura externa (Plano 2) e os controles organizacionais e de governança (Plano 3).*

| Plano de evidência | Responsável | Exemplos concretos | O que o Sys-Inspector entrega |
| --- | --- | --- | --- |
| **1. Evidência técnica automática de host** | Sys-Inspector (`agent` + `server`) | Processos em execução, módulos de kernel, persistência (`systemd`/`cron`/`PAM`), postura `sysctl`, auditoria XCCDF/ARF sob demanda (`scap`), inventário RPM/`dpkg` + OVAL/EPSS/KEV, selo de custódia `SHA-256`/`RSA-PSS` e trilha nominal de acesso (`acessos.py`). | Entregue nativamente em cada captura e no servidor, com estado explícito de cada coletor e medição automática dos 8 requisitos de `standards.py`. |
| **2. Evidência técnica de infraestrutura externa** | Equipes de Rede, SecOps, IAM e Backup | Logs de firewall e WAF, telemetria NDR, carimbo TSA (RFC 3161), logs de PKI externa e testes de restauração de backup. | Fora do Sys-Inspector; complementa as lacunas de rede, carimbo de tempo por terceira parte (RFC 3161) e recuperação (`CSF 2.0 RC`). |
| **3. Controles organizacionais e governança** | GRC, Jurídico, DPO, Gestores e Peritos | Políticas de segurança, matriz de risco de negócio, gestão formal de mudanças, treinamento de equipes, comunicação oficial à ANPD e às autoridades de controle (`LGPD art. 48`, `GDPR art. 33`) e elaboração de relatório pericial. | O Sys-Inspector fornece apenas os insumos técnicos (evidências, cadeias ATT&CK e controles relacionados); a decisão e a assinatura são sempre humanas. |

### 4.6 Auditoria de configuração OpenSCAP e ARF (`src/core/scap.py`)

Além do cruzamento comportamental via MITRE ATT&CK, o Sys-Inspector integra avaliação de configuração sob demanda baseada em **SCAP** (*Security Content Automation Protocol*) através do comando fechado `scap` (`src/core/commands.py`) e do módulo `src/core/scap.py`. Quando disparado por um operador autorizado no servidor, o agente invoca o binário local `oscap` sobre os perfis XCCDF instalados em `/usr/share/xml/scap/ssg/content` (pacote `scap-security-guide`, como benchmarks CIS, STIG ou ANSSI).

Para preservar o baixo consumo de rede e o princípio passivo ([D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular)), o fluxo obedece a três regras estritas:

- **Resumo leve no servidor e ARF integral no host:** o relatório completo **ARF** (*Asset Reporting Format*, tipicamente entre `7 MB` e `23 MB`) é compactado em `.xz` e mantido no host com seu resumo criptográfico `SHA-256` registrado; apenas o resumo estruturado de regras (`pass`, `fail`, `notapplicable`, `notchecked`) e metadados do perfil trafegam para o servidor e alimentam o rastreamento de deriva (`ScapStore`).
- **Remediação exclusivamente para download:** o agente pode gerar scripts de remediação (`bash` ou `ansible`, limitados a `512 KiB`) apenas para revisão e download pelo administrador. O Sys-Inspector **nunca executa remediação automática** no host.
- **Execução estritamente sob demanda:** a varredura `oscap` não roda dentro do ciclo periódico padrão do agente, evitando contenção de CPU/disco fora de janela controlada.

---

## 5. Camada 2: Gestão de vulnerabilidades com CVE, CWE, OVAL, CVSS, EPSS e KEV

A segunda camada (`src/core/vulndb.py`) cruza o inventário de pacotes coletado pelo agente (`src/collectors/packages.py`) contra bases oficiais de vulnerabilidades armazenadas no servidor. A Figura 5 ilustra o pipeline completo de avaliação e decisão de prioridade.

![Pipeline OVAL e Priorização Contextual](../assets/diagrams/pt-BR/18_vis_pipeline_oval_priorizacao.svg)

*Figura 5: Pipeline de avaliação OVAL em lógica de três valores, dupla avaliação de assinatura e árvore de decisão de priorização contextual em `src/core/vulndb.py`.*

### 5.1 Taxonomia e escalas: CVE, CWE, CVSS v3.1/v4.0, EPSS e CISA KEV

Cada sigla utilizada na avaliação de vulnerabilidades cumpre um papel distinto e provém de uma organização de referência:

1. **CVE (*Common Vulnerabilities and Exposures*, CVE Program / MITRE):** identificador público padronizado (`CVE-AAAA-NNNNN`, formato CVE JSON 5.0) para uma vulnerabilidade específica. O Sys-Inspector **não embute o repositório `cvelistV5` completo (~280 mil registros / ~3 GB)** porque o registro genérico de CVE informa apenas versões *upstream* e ignora correções retroativas (*backports*) aplicadas pelas distribuições Linux, o que geraria centenas de falsos positivos. Em vez disso, utiliza definições **OVAL** (*Open Vulnerability and Assessment Language*) publicadas pela própria distribuição (SUSE / openSUSE, Red Hat, Oracle Linux, Ubuntu e Debian), que testam o `epoch:version-release` exato do pacote RPM ou `dpkg`.
2. **CWE (*Common Weakness Enumeration*, MITRE):** taxonomia da classe de fraqueza de software que originou a vulnerabilidade (ex.: `CWE-787` *Out-of-bounds Write*, `CWE-416` *Use After Free*). Como os feeds OVAL de distribuição não carregam sistematicamente o campo CWE, `ler_kev()` em `src/core/vulndb.py` extrai o campo `"cwes"` do catálogo **CISA KEV**. Consequentemente, os identificadores CWE ficam disponíveis para CVEs listados no CISA KEV e permanecem ausentes para vulnerabilidades fora do KEV.
3. **CVSS v3.1 e CVSS v4.0 (*Common Vulnerability Scoring System*, FIRST):** sistema padronizado de pontuação de gravidade técnica na escala `0.0` a `10.0`. O CVSS v3.1 avalia métricas Base, Temporais e Ambientais; o CVSS v4.0 (2023) introduz métricas de Ameaça (*Threat*), Suplementares e distinção entre impacto no sistema vulnerável e em sistemas subsequentes. O módulo `vulndb.py` lê ambas as notas e seus vetores diretamente dos atributos `cvss3` e `cvss4` do feed OVAL da SUSE (sem recalcular a fórmula matemática) e utiliza `max(cvss4 or 0, cvss3 or 0)` na priorização e na ordenação. Na renderização da coluna `CVSS` do relatório HTML (`src/exporters/html_report.py`), o servidor exibe `cvss4` (`v4.0`) quando presente ou `cvss3` (`v3.1`) na ausência dela, com o vetor completo no tooltip. O limiar padrão `CVSS_ALTO = 7.0` coincide com o piso oficial da faixa **Alta** do FIRST, conforme a Figura 6 e a tabela abaixo. Quando a definição OVAL não traz nota CVSS (`None`), a nota assume `0` na comparação, impedindo promoção automática por CVSS (o CVE ainda pode subir para `alta` ou `imediata` via KEV ou EPSS).

![Escalas CVSS, EPSS e Comparação Prática de Prioridade](../assets/diagrams/pt-BR/20_vis_escalas_cvss_epss_kev.svg)

*Figura 6: Régua visual das escalas CVSS v3.1/v4.0 e EPSS com os cortes `CVSS_ALTO = 7.0` e `EPSS_PROVAVEL = 0.1`, e comparação prática entre dois CVEs no mesmo host.*

| Faixa oficial CVSS (v3.1 e v4.0, FIRST) | Classificação qualitativa | Efeito na priorização do Sys-Inspector (`CVSS_ALTO = 7.0`) |
| :---: | --- | --- |
| `0.0` | Nenhuma (*None*) | Abaixo do limiar; cai em `planejar` (salvo presença no KEV ou EPSS >= `0.1` com `em_uso`). |
| `0.1` a `3.9` | Baixa (*Low*) | Abaixo do limiar; cai em `planejar` (salvo KEV ou EPSS >= `0.1` com `em_uso`). |
| `4.0` a `6.9` | Média (*Medium*) | Abaixo do limiar; cai em `planejar` (salvo KEV ou EPSS >= `0.1` com `em_uso`). |
| `7.0` a `8.9` | Alta (*High*) | Atinge `CVSS_ALTO`: se `em_uso == True`, promove automaticamente para **`alta`**. |
| `9.0` a `10.0` | Crítica (*Critical*) | Atinge `CVSS_ALTO`: se `em_uso == True`, promove para **`alta`** (ou **`imediata`** com KEV/EPSS >= `0.1`). |

4. **EPSS (*Exploit Prediction Scoring System*, FIRST):** modelo estatístico atualizado diariamente que estima, na escala `0.0` a `1.0` (0% a 100%), a probabilidade de um CVE ser explorado em ataques nos próximos 30 dias, acompanhado de seu percentil relativo. O limiar padrão `EPSS_PROVAVEL = 0.1` (10% de chance em 30 dias, configurável em `vulnerability.priority.epss_probable`) separa vulnerabilidades com risco estatístico relevante de exploração do ruído de CVEs apenas teóricos. Para CVEs recém-publicados que ainda não possuem pontuação no CSV do FIRST, `epss` fica `None` (tratado como `0` na comparação, evitando promoção indevida enquanto KEV e CVSS seguem atuando).
5. **CISA KEV (*Known Exploited Vulnerabilities*, CISA, domínio público CC0 1.0):** catálogo mantido pela agência norte-americana CISA contendo vulnerabilidades com exploração ativa confirmada (incluindo campo `knownRansomwareCampaignUse`). Por indicar exploração ativa já confirmada, a presença no KEV eleva a prioridade para **`alta`** mesmo quando o pacote não está em uso (`em_uso = False`) e para **`imediata`** quando `em_uso = True`. **O que se perde ao depender apenas do KEV:** o catálogo é reativo e focado em vulnerabilidades já observadas pela CISA, não cobrindo vulnerabilidades *zero-day* nem campanhas ainda não catalogadas; por isso o Sys-Inspector o combina com EPSS e CVSS.

### 5.2 Motor OVAL multi-distribuição em três valores, `rpmvercmp` / `dpkg` e SBOM

Para avaliar corretamente distribuições Linux baseadas em RPM e `dpkg` sem falsos positivos de *backport*, `src/core/vulndb.py` implementa cinco mecanismos complementares:

- **Comparadores fiéis de versões (`rpmvercmp` e `dpkg`):** reproduzem integralmente o algoritmo `lib/rpmvercmp.c` (sobre tuplas `(epoch, version, release)`, tratando separadores não-ASCII, `~` e `^`) e a comparação de versões Debian/`dpkg` (`epoch:upstream-revision`), garantindo paridade com o gerenciador de pacotes do host.
- **Mapeamento automático multi-distribuição (`produto_oval`):** converte `/etc/os-release` do host para o feed OVAL correspondente: **SUSE / openSUSE** (`opensuse-leap`, `sles`, `sled`, `sles_sap`, `sle_hpc` 15 e 16), **Red Hat e derivados** (`rhel-9`, além de `almalinux` e `rocky` mapeados para `rhel-9`), **Oracle Linux** (`ol9`), **Ubuntu** (`ubuntu-24.04`), **Debian** (`debian-12`) e **SLE Micro** (`suse.linux.enterprise.micro.5.5`, `suse.linux.micro.6.2`). Onde o fornecedor não publica OVAL, `src/core/avisos_rpm.py` lê a fonte dele e gera o mesmo índice: `updateinfo.xml` do repositório para **Fedora** (`fedora-45`) e **Amazon Linux 2023** (`amzn-2023`), e o acervo CSAF VEX da Red Hat para **RHEL, Rocky e AlmaLinux 10** (`rhel-10`), lido em blocos e guardado reduzido. Produtos sem fonte mapeada retornam situação explícita, nunca "zero vulnerabilidades".
- **Lógica de três valores (`True`, `False`, `None`):** avalia `rpminfo_test`, `dpkginfo_test`, `rpmverifyfile_test`, `uname_test` e a versão do kernel em execução que o OVAL do Ubuntu calcula a partir dele, e referências encadeadas `extend_definition` (com detecção de ciclos), além dos operadores `AND`/`OR` e `check` (`at least one`, `all`, `none satisfy`). Construtos ainda não suportados (`XOR`, `ONE`, múltiplos `<state>` num mesmo teste ou pacote sem chave de assinatura quando o OVAL exige `signature_keyid`) resultam em `None` (`nao_avaliadas`), nunca em falso negativo `"não vulnerável"`.
- **Dupla avaliação de assinatura (`avaliar_oval`):** a primeira avaliação segue o OVAL à risca (`categoria = "vulneravel"`). Para definições que não dispararam na primeira passagem mas testam `signature_keyid`, uma segunda avaliação relaxa exclusivamente a chave de assinatura: se a versão instalada for vulnerável, o achado é classificado como `"assinatura_diferente"` (pacote vulnerável assinado por outra chave, como repositório de terceiros ou reconstrução interna) ou `"assinatura_nao_conferida"` (inventário de agente anterior ao envio da chave de assinatura), evitando tanto esconder o risco quanto misturá-lo com pacotes oficiais do fornecedor.
- **Defesas do parser XML/gzip e exportação SBOM:** `_LeitorLimitado` e `recusar_declaracoes_xml()` impõem `TAMANHO_MAXIMO = 512 MiB` no download, `PRAZO_DOWNLOAD_S = 300 s`, `TETO_DESCOMPACTADO = 2 GiB` na descompressão gzip, leitura em streaming via `ET.iterparse` com `el.clear()` e bloqueio de `<!DOCTYPE` e `<!ENTITY` em UTF-8, UTF-16-LE e UTF-16-BE (com cauda de 32 bytes entre blocos). Em paralelo, o inventário de pacotes alimenta a exportação **SBOM** (`src/core/sbom.py`) nos formatos **CycloneDX 1.5** e **SPDX 2.3** com `purl` (`pkg:rpm` e `pkg:deb`), disponível diretamente no servidor pelas rotas `/sbom/<uuid>` e `/pacotes/<uuid>`.

### 5.3 Priorização contextual, exposição em memória e comparação com SSVC formal

A função `prioridade()` em `src/core/vulndb.py` implementa uma **regra própria de priorização contextual** (declarada no código como regra da ferramenta, não uma pontuação SSVC formal) combinando estado em memória (`em_uso`, coletado via `/proc/<pid>/maps` e `/proc/<pid>/exe`), KEV, EPSS e CVSS. A tabela abaixo resume os quatro níveis ordenados em `ORDEM_PRIORIDADE` (`imediata`, `alta`, `planejar`, `conferir`).

| Prioridade | Regra exata em `vulndb.prioridade()` | Ação operacional esperada |
| --- | --- | --- |
| `imediata` | `categoria == "vulneravel"` **E** `em_uso == True` **E** (`kev` presente **OU** `epss >= 0.1`) | Correção urgente: código vulnerável ativo em memória com exploração confirmada ou alta probabilidade em 30 dias. |
| `alta` | `categoria == "vulneravel"` **E** ((`em_uso == True` **E** `max(cvss4, cvss3) >= 7.0`, ou gravidade crítica, importante ou alta quando a fonte não traz nota) **OU** (`kev` presente mesmo sem `em_uso`)) | Janela prioritária: vulnerabilidade grave em execução ou exploração ativa catalogada pela CISA. |
| `planejar` | `categoria == "vulneravel"` nos demais casos, com ou sem correção publicada (`corrigido_em` vazio) | Ciclo regular de manutenção de patches. |
| `conferir` | `categoria in ("assinatura_diferente", "assinatura_nao_conferida")` | Validar procedência do pacote antes de aplicar ou descartar o alerta (o OVAL oficial não cobre pacotes assinados por chaves externas). |

Além da prioridade, `cruzar()` enriquece cada linha com `escuta` (endereços e portas TCP/UDP abertas pelos processos que usam o pacote vulnerável) e preenche `copias_apagadas` (processos vivos que ainda executam binários ou bibliotecas já substituídos em disco após atualização sem reinício do serviço).

**Exemplo concreto comparando dois CVEs no mesmo host:**

- **CVE A (`openssl`, `em_uso: true`, `escuta: ["0.0.0.0:443"]`, `cvss3: 7.5`, `epss: 0.42`, `kev: null`):** como `em_uso` é verdadeiro e `epss >= 0.1`, recebe prioridade **`imediata`**.
- **CVE B (`libfoo`, `em_uso: false`, `escuta: []`, `cvss3: 8.8`, `epss: 0.02`, `kev: null`):** apesar do CVSS `8.8` ser maior que o do CVE A, o pacote não está carregado em nenhum processo vivo e não figura no KEV; recebe prioridade **`planejar`**.

**O que se perde frente ao SSVC formal:** a metodologia **SSVC** (*Stakeholder-Specific Vulnerability Categorization*, publicada por CERT/CC e CISA) exige atributos de negócio que não residem no sistema operacional do host, como criticidade da missão (*Mission Impact*) e contexto de exposição de perímetro (*Exposure* além das portas locais `escuta`). Sem esses atributos, a regra própria da `v2.1.0` trata dois hosts com o mesmo pacote em uso de forma idêntica, mesmo que um seja servidor de teste e o outro sustente serviço crítico; a adoção de política SSVC configurável por grupo de hosts integra a evolução planejada.

---

## 6. Operação offline, gestão de bases e segurança da importação

Toda base externa de vulnerabilidades (`<estado_dir>/vuln/`) e de controles (`<estado_dir>/controles/`) é gerida exclusivamente no servidor por comandos dedicados de `main.py`, suportando tanto download direto sobre HTTPS quanto importação manual em ambientes desconectados (*air-gapped*). O servidor mantém um arquivo manifesto com `sha256`, `itens`, `conteudo_de`, `obtido_em` e `origem`, e invalida automaticamente o cache em memória (`Fontes.indice()`) sempre que o `sha256` mudar no manifesto, permitindo atualizar bases sem reiniciar o daemon do servidor.

A tabela abaixo lista os comandos de linha de comando disponíveis em `main.py` (códigos de saída: `0` sucesso, `1` falha de fonte, `2` argumento incompleto).

| Comando CLI (`main.py`) | Finalidade e operação |
| --- | --- |
| `sys-inspector --vuln-baixar opensuse.leap.15.6` | Baixa EPSS, CISA KEV e o OVAL do(s) produto(s) informado(s) exclusivamente por `https://` (`PRAZO_DOWNLOAD_S = 300 s`, teto `512 MiB`). |
| `sys-inspector --vuln-importar <arquivo> --vuln-tipo <oval\|epss\|kev> [--vuln-produto <prod>]` | Importa arquivo baixado externamente em ambiente offline, validando formato, limites de descompressão e ausência de `DOCTYPE`/`ENTITY`. |
| `sys-inspector --vuln-situacao` | Exibe o manifesto atual de `<estado_dir>/vuln/` com contagem de itens, data do conteúdo, data de obtenção e origem. |
| `sys-inspector --controles-baixar` | Baixa as 4 bases de controles (`ctid_80053`, `ctid_cis`, `olir` e consultas `d3fend` para as técnicas locais e suas mães) apenas via `https://`. |
| `sys-inspector --controles-importar <arquivo> --controles-tipo <ctid_80053\|ctid_cis\|olir\|d3fend>` | Importa manualmente qualquer uma das 4 bases em ambientes sem acesso à internet. |
| `sys-inspector --controles-situacao` | Exibe o manifesto atual de `<estado_dir>/controles/`. |

Todas as rotas de download recusam qualquer URL que não comece com `https://`, validam o identificador de técnica ATT&CK contra `^T\d{4}(\.\d{3})?\Z` antes de montar URLs do D3FEND e gravam o índice compactado (`.idx.json.gz`) de forma atômica após validação completa da entrada.

---

## 7. Posicionamento frente a práticas de mercado e escopo excluído

Além das normas formais, o Sys-Inspector posiciona-se de forma explícita frente a quatro práticas de referência da área forense e de telemetria, bem como frente a atividades deliberadamente fora do escopo do projeto.

### 7.1 Comparativo com práticas de mercado

A tabela abaixo esclarece diferenças de desenho que frequentemente surgem em comparações técnicas durante avaliações de arquitetura.

| Prática de referência | Comportamento típico da referência | Posicionamento do Sys-Inspector (`v2.1.0`) |
| --- | --- | --- |
| **osquery** (modo diferencial) | Consultas agendadas emitem apenas linhas adicionadas e removidas entre execuções. | Guarda a captura íntegra assinada (requisito de custódia) e calcula diferenças depois no servidor (`src/core/snapshot_diff.py`), complementada por eventos de segurança fora da janela no modo `hibrido`. |
| **Sysmon** (Linux / Windows) | Emite eventos discretos contínuos no log do sistema operacional com carimbo individual. | As 80 sondas eBPF em `src/probes/core/base_trace.bpf.c` (CO-RE) e `src/probes/base_trace.c` (BCC) capturam eventos equivalentes, mas o armazenamento principal agrega o estado na árvore de processos da captura e nos registros de vigilância (`MAX_REGISTROS = 5.000`). |
| **Super timeline (`log2timeline`/`plaso`)** | Funde dezenas de fontes heterogêneas (logs, sistemas de arquivos, registros) em uma linha do tempo única. | A tela de linha do tempo (`src/core/events.py`) consolida eventos de múltiplos hosts monitorados, mas a partir das capturas do próprio agente (não ingere logs externos de terceiros). |
| **Bitemporalidade (SQL:2011 / Snodgrass)** | Registra separadamente tempo de validade (quando ocorreu) e tempo de transação (quando foi observado). | Implementada no modelo de dois tempos por fato: cada evento e achado preserva o instante de ocorrência no host separado do instante em que foi observado e recebido pelo servidor (corrigido por `clock_offset`). |

### 7.2 Escopo deliberadamente excluído

As capacidades abaixo não são lacunas acidentais, mas exclusões mantidas por decisão arquitetural documentada no [Catálogo Público de Decisões de Arquitetura](decisoes-de-arquitetura.md).

| Capacidade excluída | Decisão de arquitetura e razão técnica |
| --- | --- |
| Aquisição integral de memória RAM (`LiME`) e análise de dump (`Volatility`) | [D-027](decisoes-de-arquitetura.md#9-d-027-forense-distribuída-de-hosts-não-análise-de-laboratório) e [D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar): incompatíveis com agente leve distribuído; o agente identifica, coleta recorte (`4 KiB`) e emite `referral`. |
| Captura integral de tráfego de rede (`PCAP`) | [D-032](decisoes-de-arquitetura.md#10-d-032-aquisição-dirigida-limitada-a-identificar-e-direcionar): o agente registra conexões, volumes, DNS e TLS SNI para direcionar análise externa. |
| Bloqueio, contenção ou resposta ativa (EDR) | [D-024](decisoes-de-arquitetura.md#7-d-024-escopo-forense-passivo-e-detecção-modular): escopo estritamente passivo para preservar evidências voláteis e reduzir risco operacional. |
| Filtragem automática dos achados do cenário de teste | [D-034](decisoes-de-arquitetura.md#12-d-034-acoplamento-mínimo-com-o-cenário-de-teste): apenas o nome do processo `chaos_maker.sh` é reconhecido; qualquer filtragem adicional tornaria a validação de detecção circular. |

---

## 8. Limitações atuais e evolução planejada

A tabela abaixo resume as limitações técnicas remanescentes da cobertura normativa e de vulnerabilidades após a sincronização ao versão `2.1.0`, seguidas do detalhamento individual de causa, comportamento compensatório e evolução planejada.

| Limitação remanescente | Impacto prático | Comportamento atual (compensação) | Evolução planejada |
| --- | --- | --- | --- |
| Distribuições fora do conjunto mapeado (ex.: Amazon Linux 2) | Hosts em distribuições ainda não mapeadas não recebem cruzamento OVAL automático. | `vulndb.cruzar()` informa explicitamente a ausência de fonte mapeada (nunca exibe "zero vulnerabilidades"). | Expansão incremental para distribuições adicionais. |
| CWE disponível apenas para CVEs presentes no CISA KEV | CVEs fora do KEV ficam sem classificação de fraqueza CWE na tela de vulnerabilidades. | Mantém CVE, CVSS v3/v4, EPSS, pacote em uso e portas em escuta para priorização. | Enriquecimento opcional de CWE por fonte secundária (NVD/CVE JSON 5.0 sob demanda). |
| Construtos OVAL avançados (`XOR`, `ONE`, múltiplos `<state>`) | Definições que usam esses operadores específicos não são resolvidas pelo motor interno (enquanto `extend_definition` e `rpmverifyfile` já são suportados). | Lógica de três valores devolve `None` e contabiliza em `nao_avaliadas` (sem falso negativo). | Ampliação incremental dos operadores OVAL conforme necessidade de novos feeds. |
| Priorização própria em vez de árvore SSVC formal | Não incorpora variáveis de negócio (impacto de missão, exposição de perímetro) da árvore SSVC completa. | Regra contextual transparente (`imediata`, `alta`, `planejar`, `conferir`) com limiares configuráveis e SSVC aproximado no relatório `vulnerabilidades`. | Suporte a política SSVC formal configurável por grupo de hosts. |
| Carimbo de tempo externo RFC 3161 desligado por padrão | Sem `custody.tsa.enabled: true`, a prova temporal depende da cadeia local `SHA-256`/`rsa-pss-sha256` (verificada no servidor) e de `clock_offset`. | Habilitar `custody.tsa` em `config.yaml` apontando para TSA corporativa ou pública (com validação de `nonce` e `openssl ts -verify`), ou ancorar externamente em WORM/SIEM. | Mantido opcional por desenho para preservar operação 100% offline. |

### 8.1 Detalhamento técnico das limitações

Cada item abaixo explica a causa técnica, o que se perde na prática e como mitigar a lacuna na versão atual:

- **Distribuições fora do conjunto OVAL mapeado:** `produto_oval()` cobre nativamente SUSE/openSUSE (`opensuse-leap`, `sles`, `sled`, `sles_sap`, `sle_hpc`), Red Hat e derivados (`rhel-9`, `almalinux`, `rocky`), Oracle Linux (`ol9`), Ubuntu (`ubuntu-24.04`), Debian (`debian-12`), SLE Micro 5 e 6, Fedora, Amazon Linux 2023 e RHEL 10 com derivados. Rocky e AlmaLinux 10 usam os dados da Red Hat e saem como `conferir`, porque os pacotes são reconstruídos e assinados com outra chave. As correções dos canais estendidos do RHEL 10 (`E2S`) não são consideradas. Avisos do Fedora que não citam CVE ficam de fora. Em distribuições fora dessa lista, a função retorna `None` e o painel explica o motivo em vez de apresentar zero vulnerabilidades.
- **CWE restrito ao catálogo CISA KEV:** como os feeds OVAL de distribuição não carregam sistematicamente identificadores CWE, apenas vulnerabilidades presentes no JSON da CISA recebem o campo `cwes` em `ler_kev()`. Para análises estatísticas por classe de fraqueza fora do KEV, é necessário cruzar os CVEs exportados (ou o SBOM em `/sbom/<uuid>`) com a base NVD ou CVE JSON 5.0 externamente.
- **Construtos OVAL não avaliados:** o motor OVAL já avalia `rpminfo_test`, `dpkginfo_test`, `rpmverifyfile_test` e `extend_definition` com operadores `AND`/`OR`. Caso uma definição externa utilize `XOR`, `ONE` ou múltiplos elementos `<state>`, `_avaliar()` retorna `None` e incrementa `nao_avaliadas`, preservando a honestidade do resultado.
- **Regra de priorização contextual versus SSVC formal:** os limiares `EPSS_PROVAVEL = 0.1` e `CVSS_ALTO = 7.0` podem ser ajustados em `config.yaml` (`vulnerability.priority`), oferecendo controle imediato sobre a fila de correção sem depender de preenchimento manual de atributos organizacionais exigidos pelo SSVC formal.
- **Carimbo de tempo RFC 3161 (TSA):** embora a cadeia de custódia (`previous_digest`) e a trilha nominal de acessos (`acessos.py`) detectem qualquer adulteração interna, disputas judiciais ou auditorias regulatórias que exijam prova de anterioridade perante terceiros beneficiam-se de ancoragem externa periódica do resumo criptográfico em TSA RFC 3161 ou repositório WORM.

---

## 9. Referências

1. **IETF RFC 3227** (Guidelines for Evidence Collection and Archiving, 2002): [https://www.rfc-editor.org/rfc/rfc3227](https://www.rfc-editor.org/rfc/rfc3227)
2. **IETF RFC 3161** (Internet X.509 Public Key Infrastructure Time-Stamp Protocol, TSP, 2001): [https://www.rfc-editor.org/rfc/rfc3161](https://www.rfc-editor.org/rfc/rfc3161)
3. **ISO/IEC 27037:2012** (Guidelines for identification, collection, acquisition and preservation of digital evidence): [https://www.iso.org/standard/44381.html](https://www.iso.org/standard/44381.html)
4. **ISO/IEC 27042:2015** (Guidelines for the analysis and interpretation of digital evidence): [https://www.iso.org/standard/44406.html](https://www.iso.org/standard/44406.html)
5. **ISO/IEC 27043:2015** (Incident investigation principles and processes): [https://www.iso.org/standard/44407.html](https://www.iso.org/standard/44407.html)
6. **NIST SP 800-86** (Guide to Integrating Forensic Techniques into Incident Response, 2006): [https://csrc.nist.gov/pubs/sp/800/86/final](https://csrc.nist.gov/pubs/sp/800/86/final)
7. **NIST SP 800-92** (Guide to Computer Security Log Management, 2006): [https://csrc.nist.gov/pubs/sp/800/92/final](https://csrc.nist.gov/pubs/sp/800/92/final)
8. **NIST SP 800-61 Rev. 3** (Incident Response Recommendations and Considerations for Cybersecurity Risk Management, abril de 2025): [https://csrc.nist.gov/pubs/sp/800/61/r3/final](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
9. **Código de Processo Penal (Brasil)** (Decreto-Lei nº 3.689/1941, arts. 158-A a 158-F, redação da Lei nº 13.964/2019): [https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm](https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm)
10. **Lei Geral de Proteção de Dados Pessoais (LGPD)** (Lei nº 13.709/2018, Brasil): [https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
11. **MITRE ATT&CK for Enterprise**: [https://attack.mitre.org/](https://attack.mitre.org/)
12. **MITRE D3FEND** (Knowledge Graph of Cybersecurity Countermeasures): [https://d3fend.mitre.org/](https://d3fend.mitre.org/)
13. **Center for Threat-Informed Defense (CTID) Mappings Explorer** (ATT&CK para NIST SP 800-53 Rev. 5 e CIS Controls v8.1.2, Apache 2.0): [https://ctid.mitre.org/mappings/](https://ctid.mitre.org/mappings/)
14. **NIST CSF 2.0 e Informative References (NIST OLIR)**: [https://www.nist.gov/cyberframework/informative-references](https://www.nist.gov/cyberframework/informative-references)
15. **CVE Program** (Common Vulnerabilities and Exposures, CVE JSON 5.0): [https://www.cve.org/](https://www.cve.org/)
16. **MITRE CWE** (Common Weakness Enumeration): [https://cwe.mitre.org/](https://cwe.mitre.org/)
17. **FIRST CVSS v3.1 e v4.0** (Common Vulnerability Scoring System): [https://www.first.org/cvss/](https://www.first.org/cvss/)
18. **SUSE Security OVAL Data** (CC-BY-4.0): [https://www.suse.com/support/security/oval/](https://www.suse.com/support/security/oval/)
19. **FIRST EPSS** (Exploit Prediction Scoring System): [https://www.first.org/epss/](https://www.first.org/epss/)
20. **CISA KEV** (Known Exploited Vulnerabilities Catalog, CC0 1.0): [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
21. **CERT/CC e CISA SSVC** (Stakeholder-Specific Vulnerability Categorization): [https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
22. **osquery** (modos differential e snapshot): [https://osquery.readthedocs.io/en/stable/deployment/logging/](https://osquery.readthedocs.io/en/stable/deployment/logging/)
23. **Plaso / log2timeline**: [https://plaso.readthedocs.io/](https://plaso.readthedocs.io/)
