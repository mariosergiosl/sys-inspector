# Catálogo e Arquitetura do Motor de Relatórios

> Especificação completa do módulo `src/reports/` introduzido na `v2.0.0`: arquitetura de geração, formatos de saída (HTML, CSV seguro, JSON com resumo criptográfico e anexos de intercâmbio), catálogo integral dos 28 relatórios mapeados por grupo, público, normas e filtros, operação na tela `/relatorios` e automação via linha de comando (`--report` e `--report-index`).

**Language / Idioma:** [English](../en/reporting-engine.md) | Português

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
| 2.0 | 2026-12-08 | Mario Luz | Criação da documentação oficial do Motor de Relatórios (`src/reports/`) para a `v2.0.0` (`a887d8a`), catalogando os 28 itens de `CATALOGO`, formatos de saída, garantias de segurança/custódia e linha de comando `--report` / `--report-index`. |
| 2.1 | 2026-12-17 | Mario Luz | Sincronização para `v2.0.2`: mesmas funcionalidades da `v2.0.0`; atualizados os números de versão, os alvos do OBS, as imagens de contêiner e os arquivos da release. |
| 2.2 | 2026-12-18 | Mario Luz | Sincronização para `v2.0.3`: corrigidas a conferência das opções dos entrypoints dos contêineres e o pacote de entrada dos agentes; atualizados os números de versão, as imagens de contêiner e os arquivos da release. |
| 2.3 | 2026-12-23 | Mario Luz | Sincronização para `v2.1.0`: atualizados os números de versão, as imagens de contêiner e os arquivos da release. |

## Documentos relacionados

A tabela abaixo conecta este catálogo aos demais documentos da suíte.

| Documento | Relação com este catálogo |
| --- | --- |
| [Manual do Analista e da Interface Web](interface-do-relatorio.md) | Descreve a navegação pela tela `/relatorios` e pelas páginas de host referenciadas pelos relatórios individuais. |
| [Matriz de Cobertura de Normas, Frameworks e Vulnerabilidades](conformidade-normas.md) | Detalha as normas (NIST, CIS, ISO, PCI DSS, LGPD, GDPR, RFC 3227, CPP, OVAL, OpenSCAP) citadas nos 28 relatórios. |
| [Guia de Equipes de Segurança, Papéis e Casos de Uso](equipes-e-casos-de-uso.md) | Mostra como cada equipe (Blue, Red, Gray, Diretoria, GRC, Ops e Perícia) consome os relatórios na rotina. |
| [Referência de API Pública e Integrações SIEM/SOAR](api-e-integracoes.md) | Complementa os relatórios de intercâmbio (`stix`, `ocsf`, `case_uco`) com a API REST e o Syslog CEF. |

---

## Índice

1. [Arquitetura do motor (`src/reports/`) e garantias de segurança](#1-arquitetura-do-motor-srcreports-e-garantias-de-segurança)
2. [Formatos de saída e proteção de exportação](#2-formatos-de-saída-e-proteção-de-exportação)
3. [Catálogo completo dos 28 relatórios (`CATALOGO`)](#3-catálogo-completo-dos-28-relatórios-catalogo)
4. [Uso via linha de comando (`--report` e `--report-index`)](#4-uso-via-linha-de-comando---report-e---report-index)
5. [Referências](#5-referências)

---

## 1. Arquitetura do motor (`src/reports/`) e garantias de segurança

O motor de relatórios separa estritamente definição de catálogo, consulta de dados, modelo intermediário e renderização de saída em cinco módulos dedicados:

- **`src/reports/catalogo.py`:** declara o registro único `CATALOGO` com `28` itens, cada um especificando `chave`, `titulo`, `grupo` (`gestao`, `grc`, `soc`, `vuln`, `ops`, `pericia`, `troca`), `filtros`, `decifra` (indica se o relatório precisa decifrar payloads ou opera apenas sobre índices em claro), `normas`, `times` e `para_que`.
- **`src/reports/fontes.py`:** implementa as funções de coleta e agregação sobre SQLite ou PostgreSQL, respeitando filtros por agente, etiquetas (`ambiente`, `criticidade`, `dono`), janela temporal (`desde`, `ate`) e perfil OpenSCAP (`perfil`).
- **`src/reports/modelo.py`:** estrutura normalizada de seções, indicadores e tabelas entregue aos formatadores.
- **`src/reports/saidas.py`:** gera as saídas finais (`html`, `csv`, `json` e anexos `stix`, `ocsf`, `case_uco`) com cálculo de resumo criptográfico `SHA-256`.
- **`src/reports/indice.py` e `src/controllers/tela_relatorios.py`:** mantêm o índice em claro (que viabiliza relatórios rápidos de evolução e panorama sem decifrar centenas de capturas) e servem a interface `/relatorios` com o mesmo CSS acessível WCAG 2.2 AA (`estilo_comum.py`).

**Três regras de segurança e governança aplicadas a todos os relatórios:**

1. **Decifragem explícita e auditada:** relatórios com `decifra = False` operam apenas sobre metadados e índices em claro (funcionam mesmo quando o servidor não detém a chave privada do analista); relatórios com `decifra = True` registram cada abertura na trilha nominal encadeada de `src/core/acessos.py`.
2. **Controle de acesso RBAC:** qualquer perfil autenticado (`auditor`, `analista`, `admin`) pode gerar relatórios de leitura, sem acesso a comandos destrutivos.
3. **Integridade na saída:** cada artefato gerado carrega resumo `SHA-256` verificável, e toda tabela CSV passa por proteção contra injeção de fórmulas (`celula_segura_csv`).

---

## 2. Formatos de saída e proteção de exportação

A tabela abaixo resume os formatos suportados por `src/reports/saidas.py`.

| Formato (`--report-format`) | Uso recomendado | Garantias implementadas |
| --- | --- | --- |
| `html` (padrão) | Leitura humana, apresentação executiva, arquivamento offline e impressão | Arquivo autocontido com CSS WCAG 2.2 AA (`estilo_comum.py`), respeitando `TETO_LINHAS_HTML` para manter o navegador responsivo. |
| `csv` | Planilhas, BI e cruzamentos externos | Codificação UTF-8 com `BOM` para compatibilidade com planilhas, neutralização de células iniciadas por `=`, `+`, `-`, `@` (`celula_segura_csv`) e textos em idioma base (sem traduzir dados coletados). |
| `json` | Automação, scripts e arquivamento estruturado | Estrutura normalizada com metadados de geração, filtros aplicados e resumo criptográfico `SHA-256`. |
| Anexos (`stix`, `ocsf`, `case_uco`) | Intercâmbio técnico | Disponíveis nos relatórios de grupo `troca` (`stix` em STIX 2.1, `ocsf` em OCSF 1.1 JSON Lines, `case_uco` em CASE/UCO JSON-LD com `DigitalSignatureInfoFacet`). |

---

## 3. Catálogo completo dos 28 relatórios (`CATALOGO`)

Os `28` itens de `src/reports/catalogo.py` cobrem sete grupos funcionais. Quatro itens de escopo individual por host (`executivo`, `comparacao`, `tres_camadas` e `pericial`) redirecionam para a rota dedicada do host; os outros `24` são gerados diretamente pelo motor multi-host na tela `/relatorios` e via `--report`.

| # | Chave | Grupo | Título | Decifra | Times principais | Normas e padrões associados |
| :---: | --- | :---: | --- | :---: | --- | --- |
| 01 | `panorama` | `gestao` | Panorama executivo de risco | Não | Gray Team, Diretoria | NIST CSF 2.0, ISO/IEC 27001, CIS v8 |
| 02 | `placar` | `gestao` | Placar por grupo, dono e ambiente | Não | Gray Team, Diretoria | NIST CSF 2.0, ISO/IEC 27001 |
| 03 | `executivo` | `gestao` | Executivo de uma captura (`/executivo/<uuid>`) | Sim | Diretoria | NIST SP 800-86, RFC 3227 |
| 04 | `conformidade` | `grc` | Conformidade OpenSCAP de vários hosts e deriva | Não | Red Team, Gray Team, GRC | OpenSCAP XCCDF, CIS Benchmarks, DISA STIG |
| 05 | `controles` | `grc` | Matriz de controles tocados | Não | Gray Team, GRC | MITRE ATT&CK, NIST SP 800-53, CIS v8, CSF 2.0, ISO/IEC 27001, PCI DSS, LGPD, GDPR |
| 06 | `acessos` | `grc` | Auditoria de acesso à evidência | Não | Gray Team, GRC | RFC 3227, ISO/IEC 27001 A.8.15, NIST SP 800-92, CPP art. 158 |
| 07 | `software` | `grc` | Inventário de software e SBOM de vários hosts | Sim | Gray Team, GRC | CycloneDX 1.5, SPDX 2.3, NTIA SBOM, ISO/IEC 27001 |
| 08 | `endurecimento` | `grc` | Endurecimento de kernel e contas locais | Sim | Blue, Red, Gray Team, GRC | CIS Benchmarks, NIST SP 800-53, PCI DSS |
| 09 | `incidente` | `grc` | Insumos para comunicação de incidente | Sim | Gray Team, GRC | LGPD, GDPR, ISO/IEC 27043 |
| 10 | `correlacao` | `soc` | Correlação e campanhas entre hosts | Não | Blue Team | MITRE ATT&CK, NIST SP 800-86 |
| 11 | `attck` | `soc` | Mapa de calor ATT&CK e contramedidas D3FEND | Não | Blue Team, Red Team | MITRE ATT&CK, MITRE D3FEND |
| 12 | `comparacao` | `soc` | Comparação de duas capturas (`/history/<uuid>`) | Sim | Blue Team | NIST SP 800-86, ISO/IEC 27042 |
| 13 | `tres_camadas` | `soc` | Visão em 3 camadas (`/normas/<uuid>`) | Sim | Blue Team, Gray Team | MITRE ATT&CK, CVE, OpenSCAP, NIST SP 800-53, CIS v8, RFC 3227 |
| 14 | `persistencia` | `soc` | Persistência, rootkit, privilégios e memória em vários hosts | Não | Blue Team, Red Team | MITRE ATT&CK |
| 15 | `stix` | `troca` | STIX de vários hosts (anexo `stix`) | Sim | Blue Team | OASIS STIX 2.1 |
| 16 | `vulnerabilidades` | `vuln` | Priorização de vulnerabilidades por execução (com SSVC aproximado) | Sim | Blue Team, Red Team | OVAL, CVE, CVSS, FIRST EPSS, CISA KEV, SSVC |
| 17 | `reiniciar` | `vuln` | Serviços que precisam reiniciar após atualização | Sim | Blue Team | ISO/IEC 27001 A.8.8 |
| 18 | `integridade` | `vuln` | Integridade de pacotes e cadeia de suprimentos | Sim | Blue Team | ISO/IEC 27001 A.8.9, NIST SP 800-53 SI-7 |
| 19 | `evolucao` | `vuln` | Evolução das vulnerabilidades no tempo | Não | Blue Team | NIST CSF 2.0, CIS v8 |
| 20 | `saude` | `ops` | Saúde e cobertura dos agentes | Não | Blue Team, Ops | NIST SP 800-92, RFC 3227 |
| 21 | `recursos` | `ops` | Tendência de recursos dos hosts (CPU e memória) | Não | Ops | Operacional (capacidade) |
| 22 | `operacao` | `ops` | Operação do servidor e retenção | Não | Ops | NIST SP 800-92 |
| 23 | `comandos` | `ops` | Comandos remotos e aferição dos cenários | Não | Blue, Red, Gray Team, Ops | ISO/IEC 27042 |
| 24 | `pericial` | `pericia` | Relatório pericial de uma captura (`/agent/<uuid>`) | Sim | Perícia | RFC 3227, ISO/IEC 27037, ISO/IEC 27042, NIST SP 800-86, CPP art. 158 |
| 25 | `custodia` | `pericia` | Certidão da cadeia de custódia da série | Não | Gray Team, Perícia | RFC 3227, ISO/IEC 27037, CPP art. 158 |
| 26 | `linha_do_tempo` | `pericia` | Linha do tempo forense corrigida | Não | Gray Team, Perícia | RFC 3227, NIST SP 800-86, ISO/IEC 27042 |
| 27 | `ocsf` | `troca` | Eventos em OCSF (anexo `ocsf`, JSON Lines) | Não | Blue Team | OCSF 1.1 |
| 28 | `case_uco` | `troca` | Proveniência em CASE/UCO (anexo `case_uco`, JSON-LD) | Não | Gray Team, Perícia | CASE/UCO (`DigitalSignatureInfoFacet`) |

---

## 4. Uso via linha de comando (`--report` e `--report-index`)

Todos os relatórios geráveis pelo motor podem ser automatizados em rotinas periódicas ou scripts administrativos via `main.py`:

```bash
# Listar todas as 28 chaves disponiveis no catalogo
sudo sys-inspector --mode server --report-list

# Reconstruir ou atualizar o indice em claro de relatorios
sudo sys-inspector --mode server --report-index

# Gerar panorama executivo em HTML filtrado por ambiente e criticidade
sudo sys-inspector --mode server --report panorama \
  --report-format html \
  --report-filter ambiente=servidores \
  --report-filter criticidade=alta \
  --report-output /tmp/panorama.html

# Exportar certidao de custodia em JSON e proveniencia em CASE/UCO
sudo sys-inspector --mode server --report custodia --report-format json --report-output /tmp/custodia.json
sudo sys-inspector --mode server --report case_uco --report-format case_uco --report-output /tmp/proveniencia.jsonld
```

---

## 5. Referências

- **CASE / UCO (Cyber-investigation Analysis Standard Expression):** <https://caseontology.org/>
- **OWASP CycloneDX 1.5:** <https://cyclonedx.org/specification/overview/>
- **SPDX 2.3 (ISO/IEC 5962:2021):** <https://spdx.github.io/spdx-spec/v2.3/>
- **MITRE ATT&CK Enterprise:** <https://attack.mitre.org/>
- **MITRE D3FEND:** <https://d3fend.mitre.org/>
- **NIST SP 800-53 Rev. 5:** <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>
- **CIS Critical Security Controls v8.1:** <https://www.cisecurity.org/controls>
- **LGPD (Lei 13.709/2018):** <https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm>
- **GDPR (Regulation EU 2016/679):** <https://eur-lex.europa.eu/eli/reg/2016/679/oj>
