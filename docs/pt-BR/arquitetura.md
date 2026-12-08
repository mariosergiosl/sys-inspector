# Arquitetura e mapa de módulos

Language / Idioma: [English](../en/architecture.md) | [Português](arquitetura.md)

Os diagramas Mermaid abaixo são a fonte única da arquitetura: são texto, mudam no mesmo commit do código e o GitHub
os desenha.

## Índice

1. [Papéis e caminho dos dados](#1-papéis-e-caminho-dos-dados)
2. [Mapa de módulos](#2-mapa-de-módulos)
3. [Pacotes e pastas](#3-pacotes-e-pastas)

## 1. Papéis e caminho dos dados

```mermaid
flowchart LR
    subgraph Agente["Host do agente (--mode daemon)"]
        P[probes: eBPF CO-RE ou BCC] --> E[core.engine]
        C[collectors] --> E
        D[detections] --> E
        E --> CR[core.crypto: cifra com a chave publica do analista]
        CR --> O[core.outbox: guarda e encaminha]
    end
    O -- "HTTPS, token ou certificado do agente" --> I
    subgraph Servidor["Servidor (--mode server)"]
        I[core.ingest] --> DB[(core.database / core.sqldb: SQLite ou PostgreSQL)]
        I --> CU[core.custody: cadeia de hashes]
        DB --> SC[controllers.server_controller]
        SC --> X[exporters e reports]
        SC --> PA[controllers.painel_acesso: login, usuarios, sessoes]
        SC --> API[controllers.api_publica]
    end
    X --> B[Navegador: painel e relatorios]
```

A chave privada fica no servidor; os agentes têm só a pública. O servidor nunca abre conexão com um agente: os
comandos esperam numa fila e seguem na resposta ao check-in do agente (`core.commands`, `core.heartbeat`).

## 2. Mapa de módulos

```mermaid
flowchart TB
    main[main.py] --> DC[controllers.daemon_controller]
    main --> SC[controllers.server_controller]
    DC --> probes[probes: loader, selecao, backend, backend_core, base_trace.c]
    DC --> col[collectors: process_tree, packages, persistence, rootkit, hidden, integrity, memory_forensics, host_posture, system_inventory, logs_do_host, process_security, manager]
    DC --> det[detections: contas_e_chaves, credenciais, fuga_de_conteiner, primeira_execucao, shell_reverso, yara_arquivos]
    DC --> core_a[core: engine, events, findings, correlation, risk, acquisition, crypto, outbox, heartbeat, clock, vigilancia]
    SC --> core_s[core: ingest, database, sqldb, custody, retention, backup, arquivo_frio, commands, cenario, calendario, metricas, notify, vulndb, controls, scap, sbom, attack, standards, i18n]
    SC --> acc[controllers: painel_acesso, agentes_mtls, api_publica, tela_relatorios; core: autenticacao, oidc, mtls, tls, acessos]
    SC --> exp[exporters: html_report, pagina_pacotes, visao_tres_camadas, tela_ocioso, stix, web_assets, estilo_comum]
    SC --> rep[reports: catalogo, modelo, fontes, indice, saidas]
```

## 3. Pacotes e pastas

| Pasta | Papel | Conteúdo |
| --- | --- | --- |
| `src/probes` | agente | carga das sondas eBPF (CO-RE primeiro, BCC na falta) |
| `src/collectors` | agente | estado do host lido no momento da captura |
| `src/detections` | agente | módulos de detecção, versionados à parte do motor |
| `src/core` | os dois | modelo de dados, eventos, achados, criptografia, custódia, armazenamento, i18n |
| `src/controllers` | os dois | laço do agente e tratador HTTP do servidor, controle de acesso, API pública |
| `src/exporters` | servidor | relatório HTML e páginas derivadas de uma captura |
| `src/reports` | servidor | catálogo de relatórios e saídas (HTML, CSV, JSON) |
| `src/utils` | os dois | leitura da configuração e cadência das capturas |
| `tools` | operador | geração de chaves, hash de senha, tabela do backlog, cópia do SQLite para o PostgreSQL |
| `systemd` | os dois | units do agente e do servidor |
