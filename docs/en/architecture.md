# Architecture and module map

Language / Idioma: [English](architecture.md) | [Português](../pt-BR/arquitetura.md)

The Mermaid diagrams below are the single source of the architecture: they are text, change in the same commit as the
code and render on GitHub.

## Index

1. [Roles and data path](#1-roles-and-data-path)
2. [Module map](#2-module-map)
3. [Packages and folders](#3-packages-and-folders)

## 1. Roles and data path

```mermaid
flowchart LR
    subgraph Agent["Agent host (--mode daemon)"]
        P[probes: eBPF CO-RE or BCC] --> E[core.engine]
        C[collectors] --> E
        D[detections] --> E
        E --> CR[core.crypto: encrypt with analyst public key]
        CR --> O[core.outbox: store and forward]
    end
    O -- "HTTPS, token or agent certificate" --> I
    subgraph Server["Server (--mode server)"]
        I[core.ingest] --> DB[(core.database / core.sqldb: SQLite or PostgreSQL)]
        I --> CU[core.custody: hash chain]
        DB --> SC[controllers.server_controller]
        SC --> X[exporters and reports]
        SC --> PA[controllers.painel_acesso: login, users, sessions]
        SC --> API[controllers.api_publica]
    end
    X --> B[Browser: dashboard and reports]
```

The private key stays on the server; agents only hold the public key. The server never opens a connection to an
agent: commands wait in a queue and travel in the answer to the agent check-in (`core.commands`, `core.heartbeat`).

## 2. Module map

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

## 3. Packages and folders

| Folder | Role | Content |
| --- | --- | --- |
| `src/probes` | agent | eBPF probe loading (CO-RE first, BCC as fallback) |
| `src/collectors` | agent | host state read at capture time |
| `src/detections` | agent | detection modules, versioned apart from the engine |
| `src/core` | both | data model, events, findings, encryption, custody, storage, i18n |
| `src/controllers` | both | agent loop and server HTTP handler, access control, public API |
| `src/exporters` | server | HTML report and pages derived from a capture |
| `src/reports` | server | report catalog and outputs (HTML, CSV, JSON) |
| `src/utils` | both | configuration loading and capture cadence |
| `tools` | operator | key generation, password hash, backlog table, SQLite to PostgreSQL copy |
| `systemd` | both | units of the agent and of the server |
