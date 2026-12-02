# Matriz de onde cada combinação foi testada

Language / Idioma: [English](../en/test-matrix.md) | Português

Cada linha é uma combinação de distribuição, versão, kernel, arquitetura e motor de sondas, com a data e o que foi
medido. Combinação que não aparece aqui, ou aparece como "não testado", não é dada como suportada.

## 1. Agente

| Distribuição | Kernel | Arquitetura | Motor | Data | Resultado | O que foi medido |
| --- | --- | --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | 6.4 | x86_64 | CO-RE (libbpf 1.2.2) | 2026-12-01 | aprovado | 44 sondas anexadas em 234 ms, 0 perdidos; as 7 sondas novas disparadas pelo cenário de teste |
| openSUSE Leap 15.6 | 6.4 | x86_64 | BCC | 2026-12-01 | aprovado | 37 programas e 13 mapas BPF no agente |
| openSUSE Leap 15.3 | 5.3.18 | x86_64 | BCC | 2026-12-01 | aprovado | sem BTF: o agente cai no BCC e registra o motivo; as 7 sondas novas anexadas |
| openSUSE Leap 15.3 | 5.3.18 | x86_64 | CO-RE | 2026-11-30 | não suportado | kernel sem `/sys/kernel/btf/vmlinux` e sem libbpf |
| SLES 16.0 | 6.12.0-160000.36 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-11-30 | aprovado | objeto compilado no 6.4, sem recompilar: 44 de 44 sondas, 0 falhas, 0 perdidos, carga em 1,1 a 1,5 s |
| SLES 15.6 | não registrado | x86_64 | conformidade (OpenSCAP) | 2026-12-01 | aprovado | `oscap` com o perfil STIG: 167 regras violadas em 28 s; formato do ARF |
| Debian 13 | | x86_64 | | | não testado | |
| Ubuntu 24.04 | | x86_64 | | | não testado | |
| Rocky Linux 9 | | x86_64 | | | não testado | |
| Oracle Linux 9 | | x86_64 | | | não testado | |
| Fedora | | x86_64 | | | não testado | |
| Amazon Linux 2023 | | x86_64 | | | não testado | |
| qualquer | | aarch64, s390x, ppc64le | | | não testado | |

O agente no contêiner (`containers/agent/`) usa só o motor CO-RE e ainda não foi construído nem rodado no laboratório.

## 2. Servidor

| Distribuição | Banco | Data | Resultado | O que foi medido |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | SQLite | 2026-12-01 | aprovado | suíte completa e laboratório com dois agentes |
| openSUSE Leap 15.6 (contêiner) | PostgreSQL 16.16 (imagem do openSUSE) | 2026-11-30 | aprovado | seis tabelas criadas no PostgreSQL, painel 401 sem login, API 401 sem token e 200 com token |

O servidor roda em SLE e openSUSE (decisão de 2026-11-30); outras distribuições do servidor não são alvo.

## 3. Bases de vulnerabilidade lidas pelo servidor

| Fonte | Formato | Data | Resultado |
| --- | --- | --- | --- |
| OVAL da SUSE (Leap 15.3, Leap 15.6, SLE 15 SP6) | gzip, `rpminfo` | 2026-11-26 | aprovado |
| OVAL da Red Hat, da Oracle, do Debian e do Ubuntu | bzip2, `rpminfo` e `dpkginfo` | | não testado com o arquivo publicado; leitura coberta por testes com recortes no mesmo formato |
