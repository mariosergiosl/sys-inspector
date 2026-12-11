# Matriz de onde cada combinação foi testada

Language / Idioma: [English](../en/test-matrix.md) | Português

> **Status:** A v2.0.0 está em fase final de testes e estará disponível em breve. A versão publicada atual é a 1.4.1.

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
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 333 pacotes pelo `dpkg`; captura entregue ao servidor |
| Ubuntu 24.04.3 | 6.8.0-151-generic | x86_64 | CO-RE (libbpf 1.3.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 695 pacotes pelo `dpkg`; captura entregue ao servidor |
| Rocky Linux 9.9 | 5.14.0-741.22.1.el9_9 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 335 pacotes pelo `rpm`; captura entregue ao servidor |
| Fedora 45 | 7.3.6-300.fc45 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 648 pacotes pelo `rpm`; captura entregue ao servidor |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 482 pacotes pelo `rpm`; captura entregue ao servidor |
| Oracle Linux 9.5 (UEK7) | 5.15.0-302.167.6.el9uek | x86_64 | CO-RE (libbpf 1.4.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 1139 pacotes pelo `rpm`; captura entregue ao servidor |
| AlmaLinux 10.3 | 6.12.0-264.16.1.el10_3 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 315 pacotes pelo `rpm`; captura entregue ao servidor |
| qualquer | | aarch64, s390x, ppc64le | | | não testado | |

Nas 7 distribuições acima o agente rodou como root a partir do shell, não como serviço do systemd (ainda não há pacote para elas); nenhum bloqueio do SELinux foi registrado nas quatro em modo enforcing. A conferência de integridade pelo `dpkg --verify` foi provada no Debian 13 e no Ubuntu 24.04, alterando um arquivo de pacote e restaurando. O certificado por agente (registro, entrega só com o certificado, revogação) foi provado a partir do Debian 13 contra o servidor no openSUSE Leap 15.6.

O agente no contêiner (`containers/agent/`) usa só o motor CO-RE. Em 2026-12-02 a imagem foi construída com o Podman 4.9.5 no openSUSE Leap 15.6 (353 MB) e rodou contra o próprio host, com capacidades em vez de `--privileged`: motor CO-RE, 0 perdidos, `systemd` do host como PID 1, 2278 pacotes lidos do banco `rpm` do host e captura entregue ao servidor.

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
