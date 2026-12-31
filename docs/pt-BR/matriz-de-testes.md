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
| SLES 16.1 | não registrado | x86_64 | CO-RE | 2026-12-14 | aprovado | pacote do agente do projeto de teste do OBS (alvo `SLES_16.1`) instalado; capturas entregues ao servidor |
| SLES 15 SP7 | não registrado | x86_64 | CO-RE | 2026-12-15 | aprovado | pacote do agente do projeto de teste do OBS (alvo `15.7`) instalado; capturas entregues ao servidor |
| SLES 15.6 | não registrado | x86_64 | conformidade (OpenSCAP) | 2026-12-01 | aprovado | `oscap` com o perfil STIG: 167 regras violadas em 28 s; formato do ARF |
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 333 pacotes pelo `dpkg`; captura entregue ao servidor |
| Ubuntu 24.04.3 | 6.8.0-151-generic | x86_64 | CO-RE (libbpf 1.3.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 695 pacotes pelo `dpkg`; captura entregue ao servidor |
| Rocky Linux 9.9 | 5.14.0-741.22.1.el9_9 | x86_64 | CO-RE (libbpf 1.5.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 335 pacotes pelo `rpm`; captura entregue ao servidor |
| Fedora 45 | 7.3.6-300.fc45 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 648 pacotes pelo `rpm`; captura entregue ao servidor |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | x86_64 | CO-RE (libbpf 1.6.1) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 482 pacotes pelo `rpm`; captura entregue ao servidor |
| Oracle Linux 9.5 (UEK7) | 5.15.0-302.167.6.el9uek | x86_64 | CO-RE (libbpf 1.4.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 1139 pacotes pelo `rpm`; captura entregue ao servidor |
| AlmaLinux 10.3 | 6.12.0-264.16.1.el10_3 | x86_64 | CO-RE (libbpf 1.7.0) | 2026-12-02 | aprovado | objeto compilado no 6.4, sem recompilar; 3 processos curtos disparados na captura vistos com os argumentos; 0 perdidos; 315 pacotes pelo `rpm`; captura entregue ao servidor |
| Leap 15.6, Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.5 (UEK7), AlmaLinux 10.3 | 6.4, 6.8, 5.14, 6.1, 5.15, 6.12 | x86_64 | CO-RE e BCC | 2026-12-29 | aprovado | 14 chamadas feitas por um programa de 32 bits e os argumentos do `execve` dele, gravadas pelos dois motores |
| Debian 13, Fedora 45 | 6.12, 7.3 | x86_64 | CO-RE | 2026-12-29 | aprovado | o mesmo programa de 32 bits; BCC não medido: sem cabeçalhos do kernel no Debian, e o BCC 0.36.1 do Fedora não compila os cabeçalhos do kernel 7.3 |
| SLES 16.1 | 6.12 | x86_64 | CO-RE | 2026-12-29 | não se aplica | o kernel recusa programas de 32 bits por padrão (`CONFIG_IA32_EMULATION_DEFAULT_DISABLED=y`) |
| Leap 15.6, Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.5 (UEK7), AlmaLinux 10.3, SLES 16.1 | 6.4, 6.8, 5.14, 6.1, 5.15, 6.12, 6.12 | x86_64 | CO-RE e BCC | 2026-12-29 | aprovado | fim do processo só na última thread, com o código de saída do `wait()` também quando a thread principal termina antes; consultas DNS a servidores IPv4 e IPv6, cada uma registrada uma vez |
| Debian 13, Fedora 45 | 6.12, 7.3 | x86_64 | CO-RE | 2026-12-29 | aprovado | os mesmos casos; BCC não medido, pelos motivos da linha de 32 bits |
| Debian 13, Ubuntu 24.04, Rocky Linux 9.9, Fedora 45, Amazon Linux 2023, Oracle Linux 9.9 (UEK), AlmaLinux 10.3, SLES 16.1 | 6.12, 6.8, 5.14, 7.3, 6.1, 5.15, 6.12, 6.12 | x86_64 | CO-RE | 2026-12-30 | aprovado | sondas finais da 2.1.0: dez arquivos de teste das sondas em cada máquina, 0 reprovados |
| Ubuntu 24.04, Rocky Linux 9.9, Amazon Linux 2023, Oracle Linux 9.9 (UEK), AlmaLinux 10.3, SLES 16.1 | 6.8, 5.14, 6.1, 5.15, 6.12, 6.12 | x86_64 | BCC | 2026-12-30 | aprovado | os mesmos dez arquivos de teste, 0 reprovados |
| qualquer | | aarch64, s390x, ppc64le | | | não testado | |

Nas 7 distribuições medidas em 2026-12-02 o agente rodou como root a partir do shell, não como serviço do systemd (quando essas execuções foram feitas, ainda não havia pacote para elas); nenhum bloqueio do SELinux foi registrado nas quatro em modo enforcing. A conferência de integridade pelo `dpkg --verify` foi provada no Debian 13 e no Ubuntu 24.04, alterando um arquivo de pacote e restaurando. O certificado por agente (registro, entrega só com o certificado, revogação) foi provado a partir do Debian 13 contra o servidor no openSUSE Leap 15.6.

Contagem das leituras e gravações por sonda, em 2026-12-23: um programa de teste faz um número conhecido de operações num disco virtual com 20 ms de atraso (64 threads lendo ao mesmo tempo, leitura e gravação em vetor, AIO e `io_uring`), aceita 64 conexões simultâneas e abre arquivos pelas chamadas antigas. O objeto CO-RE foi compilado no kernel 6.4 e usado sem recompilar. A contagem ficou a até 1 operação do esperado nos casos menores e a cerca de 1% nos maiores.

| Distribuição | Kernel | Motor | Resultado | `io_uring` |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | 6.4.0-150600.23.103 | CO-RE / BCC | aprovado | medido |
| openSUSE Leap 15.3 | 5.3.18-150300.59.49 | BCC | aprovado | medido |
| SLES 15 SP7 | 6.4.0-150700.53.52 | CO-RE / BCC | aprovado | medido |
| SLES 16.0 | 6.12.0-160000.35 | CO-RE | aprovado | medido |
| SLES 16.1 | 6.12.0-160100.8 | CO-RE | aprovado | medido |
| Debian 13 (trixie) | 6.12.118+deb13-amd64 | CO-RE | aprovado | medido |
| Ubuntu 24.04.5 | 6.8.0-155-generic | CO-RE | aprovado | medido |
| Rocky Linux 9.9 | 5.14.0-741.29.1.el9_9 | CO-RE | aprovado | bloqueado pelo sistema, não medido |
| AlmaLinux 10.3 | 6.12.0-264.22.1.el10_3 | CO-RE | aprovado | bloqueado pelo sistema, não medido |
| Oracle Linux 9.9 (UEK) | 5.15.0-326.224.5.3.el9uek | CO-RE | aprovado | medido |
| Amazon Linux 2023 | 6.1.190-237.446.amzn2023 | CO-RE | aprovado | medido |
| Fedora 45 | 7.3.6-300.fc45 | CO-RE | aprovado | medido |

O agente no contêiner (`containers/agent/`) usa só o motor CO-RE. Em 2026-12-02 a imagem foi construída com o Podman 4.9.5 no openSUSE Leap 15.6 (353 MB) e rodou contra o próprio host, com capacidades em vez de `--privileged`: motor CO-RE, 0 perdidos, `systemd` do host como PID 1, 2278 pacotes lidos do banco `rpm` do host e captura entregue ao servidor. Em 2026-12-18 a imagem 2.0.3 foi cadastrada com o pacote de entrada do contêiner do servidor (ver seção 2): provisionamento na primeira subida, sem reinício, capturas entregues; o `--help` dela lista as capacidades do `run-agent.sh` e não cita `--privileged`.

## 2. Servidor

| Distribuição | Banco | Data | Resultado | O que foi medido |
| --- | --- | --- | --- | --- |
| openSUSE Leap 15.6 | SQLite | 2026-12-01 | aprovado | suíte completa e laboratório com dois agentes |
| openSUSE Leap 15.6 | SQLite | 2026-12-18 | aprovado | suíte completa no Python 3.6: 3.293 aprovados, 28 pulados, 0 falhas; pacotes 2.0.3 do servidor e do agente instalados como atualização da versão anterior, com o banco de 5 GB preservado, login do painel 200 e capturas entregues depois da atualização |
| openSUSE Leap 15.6 | SQLite | 2026-12-31 | aprovado | código da 2.1.0, suíte completa no Python 3.6: 6.497 aprovados, 84 pulados, 0 falhas (o grupo das sondas repetido sem outra carga) |
| openSUSE Leap 15.6 | PostgreSQL | 2026-12-31 | aprovado | código da 2.1.0, testes que usam o PostgreSQL: 423 aprovados |
| openSUSE Leap 15.6 (contêiner) | PostgreSQL 16.16 (imagem do openSUSE) | 2026-11-30 | aprovado | seis tabelas criadas no PostgreSQL, painel 401 sem login, API 401 sem token e 200 com token |
| openSUSE Leap 15.6 (contêiner) | PostgreSQL 16 (imagem do openSUSE) | 2026-12-18 | aprovado | imagem 2.0.3: certificado com os nomes do `SI_TLS_SAN`, pacote de entrada gerado com `--bundle-out` numa pasta que não existia (criada com 0700), opção sem valor e porta 70000 recusadas com código 2, nome fora do certificado recusado, contêiner do agente cadastrado com o pacote, capturas entregues antes e depois de reiniciar o servidor |

O servidor roda em SLE e openSUSE (decisão de 2026-11-30); outras distribuições do servidor não são alvo.

## 3. Bases de vulnerabilidade lidas pelo servidor

| Fonte | Formato | Data | Resultado |
| --- | --- | --- | --- |
| OVAL da SUSE (Leap 15.3, Leap 15.6, SLE 15 SP6) | gzip, `rpminfo` | 2026-11-26 | aprovado |
| OVAL da Red Hat, da Oracle, do Debian e do Ubuntu | bzip2, `rpminfo` e `dpkginfo` | | não testado com o arquivo publicado; leitura coberta por testes com recortes no mesmo formato |

## 4. Pacotes do projeto de publicação do OBS

Cada repositório foi instalado num contêiner da distribuição com os comandos do manual de instalação (agente e servidor nos repositórios do zypper, agente nos demais), seguidos de `sys-inspector --version`. A assinatura dos RPM foi conferida contra a chave do projeto (`Key ID 9f8d1ac9e2beeabc`); no Debian e no Ubuntu o apt conferiu a assinatura do repositório. Pacotes 2.0.3 (`2.0.3~rc1`), construídos do ramo da versão no projeto de teste do OBS `home:mariosergiosl:sys-inspector:testing`, com os mesmos alvos e a mesma chave de assinatura (lá o `15.6` é `openSUSE_Leap_15.6` e o `SLE_15_SP6` é `SLES_15_SP6`); os casos aarch64 rodaram por emulação num host x86_64. Isto mede só a instalação: contêiner não carrega eBPF.

| Repositório | Distribuição | Arquitetura | Data | Resultado |
| --- | --- | --- | --- | --- |
| `15.3` | openSUSE Leap 15.3 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `15.5` | openSUSE Leap 15.5 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `15.6` | openSUSE Leap 15.6 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `15.7` | SLES 15 SP7 (BCI 15.7) | x86_64, aarch64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `16.0` | openSUSE Leap 16.0 | x86_64, aarch64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `openSUSE_Tumbleweed` | openSUSE Tumbleweed | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `SLE_15_SP6` | SLES 15 SP6 (BCI 15.6) | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `SLES_16.0` | SLES 16.0 (BCI 16.0) | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `SLES_16.1` | SLES 16.1 (BCI 16.1) | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `Debian_13` | Debian 13 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `xUbuntu_24.04` | Ubuntu 24.04 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `RockyLinux_9` | Rocky Linux 9 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `RockyLinux_9` | Oracle Linux 9 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `AlmaLinux_10` | AlmaLinux 10 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `Fedora_45` | Fedora 45 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |
| `AmazonLinux_2023` | Amazon Linux 2023 | x86_64 | 2026-12-18 | instalado, `sys-inspector 2.0.3` |

## 5. Situações simuladas sem o cenário de teste do projeto

O `chaos_maker` planta artefatos que o projeto conhece. Em 2026-12-23 as situações abaixo foram montadas sem ele, em máquinas virtuais do laboratório, com programas inofensivos que terminam sozinhos.

| Situação | Host | Resultado |
| --- | --- | --- |
| Tarefa agendada do usuário do servidor web que executa um script oculto numa pasta temporária | Debian 13 | achado Crítico |
| Interpretador de comandos ligado a um servidor externo (shell reverso) | Debian 13 | achado Alto |
| Programa em `/dev/shm` apagado do disco durante a execução | Debian 13 | achado Alto |
| Cópia de um interpretador com nome de processo do kernel, ligada a um servidor externo antes da captura | Debian 13 e openSUSE Leap 15.6 | achado Médio no Debian, com a versão anterior da regra; Alto no openSUSE, depois da correção |
| Serviço do systemd que executa um programa de uma pasta temporária | Debian 13 | achado Crítico |
| Conta nova com UID 0 | Debian 13 | dois achados Altos |
| Leitura de `/etc/shadow` por um programa comum | Debian 13 | achado Alto |
| Chave SSH acrescentada a uma conta, bit setuid ligado num arquivo e regra nova de `sudo` | Debian 13 | achados Médios |
| Programa executado só na memória | Debian 13 | achado próprio de execução em memória, também para programa que não é cópia de utilitário do sistema |
| Programa comum com nome de thread do kernel, executado de uma pasta temporária | Debian 13 | achado próprio de disfarce e escalada da captura |
| Programa de segurança que atrasa a abertura dos arquivos de um PostgreSQL por `fanotify` | openSUSE Leap 15.6 | achado com o inspetor, os processos do banco que esperam por ele e em quantas leituras; as conexões ao banco passaram de 20 atendidas em 20 para nenhuma em 30 |
| Um disco com 80 ms de atraso entre seis usados em conjunto por um programa | Debian 13 | achado do disco lento, com 84 ms por leitura contra 0,2 a 1,2 ms dos outros; o relatório mostra o tempo de resposta de cada disco; o programa caiu de 86 para 11 consultas por segundo |
| Programa que acumula memória e se reinicia sozinho | Debian 13 | achado de memória que cresce até o reinício, a partir da segunda volta completa |

No Debian, um plano de coleta fazia uma captura a cada 20 segundos, e os achados apareceram na primeira captura depois de cada simulação.
