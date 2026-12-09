# ==============================================================================
# FILE: sys-inspector.spec
# DESCRIPTION: RPM Spec file for Sys-Inspector (multi-package by role)
# AUTHOR: Mario Luz
# ==============================================================================

# [F-081] Objeto CO-RE so onde o kernel tem BTF. SLE/Leap 15 SP3 e anteriores
# (kernel 5.3) nao tem: o agente usa o BCC, que passa a ser exigido. A regra e
# pelo kernel, nao pela versao: 15.4 em diante (kernel 5.14) tem BTF. O 15.4
# tem BTF, mas o libbpf dele e o 0.5 (construcao e execucao), anterior ao 1.0
# que as sondas exigem: tambem fica no BCC.
%if 0%{?sle_version} && 0%{?sle_version} < 150500
%global with_core 0
%else
%global with_core 1
%endif
# Fora da SUSE o rpmbuild gera um pacote debugsource, que sai vazio: o unico
# binario e o objeto eBPF, sem fontes C de espaco de usuario (Fedora 45).
%if !0%{?suse_version}
%global debug_package %{nil}
%endif
# SLE 15: o clang padrao e o 7, que nao conhece preserve_access_index (CO-RE).
# Versao mais nova disponivel em cada SP: 15 no 15.5, 17 do 15.6 em diante. O
# llvm15 do Leap 15.5 nao traz llvm-strip-15: vale o primeiro que existir (o
# strip so tira o DWARF; sem ele o objeto fica maior e funciona igual).
%if 0%{?suse_version} && 0%{?suse_version} < 1600
%if 0%{?sle_version} == 150500
%global clang_ver 15
%else
%global clang_ver 17
%endif
%global core_make CLANG=clang-%{clang_ver} LLVM_STRIP="$(command -v llvm-strip-%{clang_ver} || command -v llvm-strip || echo true)"
%endif

Name:           sys-inspector
Version:        2.0.0
Release:        1%{?dist}
Summary:        System inspector and forensic tool using eBPF (Multi-Agent/Web)

Group:          System/Monitoring
License:        AGPL-3.0-only
URL:            https://github.com/mariosergiosl/sys-inspector
Source0:        %{name}-%{version}.tar.gz

# [D-051, F-438] O pacote deixou de ser noarch: o objeto CO-RE das sondas
# (base_trace.bpf.o) e compilado por arquitetura, e vai no subpacote agent. O
# codigo Python continua o mesmo em todas; server e scenarios seguem noarch.
# O pacote base tambem fica por arquitetura, mesmo so com Python: no RPM um
# subpacote nao pode ser por arquitetura quando o principal e noarch (AUD-121).

# [F-081] Familias: SUSE (agente, servidor e cenarios) e, so para o agente e os
# cenarios, Red Hat e derivados (RHEL, Rocky, AlmaLinux, Oracle Linux), Fedora e
# Amazon Linux 2023. O servidor fica so em SUSE (decisao do estudo de varias
# distribuicoes, 2026-11-27). Debian e Ubuntu: packaging/obs/debian.*.

# Build Dependencies
BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  systemd-rpm-macros
%if 0%{?suse_version}
BuildRequires:  fdupes
%endif
%if %{with_core}
%if 0%{?suse_version} && 0%{?suse_version} < 1600
BuildRequires:  clang%{clang_ver}
BuildRequires:  llvm%{clang_ver}
%else
BuildRequires:  clang
BuildRequires:  llvm
%endif
BuildRequires:  bpftool
# BPF_KPROBE_SYSCALL (bpf_tracing.h) exige libbpf 1.0; o Oracle Linux 9 oferece o 0.6.0 fora do CodeReady.
BuildRequires:  libbpf-devel >= 1.0
BuildRequires:  xz
%if 0%{?suse_version}
# BTF do kernel para o vmlinux.h, quando a maquina de construcao nao expoe
# /sys/kernel/btf/vmlinux (AUD-121): o vmlinux do pacote do kernel tem a secao .BTF.
BuildRequires:  kernel-default
%endif
%endif

# ------------------------------------------------------------------------------
# DEPENDENCIAS POR PAPEL
#
# O pacote base carrega apenas o que TODO papel precisa. Antes ele exigia tudo,
# e o resultado foi medido: um agente instalado no gateway trouxe doze
# pacotes de servidor web (Flask, Jinja2, Werkzeug, Babel e cadeia) para um host
# sob inspecao que jamais os usaria, enquanto o servidor era obrigado a instalar
# bcc e os cabecalhos do kernel que nunca carregou.
#
# Nos dois casos o custo nao e disco: e superficie de ataque acrescentada
# onde nao ha funcao que a justifique, justamente pela ferramenta que existe
# para reduzi-la.
# ------------------------------------------------------------------------------
Requires:       python3
Requires:       python3-cryptography
%if 0%{?suse_version}
Requires:       python3-PyYAML
%else
Requires:       python3-pyyaml
%endif

%{?systemd_requires}

%description
Sys-Inspector is an advanced observability tool leveraging eBPF technology.
It provides real-time analysis of process execution, file I/O, network
connections, and security contexts.
It provides real-time analysis of:
- Process Execution (execve) with Hash Calculation
- File I/O (openat, vfs_read/write) with Zoning/HCTL info
- Network Connections (TCPv4)
- Memory Usage (RSS vs VSZ)
- Security Contexts (SSH Origin, Sudo, AppArmor)
- Multi-Agent Host Monitoring (Web Dashboard)
- Forensic Time Machine (Historical Snapshots)
It ships a Multi-Agent architecture, Hosts View, FHS compliant paths and
native systemd integration.
Designed for SREs and Forensic Analysts.

# ------------------------------------------------------------------------------
# SUBPACOTE: AGENTE
# ------------------------------------------------------------------------------
%package agent
Summary:        Sys-Inspector collection agent (eBPF)
Requires:       %{name} = %{version}-%{release}
# [D-051] CO-RE e o motor padrao: libbpf e o objeto pronto, sem compilador e sem
# cabecalhos no host. BCC e kernel-devel ficam como reserva para kernel sem BTF.
%if %{with_core}
%if 0%{?suse_version}
Requires:       libbpf1
%else
Requires:       libbpf >= 1.0
%endif
Recommends:     python3-bcc
Recommends:     kernel-devel
%else
# Kernel sem BTF: o BCC e o unico motor (F-081).
Requires:       python3-bcc
Requires:       kernel-devel
%endif
Requires:       binutils
%if 0%{?suse_version}
Recommends:     %{name}-scenarios = %{version}-%{release}
%endif

%description agent
Collection side of Sys-Inspector: attaches eBPF probes and captures process,
file and network activity on the inspected host.

Installs no web server. The host under investigation should carry only what the
collection itself requires, so that the tool does not add attack surface to the
very machine it is there to examine.

Captures are encrypted with the analyst public key before touching disk, and the
agent never holds the private key: a compromised host cannot read what has
already been collected on it.

# ------------------------------------------------------------------------------
# SUBPACOTE: SERVIDOR (so SUSE)
# ------------------------------------------------------------------------------
%if 0%{?suse_version}
%package server
Summary:        Sys-Inspector central server (hosts, ingestion, reports)
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       python3-Werkzeug
Suggests:       python3-psycopg2

%description server
Server side of Sys-Inspector: receives captures from the agents, stores them and
renders the forensic reports.

Requires no eBPF and no kernel headers. The server never opens a connection to
an agent; agents ask and write, which is what allows the inspected host to keep
no listening service.
%endif

# ------------------------------------------------------------------------------
# SUBPACOTE: CENARIOS DE TESTE
# ------------------------------------------------------------------------------
%package scenarios
Summary:        Sys-Inspector detection test scenarios (laboratory only)
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}

%description scenarios
Test scenarios used to verify that detection actually works, by generating the
observable behaviour of known techniques and checking that the capture sees it.

LABORATORY USE ONLY. These scenarios create files, processes and network noise
on the machine where they run, and are meant for calibration on hosts dedicated
to that purpose, never on a system under investigation or in service.

They act only on the local host.
There is no network scanning, no remote exploitation, and
no functional exploit code: what is reproduced is the observable behaviour of a
technique, not a weapon. Everything created is removed afterwards.

The purpose is to prove the detection works, which is why the expected signal of
each scenario is declared alongside it.

%prep
%setup -q

%build
%if 0%{?suse_version}
%python3_build
%else
%{__python3} setup.py build
%endif
# [F-081] bpftool fica em /usr/sbin, fora do PATH do usuario de construcao do
# OBS: chamado pelo caminho encontrado.
%if %{with_core}
BPFTOOL=$(command -v bpftool || echo /usr/sbin/bpftool)
# [D-051] Objeto CO-RE das sondas. vmlinux.h vem do BTF do kernel da maquina de
# construcao; o CO-RE ajusta os deslocamentos no host na hora da carga. Sem BTF
# aqui o objeto nao e gerado e o agente usa o BCC (o log e o relatorio dizem).
# [AUD-121] Sem BTF nenhum, a construcao PARA: um pacote agent sem o objeto
# CO-RE passaria por bom e o agente cairia sempre no BCC sem ninguem saber.
if [ -r /sys/kernel/btf/vmlinux ]; then
    make -C src/probes/core BPFTOOL="$BPFTOOL" %{?core_make}
else
    VMLINUX_XZ=$(ls /boot/vmlinux-*.xz 2>/dev/null | head -n 1)
    if [ -z "$VMLINUX_XZ" ]; then
        echo "ERROR: sem /sys/kernel/btf/vmlinux e sem /boot/vmlinux-*.xz para gerar o vmlinux.h"
        exit 1
    fi
    xz -dc "$VMLINUX_XZ" > vmlinux.bruto
    "$BPFTOOL" btf dump file vmlinux.bruto format c > src/probes/core/vmlinux.h
    rm -f vmlinux.bruto
    make -C src/probes/core BPFTOOL="$BPFTOOL" %{?core_make}
fi
test -s src/probes/core/base_trace.bpf.o
%endif

%install
%if 0%{?suse_version}
%python3_install
# Fix duplicate files if any
%fdupes %{buildroot}%{python3_sitelib}
%else
%{__python3} setup.py install -O1 --skip-build --root %{buildroot}
%endif

# Create FHS state and log directories
mkdir -p %{buildroot}/etc/sys-inspector
mkdir -p %{buildroot}/var/lib/sys-inspector
mkdir -p %{buildroot}/var/log/sys-inspector/reports
# Um arquivo por papel, gerados do mesmo modelo (conf/config.yaml). Em
# 2026-12-08, com um config.yaml so, servidor e agente da mesma maquina
# abriam o mesmo banco, e o agente liberava pelo id capturas recebidas de
# outros hosts.
sed -e 's|^  sqlite_path: .*|  sqlite_path: "/var/lib/sys-inspector/agent.db"|' \
    %{buildroot}/etc/sys-inspector/config.yaml > %{buildroot}/etc/sys-inspector/config-agent.yaml
%if 0%{?suse_version}
sed -e 's|^  mode: "daemon"|  mode: "server"|' \
    -e 's|^  sqlite_path: .*|  sqlite_path: "/var/lib/sys-inspector/server.db"|' \
    %{buildroot}/etc/sys-inspector/config.yaml > %{buildroot}/etc/sys-inspector/config-server.yaml
%endif
rm -f %{buildroot}/etc/sys-inspector/config.yaml
# SUSE Policy: Move systemd unit file from /etc to /usr/lib
mkdir -p %{buildroot}%{_unitdir}
if [ -f %{buildroot}/etc/systemd/system/sys-inspector.service ]; then
    mv %{buildroot}/etc/systemd/system/sys-inspector.service %{buildroot}%{_unitdir}/
fi
# Unit do papel de servidor (F-315), no subpacote server.
if [ -f %{buildroot}/etc/systemd/system/sys-inspector-server.service ]; then
    mv %{buildroot}/etc/systemd/system/sys-inspector-server.service %{buildroot}%{_unitdir}/
fi
# Objeto CO-RE no subpacote agent (procurado tambem aqui por backend_core.py).
mkdir -p %{buildroot}%{_prefix}/lib/sys-inspector
%if %{with_core}
install -m 0644 src/probes/core/base_trace.bpf.o %{buildroot}%{_prefix}/lib/sys-inspector/
%endif
%if 0%{?suse_version}
# SUSE convention: rc symlink for the service (rcsys-inspector -> service),
# fixes rpmlint suse-missing-rclink. O diretorio vem antes dos dois links: o
# link do servidor era criado antes dele e o rpmbuild parava (AUD-050).
mkdir -p %{buildroot}%{_sbindir}
ln -sf %{_sbindir}/service %{buildroot}%{_sbindir}/rc%{name}
ln -sf %{_sbindir}/service %{buildroot}%{_sbindir}/rc%{name}-server
%else
# Sem subpacote server fora de SUSE: a unit dele nao e empacotada.
rm -f %{buildroot}%{_unitdir}/sys-inspector-server.service
%endif
%if 0%{?suse_version}
# Atualizacao semanal das bases do servidor, entregue DESLIGADA: ligar faz o
# servidor acessar a internet uma vez por semana (systemctl enable --now).
install -m 0644 systemd/sys-inspector-feeds.service %{buildroot}%{_unitdir}/
install -m 0644 systemd/sys-inspector-feeds.timer %{buildroot}%{_unitdir}/
%endif

# A unit do agente e do subpacote agent (AUD-121).
%if 0%{?suse_version}
%pre agent
%service_add_pre sys-inspector.service

%post agent
%service_add_post sys-inspector.service
# [AUD-211] Instalacao vinda da 1.4.1: o config.yaml unico deixou de ser
# usado (cada papel le o seu arquivo). Avisa em vez de migrar sozinho.
for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave; do
    if [ -f "$antigo" ]; then
        echo "sys-inspector: $antigo is no longer read. Each role now has its own file and"
        echo "  database: /etc/sys-inspector/config-agent.yaml (agent.db). Copy your settings"
        echo "  (server address, token, TLS) from $antigo; see the CHANGELOG, 2.0.0 migration."
        break
    fi
done

%preun agent
%service_del_preun sys-inspector.service

%postun agent
%service_del_postun sys-inspector.service
%else
%post agent
%systemd_post sys-inspector.service
# [AUD-211] Instalacao vinda da 1.4.1: o config.yaml unico deixou de ser
# usado (cada papel le o seu arquivo). Avisa em vez de migrar sozinho.
for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave; do
    if [ -f "$antigo" ]; then
        echo "sys-inspector: $antigo is no longer read. Each role now has its own file and"
        echo "  database: /etc/sys-inspector/config-agent.yaml (agent.db). Copy your settings"
        echo "  (server address, token, TLS) from $antigo; see the CHANGELOG, 2.0.0 migration."
        break
    fi
done

%preun agent
%systemd_preun sys-inspector.service

%postun agent
%systemd_postun_with_restart sys-inspector.service
%endif

%if 0%{?suse_version}
%pre server
%service_add_pre sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer

%post server
%service_add_post sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer
# Timer das bases: ligado so na instalacao nova; na atualizacao fica como o
# administrador deixou (servidor isolado o desliga e importa offline).
if [ "$1" -eq 1 ] && [ -x /usr/bin/systemctl ]; then
    systemctl enable sys-inspector-feeds.timer >/dev/null 2>&1 || :
    if [ -d /run/systemd/system ]; then
        systemctl start sys-inspector-feeds.timer >/dev/null 2>&1 || :
    fi
fi
# [AUD-211] Instalacao vinda da 1.4.1: o config.yaml unico deixou de ser
# usado (cada papel le o seu arquivo). Avisa em vez de migrar sozinho.
for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave; do
    if [ -f "$antigo" ]; then
        echo "sys-inspector: $antigo is no longer read. Each role now has its own file and"
        echo "  database: /etc/sys-inspector/config-server.yaml (server.db). Copy your settings"
        echo "  (server address, token, TLS) from $antigo; see the CHANGELOG, 2.0.0 migration."
        break
    fi
done

%preun server
%service_del_preun sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer

%postun server
%service_del_postun sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer
%else
%post server
%systemd_post sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer
# Timer das bases: ligado so na instalacao nova; na atualizacao fica como o
# administrador deixou (servidor isolado o desliga e importa offline).
if [ "$1" -eq 1 ] && [ -x /usr/bin/systemctl ]; then
    systemctl enable sys-inspector-feeds.timer >/dev/null 2>&1 || :
    if [ -d /run/systemd/system ]; then
        systemctl start sys-inspector-feeds.timer >/dev/null 2>&1 || :
    fi
fi
# [AUD-218] Mesmo aviso do ramo SUSE (AUD-211).
# [AUD-211] Instalacao vinda da 1.4.1: o config.yaml unico deixou de ser
# usado (cada papel le o seu arquivo). Avisa em vez de migrar sozinho.
for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave; do
    if [ -f "$antigo" ]; then
        echo "sys-inspector: $antigo is no longer read. Each role now has its own file and"
        echo "  database: /etc/sys-inspector/config-server.yaml (server.db). Copy your settings"
        echo "  (server address, token, TLS) from $antigo; see the CHANGELOG, 2.0.0 migration."
        break
    fi
done

%preun server
%systemd_preun sys-inspector-server.service sys-inspector-feeds.service sys-inspector-feeds.timer

%postun server
%systemd_postun_with_restart sys-inspector-server.service
%endif

# ------------------------------------------------------------------------------
# ARQUIVOS
#
# O codigo-fonte NAO e dividido: o mesmo pacote base carrega todos os modulos, e
# main.py importa o controlador sob demanda, de modo que o modo servidor nunca
# toca no codigo de eBPF e vice-versa. Dividir os arquivos criaria dois lugares
# para a mesma logica; o que se divide sao as DEPENDENCIAS, que e onde esta o
# custo.
# ------------------------------------------------------------------------------
%files
%defattr(-,root,root,-)
%doc README.md ROADMAP.md CHANGELOG.md
%license LICENSE.md
%{_bindir}/sys-inspector
%{_bindir}/setup_env.sh
%{_bindir}/install_deps.sh
%{_bindir}/install_service.bash
%{_bindir}/generate_keys.py
%{python3_sitelib}/*
# Configuracao e pastas de estado: comuns aos dois papeis (AUD-121: estavam
# listadas depois da lista do subpacote de cenarios e caiam nele).
%dir /etc/sys-inspector
%dir %attr(0750,root,root) /var/lib/sys-inspector
%dir %attr(0750,root,root) /var/log/sys-inspector
%dir %attr(0750,root,root) /var/log/sys-inspector/reports

%files agent
%defattr(-,root,root,-)
%{_prefix}/lib/sys-inspector/
%{_unitdir}/sys-inspector.service
%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-agent.yaml
%if 0%{?suse_version}
%{_sbindir}/rcsys-inspector

%files server
%defattr(-,root,root,-)
%{_unitdir}/sys-inspector-server.service
%{_unitdir}/sys-inspector-feeds.service
%{_unitdir}/sys-inspector-feeds.timer
%{_sbindir}/rcsys-inspector-server
%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-server.yaml
%endif

%files scenarios
%defattr(-,root,root,-)
%{_bindir}/chaos_maker.sh

%changelog
* Tue Dec 08 2026 Mario Luz <mario.mssl@gmail.com> - 2.0.0-1
- Added: interface in Brazilian Portuguese with accents and in English, from one catalog.
- Added: installation manual by role and architecture map in docs/en and docs/pt-BR.
- Security: dashboard headers from the ZAP baseline (Server without version, cache, Permissions-Policy, COEP/COOP/CORP).
- Fixed: text contrast WCAG 2.2 AA on every screen.
* Sat Oct 10 2026 Mario Luz <mario.mssl@gmail.com> - 1.4.1-1
- Changed: the referral block of every finding is now "Encaminhamento para analise".
- Changed: an empty field says what it is ("nada encontrado", "sem captura" and others by context) instead of an em dash.
- Fixed: the Capabilities screen showed a literal "&mdash;" for a host without operating system information.
- Removed: run_local.live.bash and run_snapshot.bash, broken since the modes they called were removed in 1.1.0.
* Sat Oct 10 2026 Mario Luz <mario.mssl@gmail.com> - 1.4.0-1
- Fixed: the signing key inheritance now works on a correctly configured agent, which holds only the analyst public key.
- Fixed: declaring only half of the agent key pair no longer generates a new identity over the declared one.
- Fixed: an agent without the analyst private key is no longer refused at startup.
- Changed: verify_tls is documented in conf/config.yaml.
- Added: Timeline and Captures / Collections calendars, for all hosts and inside each host, with a 24-hour strip and identical consecutive captures grouped.
- Added: the navigation bar shows the type of each capture; captures taken while the test scenario runs are marked as such, however it was started.
- Changed: interface vocabulary (Hosts, Report; the agent captures, the server collects).
- Fixed: every capture was flagged as an alert; the flag now needs a Medium-or-above finding or signal.
- Fixed: the SSH badge lit for non-sessions, and host processes on Docker or Podman hosts were reported as containers.
- Fixed: the tainted-kernel finding now names the modules carrying the taint, with load time, file checked against memory, sha256, package and signer.
- Fixed: agent_chaos.sh cleans up what it planted at the end of the run and keeps an existing ld.so.preload.
* Mon Aug 17 2026 Mario Luz <mario.mssl@gmail.com> - 1.0.1-1
- Fixed: file-ownership provenance now falls back to dpkg (resilient to usrmerge and alternatives) when rpm is present but does not own the file, so it works on Debian/Ubuntu hosts; content verification runs only under a real rpm owner.
- Changed: restored a green CI by clearing the flake8/pylint backlog and ignoring style-only checks with a documented rationale.
* Thu Aug 13 2026 Mario Luz <mario.mssl@gmail.com> - 1.0.0-1
- Added: answer contract per finding (D-022) with a confidence level (confirmed/probable/heuristic) and a custody level (metadata/hash/full), so the report never presents a heuristic as a fact and states what was preserved.
- Added: Manager command progress as a stepper (enqueued -> on the agent -> done/failed) with a live timer, replacing the flat status text.
- Added: report didactics and cross-tab coupling: per-finding evidence tooltips, a severity legend with the operator action, a "how to read" strip, and clickable pivots between Findings and ATT&CK in both directions.
- Fixed: version is now a single source across every screen, the custody stamp and the shell scripts; the Live UI, live and snapshot reports no longer hardcode a stale version.
* Thu Aug 06 2026 Mario Luz <mario.mssl@gmail.com> - 0.91.0-1
- Added: normalized Finding entity (single severity scale, explicit source, MITRE ATT&CK technique, attached evidence) and a persistence collector covering systemd units, cron/at, startup scripts, ld.so.preload, kernel module autoload, udev rules, PAM stacks and per-user authorized_keys.
- Added: first automated test suite (pytest) wired into CI.
- Changed: all execution modes unified on a single encrypted storage model and data shape; live and server modes restored.
- Fixed: snapshot hot columns were always zero; alert badge showed a raw score; host-controlled data was not escaped in the HTML report; rpmlint findings in the package.
* Sun Jul 12 2026 Mario Luz <mario.mssl@gmail.com> - 0.90.16-1
- Security: optional dashboard HTTP Basic Auth and HTTPS (self-signed auto-generation), XSS prevention in the Fleet/Inspector views, and setup-script PATH hardening.
- Fixed: pyproject/setup packaging conflict, honor general.log_level, leaf-node expander literal, duplicate EDR-WAIT badge, WARN score tooltip, and false-positive NET ERR on kernel threads.
- Changed: toolbar active-state indicator and symmetric Process By / Filters icons.
* Wed Mar 18 2026 Mario Luz <mario.mssl@gmail.com> - 0.90.14
- Release v0.90.14: FHS compliant paths, systemd integration, and PyPI and OBS sync.