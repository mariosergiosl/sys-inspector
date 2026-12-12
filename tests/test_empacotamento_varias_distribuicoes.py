# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_empacotamento_varias_distribuicoes.py
# DESCRIPTION: Agent packaging outside SUSE (F-081, 2026-12-08): the .spec separates SUSE from the Red Hat family,
#              Fedora
# and Amazon Linux, the server only exists on SUSE, bpftool is called by path, and the Debian and Ubuntu packaging
# (packaging/obs) carries the agent and the scenarios, never the server, with the version from the single source.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBS = os.path.join(RAIZ, "packaging", "obs")


def _ler(*partes):
    return io.open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


def _versao():
    v = {}
    exec(_ler("src", "version.py"), v)
    return v["__version__"]


def _blocos_suse(spec):
    """Text inside each %if 0%{?suse_version} ... %else/%endif."""
    return re.findall(r"^%if 0%\{\?suse_version\}\n(.*?)^%(?:else|endif)", spec, re.M | re.S)


def test_condicionais_equilibradas():
    spec = _ler("sys-inspector.spec")
    assert len(re.findall(r"^%if", spec, re.M)) == len(re.findall(r"^%endif", spec, re.M))


def test_servidor_so_em_suse():
    spec = _ler("sys-inspector.spec")
    suse = "".join(_blocos_suse(spec))
    for trecho in ("%package server", "%files server", "%post server", "%service_add_post"):
        assert trecho in suse, trecho
    fora = spec
    for b in _blocos_suse(spec):
        fora = fora.replace(b, "")
    assert "%package server" not in fora and "python3-Flask" not in fora
    assert "rm -f %{buildroot}%{_unitdir}/sys-inspector-server.service" in fora


def test_nomes_de_pacote_por_familia():
    spec = _ler("sys-inspector.spec")
    suse = "".join(_blocos_suse(spec))
    for so_suse in ("python3-PyYAML", "libbpf1", "kernel-default", "fdupes", "rcsys-inspector"):
        assert so_suse in suse, so_suse
    assert "Requires:       python3-pyyaml" in spec and "Requires:       libbpf >= 1.0\n" in spec
    assert "%systemd_post sys-inspector.service" in spec


def test_bpftool_pelo_caminho():
    spec = _ler("sys-inspector.spec")
    build = spec.split("%build")[1].split("%install")[0]
    assert "BPFTOOL=$(command -v bpftool || echo /usr/sbin/bpftool)" in build
    assert build.count('make -C src/probes/core BPFTOOL="$BPFTOOL"') == 2
    assert "\n    bpftool " not in build
    assert "$(shell command -v bpftool) /usr/sbin/bpftool)" in _ler("packaging", "obs", "debian.rules")


def test_debian_sem_servidor_e_com_a_versao_da_fonte_unica():
    controle = _ler("packaging", "obs", "debian.control")
    pacotes = re.findall(r"^Package: (\S+)", controle, re.M)
    assert pacotes == ["sys-inspector", "sys-inspector-agent"]
    for campo in ("Provides", "Replaces", "Breaks"):
        assert "%s: sys-inspector-scenarios" % campo in controle, campo
    assert "flask" not in controle.lower()
    dsc = _ler("packaging", "obs", "sys-inspector.dsc")
    assert "Version: %s-1" % _versao() in dsc
    assert ("sys-inspector (%s-1)" % _versao()) in _ler("packaging", "obs", "debian.changelog")
    assert "Binary: " + ", ".join(pacotes) in dsc
    assert "python3-yaml" in controle and "libbpf1" in controle


def test_debian_rules_com_tabulacao_e_arquivos_do_agente():
    rules = _ler("packaging", "obs", "debian.rules")
    for linha in rules.splitlines():
        if linha.startswith((" ", "\t")):
            assert linha.startswith("\t"), linha
    assert "test -r /sys/kernel/btf/vmlinux" in rules
    agente = _ler("packaging", "obs", "debian.sys-inspector-agent.install")
    assert "base_trace.bpf.o" in agente and "sys-inspector.service" in agente
    base = _ler("packaging", "obs", "debian.sys-inspector.install")
    assert "sys-inspector-server.service" not in base
    assert "usr/bin/chaos_maker.sh" in agente
    assert "chaos_maker" not in base
    assert not os.path.exists(os.path.join(OBS, "debian.sys-inspector-scenarios.install"))


def test_arquivos_do_obs_em_ascii():
    for nome in os.listdir(OBS):
        dados = io.open(os.path.join(OBS, nome), "rb").read()
        assert all(b < 128 for b in dados), nome
        assert b"\r" not in dados, nome


def test_sem_btf_o_agente_exige_o_bcc_e_nao_gera_o_objeto():
    """Leap 15.3 (kernel 5.3, no BTF) and 15.4 (libbpf 0.5) stay on BCC; 15.5 onwards has CO-RE."""
    spec = _ler("sys-inspector.spec")
    assert "%if 0%{?sle_version} && 0%{?sle_version} < 150500\n%global with_core 0" in spec
    agente = spec.split("%package agent")[1].split("%description agent")[0]
    sem = agente.split("%else\n# Kernel without BTF")[1].split("%endif")[0]
    assert "Requires:       python3-bcc" in sem and "libbpf" not in sem
    build = spec.split("%build")[1].split("%install")[0]
    assert build.index("%if %{with_core}") < build.index("test -s src/probes/core/base_trace.bpf.o")
    instalacao = spec.split("%install")[1].split("%pre")[0]
    assert "%if %{with_core}\ninstall -m 0644 src/probes/core/base_trace.bpf.o" in instalacao


def test_sle15_escolhe_o_clang_por_versao_e_fora_da_suse_sem_debugsource():
    """SLE 15: clang 15 on 15.5, 17 from 15.6 onwards (the default is 7); 15.5 has no llvm-strip-15."""
    spec = _ler("sys-inspector.spec")
    assert "%if 0%{?sle_version} == 150500\n%global clang_ver 15" in spec
    assert "%else\n%global clang_ver 17" in spec
    assert ('%global core_make CLANG=clang-%{clang_ver} LLVM_STRIP="$(command -v llvm-strip-%{clang_ver}'
            ' || command -v llvm-strip || echo true)"') in spec
    assert "BuildRequires:  clang%{clang_ver}" in spec
    assert "%if !0%{?suse_version}\n%global debug_package %{nil}" in spec


def test_debian_instala_em_debian_tmp():
    """pybuild ignores --destdir; the rule moves the result to debian/tmp."""
    rules = _ler("packaging", "obs", "debian.rules")
    assert "\tdh_auto_install --destdir=debian/tmp\n" in rules
    assert "cp -a debian/python3-sys-inspector/. debian/tmp/" in rules
    assert "PYBUILD_DESTDIR" not in rules


def test_ubuntu_usa_o_binario_do_bpftool_e_nao_o_script():
    rules = _ler("packaging", "obs", "debian.rules")
    assert "$(wildcard /usr/lib/linux-tools/*/bpftool)" in rules


def test_libbpf_minimo_1_0_no_agente_fora_da_suse_e_no_debian():
    """Oracle Linux 9 without CodeReady offers libbpf 0.6; the probes require 1.0."""
    spec = _ler("sys-inspector.spec")
    assert "Requires:       libbpf\n" not in spec
    controle = _ler("packaging/obs/debian.control")
    assert "libbpf1 (>= 1.0)" in controle


def test_servidor_exige_werkzeug_e_sugere_psycopg2():
    """The server imports only werkzeug.security (and psycopg2 with PostgreSQL), never Flask."""
    spec = _ler("sys-inspector.spec")
    servidor = spec.split("%package server")[1].split("%description server")[0]
    assert "Requires:       python3-Werkzeug" in servidor
    assert "Suggests:       python3-psycopg2" in servidor
    assert "Flask" not in servidor
    setup = _ler("setup.py")
    extras = setup.split("extras_require")[1].split("}")[0]
    assert "'server': ['werkzeug']" in extras and "flask" not in extras.lower()


def test_debian_upgrade_restarts_the_agent_and_install_does_not_start_it():
    """
    [REV-056] With --no-start the generated postinst had no restart, and the preinst stop
    of an upgrade left the agent off on Debian and Ubuntu. Without it, deb-systemd-invoke
    restarts only a unit that is enabled or running; --no-enable keeps a new install off.
    """
    rules = _ler("packaging", "obs", "debian.rules")
    chamada = [l for l in rules.splitlines() if l.strip().startswith("dh_installsystemd")]
    assert len(chamada) == 1, chamada
    opcoes = chamada[0].split()
    assert "--no-enable" in opcoes
    proibidas = ("--no-start", "--no-restart-after-upgrade", "--no-restart-on-upgrade",
                 "--no-stop-on-upgrade")
    assert not [o for o in opcoes if o in proibidas], opcoes


def test_postinst_debian_fecha_o_config_em_0640():
    """Equivalent to the RPM %attr(0640), in the package that carries the file (the agent)."""
    post = _ler("packaging/obs/debian.sys-inspector-agent.postinst")
    assert '[ "$1" = configure ] && [ -f /etc/sys-inspector/config-agent.yaml ]' in post
    assert "chmod 0640 /etc/sys-inspector/config-agent.yaml" in post
    assert post.index("chmod 0640") < post.index("#DEBHELPER#")


def test_spec_sem_vocabulario_antigo():
    """Descriptions and comments of the spec, outside the changelog."""
    spec = _ler("sys-inspector.spec").split("%changelog")[0]
    for termo in ("em campo", "custo real", "Fleet", "fleet"):
        assert termo not in spec, termo


def test_every_packaged_bindir_file_is_installed_by_someone():
    """
    [2026-12-12] REV-005 took chaos_maker.sh out of the setup.py scripts, but the .spec and the Debian install
    lists still listed /usr/bin/chaos_maker.sh: nothing installed it and both builds would stop on a missing
    file. Every /usr/bin file a package lists comes from setup.py (scripts or entry point) or from an explicit
    install line of the build.
    """
    setup = _ler("setup.py")
    spec = _ler("sys-inspector.spec")
    regras = _ler("packaging", "obs", "debian.rules")
    instalacao = spec.split("%install", 1)[1].split("%files", 1)[0]
    pelo_setup = set(re.findall(r"'tools/([^'/]+)'", setup)) | {"sys-inspector"}
    for nome in re.findall(r"^%\{_bindir\}/(\S+)$", spec.split("%files", 1)[1], re.M):
        assert nome in pelo_setup or ("%%{buildroot}%%{_bindir}/%s" % nome) in instalacao, nome
    pasta = os.path.join(RAIZ, "packaging", "obs")
    for arq in sorted(os.listdir(pasta)):
        if not arq.endswith(".install"):
            continue
        for linha in _ler("packaging", "obs", arq).splitlines():
            if linha.startswith("usr/bin/"):
                nome = linha.split("/")[-1]
                assert nome in pelo_setup or ("debian/tmp/usr/bin/%s" % nome) in regras, (arq, nome)
