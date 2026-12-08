# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_empacotamento_varias_distribuicoes.py
# DESCRIPTION: Empacotamento do agente fora da SUSE (F-081, 2026-12-08): o
#              .spec separa SUSE da familia Red Hat, Fedora e Amazon Linux, o
#              servidor so existe em SUSE, o bpftool e chamado pelo caminho, e
#              o empacotamento Debian e Ubuntu (packaging/obs) traz agente e
#              cenarios, nunca o servidor, com a versao da fonte unica.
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
    """Texto dentro de cada %if 0%{?suse_version} ... %else/%endif."""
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
    assert "Requires:       python3-pyyaml" in spec and "Requires:       libbpf\n" in spec
    assert "%systemd_post sys-inspector.service" in spec


def test_bpftool_pelo_caminho():
    spec = _ler("sys-inspector.spec")
    build = spec.split("%build")[1].split("%install")[0]
    assert "BPFTOOL=$(command -v bpftool || echo /usr/sbin/bpftool)" in build
    assert build.count('make -C src/probes/core BPFTOOL="$BPFTOOL"') == 2
    assert "\n    bpftool " not in build
    assert "BPFTOOL := $(shell command -v bpftool" in _ler("packaging", "obs", "debian.rules")


def test_debian_sem_servidor_e_com_a_versao_da_fonte_unica():
    controle = _ler("packaging", "obs", "debian.control")
    pacotes = re.findall(r"^Package: (\S+)", controle, re.M)
    assert pacotes == ["sys-inspector", "sys-inspector-agent", "sys-inspector-scenarios"]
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
    assert "chaos_maker.sh" in _ler("packaging", "obs", "debian.sys-inspector-scenarios.install")


def test_arquivos_do_obs_em_ascii():
    for nome in os.listdir(OBS):
        dados = io.open(os.path.join(OBS, nome), "rb").read()
        assert all(b < 128 for b in dados), nome
        assert b"\r" not in dados, nome
