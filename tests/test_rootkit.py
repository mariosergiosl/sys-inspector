# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rootkit.py
# DESCRIPTION: Guards the five layers of the rootkit collector (C-037).
#
# WHY: This is the collector whose POSITIVE path cannot be proved on the host running the tests. Proving for real that
#      "a
# hidden module is detected" would require an actual hidden module running in the kernel of the test machine, that is,
# writing and loading a rootkit to run `pytest`.
#
# The way out is the one D-025 already foresaw: a SYNTHETIC path. The collector was written to read from a path prefix,
# so
# here a fake /proc + /sys tree is built, with the exact divergence a rootkit produces, and the finding is checked. What
# this proves is the detection LOGIC; what it does not prove is that the /proc of a compromised host has that shape, and
# for
# that there is the teaching module in tools/rootkit_demo/, exercised by chaos_maker.
#
# The other half of the work of these tests is equally important: a HEALTHY host must not produce a finding. A detector
# that always shouts stops being read, and that is worse than having no detector, because it creates the impression of
# coverage.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os


from src.collectors.rootkit import (collect_rootkit, modulos_em_proc,
                                    modulos_em_sysfs, modulos_em_kallsyms,
                                    taint_flags, FOLGA_DE_BOOT_S)

BOOT = 1700000000


def _escreve(caminho, conteudo):
    pasta = os.path.dirname(caminho)
    if not os.path.isdir(pasta):
        os.makedirs(pasta)
    with io.open(caminho, "w", encoding="utf-8") as fh:
        fh.write(conteudo)


def _host(tmpdir, proc_modules=None, sysfs=None, kallsyms=None, tainted=0,
          preload=None, btime=BOOT):
    """
    Builds a synthetic /proc + /sys tree.

    PARAMETER sysfs: dict name -> (initstate, load_instant).
    """
    raiz = str(tmpdir)
    _escreve(os.path.join(raiz, "proc", "stat"),
             "cpu 1 2 3\nbtime %d\nprocesses 100\n" % btime)
    _escreve(os.path.join(raiz, "proc", "modules"), proc_modules or "")
    _escreve(os.path.join(raiz, "proc", "kallsyms"), kallsyms or "")
    _escreve(os.path.join(raiz, "proc", "sys", "kernel", "tainted"),
             "%d\n" % tainted)
    for nome, (estado, carga) in (sysfs or {}).items():
        alvo = os.path.join(raiz, "sys", "module", nome, "initstate")
        _escreve(alvo, estado + "\n")
        os.utime(os.path.join(raiz, "sys", "module", nome), (carga, carga))
    if preload is not None:
        _escreve(os.path.join(raiz, "etc", "ld.so.preload"), preload)
    return raiz


def _linha_modulo(nome, tamanho=16384):
    return "%s %d 0 - Live 0xffffffffc0000000\n" % (nome, tamanho)


# ------------------------------------------------------------------------------
# THE HEALTHY HOST PRODUCES NO FINDING
# ------------------------------------------------------------------------------
def test_host_saudavel_nao_gera_achado_nenhum(tmpdir):
    """
    The half easiest to forget. The three sources agree, everything loaded at boot, without taint and without preload:
    the
    collector must stay quiet.
    """
    raiz = _host(
        tmpdir,
        proc_modules=_linha_modulo("xfs") + _linha_modulo("e1000"),
        sysfs={"xfs": ("live", BOOT + 10), "e1000": ("live", BOOT + 12)},
        kallsyms="ffffffffc0001000 t xfs_init\t[xfs]\n")
    assert collect_rootkit(raiz, agora=BOOT + 10000) == []


def test_modulo_embutido_no_kernel_nao_conta_como_divergencia(tmpdir):
    """
    Regression against the detector that always shouts.

    /sys/module also lists the modules BUILT INTO the kernel, which exist there only to expose parameters and never
    appear in
    /proc/modules. Without the `initstate` filter, a healthy host would produce dozens of "hidden modules" and the
    meaningful
    finding would be buried among them.
    """
    raiz = _host(tmpdir, proc_modules=_linha_modulo("xfs"),
                 sysfs={"xfs": ("live", BOOT + 10)})
    # kvm without initstate: built in, and must not become a finding.
    _escreve(os.path.join(raiz, "sys", "module", "kvm", "parameters", "nested"),
             "Y\n")
    assert collect_rootkit(raiz, agora=BOOT + 10000) == []


# ------------------------------------------------------------------------------
# S5: A DIVERGENCIA (o indicio mais forte)
# ------------------------------------------------------------------------------
def test_modulo_que_sumiu_da_lista_mas_esta_no_sysfs_e_denunciado(tmpdir):
    """
    The classic case: the rootkit removes itself from /proc/modules (the list the administrator sees with lsmod) and
    forgets,
    or cannot, remove the matching object in /sys/module.
    """
    raiz = _host(tmpdir, proc_modules=_linha_modulo("xfs"),
                 sysfs={"xfs": ("live", BOOT + 10),
                        "diamorphine": ("live", BOOT + 20)})
    achados = collect_rootkit(raiz, agora=BOOT + 10000)
    titulos = [a.title for a in achados]
    assert any("diamorphine" in t and "ausente da lista" in t for t in titulos), titulos
    escondido = [a for a in achados if "diamorphine" in a.title][0]
    assert escondido.severity == "Critical"
    assert escondido.technique == "T1014"


def test_simbolo_orfao_no_kallsyms_tambem_denuncia(tmpdir):
    """
    The second path of the same detection, and the one that catches the more careful rootkit: it removes itself from
    BOTH
    module lists, but its symbols remain in the kernel table, because deleting them would break its own code.
    """
    raiz = _host(
        tmpdir,
        proc_modules=_linha_modulo("xfs"),
        sysfs={"xfs": ("live", BOOT + 10)},
        kallsyms=("ffffffffc0001000 t xfs_init\t[xfs]\n"
                  "ffffffffc0009000 t hook_getdents\t[oculto]\n"))
    achados = collect_rootkit(raiz, agora=BOOT + 10000)
    assert any("oculto" in a.title for a in achados), [a.title for a in achados]


def test_divergencia_traz_encaminhamento_a_bancada(tmpdir):
    """
    D-028/C-044: at the kernel level the tool reaches its limit, and that is exactly why the routing must be there. A
    finding
    that concludes "the kernel lies" and does not say who resolves it leaves the operator stuck.
    """
    raiz = _host(tmpdir, proc_modules="",
                 sysfs={"diamorphine": ("live", BOOT + 20)})
    achados = collect_rootkit(raiz, agora=BOOT + 10000)
    escondido = [a for a in achados if "diamorphine" in a.title][0]
    assert escondido.referral.get("analysis")
    assert escondido.referral.get("reason")
    assert "diamorphine" in escondido.referral.get("object", "")


def test_o_achado_avisa_que_o_proprio_agente_deixa_de_ser_confiavel(tmpdir):
    """
    A forensic caveat that must not be missing: if the kernel is compromised, ALL the answers of this host are
    suspect,
    including the ones of this tool, which also asks the same kernel. Omitting this would have the tool credit itself
    with a
    trust it does not have on that host.
    """
    raiz = _host(tmpdir, proc_modules="",
                 sysfs={"rk": ("live", BOOT + 20)})
    achado = [a for a in collect_rootkit(raiz, agora=BOOT + 10000)
              if "rk" in a.title][0]
    assert "desta ferramenta" in achado.recommendation


# ------------------------------------------------------------------------------
# S1: LOAD OUTSIDE BOOT
# ------------------------------------------------------------------------------
def test_modulo_carregado_fora_do_boot_aparece(tmpdir):
    raiz = _host(tmpdir,
                 proc_modules=_linha_modulo("xfs") + _linha_modulo("tarde"),
                 sysfs={"xfs": ("live", BOOT + 10),
                        "tarde": ("live", BOOT + 90000)})
    achados = collect_rootkit(raiz, agora=BOOT + 100000)
    fora = [a for a in achados if "fora do boot" in a.title]
    assert len(fora) == 1
    assert "tarde" in fora[0].title
    assert fora[0].evidence["seconds_after_boot"] == 90000


def test_carga_dentro_da_folga_de_boot_nao_e_achado(tmpdir):
    """
    Startup does not end at second zero: udev and systemd keep loading modules afterwards. Without the slack, every
    host would
    produce a finding at each boot, which is the same as producing none.
    """
    raiz = _host(tmpdir,
                 proc_modules=_linha_modulo("xfs"),
                 sysfs={"xfs": ("live", BOOT + FOLGA_DE_BOOT_S - 1)})
    assert [a for a in collect_rootkit(raiz, agora=BOOT + 99999)
            if "fora do boot" in a.title] == []


# ------------------------------------------------------------------------------
# S3: HIJACKING IN USER SPACE
# ------------------------------------------------------------------------------
def test_ld_so_preload_com_biblioteca_vira_achado(tmpdir):
    raiz = _host(tmpdir, proc_modules=_linha_modulo("xfs"),
                 sysfs={"xfs": ("live", BOOT + 10)},
                 preload="/usr/local/lib/libchaos.so\n")
    achados = [a for a in collect_rootkit(raiz, agora=BOOT + 10000)
               if a.technique == "T1574.006"]
    assert len(achados) == 1
    assert "libchaos.so" in achados[0].target


def test_preload_vazio_ou_so_comentario_nao_acusa_nada(tmpdir):
    """An existing and empty file is common after cleanup; it is not an indication."""
    raiz = _host(tmpdir, proc_modules="", sysfs={}, preload="# nada aqui\n")
    assert [a for a in collect_rootkit(raiz, agora=BOOT + 10) if a.technique
            == "T1574.006"] == []


def test_preload_apontando_para_arquivo_inexistente_sobe_a_confianca(tmpdir):
    """
    A preload pointing to a file that does not exist is, in practice, the remains of a sloppy cleanup: the fact is
    verifiable
    (the file is IN FACT not there), so the finding becomes confirmed instead of probable.
    """
    raiz = _host(tmpdir, proc_modules="", sysfs={},
                 preload="/tmp/sumiu.so\n")
    achado = [a for a in collect_rootkit(raiz, agora=BOOT + 10)
              if a.technique == "T1574.006"][0]
    assert achado.confidence == "confirmed"
    assert achado.evidence["library_exists"] is False


# ------------------------------------------------------------------------------
# S4: KERNEL TAINT
# ------------------------------------------------------------------------------
def test_modulo_nao_assinado_tinge_o_kernel_e_vira_achado(tmpdir):
    raiz = _host(tmpdir, proc_modules="", sysfs={}, tainted=(1 << 13))
    achados = [a for a in collect_rootkit(raiz, agora=BOOT + 10)
               if "tainted" in a.title]
    assert len(achados) == 1
    assert achados[0].severity == "High"


def test_taint_apenas_proprietario_nao_gera_achado(tmpdir):
    """
    The proprietary driver bit rises on any host with nvidia or VirtualBox. Treating it as an indication would make
    the tool
    accuse half the workstations in the world.
    """
    raiz = _host(tmpdir, proc_modules="", sysfs={}, tainted=(1 << 0))
    assert [a for a in collect_rootkit(raiz, agora=BOOT + 10)
            if "tainted" in a.title] == []


def test_taint_cumulativo_e_declarado_como_tal(tmpdir):
    """
    What only this layer sees: a module that came in, did what it came to do and left appears in no module list, but
    the
    taint bit stays.
    """
    raiz = _host(tmpdir, proc_modules="", sysfs={},
                 tainted=(1 << 12) | (1 << 13))
    achado = [a for a in collect_rootkit(raiz, agora=BOOT + 10)
              if "tainted" in a.title][0]
    assert "CUMULATIVO" in achado.description
    assert len(achado.evidence["taint_bits"]) == 2


# ------------------------------------------------------------------------------
# AS FONTES, ISOLADAS
# ------------------------------------------------------------------------------
def test_as_tres_fontes_leem_o_que_deveriam(tmpdir):
    raiz = _host(tmpdir,
                 proc_modules=_linha_modulo("xfs", 999424),
                 sysfs={"xfs": ("live", BOOT + 10)},
                 kallsyms="ffffffffc0001000 t xfs_init\t[xfs]\n")
    assert modulos_em_proc(raiz)["xfs"]["size"] == 999424
    assert modulos_em_sysfs(raiz)["xfs"]["initstate"] == "live"
    assert modulos_em_kallsyms(raiz) == {"xfs"}
    assert taint_flags(raiz) == []


def test_fonte_ausente_devolve_vazio_em_vez_de_explodir(tmpdir):
    """
    A kernel without a readable /proc/kallsyms (kptr_restrict) is a case found in use. It must reduce coverage, never
    bring
    the whole capture down.
    """
    raiz = str(tmpdir)
    assert modulos_em_proc(raiz) == {}
    assert modulos_em_sysfs(raiz) == {}
    assert modulos_em_kallsyms(raiz) == set()
    assert taint_flags(raiz) == []
    assert collect_rootkit(raiz, agora=BOOT) == []


# ------------------------------------------------------------------------------
# THE FALSE POSITIVE THAT APPEARED WHEN MEASURING ON A LAB HOST (2026-08-19)
# ------------------------------------------------------------------------------
def test_pseudo_modulos_do_kallsyms_nao_viram_rootkit(tmpdir):
    """
    The most expensive finding of this collector, and it only appeared when running on a lab host: /proc/kallsyms uses
    the
    SAME "[name]" notation to annotate symbols that belong to no module, ftrace trampolines and eBPF programs compiled
    at
    runtime.

    Without a filter, both became a CRITICAL "hidden module" finding on any host with active eBPF. That includes this
    tool's
    own agent, which IS an eBPF program: it would accuse a rootkit because of itself, in every capture, on every host.

    A detector that always accuses is not sensitive, it is dead: after the third false alarm nobody reads the fourth,
    and the
    true one goes by with it.
    """
    raiz = _host(
        tmpdir,
        proc_modules=_linha_modulo("xfs"),
        sysfs={"xfs": ("live", BOOT + 10)},
        kallsyms=("ffffffffc0001000 t xfs_init\t[xfs]\n"
                  "ffffffffa0001000 t bpf_prog_abc\t[bpf]\n"
                  "ffffffffa0002000 t ftrace_tramp\t[__builtin__ftrace]\n"
                  "ffffffffa0003000 t kp_handler\t[kprobes]\n"))
    assert collect_rootkit(raiz, agora=BOOT + 10000) == []


def test_o_filtro_de_pseudo_modulo_nao_engole_um_modulo_de_verdade(tmpdir):
    """
    The counterpart: the filter must not become an excuse to let things through. A name that is not in the
    pseudo-module list
    is still reported, and a rootkit called "bpf_evil" would not benefit from the prefix.
    """
    raiz = _host(
        tmpdir,
        proc_modules=_linha_modulo("xfs"),
        sysfs={"xfs": ("live", BOOT + 10)},
        kallsyms=("ffffffffa0001000 t hook\t[bpf]\n"
                  "ffffffffa0009000 t hook\t[bpf_evil]\n"))
    achados = collect_rootkit(raiz, agora=BOOT + 10000)
    assert len(achados) == 1
    assert "bpf_evil" in achados[0].title
