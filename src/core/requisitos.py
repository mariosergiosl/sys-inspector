# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/requisitos.py
# DESCRIPTION: Host check before the agent comes up (F-263). On a host
#              where the agent cannot capture (kernel without eBPF with
#              kprobes, without python3-bcc, without the headers of the running kernel,
#              without root), it refuses to come up with a message that states each
#              requirement, what was found and what to do, instead of failing
#              further on without explanation.
#
#              Each requirement is measured by a host fact (kernel version
#              read from uname, headers folder, import of the bcc module,
#              effective uid); the sources can be swapped in the tests.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import platform
import re
import sys

# Exit of the agent that refuses to come up. 78 is EX_CONFIG (sysexits.h); the
# systemd unit does not restart on it (RestartPreventExitStatus=78), otherwise the refusal
# would become a loop of starts every 5 s.
SAIDA_HOST_SEM_SUPORTE = 78

# The BCC documentation (INSTALL.md, "Kernel Configuration") says that, in general,
# using these features requires Linux 4.1 or newer. Below that there is no eBPF
# attached to kprobe, which is what the agent probes use.
KERNEL_MINIMO = (4, 1)
# Kernel versions on which the agent was validated in the lab (from
# which the "not validated" warning stops showing).
KERNEL_VALIDADO = (5, 3)
PYTHON_MINIMO = (3, 6)
KHEADERS = "/sys/kernel/kheaders.tar.xz"


def _versao_do_kernel(release):
    """(major, minor) of uname -r, or None when the text is not recognized."""
    m = re.match(r"^(\d+)\.(\d+)", release or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def _bcc_importa():
    """Error message of the bcc import, or None when it imports."""
    try:
        __import__("bcc")
        return None
    except Exception as exc:          # ImportError and libbcc failures
        return "%s: %s" % (type(exc).__name__, exc)


def _core_disponivel():
    """(True, "") when the CO-RE engine can load; (False, reason) when it cannot."""
    try:
        from src.probes.backend_core import disponivel
        return disponivel()
    except Exception as exc:
        return False, "conferencia do CO-RE falhou: %s" % exc


def conferir_host(release=None, euid=None, python=None, sistema=None,
                  existe=os.path.isdir, importar_bcc=_bcc_importa,
                  existe_arquivo=os.path.isfile, core=_core_disponivel, motor="auto"):
    """
    Checks whether the agent can capture on this host.

    Args:
        release (str): uname -r; the host one when None.
        euid (int): effective uid; the process one when None.
        python (tuple): Python version; the interpreter one when None.
        sistema (str): system name (platform.system()).
        existe (callable): folder test (swapped in the tests).
        existe_arquivo (callable): file test (swapped in the tests).
        importar_bcc (callable): returns the bcc import error or None.
        core (callable): (can, reason) of the CO-RE engine (swapped in the tests).
        motor (str): daemon.probe_engine; auto accepts a host that runs either
                     of the two engines (D-051).

    Returns:
        tuple: (refusals, warnings). Each item is a dict with "requisito",
        "encontrado" and "acao". With a refusal, the agent does not come up.
    """
    release = platform.release() if release is None else release
    euid = os.geteuid() if euid is None and hasattr(os, "geteuid") else euid
    python = tuple(sys.version_info[:2]) if python is None else tuple(python)
    sistema = platform.system() if sistema is None else sistema
    recusas, avisos = [], []

    def recusa(requisito, encontrado, acao):
        recusas.append({"requisito": requisito, "encontrado": encontrado, "acao": acao})

    if sistema != "Linux":
        recusa("sistema Linux", sistema or "desconhecido",
               "o agente captura com eBPF, que so existe no kernel Linux")
        return recusas, avisos
    if python < PYTHON_MINIMO:
        recusa("Python 3.6 ou mais novo", "%d.%d" % python[:2],
               "instalar Python 3.6 ou mais novo")
    versao = _versao_do_kernel(release)
    if versao is None:
        avisos.append({"requisito": "kernel reconhecido", "encontrado": release,
                       "acao": "versao do kernel nao reconhecida; seguindo sem conferir"})
    elif versao < KERNEL_MINIMO:
        recusa("kernel Linux 4.1 ou mais novo (eBPF ligado a kprobe)", release,
               "o kernel em uso nao tem eBPF com kprobes; o agente nao captura neste host")
    elif versao < KERNEL_VALIDADO:
        avisos.append({"requisito": "kernel validado", "encontrado": release,
                       "acao": "kernel anterior a 5.3, nao validado no laboratorio "
                               "(validado em 5.3.18 e 6.4)"})
    if euid not in (None, 0):
        recusa("execucao como root", "uid efetivo %s" % euid,
               "carregar sondas eBPF exige root; rode o agente como root "
               "(a unit sys-inspector.service ja roda)")
    # [AUD-118] A kernel of unrecognized version also goes through the engines
    # check (before, it skipped the BCC one).
    if versao is None or versao >= KERNEL_MINIMO:
        # [D-051] CO-RE first; BCC is only required when CO-RE cannot run.
        pode_core, motivo_core = (False, "motor BCC pedido na configuracao") \
            if motor == "bcc" else core()
        faltas_bcc = []
        # comparar (F-454) needs both: BCC is checked even with CO-RE.
        if motor == "comparar" or (motor != "core" and not pode_core):
            erro_bcc = importar_bcc()
            if erro_bcc:
                faltas_bcc.append(("modulo python3-bcc", erro_bcc,
                                   "instalar o pacote python3-bcc da distribuicao"))
            # BCC compiles the probes against the headers of the running kernel: the
            # build folder of kernel-devel, or those embedded in the kernel itself
            # (CONFIG_IKHEADERS, /sys/kernel/kheaders.tar.xz), according to the
            # BCC INSTALL.md (read on 2026-11-30).
            cabecalhos = "/lib/modules/%s/build" % release
            if not existe(cabecalhos) and not existe_arquivo(KHEADERS):
                faltas_bcc.append((
                    "cabecalhos do kernel em uso",
                    "%s e %s ausentes" % (cabecalhos, KHEADERS),
                    "instalar os cabecalhos do kernel %s (kernel-devel no SLE e "
                    "no openSUSE), ou carregar o modulo kheaders quando o kernel "
                    "o traz" % release))
        if motor == "comparar":
            if not pode_core:
                recusa("motor CO-RE (daemon.probe_engine: comparar)", motivo_core,
                       "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1")
            for requisito, encontrado, acao in faltas_bcc:
                recusa(requisito, encontrado, acao)
        elif pode_core:
            pass
        elif motor == "core":
            recusa("motor CO-RE (daemon.probe_engine: core)", motivo_core,
                   "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1; ou "
                   "probe_engine: auto para usar o BCC")
        elif faltas_bcc:
            if motor != "bcc":
                recusa("motor CO-RE", motivo_core,
                       "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1, ou "
                       "o motor BCC abaixo")
            for requisito, encontrado, acao in faltas_bcc:
                recusa(requisito, encontrado, acao)
        elif motor != "bcc":
            avisos.append({"requisito": "motor CO-RE", "encontrado": motivo_core,
                           "acao": "o agente usa o BCC neste host"})
    return recusas, avisos


def texto_da_recusa(recusas, avisos=()):
    """Text shown in the terminal and in the log: one requirement per line."""
    linhas = ["[RECUSA] O agente nao sobe neste host: %d requisito(s) nao atendido(s)."
              % len(recusas)]
    for r in recusas:
        linhas.append("  - %s: encontrado %s. O que fazer: %s."
                      % (r["requisito"], r["encontrado"], r["acao"]))
    for a in avisos:
        linhas.append("  (aviso) %s: %s, %s." % (a["requisito"], a["encontrado"], a["acao"]))
    return "\n".join(linhas)
