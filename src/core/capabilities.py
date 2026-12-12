# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/capabilities.py
# DESCRIPTION: What THIS host can measure, and what it can exercise.
#
# WHY:         Without this answer, "agent X did not flag scenario Y" is ambiguous
#              between two opposite things: detection failed, or the host never
#              had a way to produce that scenario. Both produce exactly the
#              same visible result, which is absence, and that ambiguity
#              consumed a whole diagnosis in the lab before it was
#              found that one of the machines simply had no compiler.
#
# TWO SIDES:   Ability to DETECT (what the tool sees here: probes
#              loaded, kernel version, BTF, cgroup) and ability to PRODUCE
#              (what the test scenario can produce here: compiler,
#              container runtime, traffic control, firewall).
#
#              Both matter for different reasons. The first says how much
#              a report produced on this host is worth; the second says what the
#              assessment can demand from it.
#
# HONESTY:     A report that does not declare what was NOT looked at leads to the wrong
#              conclusion, because silence reads as absence of findings. That is why
#              this information travels in clear next to the host identity: it is
#              operational metadata, and the analyst needs it before concluding
#              anything.
#
# NOTES:       Read-only, no state change. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import logging

LOG = logging.getLogger("Capabilities")

# Tools the test scenario uses. The absence of any of them makes
# a whole module be skipped, and the server needs to know that so it does not demand
# from the host something it never had a way to produce.
FERRAMENTAS_DE_CENARIO = ("gcc", "podman", "docker", "tc", "iptables",
                          "chattr", "sudo", "python3")

# Path the kernel exposes when it ships its own BTF. It is what tells a
# host where the CO-RE engine can run from another where only BCC works.
BTF_PATH = "/sys/kernel/btf/vmlinux"

TIMEOUT = 5


def _tem(comando):
    """Whether the command exists and can be run on this host."""
    # shutil.which instead of a shell per query: no process, no
    # interpolating the name into a shell line (AUD-024B).
    import shutil
    return shutil.which(comando) is not None


def generation_capabilities():
    """
    What the test scenario can exercise here.

    A host without a compiler does not produce the unsafe library module nor the
    fake security agent; without a container runtime it does not produce the
    container module. In both cases the absence of the artifact is legitimate and must NOT
    count as a detection failure.
    """
    return dict((nome, _tem(nome)) for nome in FERRAMENTAS_DE_CENARIO)


def detection_capabilities():
    """
    What the tool can see here.

    Determines how much a report produced on this host is worth: with no eBPF available, the
    capture is reduced to what /proc shows, and that must be stated and not
    assumed.
    """
    caps = {"ebpf": False, "btf": os.path.exists(BTF_PATH),
            "kernel": "", "cgroup_v2": False, "root": getattr(os, "geteuid", lambda: -1)() == 0}

    try:
        caps["kernel"] = os.uname().release
    except Exception:
        pass

    # The presence of the bcc module is what separates an agent able to instrument the
    # kernel from one that can only read /proc.
    # [D-051] Two engines: CO-RE (prebuilt object, libbpf) and BCC. The host
    # instruments the kernel when either of the two can run.
    try:
        import bcc            # noqa: F401
        caps["bcc"] = True
    except Exception:
        caps["bcc"] = False
    try:
        from src.probes.backend_core import disponivel
        caps["core"] = bool(disponivel()[0])
    except Exception:
        caps["core"] = False
    caps["ebpf"] = caps["bcc"] or caps["core"]

    # cgroup v2 changes how containers and resource limits are identified.
    try:
        with open("/proc/mounts", "r") as fh:
            caps["cgroup_v2"] = any(l.split()[2] == "cgroup2"
                                    for l in fh if len(l.split()) > 2)
    except Exception:
        pass

    # Without privilege there is no way to load a probe or read what matters; an
    # agent without root produces an incomplete report with no apparent error, which is
    # the failure mode this project avoids most.
    return caps


def em_conteiner(raiz="/"):
    """
    [UX-032] Does the agent itself run inside a container?

    Signals, in order: the SI_EM_CONTEINER variable set by the agent image
    (containers/agent/Containerfile), the /run/.containerenv podman creates and
    the /.dockerenv of docker. It lets the panel tell apart two records with the
    same name and address: the host agent and the container one on that host.
    """
    if os.environ.get("SI_EM_CONTEINER") == "1":
        return True
    return any(os.path.exists(os.path.join(raiz, c))
               for c in ("run/.containerenv", ".dockerenv"))


def cenario_permitido(config):
    """
    [REV-005] Whether this agent runs the test scenario: daemon.allow_scenarios,
    off by default. The scenario plants persistence, touches ld.so.preload and may
    load a kernel module; it belongs to lab hosts that opted in, never to a host
    that only has the scenarios package installed.
    """
    valor = ((config or {}).get("daemon") or {}).get("allow_scenarios", False)
    if isinstance(valor, str):
        return valor.strip().lower() in ("1", "true", "yes", "sim", "on")
    return valor is True


def describe_host(config=None):
    """
    Full picture, to travel in the check-in.

    Structured in two blocks because they answer different questions, and
    merging them would lose the distinction between "did not see" and "had no way to see".
    The "execucao" block says how the agent itself runs (UX-032).
    """
    return {"detect": detection_capabilities(),
            "generate": generation_capabilities(),
            "coletas": collection_requirements(config),
            "scap_conteudo": _conteudo_scap(),
            "execucao": {"conteiner": em_conteiner()}}


def collection_requirements(config=None):
    """
    On-demand collections that depend on a package installed on the host
    (OpenSCAP: the oscap command and SCAP content; YARA: the yara-python module).
    The Capabilities screen says what is missing and how to install it before the request.
    """
    try:
        from src.core import scap
        # daemon.scap.datastream of config.yaml takes the place of the distribution
        # file (the case of Debian 13 and Ubuntu 24.04 without official content).
        apontado = (((config or {}).get("daemon") or {}).get("scap") or {}).get("datastream")
        conteudo = (os.path.isfile(apontado) if apontado else
                    scap.datastream_do_host(scap.ler_os_release()) is not None)
    except Exception:
        conteudo = False
    try:
        __import__("yara")
        yara_ok = True
    except Exception:
        yara_ok = False
    return {"oscap": _tem("oscap"), "conteudo-scap": conteudo, "yara": yara_ok}


def _conteudo_scap():
    try:
        from src.core import scap
        return scap.conteudo_do_host()
    except Exception:
        return {}


def missing_for_collections(capacidades):
    """On-demand collection items missing on this host (empty if not reported)."""
    coletas = (capacidades or {}).get("coletas") or {}
    return sorted(nome for nome, presente in coletas.items() if not presente)


def missing_for_scenarios(capacidades):
    """
    Missing tools that limit the test scenario on this host.

    It serves the interface: instead of the analyst guessing why one agent flags
    less than another, the screen says what is missing and what that prevents.
    """
    gerar = (capacidades or {}).get("generate") or {}
    return sorted(nome for nome, presente in gerar.items() if not presente)


def summarize(capacidades):
    """Short sentence for the agent row in the hosts list, in the request language."""
    from src.core.i18n import t
    if not capacidades:
        return t("capacidades desconhecidas (agente antigo)")

    detectar = capacidades.get("detect") or {}
    partes = []
    partes.append("eBPF" if detectar.get("ebpf") else t("SEM eBPF"))
    if detectar.get("core"):
        partes.append("CO-RE")
    if detectar.get("btf"):
        partes.append("BTF")
    if not detectar.get("root", True):
        partes.append(t("SEM root"))

    faltando = missing_for_scenarios(capacidades)
    if faltando:
        partes.append(t("cenario limitado: falta %s") % ", ".join(faltando))
    return " | ".join(partes)
