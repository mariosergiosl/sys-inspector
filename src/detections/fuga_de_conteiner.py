# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/fuga_de_conteiner.py
# DESCRIPTION: Container escape (C-047, the part that does not depend on a
#              cluster sample): a process identified as belonging to a container that switches
#              namespace, mounts a filesystem, switches root or loads a
#              kernel module. Alone, each signal already has a badge; together with
#              the container identity, it is the shape of an escape to the host
#              (T1611). Kubernetes pod identity stays in C-167, which needs
#              a cgroup line from a cluster in use before changing the parser.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_HIGH, SRC_EBPF, CONF_PROBABLE, make_referral
from src.detections._comum import descricao_do_processo

META = {
    "nome": "fuga_de_conteiner",
    "versao": "1.0",
    "descricao": "Processo de conteiner com troca de namespace, montagem, nova raiz ou modulo",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": ["T1611"],
}


def detectar(contexto):
    achados = []
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict) or not no.get("container_id"):
            continue
        sinais, totais = {}, {}
        if no.get("ns_changes"):
            sinais["troca de namespace"] = no["ns_changes"]
        if no.get("mount_ops"):
            sinais["montagem"] = list(no["mount_ops"])[:5]
            totais["montagem"] = len(no["mount_ops"])
        if no.get("pivot_roots"):
            sinais["troca de raiz"] = list(no["pivot_roots"])[:5]
            totais["troca de raiz"] = len(no["pivot_roots"])
        if no.get("kernel_module_loads"):
            sinais["modulo de kernel"] = no["kernel_module_loads"]
        if not sinais:
            continue
        achados.append(Finding(
            title="Possible container escape: %s" % ", ".join(sorted(sinais)),
            severity=SEV_HIGH, source=SRC_EBPF, category="container",
            target=descricao_do_processo(pid, no),
            description=("A process inside a container did what crosses the container "
                         "boundary: entering another namespace, mounting, swapping the root "
                         "or loading a kernel module. Container runtimes do this while "
                         "starting a container; a process already running inside one, not."),
            evidence={"pid": int(pid) if str(pid).isdigit() else pid,
                      "container_id": no.get("container_id"),
                      "container_type": no.get("container_type"), "sinais": sinais, "totais": totais},
            technique="T1611", confidence=CONF_PROBABLE,
            referral=make_referral("Exame do conteiner e do host a partir da imagem e das montagens",
                                   "a captura mostra o movimento, nao o que foi alcancado no host",
                                   "conteiner %s" % no.get("container_id"))))
    return achados
