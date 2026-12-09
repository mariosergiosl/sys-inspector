# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/fuga_de_conteiner.py
# DESCRIPTION: Fuga de conteiner (C-047, a parte que nao depende de amostra de
#              cluster): processo identificado como de conteiner que troca de
#              namespace, monta sistema de arquivos, troca a raiz ou carrega
#              modulo de kernel. Isolado, cada sinal ja tem selo; junto com a
#              identidade de conteiner, e o desenho da fuga para o host
#              (T1611). A identidade de pod do Kubernetes segue no C-167, que
#              pede uma linha de cgroup de cluster em uso antes de mudar o parser.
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
        sinais = {}
        if no.get("ns_changes"):
            sinais["troca de namespace"] = no["ns_changes"]
        if no.get("mount_ops"):
            sinais["montagem"] = list(no["mount_ops"])[:5]
        if no.get("pivot_roots"):
            sinais["troca de raiz"] = list(no["pivot_roots"])[:5]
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
                      "container_type": no.get("container_type"), "sinais": sinais},
            technique="T1611", confidence=CONF_PROBABLE,
            referral=make_referral("Exame do conteiner e do host a partir da imagem e das montagens",
                                   "a captura mostra o movimento, nao o que foi alcancado no host",
                                   "conteiner %s" % no.get("container_id"))))
    return achados
