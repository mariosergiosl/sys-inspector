# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/ocsf.py
# DESCRIPTION: One event in OCSF 1.1: a finding as Detection Finding (class 2004), the rest
#              as Base Event (class 0). The report of the events and the outputs to Splunk
#              and Elasticsearch use the same shape.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.attack import describe

SEVERIDADE = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
PRODUTO = "Sys-Inspector"


def nome_da_tecnica(tecnica):
    achada = describe(tecnica)
    return achada[0] if achada else ""


def tatica(tecnica):
    achada = describe(tecnica) or describe((tecnica or "").split(".")[0])
    return achada[1] if achada else ""


def evento(instante, severidade, mensagem, uid, agent_uuid, hostname, versao, original, extras, achado=False,
           tecnica=""):
    """
    PARAMETER instante: epoch in seconds. PARAMETER original: time as the host wrote it.
    PARAMETER extras: what has no field in the class; goes to "unmapped".
    """
    sev = str(severidade or "").lower()
    base = {"time": int((instante or 0) * 1000), "severity_id": SEVERIDADE.get(sev, 0),
            "severity": sev.capitalize() or "Unknown", "message": mensagem,
            "metadata": {"version": "1.1.0", "uid": uid,
                         "product": {"name": PRODUTO, "vendor_name": PRODUTO, "version": versao},
                         "original_time": str(original)},
            "device": {"uid": agent_uuid, "hostname": hostname}, "unmapped": extras}
    if not achado:
        base.update({"class_uid": 0, "category_uid": 0, "type_uid": 0, "activity_id": 0})
        return base
    base.update({"class_uid": 2004, "category_uid": 2, "type_uid": 200401, "activity_id": 1, "status_id": 1,
                 "finding_info": {"uid": uid, "title": mensagem}})
    if tecnica:
        base["finding_info"]["attacks"] = [{"technique": {"uid": tecnica, "name": nome_da_tecnica(tecnica)},
                                            "tactic": {"name": tatica(tecnica)}}]
    return base
