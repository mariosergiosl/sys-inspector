# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/stix.py
# DESCRIPTION: Bundle STIX 2.1 (JSON) dos achados de uma captura, para
#              importacao no MISP e no OpenCTI, no mesmo molde do SBOM: um
#              arquivo por captura, baixado pelo painel. Objetos usados: report
#              (a captura), identity (o produtor e o host, classe "system"),
#              attack-pattern (tecnica ATT&CK citada), vulnerability (CVE
#              citado) e note (cada achado, aplicado ao host e aos objetos que
#              ele cita). Os ids sao deterministicos (UUID v5): exportar de novo
#              a mesma captura gera os mesmos ids, e a ferramenta que importa
#              deduplica.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re
import time
import uuid

# Espaco de nomes proprio para os UUID v5 dos objetos (fixo: mudar quebra a
# deduplicacao de quem ja importou).
ESPACO = uuid.UUID("6c1f6f0e-8a0e-5b5e-9a4f-2d2b0d8c5a11")
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
RE_TECNICA = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _id(tipo, chave):
    return "%s--%s" % (tipo, uuid.uuid5(ESPACO, "%s|%s" % (tipo, chave)))


def _carimbo(instante):
    instante = float(instante)
    return (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(instante))
            + ".%03dZ" % int((instante % 1) * 1000))


def _base(tipo, chave, criado):
    return {"type": tipo, "spec_version": "2.1", "id": _id(tipo, chave),
            "created": criado, "modified": criado}


def _cves(achado):
    textos = [achado.get("title") or "", achado.get("description") or "",
              achado.get("target") or ""] + [str(r) for r in achado.get("references") or []]
    return sorted(set(c.upper() for t in textos for c in RE_CVE.findall(t)))


def bundle_da_captura(dados, host, agent_uuid, capture_id, instante, versao=""):
    """
    Bundle STIX 2.1 dos achados da captura decifrada, ou None quando a captura
    nao traz achados legiveis.
    """
    achados = [f for f in (dados or {}).get("findings") or [] if isinstance(f, dict)]
    if not isinstance((dados or {}).get("findings"), list):
        return None
    criado = _carimbo(instante)
    produtor = dict(_base("identity", "produtor", "2026-01-01T00:00:00.000Z"),
                    name="Sys-Inspector", identity_class="system")
    alvo = dict(_base("identity", "host|%s" % agent_uuid, criado),
                name=host or agent_uuid, identity_class="system",
                description="Host inspecionado (agente %s)." % agent_uuid,
                created_by_ref=produtor["id"])
    objetos = {produtor["id"]: produtor, alvo["id"]: alvo}
    notas = []
    for posicao, f in enumerate(achados):
        refs = [alvo["id"]]
        tecnica = (f.get("technique") or "").strip()
        if RE_TECNICA.match(tecnica):
            ap = dict(_base("attack-pattern", tecnica, criado), name=tecnica,
                      created_by_ref=produtor["id"],
                      external_references=[{
                          "source_name": "mitre-attack", "external_id": tecnica,
                          "url": "https://attack.mitre.org/techniques/%s/"
                                 % tecnica.replace(".", "/")}])
            objetos.setdefault(ap["id"], ap)
            refs.append(ap["id"])
        for cve in _cves(f):
            vu = dict(_base("vulnerability", cve, criado), name=cve,
                      created_by_ref=produtor["id"],
                      external_references=[{"source_name": "cve", "external_id": cve}])
            objetos.setdefault(vu["id"], vu)
            refs.append(vu["id"])
        partes = [f.get("description") or ""]
        for rotulo, campo in (("Alvo", "target"), ("Origem", "source"),
                              ("Categoria", "category"), ("Confianca", "confidence"),
                              ("Recomendacao", "recommendation")):
            if f.get(campo):
                partes.append("%s: %s" % (rotulo, f[campo]))
        # Sem fingerprint, a posicao na captura distingue os achados (antes
        # todos caiam no mesmo id e um sobrescrevia o outro no bundle).
        chave = f.get("fingerprint") or "sem-fingerprint-%d" % posicao
        nota = dict(_base("note", "%s|%s|%s" % (agent_uuid, capture_id, chave), criado),
                    abstract="[%s] %s" % (f.get("severity") or "Info", f.get("title") or ""),
                    content="\n".join(p for p in partes if p) or (f.get("title") or "achado"),
                    authors=["Sys-Inspector"], object_refs=refs,
                    created_by_ref=produtor["id"],
                    labels=["severity:%s" % (f.get("severity") or "Info").lower()],
                    external_references=[{"source_name": "sys-inspector",
                                          "external_id": str(f.get("fingerprint") or "")}])
        notas.append(nota)
        objetos[nota["id"]] = nota
    relatorio = dict(_base("report", "%s|%s" % (agent_uuid, capture_id), criado),
                     name="Sys-Inspector: captura %s de %s" % (capture_id, host or agent_uuid),
                     description="%d achado(s) da captura %s (Sys-Inspector %s)."
                     % (len(achados), capture_id, versao),
                     published=criado, created_by_ref=produtor["id"],
                     object_refs=sorted(i for i in objetos if i != produtor["id"]))
    objetos[relatorio["id"]] = relatorio
    return {"type": "bundle", "id": _id("bundle", "%s|%s" % (agent_uuid, capture_id)),
            "objects": [objetos[i] for i in sorted(objetos)]}
