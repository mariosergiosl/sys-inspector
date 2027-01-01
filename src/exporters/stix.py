# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/stix.py
# DESCRIPTION: STIX 2.1 bundle (JSON) of the findings of a capture, for
#              import into MISP and OpenCTI, in the same pattern as the SBOM: one
#              file per capture, downloaded from the panel. Objects used: report
#              (the capture), identity (the producer and the host, class "system"),
#              attack-pattern (cited ATT&CK technique), vulnerability (cited
#              CVE) and note (each finding, applied to the host and to the objects
#              it cites). Ids are deterministic (UUID v5): exporting the same
#              capture again produces the same ids, and the importing tool
#              deduplicates.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re
import time
import uuid

# Own namespace for the UUID v5 of the objects (fixed: changing it breaks
# deduplication for whoever already imported).
ESPACO = uuid.UUID("6c1f6f0e-8a0e-5b5e-9a4f-2d2b0d8c5a11")
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
RE_TECNICA = re.compile(r"^T\d{4}(?:\.\d{3})?\Z")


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
    STIX 2.1 bundle of the findings of the decrypted capture, or None when the capture
    carries no readable findings.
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
        # Without a fingerprint, the position in the capture tells findings apart (before,
        # all fell into the same id and one overwrote the other in the bundle).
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
