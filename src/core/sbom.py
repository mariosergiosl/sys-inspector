# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/sbom.py
# DESCRIPTION: SBOM of a capture in CycloneDX 1.5 and SPDX 2.3 JSON (C-067,
#              D-040).
#
#              Built on the server from the "packages" block the agent sends:
#              the agent sends facts, the server writes the formats. Each
#              package carries its purl (pkg:rpm or pkg:deb), so the SBOM can
#              be crossed by any tool that reads purl. The license text of the
#              package goes as written by the distribution, as a name (not as
#              an SPDX expression), because distribution license tags are not
#              always valid SPDX identifiers.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import uuid
from urllib.parse import quote

from src.version import __version__

FERRAMENTA = "sys-inspector"
SEM_NOME = "unknown"        # the row of the capture came without the name of the package


def _campo(item, campos, nome, padrao=None):
    try:
        valor = item[campos.index(nome)]
    except (ValueError, IndexError):
        return padrao
    return padrao if valor is None else valor


def namespace_purl(os_release):
    """purl namespace by distribution: opensuse, suse, debian, ubuntu."""
    ident = (os_release or {}).get("id") or ""
    if ident.startswith("opensuse"):
        return "opensuse"
    if ident.startswith(("sles", "sled", "sle")):
        return "suse"
    return ident or "unknown"


def purl(item, campos, gerenciador, os_release):
    """Package purl, according to https://github.com/package-url/purl-spec."""
    nome = _campo(item, campos, "name", SEM_NOME)
    versao = _campo(item, campos, "version", "")
    release = _campo(item, campos, "release", "")
    arch = _campo(item, campos, "arch", "")
    epoch = _campo(item, campos, "epoch", "")
    ns = namespace_purl(os_release)
    tipo = "deb" if gerenciador == "dpkg" else "rpm"
    completa = "%s-%s" % (versao, release) if release else versao
    if tipo == "deb" and epoch:
        completa = "%s:%s" % (epoch, completa)
    qualificadores = []
    if arch:
        qualificadores.append("arch=" + quote(arch, safe=""))
    if epoch and tipo == "rpm":
        qualificadores.append("epoch=" + quote(str(epoch), safe=""))
    distro = "-".join(x for x in ((os_release or {}).get("id"),
                                  (os_release or {}).get("version_id")) if x)
    if distro:
        qualificadores.append("distro=" + quote(distro, safe=""))
    # [AUD-098] The specification asks for qualifiers sorted by key and an
    # optional version: without a version, no lone "@" at the end.
    base = "pkg:%s/%s/%s" % (tipo, quote(ns, safe=""), quote(nome, safe=""))
    if completa:
        base += "@" + quote(completa, safe="")
    return base + ("?" + "&".join(sorted(qualificadores)) if qualificadores else "")


def _quando(epoch):
    # [AUD-098] utcfromtimestamp is deprecated since Python 3.12.
    momento = datetime.datetime.fromtimestamp(float(epoch or 0), datetime.timezone.utc)
    return momento.strftime("%Y-%m-%dT%H:%M:%SZ")


def cyclonedx(bloco, host=None, momento=None, serial=None):
    """
    CycloneDX 1.5 document (JSON) of the capture inventory.

    host: {"hostname", "agent_uuid", "snap_id"} for the metadata.
    """
    bloco = bloco or {}
    campos = list(bloco.get("fields") or [])
    os_rel = bloco.get("os") or {}
    uso = bloco.get("in_use") or {}
    host = host or {}
    componentes = []
    vistos = set()
    for item in bloco.get("items") or []:
        ref = purl(item, campos, bloco.get("manager"), os_rel)
        if ref in vistos:
            continue
        vistos.add(ref)
        nome = _campo(item, campos, "name", SEM_NOME)
        versao = _campo(item, campos, "version", "")
        release = _campo(item, campos, "release", "")
        comp = {"type": "library", "bom-ref": ref, "name": nome,
                "version": "%s-%s" % (versao, release) if release else versao,
                "purl": ref}
        vendor = _campo(item, campos, "vendor")
        if vendor:
            comp["supplier"] = {"name": vendor}
        licenca = _campo(item, campos, "license")
        if licenca:
            comp["licenses"] = [{"license": {"name": licenca}}]
        props = []
        arch = _campo(item, campos, "arch")
        if arch:
            props.append({"name": "sys-inspector:arch", "value": arch})
        chave = _campo(item, campos, "sigkey")
        if chave:
            props.append({"name": "sys-inspector:signature_keyid", "value": chave})
        if nome in uso:
            props.append({"name": "sys-inspector:in_use_processes",
                          "value": str(uso[nome].get("n", 0))})
        if props:
            comp["properties"] = props
        componentes.append(comp)
    meta_props = [{"name": "sys-inspector:%s" % k, "value": str(v)}
                  for k, v in sorted(host.items()) if v is not None]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:%s" % (serial or uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": _quando(momento if momento is not None
                                 else bloco.get("collected_at")),
            "tools": {"components": [{"type": "application", "name": FERRAMENTA,
                                      "version": __version__}]},
            "component": {"type": "operating-system", "bom-ref": "host",
                          "name": os_rel.get("id") or "unknown",
                          "version": os_rel.get("version_id") or "",
                          "description": os_rel.get("pretty_name") or ""},
            "properties": meta_props,
        },
        "components": componentes,
        "dependencies": [{"ref": "host",
                          "dependsOn": [c["bom-ref"] for c in componentes]}],
    }


def _spdxid(texto):
    """SPDXID only with letters, digits, '.' and '-'."""
    return "".join(c if (c.isalnum() and c.isascii()) or c in ".-" else "-"
                   for c in texto) if hasattr(str, "isascii") else "".join(
        c if (("a" <= c.lower() <= "z") or ("0" <= c <= "9") or c in ".-") else "-"
        for c in texto)


def spdx(bloco, host=None, momento=None, namespace=None):
    """SPDX 2.3 document (JSON) of the capture inventory."""
    bloco = bloco or {}
    campos = list(bloco.get("fields") or [])
    os_rel = bloco.get("os") or {}
    host = host or {}
    pacotes = [{
        "SPDXID": "SPDXRef-OperatingSystem",
        "name": os_rel.get("pretty_name") or os_rel.get("id") or "unknown",
        "versionInfo": os_rel.get("version_id") or "NOASSERTION",
        "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION", "primaryPackagePurpose": "OPERATING_SYSTEM",
    }]
    relacoes = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                 "relatedSpdxElement": "SPDXRef-OperatingSystem"}]
    vistos = set()
    for n, item in enumerate(bloco.get("items") or []):
        ref = purl(item, campos, bloco.get("manager"), os_rel)
        if ref in vistos:
            continue
        vistos.add(ref)
        nome = _campo(item, campos, "name", SEM_NOME)
        versao = _campo(item, campos, "version", "")
        release = _campo(item, campos, "release", "")
        ident = "SPDXRef-Package-%d-%s" % (n, _spdxid(nome))
        pacote = {"SPDXID": ident, "name": nome,
                  "versionInfo": "%s-%s" % (versao, release) if release else versao,
                  "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                  "licenseConcluded": "NOASSERTION",
                  "licenseDeclared": "NOASSERTION",
                  "copyrightText": "NOASSERTION",
                  "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                                    "referenceType": "purl",
                                    "referenceLocator": ref}]}
        vendor = _campo(item, campos, "vendor")
        pacote["supplier"] = ("Organization: %s" % vendor) if vendor else "NOASSERTION"
        licenca = _campo(item, campos, "license")
        if licenca:
            pacote["licenseComments"] = "License tag of the package: %s" % licenca
        pacotes.append(pacote)
        relacoes.append({"spdxElementId": "SPDXRef-OperatingSystem",
                         "relationshipType": "CONTAINS", "relatedSpdxElement": ident})
    nome_doc = "%s-%s-%s" % (FERRAMENTA, host.get("hostname") or "host",
                             host.get("snap_id") or "captura")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": nome_doc,
        "documentNamespace": namespace or (
            "https://spdx.sys-inspector.invalid/%s/%s" % (_spdxid(nome_doc), uuid.uuid4())),
        "creationInfo": {
            "created": _quando(momento if momento is not None
                               else bloco.get("collected_at")),
            "creators": ["Tool: %s-%s" % (FERRAMENTA, __version__)],
        },
        "packages": pacotes,
        "relationships": relacoes,
    }


def documento_da_captura(data, formato, host=None):
    """
    [D-040] SBOM document (dict) of the package inventory of a capture, in the
    requested format ("cyclonedx" or "spdx"), or None when the capture does not carry the
    "packages" block with items (agent older than the collector, or collector
    off). host goes to the metadata (hostname, agent_uuid, snap_id).
    """
    bloco = (data or {}).get("packages")
    if not isinstance(bloco, dict) or not bloco.get("items"):
        return None
    if formato == "spdx":
        return spdx(bloco, host=host)
    return cyclonedx(bloco, host=host)
