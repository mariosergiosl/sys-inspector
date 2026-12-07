# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_stix.py
# DESCRIPTION: Exportacao STIX 2.1 dos achados (rodada H, 2026-12-04): forma do
#              bundle, propriedades obrigatorias de note e report, ids
#              deterministicos, extracao de tecnica ATT&CK e de CVE, captura
#              sem achados e rota do painel.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import re

from src.exporters.stix import bundle_da_captura

DADOS = {"findings": [
    {"fingerprint": "f1", "title": "Shell reverso", "severity": "High",
     "technique": "T1059.004", "description": "bash ligado a socket", "target": "pid=10"},
    {"fingerprint": "f2", "title": "Pacote vulneravel", "severity": "Medium",
     "technique": "nao-e-tecnica", "description": "openssl afetado por cve-2024-12345",
     "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-0001"]},
]}
RE_ID = re.compile(r"^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _bundle():
    return bundle_da_captura(DADOS, "lab", "agente-a", 7, 1000.25, "2.0.0")


def _por_tipo(b, tipo):
    return [o for o in b["objects"] if o["type"] == tipo]


def test_forma_do_bundle_e_ids():
    b = _bundle()
    assert b["type"] == "bundle" and RE_ID.match(b["id"])
    for o in b["objects"]:
        assert o["spec_version"] == "2.1" and RE_ID.match(o["id"])
        assert o["id"].startswith(o["type"] + "--")
        assert o["created"] == o["modified"]
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", o["created"])
    json.dumps(b)


def test_ids_deterministicos():
    assert _bundle() == _bundle()
    outro = bundle_da_captura(DADOS, "lab", "agente-a", 8, 1000.25)
    assert outro["id"] != _bundle()["id"]


def test_note_e_report_com_as_propriedades_obrigatorias():
    b = _bundle()
    ids = set(o["id"] for o in b["objects"])
    notas = _por_tipo(b, "note")
    assert len(notas) == 2
    for n in notas:
        assert n["content"] and n["object_refs"]
        assert set(n["object_refs"]) <= ids
    rel = _por_tipo(b, "report")
    assert len(rel) == 1
    r = rel[0]
    assert r["name"] and r["published"] and r["object_refs"]
    assert set(r["object_refs"]) <= ids
    assert notas[0]["labels"][0].startswith("severity:")


def test_tecnica_e_cve_extraidas():
    b = _bundle()
    tecnicas = _por_tipo(b, "attack-pattern")
    assert [t["name"] for t in tecnicas] == ["T1059.004"]
    assert tecnicas[0]["external_references"][0]["url"] \
        == "https://attack.mitre.org/techniques/T1059/004/"
    assert sorted(v["name"] for v in _por_tipo(b, "vulnerability")) \
        == ["CVE-2023-0001", "CVE-2024-12345"]
    hosts = [i for i in _por_tipo(b, "identity") if i["name"] == "lab"]
    assert len(hosts) == 1 and hosts[0]["identity_class"] == "system"


def test_captura_sem_lista_de_achados():
    assert bundle_da_captura({}, "lab", "a", 1, 0) is None
    vazio = bundle_da_captura({"findings": []}, "lab", "a", 1, 0)
    assert _por_tipo(vazio, "note") == [] and len(_por_tipo(vazio, "report")) == 1


def test_rota_do_painel():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert "elif rota.startswith('/stix/'):" in codigo
    assert "def _serve_stix(self, controller, agent_uuid):" in codigo
    assert '("/stix/", "baixou o STIX")' in codigo
    assert "self._registrar_acesso(controller, agent_uuid, escolhido[\"id\"])" in codigo
