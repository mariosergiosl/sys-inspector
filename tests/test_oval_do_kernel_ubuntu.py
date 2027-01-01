# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_oval_do_kernel_ubuntu.py
# DESCRIPTION: [F-468] Ubuntu OVAL: test of the running kernel (uname) and version
#              calculated from its release by a variable. The elements are the ones
#              read on 2026-12-22 in com.ubuntu.noble.cve.oval.xml.bz2 of Canonical.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io

import pytest

from src.core import vulndb

XML = u"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
 xmlns:ind-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
 xmlns:unix-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix">
<definitions>
 <definition id="d:1" class="vulnerability" version="1">
  <metadata><title>CVE-2026-0001 on Ubuntu</title><reference source="CVE" ref_id="CVE-2026-0001"/>
   <advisory><severity>Medium</severity>
    <cve href="https://ubuntu.com/security/CVE-2026-0001" cvss_score="6.7"
     cvss_vector="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H">CVE-2026-0001</cve></advisory></metadata>
  <criteria><criterion test_ref="t:1"/><criterion test_ref="t:2"/></criteria></definition>
 <definition id="d:2" class="vulnerability" version="1">
  <metadata><title>CVE-2026-0002 on Ubuntu</title></metadata>
  <criteria><criterion test_ref="t:1"/></criteria></definition>
 <definition id="d:3" class="vulnerability" version="1">
  <metadata><title>CVE-2026-0003 on Ubuntu</title></metadata>
  <criteria><criterion test_ref="t:3"/></criteria></definition>
 <definition id="d:4" class="vulnerability" version="1">
  <metadata><title>CVE-2026-0004 on Ubuntu</title></metadata>
  <criteria><criterion test_ref="t:4"/></criteria></definition>
</definitions>
<tests>
 <unix-def:uname_test id="t:1" version="1" check="at least one" check_existence="at_least_one_exists">
  <unix-def:object object_ref="o:200"/><unix-def:state state_ref="s:1"/></unix-def:uname_test>
 <ind-def:variable_test id="t:2" version="1" check="all" check_existence="all_exist">
  <ind-def:object object_ref="o:210"/><ind-def:state state_ref="s:2"/></ind-def:variable_test>
 <unix-def:uname_test id="t:3" version="1" check="at least one">
  <unix-def:object object_ref="o:200"/><unix-def:state state_ref="s:3"/></unix-def:uname_test>
 <unix-def:uname_test id="t:4" version="1" check="at least one">
  <unix-def:object object_ref="o:200"/><unix-def:state state_ref="s:4"/></unix-def:uname_test>
</tests>
<objects>
 <unix-def:uname_object id="o:200" version="1"/>
 <ind-def:variable_object id="o:210" version="1"><ind-def:var_ref>v:200</ind-def:var_ref></ind-def:variable_object>
</objects>
<states>
 <unix-def:uname_state id="s:1" version="1">
  <unix-def:os_release operation="pattern match">6\\.8\\.0\\-\\d+(\\-generic|\\-lowlatency)</unix-def:os_release>
 </unix-def:uname_state>
 <ind-def:variable_state id="s:2" version="1">
  <ind-def:value datatype="debian_evr_string" operation="less than">0:6.8.0-35</ind-def:value></ind-def:variable_state>
 <unix-def:uname_state id="s:3" version="1">
  <unix-def:machine_class operation="equals">x86_64</unix-def:machine_class></unix-def:uname_state>
 <unix-def:uname_state id="s:4" version="1"><unix-def:machine_class>riscv64</unix-def:machine_class>
  <unix-def:os_release operation="pattern match">6\\.8\\.0\\-\\d+(\\-generic)</unix-def:os_release></unix-def:uname_state>
</states>
<variables>
 <local_variable id="v:200" version="1" datatype="debian_evr_string"><concat>
  <literal_component>0:</literal_component>
  <regex_capture pattern="^([\\d|\\.]+-\\d+)[-|\\w]+$">
   <object_component object_ref="o:200" item_field="os_release"/></regex_capture></concat></local_variable>
</variables>
</oval_definitions>"""

IMAGEM = ["linux-image-6.8.0-31-generic", "", "6.8.0", "31.31", "amd64", "", "", None, ""]
DPKG = ["dpkg", "", "1.22.6", "ubuntu6", "amd64", "", "", None, ""]


@pytest.fixture
def indice(tmp_path):
    caminho = tmp_path / "u.xml"
    with io.open(str(caminho), "w", encoding="utf-8") as arq:
        arq.write(XML.replace("\\\\", "\\"))
    return vulndb.ler_oval(str(caminho))


def _avalia(indice, kernel, itens=()):
    achados, nao = vulndb.avaliar_oval(indice, list(itens), kernel)
    return dict((a["definicao"]["cve"], a["pacotes"]) for a in achados), nao


def test_kernel_antigo_em_execucao_e_vulneravel(indice):
    achados, nao = _avalia(indice, "6.8.0-31-generic", [IMAGEM, DPKG])
    # The definition over the machine class stays not evaluated, and is counted.
    assert set(achados) == {"CVE-2026-0001", "CVE-2026-0002"} and nao == 1
    assert achados["CVE-2026-0001"] == [{"nome": "linux-image-6.8.0-31-generic", "arch": "amd64",
                                         "instalado": "6.8.0-31.31", "corrigido_em": "6.8.0-35"}]
    # Vulnerable kernel with no fixed version in the OVAL: the package shows, without inventing one.
    assert achados["CVE-2026-0002"][0]["corrigido_em"] == ""


def test_kernel_corrigido_ou_de_outro_pacote_nao_e(indice):
    assert "CVE-2026-0001" not in _avalia(indice, "6.8.0-35-generic")[0]
    assert "CVE-2026-0001" not in _avalia(indice, "6.8.0-100-generic")[0]     # 100 > 35, not text order
    achados, nao = _avalia(indice, "6.8.0-31-raspi-realtime")
    assert achados == {} and nao == 1


def test_sem_a_versao_do_kernel_nada_e_concluido(indice):
    assert _avalia(indice, None) == ({}, 4)
    assert _avalia(indice, "") == ({}, 4)


def test_kernel_sem_o_pacote_no_inventario_aparece_pela_versao(indice):
    pacote = _avalia(indice, "6.8.0-31-generic")[0]["CVE-2026-0001"][0]
    assert (pacote["nome"], pacote["instalado"]) == ("linux-image-6.8.0-31-generic", "6.8.0-31-generic")


def test_evidencia_so_do_ramo_verdadeiro():
    """The version test of the AWS variant is met alone; the finding is of the microcode."""
    indice = {"testes": [
        [["amd64-microcode"], "at least one", {"deb": True}],
        [vulndb.KERNEL_EM_EXECUCAO, "", {"release": ["pattern match", "-aws$"]}],
        [vulndb.VERSAO_DO_KERNEL, "", {"evr": ["less than", "0:6.8.0-1067"], "prefixo": "0:",
                                       "captura": r"^([\d.]+-\d+)[-\w]+$"}]],
        "defs": [{"id": "d:1", "classe": "vulnerability", "cve": "CVE-2026-0009",
                  "arvore": ["OR", False, [["T", 0, False],
                                           ["AND", False, [["T", 1, False], ["T", 2, False]]]]]}]}
    micro = ["amd64-microcode", "", "3.2", "1", "amd64", "", "", None, ""]
    achados, nao = _avalia(indice, "6.8.0-155-generic", [micro])
    assert nao == 0
    assert achados == {"CVE-2026-0009": [{"nome": "amd64-microcode", "arch": "amd64",
                                          "instalado": "3.2-1", "corrigido_em": ""}]}


def test_kernel_de_outra_arquitetura(indice):
    risc = DPKG[:4] + ["riscv64"] + DPKG[5:]
    assert "CVE-2026-0004" in _avalia(indice, "6.8.0-31-generic", [risc])[0]
    assert _avalia(indice, "6.8.0-31-generic", [DPKG])[1] == 1
    # Without the dpkg package the machine is unknown: not evaluated, never assumed.
    assert _avalia(indice, "6.8.0-31-generic")[1] == 2


def test_nota_cvss_do_ubuntu(indice):
    d = indice["defs"][0]
    assert d["cvss3"] == 6.7 and d["cvss3_vetor"].startswith("CVSS:3.1/AV:L")


def test_indice_guardado_continua_json(indice):
    import json
    relido = json.loads(json.dumps(indice))
    assert _avalia(relido, "6.8.0-31-generic", [IMAGEM]) == _avalia(indice, "6.8.0-31-generic", [IMAGEM])
