# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_multidistro.py
# DESCRIPTION: Rodada H2 (F-442, F-443): bases de vulnerabilidade de outras
#              distribuicoes no servidor (nome e endereco do OVAL, bzip2,
#              dpkginfo do Debian e do Ubuntu, comparacao de versao do dpkg,
#              teste de plataforma) e o selo da distribuicao no painel.
#
#              Os OVAL abaixo sao recortes escritos no formato publicado
#              (OVAL 5.11, dpkginfo do linux-def); a leitura de um arquivo de
#              cada fornecedor e a conferencia final no laboratorio.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import bz2

import pytest

from src.core import vulndb


@pytest.mark.parametrize("a,b,esperado", [
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.0~rc1", "1.0", -1), ("1.0", "1.0+b1", -1),
    ("1:0.9", "2.0", 1), ("2.36-9+deb12u4", "2.36-9+deb12u10", -1),
    ("1.2.3-1ubuntu1", "1.2.3-1ubuntu1.1", -1), ("1.0a", "1.0-", 1),
    ("0~20240101", "0", -1), ("6.8.0-31.31", "6.8.0-31.31~22.04.1", 1),
])
def test_debvercmp_como_o_dpkg(a, b, esperado):
    """Casos da politica do Debian (secao 5.6.12) e de versoes do Ubuntu."""
    assert vulndb.debvercmp(a, b) == esperado
    assert vulndb.debvercmp(b, a) == -esperado


@pytest.mark.parametrize("os_release,produto", [
    ({"id": "rhel", "version_id": "9.4"}, "rhel-9"),
    ({"id": "rocky", "version_id": "9.5"}, "rhel-9"),
    ({"id": "almalinux", "version_id": "8.10"}, "rhel-8"),
    ({"id": "ol", "version_id": "9.5"}, "ol9"),
    ({"id": "debian", "version_id": "13"}, "debian-13"),
    ({"id": "ubuntu", "version_id": "24.04"}, "ubuntu-24.04"),
    ({"id": "opensuse-leap", "version_id": "15.6"}, "opensuse.leap.15.6"),
    ({"id": "fedora", "version_id": "41"}, None),
])
def test_produto_oval_por_distribuicao(os_release, produto):
    assert vulndb.produto_oval(os_release) == produto


def test_endereco_do_oval_por_fornecedor():
    assert vulndb.url_do_oval("rhel-9").endswith("/RHEL9/rhel-9.oval.xml.bz2")
    assert vulndb.url_do_oval("ol9").endswith("com.oracle.elsa-ol9.xml.bz2")
    assert vulndb.url_do_oval("debian-13").endswith("oval-definitions-trixie.xml.bz2")
    assert vulndb.url_do_oval("ubuntu-24.04").endswith("com.ubuntu.noble.cve.oval.xml.bz2")
    assert vulndb.url_do_oval("opensuse.leap.15.6").startswith("https://ftp.suse.com/")
    for p in ("rhel-9", "ol9", "debian-13", "ubuntu-24.04"):
        assert vulndb.url_do_oval(p).startswith("https://")


OVAL_DEBIAN = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:ind="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
 <generator><timestamp>2026-12-01T00:00:00</timestamp></generator>
 <definitions>
  <definition id="oval:org.debian:def:1" class="vulnerability" version="1">
   <metadata><title>CVE-2026-0001 openssl</title>
    <reference source="CVE" ref_id="CVE-2026-0001"/></metadata>
   <criteria operator="AND">
    <criterion test_ref="oval:org.debian:tst:1"/>
    <criterion test_ref="oval:org.debian:tst:2"/>
   </criteria>
  </definition>
  <definition id="oval:org.debian:def:2" class="vulnerability" version="1">
   <metadata><title>CVE-2026-0002 zlib</title>
    <reference source="CVE" ref_id="CVE-2026-0002"/></metadata>
   <criteria operator="AND">
    <criterion test_ref="oval:org.debian:tst:1"/>
    <criterion test_ref="oval:org.debian:tst:3"/>
   </criteria>
  </definition>
 </definitions>
 <tests>
  <ind:textfilecontent54_test id="oval:org.debian:tst:1" check="all" version="1">
   <ind:object object_ref="oval:org.debian:obj:1"/>
  </ind:textfilecontent54_test>
  <linux:dpkginfo_test id="oval:org.debian:tst:2" check="all" version="1">
   <linux:object object_ref="oval:org.debian:obj:2"/>
   <linux:state state_ref="oval:org.debian:ste:2"/>
  </linux:dpkginfo_test>
  <linux:dpkginfo_test id="oval:org.debian:tst:3" check="all" version="1">
   <linux:object object_ref="oval:org.debian:obj:3"/>
   <linux:state state_ref="oval:org.debian:ste:3"/>
  </linux:dpkginfo_test>
 </tests>
 <objects>
  <ind:textfilecontent54_object id="oval:org.debian:obj:1" version="1">
   <ind:filepath>/etc/debian_version</ind:filepath>
   <ind:pattern operation="pattern match">^13\\.[0-9]+</ind:pattern>
   <ind:instance datatype="int">1</ind:instance>
  </ind:textfilecontent54_object>
  <linux:dpkginfo_object id="oval:org.debian:obj:2" version="1">
   <linux:name>libssl3t64</linux:name></linux:dpkginfo_object>
  <linux:dpkginfo_object id="oval:org.debian:obj:3" version="1">
   <linux:name>zlib1g</linux:name></linux:dpkginfo_object>
 </objects>
 <states>
  <linux:dpkginfo_state id="oval:org.debian:ste:2" version="1">
   <linux:evr datatype="debian_evr_string" operation="less than">3.5.1-1+deb13u1</linux:evr>
  </linux:dpkginfo_state>
  <linux:dpkginfo_state id="oval:org.debian:ste:3" version="1">
   <linux:evr datatype="debian_evr_string" operation="less than">1:1.3.1~dfsg-1</linux:evr>
  </linux:dpkginfo_state>
 </states>
</oval_definitions>
"""


def _item(nome, completa, arch="amd64"):
    from src.collectors.packages import ler_saida_dpkg
    return ler_saida_dpkg("%s\t%s\t%s\tDebian\n" % (nome, completa, arch))[0]


def test_oval_do_debian_em_bzip2_com_dpkginfo_e_plataforma(tmp_path):
    caminho = tmp_path / "oval-definitions-trixie.xml.bz2"
    caminho.write_bytes(bz2.compress(OVAL_DEBIAN.encode("utf-8")))
    indice = vulndb.ler_oval(str(caminho))
    assert indice["meta"]["definitions"] == 2
    assert indice["testes"][0][0] == vulndb.PLATAFORMA
    itens = [_item("libssl3t64", "3.5.0-1"),            # vulneravel
             _item("zlib1g", "1:1.3.1~dfsg-1")]          # ja corrigido (igual)
    achados, nao_avaliadas = vulndb.avaliar_oval(indice, itens)
    assert nao_avaliadas == 0
    assert [a["definicao"]["cve"] for a in achados] == ["CVE-2026-0001"]
    assert achados[0]["pacotes"][0]["corrigido_em"] == "3.5.1-1+deb13u1"


def test_til_do_debian_nao_vira_vulneravel(tmp_path):
    """O '~' ordena antes do fim da versao: 1.3.1 instalado ja passa de 1.3.1~dfsg."""
    caminho = tmp_path / "o.xml"
    caminho.write_text(OVAL_DEBIAN)
    indice = vulndb.ler_oval(str(caminho))
    itens = [_item("zlib1g", "1:1.3.1-1")]               # 1.3.1 > 1.3.1~dfsg
    assert vulndb.avaliar_oval(indice, itens)[0] == []


def test_arquivo_que_nao_e_de_versao_fica_nao_avaliado(tmp_path):
    caminho = tmp_path / "o.xml"
    caminho.write_text(OVAL_DEBIAN.replace("/etc/debian_version", "/etc/qualquer"))
    indice = vulndb.ler_oval(str(caminho))
    achados, nao_avaliadas = vulndb.avaliar_oval(indice, [_item("libssl3t64", "3.5.0-1")])
    # A do openssl fica nao avaliada (plataforma desconhecida E pacote vulneravel);
    # a do zlib e falsa sem o pacote, qualquer que seja a plataforma.
    assert achados == [] and nao_avaliadas == 1


def test_oval_com_doctype_continua_recusado_em_bzip2(tmp_path):
    caminho = tmp_path / "o.xml.bz2"
    caminho.write_bytes(bz2.compress(b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><x/>"))
    with pytest.raises(vulndb.FonteInvalida):
        vulndb.ler_oval(str(caminho))


def test_selo_da_distribuicao_sem_logotipo():
    from src.controllers import server_controller as srv
    selo = srv.selo_da_distribuicao("Debian GNU/Linux 13 (trixie)")
    assert "Debian GNU/Linux 13 (trixie)" in selo and "<img" not in selo
    assert "nao informada" in srv.selo_da_distribuicao("")
    assert "nao informada" in srv.selo_da_distribuicao("Linux")
    assert "&lt;b&gt;" in srv.selo_da_distribuicao("<b>x</b>")
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert "selo_distro = selo_da_distribuicao(a.get('os_info'))" in codigo
    assert "{selo_distro}<small" in codigo


# ------------------------------------------------------------------------------
# Formatos medidos nos OVAL publicados em 2026-12-02
# ------------------------------------------------------------------------------
OVAL_MEDIDO = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:ind="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
 <definitions>
  <definition id="def:inv" class="inventory" version="1"><metadata><title>Ubuntu 24.04</title></metadata>
   <criteria><criterion test_ref="tst:plat"/></criteria></definition>
  <definition id="def:1" class="vulnerability" version="1">
   <metadata><title>CVE-2026-1 x</title><reference source="CVE" ref_id="CVE-2026-1"/></metadata>
   <criteria operator="AND"><extend_definition definition_ref="def:inv"/>
    <criterion test_ref="tst:var"/></criteria></definition>
  <definition id="def:2" class="patch" version="1">
   <metadata><title>CVE-2026-2 y</title><reference source="CVE" ref_id="CVE-2026-2"/></metadata>
   <criteria operator="AND"><criterion test_ref="tst:rhel"/><criterion test_ref="tst:arq"/>
    <criterion test_ref="tst:ver"/></criteria></definition>
 </definitions>
 <tests>
  <ind:textfilecontent54_test id="tst:plat" check="all" version="1"><ind:object object_ref="obj:plat"/></ind:textfilecontent54_test>
  <linux:dpkginfo_test id="tst:var" check="at least one" version="1"><linux:object object_ref="obj:var"/><linux:state state_ref="ste:var"/></linux:dpkginfo_test>
  <linux:rpmverifyfile_test id="tst:rhel" check="at least one" version="1"><linux:object object_ref="obj:x"/></linux:rpmverifyfile_test>
  <linux:rpminfo_test id="tst:arq" check="at least one" version="1"><linux:object object_ref="obj:k"/><linux:state state_ref="ste:arq"/></linux:rpminfo_test>
  <linux:rpminfo_test id="tst:ver" check="at least one" version="1"><linux:object object_ref="obj:rel"/><linux:state state_ref="ste:ver"/></linux:rpminfo_test>
 </tests>
 <objects>
  <ind:textfilecontent54_object id="obj:plat" version="1"><ind:filepath>/etc/lsb-release</ind:filepath></ind:textfilecontent54_object>
  <linux:dpkginfo_object id="obj:var" version="1"><linux:name var_ref="var:nomes" var_check="at least one"/></linux:dpkginfo_object>
  <linux:rpmverifyfile_object id="obj:x" version="1"><linux:behaviors/><linux:name operation="pattern match"/><linux:epoch operation="pattern match"/><linux:version operation="pattern match"/><linux:release operation="pattern match"/><linux:arch operation="pattern match"/><linux:filepath>/etc/redhat-release</linux:filepath></linux:rpmverifyfile_object>
  <linux:rpminfo_object id="obj:k" version="1"><linux:name>kpkg</linux:name></linux:rpminfo_object>
  <linux:rpminfo_object id="obj:rel" version="1"><linux:name>oraclelinux-release</linux:name></linux:rpminfo_object>
 </objects>
 <states>
  <linux:dpkginfo_state id="ste:var" version="1"><linux:evr datatype="debian_evr_string" operation="less than">2.0-1</linux:evr></linux:dpkginfo_state>
  <linux:rpminfo_state id="ste:arq" version="1"><linux:arch operation="equals">x86_64</linux:arch><linux:evr datatype="evr_string" operation="less than">0:2-1</linux:evr></linux:rpminfo_state>
  <linux:rpminfo_state id="ste:ver" version="1"><linux:version operation="pattern match">^9</linux:version></linux:rpminfo_state>
 </states>
 <variables>
  <constant_variable id="var:nomes" version="1" datatype="string"><value>libx1</value><value>libx-dev</value></constant_variable>
 </variables>
</oval_definitions>
"""


def test_formatos_medidos_ubuntu_rhel_e_oracle(tmp_path):
    """REPROVA d23e582: var_ref, extend_definition, arch equals, version por padrao e
    rpmverifyfile deixavam as definicoes sem avaliacao (medido nos arquivos publicados)."""
    caminho = tmp_path / "o.xml"
    caminho.write_text(OVAL_MEDIDO)
    indice = vulndb.ler_oval(str(caminho))
    dpkg = [_item("libx-dev", "1.5-1")]
    achados, nao = vulndb.avaliar_oval(indice, dpkg)
    assert [a["definicao"]["cve"] for a in achados] == ["CVE-2026-1"]
    assert achados[0]["pacotes"][0]["nome"] == "libx-dev"
    rpm = [["kpkg", "0", "1", "1", "x86_64", "", "", None, ""],
           ["oraclelinux-release", "0", "9.5", "1", "x86_64", "", "", None, ""]]
    achados, nao = vulndb.avaliar_oval(indice, rpm)
    assert "CVE-2026-2" in [a["definicao"]["cve"] for a in achados] and nao == 0
    rpm[0][4] = "aarch64"
    achados, _ = vulndb.avaliar_oval(indice, rpm)
    assert "CVE-2026-2" not in [a["definicao"]["cve"] for a in achados]
