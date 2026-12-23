# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sbom_e_vulnerabilidades.py
# DESCRIPTION: Round E: package inventory, SBOM and cross-check with vulnerabilities (C-067, C-068, C-069; D-039 to
#              D-043).
#
# - version comparison against the recorded answers of rpm 4.14.3 (tests/dados/rpmvercmp-respostas-rpm-4.14.3.json,
# measured on 25/11/2026 with python3-rpm on .161);
# - OVAL evaluation on a synthetic file in the SUSE format (a single test type, rpminfo_test), with the cases measured
#   in
# the lab: true, false, not evaluated, different and missing signing key;
# - reading of EPSS and KEV, storage of the sources, product choice, priority and cross-check;
# - agent inventory (rpm and dpkg output, owner of the files with the marker) and CycloneDX 1.5 and SPDX 2.3 SBOM; the
# validation against the official schemas runs when SI_ESQUEMAS_SBOM points to their folder and jsonschema exists.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import gzip
import io
import json
import os

import pytest

from src.collectors import packages
from src.core import sbom, vulndb

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESPOSTAS_RPM = os.path.join(RAIZ, "tests", "dados",
                             "rpmvercmp-respostas-rpm-4.14.3.json")
CAMPOS = list(packages.CAMPOS)


from src.core.i18n import sem_acento  # noqa: E402


def _item(nome, versao, release, arch="x86_64", epoch="", chave="aaaa000011112222"):
    return [nome, epoch, versao, release, arch, "SUSE LLC", "GPL-2.0-only",
            1700000000, chave]


# ------------------------------------------------------------------------------
# Version comparison: same as rpm
# ------------------------------------------------------------------------------
def test_comparacao_igual_as_respostas_gravadas_do_rpm():
    with open(RESPOSTAS_RPM, encoding="utf-8") as arq:
        dados = json.load(arq)
    assert dados["rpm"] == "4.14.3"
    casos = dados["bordas"] + dados["aleatorios"]
    assert len(casos) >= 400
    erros = [(a, b, r, vulndb.comparar_evr(a, b)) for a, b, r in casos
             if vulndb.comparar_evr(a, b) != r]
    assert erros == []


@pytest.mark.parametrize("a, b, r", [
    ("1.0~rc1", "1.0", -1), ("1.0", "1.0^post1", -1), ("1.0^post1", "1.0.1", -1),
    ("1.10", "1.9", 1), ("1.0a", "1.0", 1), ("1.001", "1.1", 0),
])
def test_til_circunflexo_e_zeros(a, b, r):
    """The '^' follows rpm 4.15 onwards (the 4.14 on .161 does not have it)."""
    assert vulndb.rpmvercmp(a, b) == r
    assert vulndb.rpmvercmp(b, a) == -r


def test_ler_evr_e_texto():
    assert vulndb.ler_evr("1:2.44-150000.3.3.1") == ("1", "2.44", "150000.3.3.1")
    assert vulndb.ler_evr("0:5-2.1-0") == ("0", "5-2.1", "0")
    assert vulndb.texto_evr(("0", "2.44", "3.1")) == "2.44-3.1"
    assert vulndb.texto_evr(("2", "1.0", "1")) == "2:1.0-1"


# ------------------------------------------------------------------------------
# Synthetic OVAL in the SUSE format
# ------------------------------------------------------------------------------
NS = ('xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
      'xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"')
NSL = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'


def _definicao(num, cve, criterios, gravidade="Important", cvss3=None, cvss4=None):
    atributos = ' href="https://www.suse.com/security/cve/%s/"' % cve
    if cvss3:
        atributos += ' cvss3="%s"' % cvss3
    if cvss4:
        atributos += ' cvss4="%s"' % cvss4
    return """<definition id="oval:t:def:%d" version="1" class="vulnerability">
 <metadata><title>%s</title>
  <affected family="unix"><platform>Teste 1.0</platform></affected>
  <reference ref_id="Mitre %s" ref_url="https://cve.mitre.org/x" source="CVE"/>
  <advisory from="t"><severity>%s</severity><cve%s>%s at SUSE</cve></advisory>
 </metadata>
 %s
</definition>""" % (num, cve, cve, gravidade, atributos, cve, criterios)


def _oval(caminho, defs, testes, objetos, estados):
    texto = """<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions %s>
<generator><oval:product_name>teste</oval:product_name><oval:schema_version>5.5</oval:schema_version>
<oval:timestamp>2026-11-25T05:00:00</oval:timestamp></generator>
<definitions>%s</definitions>
<tests>%s</tests>
<objects>%s</objects>
<states>%s</states>
</oval_definitions>""" % (NS, "\n".join(defs), "\n".join(testes), "\n".join(objetos),
                          "\n".join(estados))
    with gzip.open(caminho, "wt", encoding="utf-8") as arq:
        arq.write(texto)
    return caminho


def _teste(n, obj, est, check="at least one"):
    estado = '<state state_ref="oval:t:ste:%d"/>' % est if est else ""
    return ('<rpminfo_test id="oval:t:tst:%d" version="1" check="%s" %s>'
            '<object object_ref="oval:t:obj:%d"/>%s</rpminfo_test>' % (n, check, NSL, obj, estado))


def _objeto(n, nome):
    return '<rpminfo_object id="oval:t:obj:%d" version="1" %s><name>%s</name></rpminfo_object>' % (
        n, NSL, nome)


def _estado(n, corpo):
    return '<rpminfo_state id="oval:t:ste:%d" version="1" %s>%s</rpminfo_state>' % (n, NSL, corpo)


def _crit(*folhas, operador="AND"):
    return ('<criteria operator="%s">' % operador) + "".join(folhas) + "</criteria>"


def _folha(teste):
    return '<criterion test_ref="oval:t:tst:%d" comment="c"/>' % teste


@pytest.fixture
def oval(tmp_path):
    """
    Product: teste-release ==1.0. Tests:
      1 product; 2 openssl < 3.0.8-2 (x86_64); 3 openssl signed by key
      'aaaa000011112222'; 4 curl < 8.0-1; 5 unknown type (textfilecontent);
      6 kernel 'none satisfy' with evr >= 6.0; 7 bash 'all' < 5.2-1.
    """
    testes = [_teste(1, 1, 1), _teste(2, 2, 2), _teste(3, 2, 3), _teste(4, 3, 4),
              '<textfilecontent54_test id="oval:t:tst:5" version="1" check="all" '
              'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"/>',
              _teste(6, 4, 6, check="none satisfy"), _teste(7, 5, 7, check="all")]
    objetos = [_objeto(1, "teste-release"), _objeto(2, "openssl"), _objeto(3, "curl"),
               _objeto(4, "kernel-default"), _objeto(5, "bash")]
    estados = [_estado(1, '<version operation="equals">1.0</version>'),
               _estado(2, '<arch datatype="string" operation="pattern match">(aarch64|x86_64)</arch>'
                          '<evr datatype="evr_string" operation="less than">0:3.0.8-2</evr>'),
               _estado(3, '<signature_keyid operation="equals">aaaa000011112222</signature_keyid>'),
               _estado(4, '<evr datatype="evr_string" operation="less than">0:8.0-1</evr>'),
               _estado(6, '<evr datatype="evr_string" operation="greater than or equal">0:6.0-1</evr>'),
               _estado(7, '<evr datatype="evr_string" operation="less than">0:5.2-1</evr>')]
    defs = [
        _definicao(1, "CVE-2026-0001", _crit(_folha(1), _crit(_folha(2), _folha(3))),
                   cvss3="9.8/CVSS:3.1/AV:N/AC:L", cvss4="9.3/CVSS:4.0/AV:N"),
        _definicao(2, "CVE-2026-0002", _crit(_folha(1), _folha(4)), gravidade="Moderate",
                   cvss3="5.3/CVSS:3.1/AV:N"),
        _definicao(3, "CVE-2026-0003", _crit(_folha(1), _folha(5))),
        _definicao(4, "CVE-2026-0004", _crit(_folha(1), _folha(6))),
        _definicao(5, "CVE-2026-0005", _crit(_folha(1), _folha(7))),
        _definicao(6, "CVE-2026-0006", _crit(_folha(1), _crit(_folha(4), _folha(2),
                                                              operador="OR"))),
    ]
    return _oval(str(tmp_path / "teste.xml.gz"), defs, testes, objetos, estados)


def _inventario(**troca):
    base = {"teste-release": _item("teste-release", "1.0", "1", arch="noarch"),
            "openssl": _item("openssl", "3.0.7", "1"),
            "curl": _item("curl", "8.0", "1"),
            "kernel-default": _item("kernel-default", "5.14", "1"),
            "bash": _item("bash", "5.1", "1")}
    base.update(troca)
    return [v for v in base.values() if v is not None]


def _resultados(oval, itens):
    indice = vulndb.ler_oval(oval)
    achados, nao = vulndb.avaliar_oval(indice, itens)
    return dict((a["definicao"]["cve"], a) for a in achados), nao


def test_leitura_do_oval(oval):
    indice = vulndb.ler_oval(oval)
    assert indice["meta"]["generated"] == "2026-11-25T05:00:00"
    assert len(indice["defs"]) == 6
    d = indice["defs"][0]
    assert d["cve"] == "CVE-2026-0001" and d["gravidade"] == "Important"
    assert d["cvss3"] == 9.8 and d["cvss4"] == 9.3 and d["cvss4_vetor"] == "CVSS:4.0/AV:N"
    assert sum(1 for t in indice["testes"] if t is None) == 1


def test_avaliacao_a_risca(oval):
    achados, nao = _resultados(oval, _inventario())
    # 0006: OR with the openssl branch true.
    assert sorted(achados) == ["CVE-2026-0001", "CVE-2026-0004", "CVE-2026-0005",
                               "CVE-2026-0006"]
    assert nao == 1  # the definition with a test of unknown type
    a = achados["CVE-2026-0001"]
    assert a["categoria"] == "vulneravel"
    assert a["pacotes"] == [{"nome": "openssl", "arch": "x86_64",
                             "instalado": "3.0.7-1", "corrigido_em": "3.0.8-2"}]


def test_versao_corrigida_nao_e_vulneravel(oval):
    achados, _ = _resultados(oval, _inventario(openssl=_item("openssl", "3.0.8", "2"),
                                               bash=_item("bash", "5.2", "1")))
    assert "CVE-2026-0001" not in achados and "CVE-2026-0005" not in achados


def test_arquitetura_fora_do_padrao_nao_casa(oval):
    achados, _ = _resultados(oval, _inventario(openssl=_item("openssl", "3.0.7", "1",
                                                             arch="s390x")))
    assert "CVE-2026-0001" not in achados


def test_produto_ausente_nao_e_vulneravel(oval):
    achados, _ = _resultados(oval, _inventario(**{"teste-release": None}))
    assert achados == {}


def test_chave_de_assinatura_diferente_vai_para_categoria_propria(oval):
    """Medido no Leap 15.3 (25/11/2026): 8 definicoes a risca, 653 relevando a chave."""
    achados, _ = _resultados(oval, _inventario(openssl=_item("openssl", "3.0.7", "1",
                                                             chave="ffff999988887777")))
    assert achados["CVE-2026-0001"]["categoria"] == "assinatura_diferente"


def test_inventario_sem_chave_nao_e_dado_como_chave_diferente(oval):
    itens = [i[:8] for i in _inventario()]  # agent capture without the field
    achados, _ = _resultados(oval, itens)
    assert achados["CVE-2026-0001"]["categoria"] == "assinatura_nao_conferida"


def test_none_satisfy_e_all(oval):
    achados, _ = _resultados(oval, _inventario(**{"kernel-default": _item(
        "kernel-default", "6.4", "1")}))
    assert "CVE-2026-0004" not in achados
    dois_bash = _inventario()
    dois_bash.append(_item("bash", "5.3", "1", arch="i586"))
    achados, _ = _resultados(oval, dois_bash)
    assert "CVE-2026-0005" not in achados  # 'all': one of the bash packages is already fixed


def test_pacote_ausente_torna_o_teste_falso(oval):
    achados, _ = _resultados(oval, _inventario(curl=None))
    assert "CVE-2026-0002" not in achados


def test_or_com_um_ramo_verdadeiro(oval):
    achados, _ = _resultados(oval, _inventario())
    assert "CVE-2026-0006" in achados


# ------------------------------------------------------------------------------
# EPSS, KEV and storage
# ------------------------------------------------------------------------------
def _epss(caminho):
    with gzip.open(caminho, "wt", encoding="utf-8") as arq:
        arq.write("#model_version:v2026.06.15,score_date:2026-11-24T12:00:20Z\n"
                  "cve,epss,percentile\nCVE-2026-0001,0.45,0.99\nCVE-2026-0002,0.001,0.2\n")
    return caminho


def _kev(caminho):
    with open(caminho, "w", encoding="utf-8") as arq:
        json.dump({"catalogVersion": "2026.11.24", "dateReleased": "2026-11-24T17:47:46Z",
                   "count": 1, "vulnerabilities": [
                       {"cveID": "CVE-2026-0005", "dateAdded": "2026-11-20",
                        "dueDate": "2026-12-11", "knownRansomwareCampaignUse": "Known",
                        "vulnerabilityName": "bash x"}]}, arq)
    return caminho


def test_leitura_do_epss_e_do_kev(tmp_path):
    e = vulndb.ler_epss(_epss(str(tmp_path / "e.csv.gz")))
    assert e["meta"]["score_date"] == "2026-11-24T12:00:20Z"
    assert e["scores"]["CVE-2026-0001"] == [0.45, 0.99]
    k = vulndb.ler_kev(_kev(str(tmp_path / "k.json")))
    assert k["cves"]["CVE-2026-0005"]["ransomware"] == "Known"


@pytest.mark.parametrize("tipo, conteudo", [
    ("oval", b"<html>pagina de erro</html>"), ("epss", b"cve,epss\n"),
    ("kev", b'{"outra": 1}'),
])
def test_arquivo_invalido_nao_substitui_a_fonte_boa(tmp_path, oval, tipo, conteudo):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    boa = {"oval": oval, "epss": _epss(str(tmp_path / "e.csv.gz")),
           "kev": _kev(str(tmp_path / "k.json"))}[tipo]
    fontes.importar(tipo, boa, produto="teste" if tipo == "oval" else None)
    antes = fontes.manifesto()
    ruim = tmp_path / "ruim"
    ruim.write_bytes(conteudo)
    with pytest.raises(vulndb.FonteInvalida):
        fontes.importar(tipo, str(ruim), produto="teste" if tipo == "oval" else None)
    assert fontes.manifesto() == antes


def test_importacao_registra_origem_hash_e_atribuicao(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    e = fontes.importar("oval", oval, produto="teste")
    assert e["origem"].startswith("importado de ") and len(e["sha256"]) == 64
    assert "CC-BY-4.0" in e["atribuicao"] and e["conteudo_de"] == "2026-11-25T05:00:00"
    assert fontes.indice("oval-teste")["meta"]["definitions"] == 6


def test_download_passa_pela_mesma_conferencia(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    conteudo = open(oval, "rb").read()
    pedidos = []

    def abrir(url, timeout):
        pedidos.append((url, timeout))
        return io.BytesIO(conteudo)

    e = fontes.baixar("oval", produto="opensuse.leap.15.6", abrir_url=abrir)
    assert pedidos[0][0] == ("https://ftp.suse.com/pub/projects/security/oval/"
                             "opensuse.leap.15.6.xml.gz")
    assert e["origem"].startswith("baixado de https://")
    with pytest.raises(ValueError):
        fontes.baixar("kev", url="http://sem-tls.invalid/kev.json", abrir_url=abrir)
    with pytest.raises(ValueError):
        fontes.baixar("oval", produto="../../etc/passwd", abrir_url=abrir)


def test_download_acima_do_teto_e_recusado(tmp_path, monkeypatch):
    monkeypatch.setattr(vulndb, "TAMANHO_MAXIMO", 10)
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    with pytest.raises(vulndb.FonteInvalida):
        fontes.baixar("kev", abrir_url=lambda url, timeout: io.BytesIO(b"x" * 100))
    assert fontes.manifesto() == {}
    assert not [n for n in os.listdir(str(tmp_path / "vuln")) if n.startswith(".dl-")]


@pytest.mark.parametrize("osr, esperado", [
    ({"id": "opensuse-leap", "version_id": "15.6"}, "opensuse.leap.15.6"),
    ({"id": "sles", "version_id": "15.6"}, "suse.linux.enterprise.15-sp6"),
    ({"id": "sled", "version_id": "15.7"}, "suse.linux.enterprise.15-sp7"),
    ({"id": "sles", "version_id": "15"}, "suse.linux.enterprise.15"),
    ({"id": "sles", "version_id": "16.0"}, "suse.linux.enterprise.16.0"),
    # [F-442, 2026-12-02] Ubuntu now has OVAL (the Canonical one).
    ({"id": "ubuntu", "version_id": "24.04"}, "ubuntu-24.04"),
    ({"id": "opensuse-leap", "version_id": "15.6; rm"}, None),
])
def test_produto_do_oval(osr, esperado):
    assert vulndb.produto_oval(osr) == esperado


def test_prioridade():
    p = vulndb.prioridade
    assert p({"em_uso": [1], "kev": {"x": 1}}) == "imediata"
    assert p({"em_uso": [1], "epss": 0.2}) == "imediata"
    assert p({"em_uso": [1], "cvss3": 7.5}) == "alta"
    assert p({"kev": {"x": 1}}) == "alta"
    assert p({"cvss3": 9.8}) == "planejar"
    assert p({"em_uso": [1], "epss": 0.05, "cvss3": 5.0}) == "planejar"


# ------------------------------------------------------------------------------
# Cruzamento
# ------------------------------------------------------------------------------
def _bloco(itens, uso=None, os_rel=None, gerenciador="rpm"):
    return {"enabled": True, "fields": CAMPOS, "manager": gerenciador,
            "os": os_rel or {"id": "opensuse-leap", "version_id": "15.6"},
            "items": itens, "in_use": uso or {}, "collected_at": 1800000000}


def test_cruzamento_completo(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("oval", oval, produto="opensuse.leap.15.6")
    fontes.importar("epss", _epss(str(tmp_path / "e.csv.gz")))
    fontes.importar("kev", _kev(str(tmp_path / "k.json")))
    uso = {"openssl": {"pids": [10], "n": 1, "exe": False, "apagado": False},
           "bash": {"pids": [1, 2], "n": 2, "exe": True, "apagado": True}}
    r = vulndb.cruzar(_bloco(_inventario(), uso), fontes)
    assert r["situacao"] == "avaliado" and r["produto"] == "opensuse.leap.15.6"
    linhas = dict((l["cve"], l) for l in r["linhas"])
    assert linhas["CVE-2026-0001"]["prioridade"] == "imediata"  # in use + EPSS 0.45
    assert linhas["CVE-2026-0005"]["kev"]["ransomware"] == "Known"
    assert linhas["CVE-2026-0005"]["prioridade"] == "imediata"  # in use + KEV
    assert linhas["CVE-2026-0004"]["prioridade"] == "planejar"
    assert [l["cve"] for l in r["linhas"]][:2] == ["CVE-2026-0001", "CVE-2026-0005"]
    assert r["copias_apagadas"] == [{"pacote": "bash", "pids": [1, 2], "n": 2}]
    assert r["fonte_oval"]["sha256"] and r["fonte_kev"] and r["fonte_epss"]


def test_assinatura_diferente_nao_recebe_prioridade_de_acao(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("oval", oval, produto="opensuse.leap.15.6")
    itens = _inventario(openssl=_item("openssl", "3.0.7", "1", chave="ffff999988887777"))
    uso = {"openssl": {"pids": [10], "n": 1, "exe": True, "apagado": False}}
    r = vulndb.cruzar(_bloco(itens, uso), fontes)
    linha = [l for l in r["linhas"] if l["cve"] == "CVE-2026-0001"][0]
    assert linha["categoria"] == "assinatura_diferente" and linha["prioridade"] == "conferir"
    assert r["linhas"][-1]["prioridade"] == "conferir"


@pytest.mark.parametrize("bloco, trecho", [
    (None, "sem inventario"),
    ({"enabled": False}, "sem inventario"),
    # [F-442] Revised on 2026-12-02: dpkg is now cross-checked; what is missing in a Debian block without a source is
    # its OVAL.
    (_bloco([], gerenciador="dpkg", os_rel={"id": "debian", "version_id": "13"}),
     "OVAL de debian-13 ainda nao obtido"),
    (_bloco([], os_rel={"id": "arch", "version_id": "1"}), "sem fonte OVAL"),
    (_bloco([]), "ainda nao obtido"),
])
def test_cruzamento_diz_o_que_faltou(tmp_path, bloco, trecho):
    r = vulndb.cruzar(bloco, vulndb.Fontes(str(tmp_path / "vazio")))
    assert trecho in r["situacao"] and r["linhas"] == []


# ------------------------------------------------------------------------------
# Agent inventory
# ------------------------------------------------------------------------------
def test_chave_da_assinatura():
    c = packages.chave_da_assinatura
    assert c("RSA/SHA256, Mon Oct 13 11:48:16 2025, Key ID 70af9e8139db7c82") == "70af9e8139db7c82"
    assert c("(none)") == "" and c("") == "" and c("Key ID zz") == ""


def test_saida_do_rpm():
    texto = ("bash\t(none)\t4.4\t150400.27.3.2\tx86_64\tSUSE LLC <https://www.suse.com/>\t"
             "GPL-3.0-or-later\t1772650126\tRSA/SHA256, Mon Oct 13 2025, Key ID 70af9e8139db7c82\n"
             "gpg-pubkey\t(none)\t39db7c82\t5f68629b\t(none)\t(none)\tpubkey\t1\t(none)\n"
             "linha quebrada\n"
             "kmod\t1\t29\t1.1\tx86_64\t(none)\t(none)\tx\t(none)\n")
    itens = packages.ler_saida_rpm(texto)
    assert itens[0] == ["bash", "", "4.4", "150400.27.3.2", "x86_64",
                        "SUSE LLC <https://www.suse.com/>", "GPL-3.0-or-later", 1772650126,
                        "70af9e8139db7c82"]
    assert [i[0] for i in itens] == ["bash", "kmod"]
    assert itens[1][1] == "1" and itens[1][5] == "" and itens[1][7] is None and itens[1][8] == ""


def test_saida_do_dpkg():
    itens = packages.ler_saida_dpkg("libc6\t2.39-0ubuntu8.3\tamd64\tUbuntu Devs\n"
                                    "vim\t2:9.1.0016-1ubuntu7\tamd64\tX\n")
    assert itens[0][:5] == ["libc6", "", "2.39", "0ubuntu8.3", "amd64"]
    assert itens[1][:4] == ["vim", "2", "9.1.0016", "1ubuntu7"]
    assert len(itens[0]) == len(packages.CAMPOS)


def test_donos_lidos_entre_marcadores():
    """Format measured on rpm 4.14.3: owner per line; no owner becomes a message."""
    m = "/tmp/si-marcador-x"
    msg = "file %s is not owned by any package" % m
    saida = "\n".join(["bash", msg, "file /tmp/a is not owned by any package", msg,
                       "glibc", "glibc-32bit", msg])
    assert packages.ler_donos_rpm(["/usr/bin/bash", "/tmp/a", "/lib64/libc.so.6"], saida, m) == {
        "/usr/bin/bash": "bash", "/tmp/a": None, "/lib64/libc.so.6": "glibc"}


def test_resposta_fora_do_formato_nao_atribui_por_palpite():
    m = "/tmp/si-marcador-x"
    saida = "bash\nglibc\n"  # without the marker messages
    assert packages.ler_donos_rpm(["/a", "/b"], saida, m) == {"/a": None, "/b": None}


def test_os_release(tmp_path):
    arq = tmp_path / "os-release"
    arq.write_text('NAME="openSUSE Leap"\nVERSION_ID="15.6"\nID="opensuse-leap"\n'
                   'ID_LIKE="suse opensuse"\nCPE_NAME="cpe:/o:opensuse:leap:15.6"\n# x\n')
    d = packages.ler_os_release(str(arq))
    assert d == {"version_id": "15.6", "id": "opensuse-leap", "id_like": "suse opensuse",
                 "cpe_name": "cpe:/o:opensuse:leap:15.6"}


def test_inventario_desligado_pela_config():
    assert packages.collect_packages({"packages": {"enabled": False}}) == {"enabled": False}


def test_arquivos_em_uso_com_copia_apagada(tmp_path):
    proc = tmp_path / "proc"
    (proc / "42").mkdir(parents=True)
    (proc / "self").mkdir()
    os.symlink("/usr/sbin/sshd (deleted)", str(proc / "42" / "exe"))
    (proc / "42" / "maps").write_text(
        "7f00-7f01 r-xp 0 08:01 1 /usr/lib64/libssl.so.3 (deleted)\n"
        "7f02-7f03 r--p 0 08:01 2 /usr/lib64/libc.so.6\n"
        "7f04-7f05 rw-p 0 00:00 0 [heap]\n"
        "7f06-7f07 r--p 0 00:05 3 /memfd:x (deleted)\n")
    uso = packages.arquivos_em_uso(str(proc))
    assert uso["/usr/sbin/sshd"] == {"pids": {42}, "exe": True, "apagado": True}
    assert uso["/usr/lib64/libssl.so.3"]["apagado"] is True
    assert uso["/usr/lib64/libc.so.6"]["apagado"] is False
    assert not [c for c in uso if c.startswith("/memfd") or c.startswith("[")]


# ------------------------------------------------------------------------------
# SBOM
# ------------------------------------------------------------------------------
def _bloco_sbom():
    return _bloco([_item("openssl", "3.0.7", "1"), _item("openssl", "3.0.7", "1"),
                   _item("lib+x", "1.0", "2", epoch="1")],
                  {"openssl": {"pids": [1], "n": 3, "exe": False, "apagado": False}})


def test_purl():
    p = sbom.purl(_item("lib+x", "1.0", "2", epoch="1"), CAMPOS, "rpm",
                  {"id": "opensuse-leap", "version_id": "15.6"})
    # [AUD-098] Qualifiers sorted by key, as the purl specification requires.
    assert p == "pkg:rpm/opensuse/lib%2Bx@1.0-2?arch=x86_64&distro=opensuse-leap-15.6&epoch=1"
    d = sbom.purl(["vim", "2", "9.1", "1ubuntu7", "amd64", "", "", None, ""], CAMPOS, "dpkg",
                  {"id": "ubuntu", "version_id": "24.04"})
    assert d == "pkg:deb/ubuntu/vim@2%3A9.1-1ubuntu7?arch=amd64&distro=ubuntu-24.04"


def test_cyclonedx():
    doc = sbom.cyclonedx(_bloco_sbom(), {"hostname": "lab", "snap_id": 7}, serial="x")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert doc["serialNumber"] == "urn:uuid:x"
    assert len(doc["components"]) == 2  # the repeated package comes out once
    c = doc["components"][0]
    assert c["purl"].startswith("pkg:rpm/opensuse/openssl@3.0.7-1")
    assert {"name": "sys-inspector:in_use_processes", "value": "3"} in c["properties"]
    assert doc["metadata"]["timestamp"] == "2027-01-15T08:00:00Z"


def test_spdx():
    doc = sbom.spdx(_bloco_sbom(), {"hostname": "lab", "snap_id": 7})
    assert doc["spdxVersion"] == "SPDX-2.3" and doc["dataLicense"] == "CC0-1.0"
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids)) == 3
    assert all(i.replace("SPDXRef-", "").replace("-", "").replace(".", "").isalnum()
               for i in ids)
    contem = [r for r in doc["relationships"] if r["relationshipType"] == "CONTAINS"]
    assert len(contem) == 2


ESQUEMAS = os.environ.get("SI_ESQUEMAS_SBOM", "")


def _validador(arquivo, extras=()):
    jsonschema = pytest.importorskip("jsonschema")
    if not ESQUEMAS or not os.path.isdir(ESQUEMAS):
        pytest.skip("SI_ESQUEMAS_SBOM nao aponta para os esquemas oficiais")
    with open(os.path.join(ESQUEMAS, arquivo), encoding="utf-8") as f:
        esquema = json.load(f)
    loja = {}
    for nome in extras:
        with open(os.path.join(ESQUEMAS, nome), encoding="utf-8") as f:
            parte = json.load(f)
        loja[parte.get("$id", nome)] = parte
        loja[nome] = parte
    resolvedor = jsonschema.RefResolver(base_uri="file:///%s/" % ESQUEMAS.strip("/"),
                                        referrer=esquema, store=loja)
    return jsonschema.Draft7Validator(esquema, resolver=resolvedor)


def test_cyclonedx_valida_no_esquema_oficial():
    v = _validador("bom-1.5.schema.json", ("spdx.schema.json", "jsf-0.82.schema.json"))
    erros = [e.message for e in v.iter_errors(sbom.cyclonedx(_bloco_sbom(), {"hostname": "lab"}))]
    assert erros == []


def test_spdx_valida_no_esquema_oficial():
    v = _validador("spdx-schema.json")
    erros = [e.message for e in v.iter_errors(sbom.spdx(_bloco_sbom(), {"hostname": "lab"}))]
    assert erros == []


# ------------------------------------------------------------------------------
# Vulnerabilities tab (C-151), server and command line
# ------------------------------------------------------------------------------
def _resultado_avaliado(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("oval", oval, produto="opensuse.leap.15.6")
    fontes.importar("epss", _epss(str(tmp_path / "e.csv.gz")))
    fontes.importar("kev", _kev(str(tmp_path / "k.json")))
    uso = {"openssl": {"pids": [10], "n": 1, "exe": False, "apagado": False},
           "bash": {"pids": [20], "n": 1, "exe": True, "apagado": True}}
    itens = _inventario(curl=_item("curl", "8.0", "1", chave="ffff999988887777"))
    return vulndb.cruzar(_bloco(itens, uso), fontes)


class _Arvore(object):
    def __init__(self, escutando):
        self.nodes = dict((pid, type("N", (), {"listening": ["0.0.0.0:443"] if pid in escutando
                                               else []})())
                          for pid in (10, 20))


def test_aba_lista_as_vulnerabilidades_com_uso_rede_e_salto(tmp_path, oval):
    from src.exporters import html_report as hr
    html, n = hr.render_vulnerabilidades(_resultado_avaliado(tmp_path, oval), _Arvore({10}))
    assert n == 4
    linha = [l for l in html.split("<tr class='vuln-linha'") if "CVE-2026-0001" in l][0]
    assert "data-rede='1'" in linha and "data-uso='1'" in linha
    assert "escuta na rede" in linha and "pivotToProcess(this.dataset.pids)" in linha
    assert "data-pids='10'" in linha
    assert "9.3 <span style='color:#a0a0a0'>(v4.0)</span>" in linha
    bash = [l for l in html.split("<tr class='vuln-linha'") if "CVE-2026-0005" in l][0]
    assert "data-kev='1'" in bash and "usa c\xf3pia apagada" in bash
    assert "CC-BY-4.0" in html and "Fontes e crit\xe9rio" in html
    assert "Processos que ainda usam a c\xf3pia apagada" in html


@pytest.mark.parametrize("idioma,partes", [
    ("pt-BR", ["<b>2 vulnerabilidade(s)</b>", "Sem corre\xe7\xe3o publicada: 1", "Defini\xe7\xf5es n\xe3o avaliadas: 3"]),
    ("en", ["<b>2 vulnerability(ies)</b>", "With no fix published: 1", "Definitions not evaluated: 3"])])
def test_cabecalho_da_aba_conta_o_que_nao_tem_correcao(idioma, partes):
    """
    [F-468, F-476] The header said "with a published fix" for every finding, and it was
    never translated. The updateinfo of Fedora and Amazon Linux lists only what was
    already fixed, and the tab says so.
    """
    from src.core import i18n
    from src.exporters import html_report as hr

    def linha(cve, corrigido):
        return {"categoria": "vulneravel", "prioridade": "planejar", "cve": cve,
                "pacotes": [{"nome": "a", "instalado": "1", "corrigido_em": corrigido}]}
    antes = i18n.atual()
    try:
        i18n.definir(idioma)
        base = {"situacao": "avaliado", "nao_avaliadas": 3,
                "linhas": [linha("CVE-2026-1", "2"), linha("CVE-2026-2", "")]}
        ubuntu = hr.render_vulnerabilidades(dict(base, produto="ubuntu-24.04"))[0]
        aviso = i18n.t("Esta fonte so lista o que ja tem correcao: vulnerabilidade sem correcao publicada "
                       "nao aparece aqui.")
        for trecho in partes:
            assert trecho in ubuntu, trecho
        assert aviso not in ubuntu
        for produto in ("fedora-45", "amzn-2023"):
            assert aviso in hr.render_vulnerabilidades(dict(base, produto=produto, linhas=[]))[0]
    finally:
        i18n.definir(antes)


def test_aba_com_milhares_sem_correcao_corta_e_diz_quantas(monkeypatch):
    """
    [F-476] A host with 7,918 vulnerabilities with no fix gave a page of 15.6 MB. What has
    a fix, is urgent or is in the KEV always shows; what is left out is counted.
    """
    from src.exporters import html_report as hr
    monkeypatch.setattr(hr, "MAX_SEM_CORRECAO", 3)

    def linha(n, corrigido="", prio="planejar", kev=None):
        return {"categoria": "vulneravel", "prioridade": prio, "cve": "CVE-2026-%d" % n, "kev": kev,
                "pacotes": [{"nome": nome, "instalado": "1", "corrigido_em": corrigido}
                            for nome in ("kernel", "kernel-core")]}
    linhas = [linha(n) for n in range(10)] + [linha(100, "2"), linha(101, prio="alta"),
                                              linha(102, kev={"dateAdded": "2026-01-01"})]
    html, total = hr.render_vulnerabilidades({"situacao": "avaliado", "produto": "ubuntu-24.04",
                                              "linhas": linhas})
    assert total == 13 and html.count("class='vuln-linha'") == 6
    assert all("data-cve='CVE-2026-%d'" % n in html for n in (0, 2, 100, 101, 102))
    assert "Mais 7 vulnerabilidade(s) sem corre" in html
    assert "kernel, kernel-core <span" in html


def test_aba_sem_avaliacao_diz_o_motivo_e_nao_conta_zero(tmp_path):
    from src.exporters import html_report as hr
    r = vulndb.cruzar(_bloco([]), vulndb.Fontes(str(tmp_path / "vazio")))
    html, n = hr.render_vulnerabilidades(r)
    assert n is None and "ainda nao obtido" in sem_acento(html)
    html, n = hr.render_vulnerabilidades(None)
    assert n is None and "nao avaliadas nesta geracao" in sem_acento(html)


def test_aba_entra_no_relatorio_antes_da_attack(tmp_path, oval):
    from src.exporters import html_report as hr
    from src.exporters.web_assets import HTML_TEMPLATE
    base = HTML_TEMPLATE.format(**dict((k, "") for k in (
        "VERSION", "HOSTNAME", "TIMESTAMP", "CSS_BLOCK", "JS_BLOCK", "LEGEND_HTML",
        "FILTER_BAR_HTML", "BADGE_LEGEND_HTML", "OS_CONTENT", "DISK_CONTENT",
        "NET_CONTENT", "FINDINGS_CONTENT", "FINDINGS_BADGE", "ATTACK_CONTENT",
        "ATTACK_BADGE", "TABLE_ROWS", "LANG", "ICONE", "SIMBOLO")))
    html = hr._com_aba_de_vulnerabilidades(
        base, {"vulnerabilidades": _resultado_avaliado(tmp_path, oval)}, _Arvore(set()))
    assert html.index('data-tab="vulns"') < html.index('data-tab="attack"')
    assert "Vulnerabilidades <span class='tab-count-txt'>(4)</span>" in html
    # Before the process table (the first data-panel="processes" of the template is the controls bar, which sits above
    # the
    # tabs).
    assert html.index('data-panel="vulns"') < html.index(
        '<div class="table-container panel-hidden" data-panel="processes">')
    sem = hr._com_aba_de_vulnerabilidades(base, {}, None)
    assert "(nao avaliado)" in sem


def test_kev_guarda_o_cwe(tmp_path):
    caminho = str(tmp_path / "k.json")
    with open(caminho, "w", encoding="utf-8") as arq:
        json.dump({"vulnerabilities": [{"cveID": "CVE-1", "cwes": ["CWE-642"]}]}, arq)
    assert vulndb.ler_kev(caminho)["cves"]["CVE-1"]["cwes"] == ["CWE-642"]


def test_servidor_cruza_e_guarda_por_versao_da_fonte(tmp_path, oval, monkeypatch):
    from src.controllers import server_controller as srv
    chamadas = []
    original = vulndb.cruzar

    def conta(*a, **k):
        chamadas.append(1)
        return original(*a, **k)

    monkeypatch.setattr(vulndb, "cruzar", conta)
    ctl = type("Ctl", (), {})()
    ctl.db = type("Db", (), {"estado_dir": str(tmp_path)})()
    ctl.config = {}
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("oval", oval, produto="opensuse.leap.15.6")
    bloco = _bloco(_inventario())
    r1 = srv.vulnerabilidades_da_captura(ctl, 7, bloco)
    r2 = srv.vulnerabilidades_da_captura(ctl, 7, bloco)
    assert r1["situacao"] == "avaliado" and r1 is r2 and len(chamadas) == 1
    fontes.importar("kev", _kev(str(tmp_path / "k.json")))   # fonte nova
    r3 = srv.vulnerabilidades_da_captura(ctl, 7, bloco)
    assert len(chamadas) == 2 and r3["fonte_kev"]


def test_servidor_sem_pasta_de_estado_nao_avalia():
    from src.controllers import server_controller as srv
    ctl = type("Ctl", (), {"db": object()})()
    assert srv.vulnerabilidades_da_captura(ctl, 1, {}) is None


def test_indice_recarrega_quando_a_fonte_muda(tmp_path, oval):
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("epss", _epss(str(tmp_path / "e.csv.gz")))
    primeiro = fontes.indice("epss")
    outro = vulndb.Fontes(fontes.pasta)   # outro processo importando
    with gzip.open(str(tmp_path / "e2.csv.gz"), "wt", encoding="utf-8") as arq:
        arq.write("cve,epss,percentile\nCVE-2026-0009,0.5,0.9\n")
    outro.importar("epss", str(tmp_path / "e2.csv.gz"))
    assert "CVE-2026-0009" in fontes.indice("epss")["scores"]
    assert "CVE-2026-0009" not in primeiro["scores"]


def test_linha_de_comando_importa_e_lista(tmp_path, oval, capsys):
    import main
    db = type("Db", (), {"estado_dir": str(tmp_path)})()

    def args(**k):
        base = dict(vuln_baixar=None, vuln_importar=None, vuln_tipo=None,
                    vuln_produto=None, vuln_situacao=False)
        base.update(k)
        return type("A", (), base)()

    assert main.executar_comando_de_vulnerabilidade(args(vuln_importar=oval), db) == 2
    assert main.executar_comando_de_vulnerabilidade(
        args(vuln_importar=oval, vuln_tipo="oval"), db) == 2
    assert main.executar_comando_de_vulnerabilidade(
        args(vuln_importar=oval, vuln_tipo="oval", vuln_produto="opensuse.leap.15.6"), db) == 0
    saida = capsys.readouterr().out
    assert "[OK] oval importado: 6 itens" in saida and "oval-opensuse.leap.15.6" in saida
    ruim = tmp_path / "ruim.json"
    ruim.write_text("{}")
    assert main.executar_comando_de_vulnerabilidade(
        args(vuln_importar=str(ruim), vuln_tipo="kev"), db) == 1


# ------------------------------------------------------------------------------
# Sockets listening at capture time
# ------------------------------------------------------------------------------
TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1
   1: 0100007F:0019 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1
   2: 0A38A8C0:0016 0138A8C0:D1F0 01 00000000:00000000 02:000A3E2B 00000000     0        0 3333 1
"""
TCP6 = """  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4444 1
"""
UDP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5555 2
  2: 0A38A8C0:A1B2 0138A8C0:0035 01 00000000:00000000 00:00000000 00000000     0        0 6666 2
"""


def test_sockets_em_escuta_lidos_do_proc():
    tcp = packages.ler_sockets_em_escuta(TCP, "tcp")
    assert tcp == {"1111": "tcp 0.0.0.0:22", "2222": "tcp 127.0.0.1:25"}   # 01 = conexao
    assert packages.ler_sockets_em_escuta(TCP6, "tcp6") == {"4444": "tcp [::]:22"}
    assert packages.ler_sockets_em_escuta(UDP, "udp") == {"5555": "udp 0.0.0.0:68"}


def test_socket_ligado_ao_processo_pelo_descritor(tmp_path):
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "tcp").write_text(TCP)
    (proc / "net" / "tcp6").write_text(TCP6)
    (proc / "77" / "fd").mkdir(parents=True)
    os.symlink("socket:[1111]", str(proc / "77" / "fd" / "3"))
    os.symlink("socket:[4444]", str(proc / "77" / "fd" / "4"))
    os.symlink("socket:[3333]", str(proc / "77" / "fd" / "5"))  # connection, not listening
    os.symlink("/dev/null", str(proc / "77" / "fd" / "0"))
    assert packages.sockets_em_escuta(str(proc)) == {"77": ["tcp 0.0.0.0:22", "tcp [::]:22"]}


def test_vulnerabilidade_de_pacote_exposto_traz_o_endereco(tmp_path, oval):
    from src.exporters import html_report as hr
    fontes = vulndb.Fontes(str(tmp_path / "vuln"))
    fontes.importar("oval", oval, produto="opensuse.leap.15.6")
    bloco = _bloco(_inventario(), {"openssl": {"pids": [10], "n": 1, "exe": True,
                                               "apagado": False}})
    bloco["listening"] = {"10": ["tcp 0.0.0.0:443"]}
    r = vulndb.cruzar(bloco, fontes)
    linha = [l for l in r["linhas"] if l["cve"] == "CVE-2026-0001"][0]
    assert linha["escuta"] == ["tcp 0.0.0.0:443"]
    html, _ = hr.render_vulnerabilidades(r)
    trecho = [l for l in html.split("<tr class='vuln-linha'") if "CVE-2026-0001" in l][0]
    assert "data-rede='1'" in trecho and "escuta na rede (tcp 0.0.0.0:443)" in trecho
