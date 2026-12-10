# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_controles_e_resposta.py
# DESCRIPTION: C-183, terceira camada: bases de controles (src/core/controls.py)
#              e a aba "Controles e Resposta" do relatorio.
#
#              Os dados sinteticos seguem o formato medido em 2026-11-26 nos
#              arquivos guardados em sys-inspector-feeds/2026-11-26/: JSON do
#              Mappings Explorer (metadata, mapping_objects), planilha do CSF
#              2.0 Reference Tool (aba "CSF 2.0", coluna E com "<base>: <item>")
#              e resposta da API do D3FEND (off_to_def.results.bindings).
#
#              Casos que vieram de defeito medido:
#              - T1014 ausente das duas bases do CTID aparecia como lista vazia,
#                igual a "a base diz que nao ha controle" (fora da base);
#              - tecnica fora do arquivo do D3FEND aparecia como vazia.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import zipfile

import pytest

from src.core import controls, vulndb
from src.core.vulndb import FonteInvalida
from src.exporters import html_report as hr


def _ctid(caminho, objetos, base="nist_800_53"):
    dados = {"metadata": {"attack_version": "16.1", "mapping_framework": base,
                          "mapping_framework_version": "rev5", "last_update": "04/16/2025",
                          "capability_groups": {"CM": "Configuration Management"}},
             "mapping_objects": objetos}
    caminho.write_text(json.dumps(dados), encoding="utf-8")
    return str(caminho)


def _obj(tid, cap, tipo="mitigates"):
    return {"attack_object_id": tid, "capability_id": cap, "capability_description": "d-" + str(cap),
            "capability_group": (cap or "")[:2], "mapping_type": tipo, "status": "complete"}


_PLANILHA = {"Introduction": [("A", "Generated Date", "B", "46352.6")],
             "CSF 2.0": [("A", "Function", "C", "Subcategory", "E", "Informative References"),
                         ("A", "PROTECT (PR): Safeguards", "C", "", "E", ""),
                         ("A", "", "C", "PR.PS-01: Configuration management practices",
                          "E", "SP 800-53 Rev 5.2.0: CM-06\nSP 800-53 Rev 5.1.1: CM-06(01)\n"
                               "ISO/IEC 27001: 2022: Annex A: 8.9\nPCI DSS: 2.2.1\n"
                               "CSF v1.1: PR.IP-1"),
                         ("A", "DETECT (DE): Find", "C", "", "E", ""),
                         ("A", "", "C", "DE.CM-01: Networks are monitored",
                          "E", "SP 800-53 Rev 5.2.0: SI-04\nPCI DSS: 10.2.1")]}


def _xlsx(caminho, abas=_PLANILHA):
    """Planilha minima no formato do CSF 2.0 Reference Tool (texto em linha)."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    z = zipfile.ZipFile(str(caminho), "w")
    folhas, rels = [], []
    for n, (nome, linhas) in enumerate(abas.items(), 1):
        folhas.append('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (nome, n, n))
        rels.append('<Relationship Id="rId%d" Target="worksheets/sheet%d.xml" '
                    'Type="x"/>' % (n, n))
        xml = []
        for r, linha in enumerate(linhas, 1):
            cel = "".join('<c r="%s%d" t="inlineStr"><is><t>%s</t></is></c>'
                          % (linha[i], r, linha[i + 1].replace("&", "&amp;"))
                          for i in range(0, len(linha), 2))
            xml.append('<row r="%d">%s</row>' % (r, cel))
        z.writestr("xl/worksheets/sheet%d.xml" % n,
                   '<worksheet xmlns="%s"><sheetData>%s</sheetData></worksheet>'
                   % (ns, "".join(xml)))
    z.writestr("xl/workbook.xml", '<workbook xmlns="%s" xmlns:r="%s"><sheets>%s</sheets>'
                                  '</workbook>' % (ns, rns, "".join(folhas)))
    z.writestr("xl/_rels/workbook.xml.rels",
               '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
               'relationships">%s</Relationships>' % "".join(rels))
    z.close()
    return str(caminho)


def _resposta_d3fend(*itens):
    def lit(v):
        return {"type": "literal", "value": v}
    return {"off_to_def": {"results": {"bindings": [
        {"def_tech_id": lit(i[0]), "def_tech_label": lit(i[1]), "def_tactic_label": lit(i[2]),
         "off_artifact_label": lit("Kernel Module"), "def_artifact_label": lit("File")}
        for i in itens]}}}


@pytest.fixture
def fontes(tmp_path):
    f = controls.FontesDeControles(str(tmp_path / "controles"))
    f.importar("ctid_80053", _ctid(tmp_path / "n.json", [
        _obj("T1547.006", "CM-06"), _obj("T1547.006", "SI-04"), _obj("T1053", "CM-05"),
        _obj("T1496.002", None, None)]))
    f.importar("ctid_cis", _ctid(tmp_path / "c.json", [_obj("T1547.006", "CIS-13.7")], "cis"))
    f.importar("olir", _xlsx(tmp_path / "o.xlsx"))
    d3 = tmp_path / "d.json"
    d3.write_text(json.dumps({"formato": controls.FORMATO_D3FEND, "obtido_em": "2026-11-26",
                              "tecnicas": {"T1547.006": _resposta_d3fend(
                                  ("D3-FIM", "File Integrity Monitoring", "Detect"),
                                  ("D3-FIM", "File Integrity Monitoring", "Detect"))}}),
                  encoding="utf-8")
    f.importar("d3fend", str(d3))
    return f


def test_identificador_do_80053():
    assert controls.controle_80053("AC-02") == "AC-2"
    assert controls.controle_80053("AC-02(01)") == "AC-2"
    assert controls.controle_80053(" SI-4") == "SI-4"
    assert controls.controle_80053("2022: Annex") is None


def test_ctid_so_ligacoes_mitigates(tmp_path):
    ind = controls.ler_ctid(_ctid(tmp_path / "n.json", [
        _obj("T1", "CM-06"), _obj("T2", "AC-02", "non_mappable"), _obj("T3", None, None)]))
    assert list(ind["por_tecnica"]) == ["T1"]
    assert ind["na_base"] == ["T1", "T2", "T3"]   # citadas, com ou sem controle
    assert ind["meta"]["conteudo_de"] == "04/16/2025"


@pytest.mark.parametrize("conteudo", ['{"x": 1}', "nao json", '{"metadata": {}, '
                                      '"mapping_objects": []}'])
def test_ctid_invalido(tmp_path, conteudo):
    p = tmp_path / "x.json"
    p.write_text(conteudo, encoding="utf-8")
    with pytest.raises(FonteInvalida):
        controls.ler_ctid(str(p))


def test_olir_le_subcategorias_e_referencias(tmp_path):
    ind = controls.ler_olir(_xlsx(tmp_path / "o.xlsx"))
    assert ind["meta"]["conteudo_de"] == "2026-11-26"
    assert ind["por_80053"] == {"CM-6": ["PR.PS-01"], "SI-4": ["DE.CM-01"]}
    sub = ind["subcategorias"]["PR.PS-01"]
    assert sub["funcao"] == "PROTECT (PR)"
    assert sub["refs"]["iso27001"] == ["2022: Annex A: 8.9"]
    assert sub["refs"]["pci"] == ["2.2.1"]


def test_olir_sem_a_aba(tmp_path):
    with pytest.raises(FonteInvalida):
        controls.ler_olir(_xlsx(tmp_path / "o.xlsx", {"Outra": [("A", "x")]}))
    p = tmp_path / "nao.xlsx"
    p.write_bytes(b"PK nao e zip")
    with pytest.raises(FonteInvalida):
        controls.ler_olir(str(p))


def test_d3fend_combinado_e_puro(tmp_path):
    p = tmp_path / "d.json"
    p.write_text(json.dumps({"T1014": _resposta_d3fend(("D3-X", "X", "Harden")),
                             "lixo": {}}), encoding="utf-8")
    ind = controls.ler_d3fend(str(p))
    assert ind["por_tecnica"] == {"T1014": [["D3-X", "X", "Harden", "Kernel Module", "File"]]}
    p.write_text(json.dumps({"tecnicas": {"x": 1}}), encoding="utf-8")
    with pytest.raises(FonteInvalida):
        controls.ler_d3fend(str(p))


def test_cruzamento_com_os_estados(fontes):
    r = controls.cruzar(["T1547.006", "T1053.003", "T1496.002", "T1014"], fontes)
    assert r["situacao"] == "avaliado" and r["nao_avaliado"] == []
    por = dict((l["tecnica"], l) for l in r["tecnicas"])
    a = por["T1547.006"]
    assert a["nist_estado"] == "ligado" and [i[0] for i in a["nist"]] == ["CM-06", "SI-04"]
    assert a["d3fend"] == [["D3-FIM", "File Integrity Monitoring", "Detect", "Kernel Module",
                            "File"]]                                 # repeticao removida
    assert a["csf"] == ["DE.CM-01", "PR.PS-01"] and a["pci"] == ["10.2.1", "2.2.1"]
    assert a["iso27001"] == ["2022: Annex A: 8.9"]
    b = por["T1053.003"]
    assert b["nist_pela_mae"] and b["nist"][0][0] == "CM-05"
    assert b["d3fend_estado"] == "fora da base" and b["d3fend"] is None
    assert por["T1496.002"]["nist_estado"] == "sem controle publicado"
    assert por["T1496.002"]["csf"] == []
    t = por["T1014"]                         # defeito medido: fora das duas bases
    assert t["nist_estado"] == t["cis_estado"] == "fora da base"
    assert t["nist"] is None and t["csf"] is None and t["pci"] is None


def test_sem_bases_e_sem_tecnicas(tmp_path):
    vazio = controls.FontesDeControles(str(tmp_path / "vazio"))
    r = controls.cruzar(["T1014"], vazio)
    assert "nenhuma base" in r["situacao"]
    assert r["tecnicas"][0]["nist_estado"] == "nao avaliado"
    assert r["tecnicas"][0]["csf"] is None
    assert controls.cruzar([], vazio)["situacao"] == "captura sem tecnica ATT&CK"


def test_tipos_nao_se_misturam_com_os_de_vulnerabilidade(tmp_path):
    with pytest.raises(ValueError):
        controls.FontesDeControles(str(tmp_path)).chave("oval", "x")
    with pytest.raises(ValueError):
        vulndb.Fontes(str(tmp_path)).chave("ctid_80053")
    assert vulndb.Fontes.chave("oval", "opensuse.leap.15.6") == "oval-opensuse.leap.15.6"


def test_arquivo_invalido_nao_apaga_a_base_boa(fontes, tmp_path):
    antes = fontes.manifesto()["ctid_80053"]["sha256"]
    ruim = tmp_path / "ruim.json"
    ruim.write_text("{}", encoding="utf-8")
    with pytest.raises(FonteInvalida):
        fontes.importar("ctid_80053", str(ruim))
    assert fontes.manifesto()["ctid_80053"]["sha256"] == antes
    assert fontes.indice("ctid_80053")["por_tecnica"]


class _Resposta(object):
    def __init__(self, corpo):
        self._b = io.BytesIO(corpo)

    def read(self, n):
        return self._b.read(n)


def test_baixar_d3fend_um_pedido_por_tecnica(tmp_path):
    pedidos = []

    def abrir(url, timeout=None):
        pedidos.append(url)
        return _Resposta(json.dumps(_resposta_d3fend(("D3-A", "A", "Detect"))).encode())

    f = controls.FontesDeControles(str(tmp_path / "c"))
    e = f.baixar("d3fend", abrir_url=abrir, tecnicas=["T1014", "T1053.003"])
    assert pedidos == ["https://d3fend.mitre.org/api/offensive-technique/attack/T1014.json",
                       "https://d3fend.mitre.org/api/offensive-technique/attack/T1053.003.json"]
    assert e["itens"] == 2 and "MITRE" in e["atribuicao"]
    with pytest.raises(ValueError):
        f.baixar("d3fend", url="http://x/{tecnica}", abrir_url=abrir)


def test_download_sai_com_user_agent_proprio(tmp_path, monkeypatch):
    """
    Defeito medido em 2026-11-26: o csrc.nist.gov respondeu 403 ao User-Agent
    padrao do urllib, e o --controles-baixar falhou na planilha do NIST.
    """
    import urllib.request
    vistos = []

    class Abridor(object):
        """Substitui o abridor do urllib; guarda o cabecalho de cada pedido."""

        def open(self, pedido, timeout=None):
            vistos.append(pedido.get_header("User-agent") if hasattr(pedido, "get_header")
                          else None)
            return _Resposta(b"{}")

    # Desde AUD-094 o pedido sai por build_opener (redirecionamento so https).
    monkeypatch.setattr(urllib.request, "build_opener", lambda *tratadores: Abridor())
    with pytest.raises(FonteInvalida):            # "{}" nao e mapeamento; so o pedido importa
        controls.FontesDeControles(str(tmp_path / "c")).baixar("ctid_80053")
    with pytest.raises(FonteInvalida):
        vulndb.Fontes(str(tmp_path / "v")).baixar("kev")
    assert vistos == [vulndb.user_agent()] * 2
    assert vistos[0].startswith("sys-inspector/")


def test_lista_para_o_d3fend_inclui_as_tecnicas_mae():
    ids = controls.tecnicas_para_d3fend()
    assert "T1053.003" in ids and "T1053" in ids and len(ids) == len(set(ids))


def test_lgpd_e_referencia_propria():
    ref = controls.referencia_lgpd()
    assert ref["propria"] is True and ref["url"].startswith("https://www.planalto.gov.br/")
    assert any(i["local"] == "art. 48, par. 1, VI" and i["literal"] for i in ref["itens"])


def _base():
    from src.exporters.web_assets import HTML_TEMPLATE
    return HTML_TEMPLATE.format(**dict((k, "") for k in (
        "VERSION", "HOSTNAME", "TIMESTAMP", "CSS_BLOCK", "JS_BLOCK", "LEGEND_HTML",
        "FILTER_BAR_HTML", "BADGE_LEGEND_HTML", "OS_CONTENT", "DISK_CONTENT",
        "NET_CONTENT", "FINDINGS_CONTENT", "FINDINGS_BADGE", "ATTACK_CONTENT",
        "ATTACK_BADGE", "TABLE_ROWS", "LANG", "ICONE", "SIMBOLO")))


def test_aba_no_relatorio(fontes):
    r = controls.cruzar(["T1547.006", "T1014"], fontes)
    html = hr._com_aba_de_coleta(_base(), {})
    html = hr._com_aba_de_controles(html, {"controles": r})
    assert (html.index('data-tab="coleta"') < html.index('data-tab="controles"')
            < html.index('data-tab="attack"'))
    # [AUD-215] Rotulo pelo catalogo: o acento vem do pt-BR, nao de entidade.
    assert "Controles e Resposta <span class='tab-count-txt'>(2 t\u00e9cnicas)" in html
    painel = html.split('data-panel="controles">', 1)[1]
    assert "D3-FIM File Integrity Monitoring" in painel and "CM-06" in painel
    assert "a base nao cita esta tecnica" in painel               # T1014
    assert "referencia da ferramenta" in painel and "Apache License 2.0" in painel
    assert "<details class='det-recolhido'>" in painel              # D-044


def test_tecnica_defensiva_uma_vez_com_os_artefatos():
    """Visto em 2026-11-26 na .161: "D3-DF Decoy File" repetido por artefato."""
    linha = {"tecnica": "T1014", "d3fend": [
        ["D3-DF", "Decoy File", "Deceive", "Kernel Module", "File"],
        ["D3-DF", "Decoy File", "Deceive", "Shared Library File", "File"],
        ["D3-FIM", "File Integrity Monitoring", "Detect", "Kernel Module", "File"]],
        "d3fend_estado": "ligado", "nist": None, "nist_estado": "fora da base",
        "cis": None, "cis_estado": "fora da base", "csf": None}
    bloco = hr._bloco_da_tecnica(linha, {})
    assert bloco.count("D3-DF Decoy File") == 1
    assert "(pelo artefato Kernel Module, Shared Library File)" in bloco
    # Visto no mesmo dia: com as bases guardadas, a T1014 dizia "nao avaliado".
    assert "sem controle do SP 800-53 para esta tecnica" in bloco
    assert "nao avaliado" not in bloco


def test_aba_nao_avaliada():
    html = hr._com_aba_de_controles(_base(), {})
    assert "Controles e Resposta <span class='tab-count-txt'>(n\u00e3o avaliado)" in html
    html = hr._com_aba_de_controles(_base(), {"controles": controls.cruzar(
        ["T1014"], None)})
    # [AUD-215] O "(nao avaliado)" sai acentuado pelo catalogo pt-BR.
    from src.core.i18n import sem_acento
    assert "(nao avaliado)" in sem_acento(html) and "nao guardada no servidor" in html


def test_servidor_falha_vira_situacao(monkeypatch):
    from src.controllers import server_controller as srv

    def quebra(*_a):
        raise RuntimeError("x")
    monkeypatch.setattr(controls, "cruzar", quebra)
    r = srv.controles_da_captura(object(), [{"technique": "T1014"}])
    assert r["situacao"].startswith("falha ao avaliar") and r["tecnicas"] == []


def test_linha_de_comando_incompleta(tmp_path, capsys):
    import main as m

    class Args(object):
        controles_importar = str(tmp_path / "x.json")
        controles_tipo = None
        controles_baixar = False
        controles_situacao = False

    class Db(object):
        estado_dir = str(tmp_path)
    assert m.executar_comando_de_controles(Args(), Db()) == 2
    assert "--controles-tipo" in capsys.readouterr().out
