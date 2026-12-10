# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_coleta_e_custodia.py
# DESCRIPTION: C-183, primeira camada: catalogo de normas de coleta e custodia
#              (src/core/standards.py) e a aba "Coleta e Custodia" do relatorio.
#
#              Cada requisito e medido na captura nos tres estados da D-020
#              (atendido, com problema, nao medido); o catalogo so cita norma
#              que existe nele, com endereco https, e todo requisito cita ao
#              menos uma norma.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core import standards as st
from src.exporters import html_report as hr


def _captura(**extra):
    base = {
        "agent_uuid": "8b558fcf-0799-4b1c-ae41-25932169077a",
        "os": {"hostname": "obsworker", "fqdn": "obsworker.lab"},
        "generated": "2026-11-25 16:25:59",
        "clock_measured": True, "clock_offset": 0.002,
        "processes": [{"pid": 1}],
        "net": {"routes": [{"dest": "0.0.0.0"}], "arp": [], "interfaces": [{"name": "eth0"}]},
        "collector_outcome": [{"coletor": "eBPF probes", "situacao": "concluido"},
                              {"coletor": "persistence", "situacao": "concluido"}],
        "custody_capture": {
            "record": {"digest": "a" * 64, "agent_key_fingerprint": "fp1",
                       "machine_id": "m1", "boot_id": "b1", "collector_version": "1.4.1",
                       "captured_at_utc": "2026-11-25T19:25:59Z", "case_id": "LAB-1",
                       "operator": "teste"},
            "check": {"conteudo": "ok", "elo": "ok", "problemas": []}},
        "capture_type": "full",
    }
    base.update(extra)
    return base


def _estados(data):
    return dict((l["id"], l["estado"]) for l in st.avaliar_coleta(data))


def test_captura_completa():
    e = _estados(_captura())
    assert e["identificacao"] == e["relogio"] == e["integridade"] == st.ATENDIDO
    assert e["volatilidade"] == e["coletores"] == e["metodo"] == st.ATENDIDO
    # Propriedade de projeto e registro de acesso: nao ha medicao por captura.
    assert e["alteracao"] == e["acesso"] == st.NAO_MEDIDO


@pytest.mark.parametrize("extra, requisito, estado", [
    ({"clock_measured": False}, "relogio", st.NAO_MEDIDO),
    ({"clock_offset": 12.5}, "relogio", st.PROBLEMA),
    ({"custody_capture": {}}, "integridade", st.NAO_MEDIDO),
    ({"custody_capture": {"record": {"digest": "x"}, "check": None}}, "integridade",
     st.NAO_MEDIDO),
    ({"custody_capture": {"record": {"digest": "x"},
                          "check": {"problemas": ["o elo nao aponta"]}}},
     "integridade", st.PROBLEMA),
    ({"eventos_perdidos": 37}, "volatilidade", st.ATENCAO),
    ({"processes": []}, "volatilidade", st.NAO_MEDIDO),
    ({"collector_outcome": [{"coletor": "rootkit", "situacao": "falhou"}]}, "coletores",
     st.PROBLEMA),
    ({"collector_outcome": None}, "coletores", st.NAO_MEDIDO),
    ({"capture_type": "chaos"}, "alteracao", st.ATENCAO),
    ({"collector_outcome": [{"coletor": "yara_arquivos", "situacao": "nao executado"}]},
     "coletores", st.ATENCAO),
    ({"collector_outcome": [{"coletor": "a", "situacao": "nao executado"},
                            {"coletor": "b", "situacao": "recusado"}]}, "coletores", st.PROBLEMA),
    ({"agent_uuid": None, "os": {}, "custody_capture": {}}, "identificacao", st.NAO_MEDIDO),
    # AUD-090: conteudo nao conferido por falta da chave do analista nao e "atendido".
    ({"custody_capture": {"record": {"digest": "x"},
                          "check": {"conteudo": "nao conferido (sem a chave do analista)",
                                    "elo": "ok", "problemas": []}}},
     "integridade", st.NAO_MEDIDO),
    ({"custody_capture": {"record": {"digest": "x"},
                          "check": {"conteudo": "ok", "elo": "primeira captura",
                                    "problemas": []}}},
     "integridade", st.ATENDIDO),
    # AUD-090: medido sem valor nao e desvio zero; rede ausente nao cumpre a ordem.
    ({"clock_offset": None}, "relogio", st.NAO_MEDIDO),
    ({"net": {}}, "volatilidade", st.NAO_MEDIDO),
])
def test_cada_estado_medido(extra, requisito, estado):
    assert _estados(_captura(**extra))[requisito] == estado


def test_integridade_nao_afirma_assinatura_conferida():
    """AUD-090: o servidor so tem a impressao digital; a assinatura nao e conferida."""
    from src.core.custody import ASSINATURA_NAO_CONFERIDA
    cap = _captura()
    cap["custody_capture"]["check"]["assinatura"] = ASSINATURA_NAO_CONFERIDA
    d = dict((l["id"], l["detalhe"]) for l in st.avaliar_coleta(cap))["integridade"]
    assert "assinado pela chave" not in d and "conferido na gravacao" not in d
    assert "assinatura: nao conferida" in d and "elo com a anterior: ok" in d


def test_detalhe_diz_o_que_foi_medido():
    d = dict((l["id"], l["detalhe"]) for l in st.avaliar_coleta(_captura(eventos_perdidos=3)))
    assert "3 evento(s) descartado(s) pelo kernel" in d["volatilidade"]
    assert "desvio medido de 0.002 s" in d["relogio"]
    assert "machine-id m1" in d["identificacao"]
    assert "caso LAB-1" in d["metodo"]


def test_medicao_que_falha_vira_nao_medido(monkeypatch):
    def quebra(_data):
        raise RuntimeError("x")
    req = dict(st.REQUISITOS_DE_COLETA[0], medir=quebra)
    monkeypatch.setattr(st, "REQUISITOS_DE_COLETA", (req,))
    linha = st.avaliar_coleta(_captura())[0]
    assert linha["estado"] == st.NAO_MEDIDO and "falha ao medir" in linha["detalhe"]


def test_catalogo_integro():
    for req in st.REQUISITOS_DE_COLETA:
        assert req["refs"], req["id"]
        for norma, local, trecho in req["refs"]:
            assert norma in st.NORMAS and local and trecho, (req["id"], norma)
    for chave, n in st.NORMAS.items():
        assert n["url"].startswith("https://") and n["base"], chave


def test_aba_no_relatorio():
    from src.exporters.web_assets import HTML_TEMPLATE
    base = HTML_TEMPLATE.format(**dict((k, "") for k in (
        "VERSION", "HOSTNAME", "TIMESTAMP", "CSS_BLOCK", "JS_BLOCK", "LEGEND_HTML",
        "FILTER_BAR_HTML", "BADGE_LEGEND_HTML", "OS_CONTENT", "DISK_CONTENT",
        "NET_CONTENT", "FINDINGS_CONTENT", "FINDINGS_BADGE", "ATTACK_CONTENT",
        "ATTACK_BADGE", "TABLE_ROWS", "LANG", "ICONE", "SIMBOLO")))
    html = hr._com_aba_de_coleta(base, _captura(eventos_perdidos=2))
    assert html.index('data-tab="coleta"') < html.index('data-tab="attack"')
    assert "(1 aviso(s))" in html
    painel = html.split('data-panel="coleta">', 1)[1]
    assert "RFC 3227" in painel and "art. 158-A" in painel
    assert "Nao e declaracao de conformidade juridica" in painel
    assert "<details class='det-recolhido'>" in painel   # D-044
