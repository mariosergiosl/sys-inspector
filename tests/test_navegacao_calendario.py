# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_navegacao_calendario.py
# DESCRIPTION: [F-495] [F-253] [F-363] Navigation of the 2.1.0 design (D-070):
#              comparison of any two captures, calendar with two tabs, breadcrumb,
#              go to date and time, most severe capture of the day.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
"""
Navigation of the 2.1.0 design (D-070): the comparison of any two captures (F-495),
the calendar with two tabs, the breadcrumb, "Ir para data e hora" and the most severe
capture of the day (F-253, F-363).
"""
import datetime
import io
import os
import time

from src.controllers import server_controller as sc
from src.core import calendario

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte():
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"), encoding="utf-8") as fh:
        return fh.read()


def _ts(texto):
    return time.mktime(datetime.datetime.strptime(texto, "%Y-%m-%d %H:%M:%S").timetuple())


# --- F-495: comparison beyond the 100 most recent ---

def _historico():
    # Most recent first, as the database returns it.
    return [
        {"id": 30, "timestamp": _ts("2026-12-22 15:00:00"), "capture_type": "chaos"},
        {"id": 20, "timestamp": _ts("2026-12-22 14:30:00"), "capture_type": "full"},
        {"id": 10, "timestamp": _ts("2026-12-22 14:00:00"), "capture_type": "full"},
    ]


def test_captura_no_instante_pega_a_anterior_ou_igual(tmp_path):
    db, ids = _com_capturas(tmp_path, ["2026-12-22 14:00:00", "2026-12-22 14:30:00", "2026-12-22 15:00:00"])
    assert db.capture_at(A, _ts("2026-12-22 14:45:00")) == ids[1]
    assert db.capture_at(A, _ts("2026-12-22 14:30:00")) == ids[1]
    # Before the first capture, the first one.
    assert db.capture_at(A, _ts("2026-12-21 08:00:00")) == ids[0]
    assert db.capture_at("another-host", _ts("2026-12-22 14:45:00")) is None


def test_instante_do_formulario_aceita_com_e_sem_segundos():
    assert sc.instante_do_formulario("2026-12-22T14:30") == _ts("2026-12-22 14:30:00")
    assert sc.instante_do_formulario("2026-12-22T14:30:05") == _ts("2026-12-22 14:30:05")
    assert sc.instante_do_formulario("ontem") is None
    assert sc.instante_do_formulario("") is None


def test_antes_do_cenario_so_para_captura_de_cenario():
    hist = _historico()
    assert sc.captura_antes_do_cenario(hist, hist[0])["id"] == 20
    assert sc.captura_antes_do_cenario(hist, hist[1]) is None


def test_atalhos_de_comparacao_com_texto():
    hist = _historico()
    html = sc.atalhos_de_comparacao("u1", hist[0], hist, "x")
    assert "/diff/u1?a=20&amp;b=30" in html and ">&#8646; Comparar</a>" in html
    # The oldest has no previous one: no "Comparar", the list link stays.
    html = sc.atalhos_de_comparacao("u1", hist[2], hist, "x")
    assert "atalho-comparar" not in html and "/history/u1" in html


def test_historico_e_diff_aceitam_dia_e_data_e_hora():
    fonte = _fonte()
    hist = fonte.split("    def _serve_history(")[1].split("\n    def ")[0]
    assert "_RE_DIA.match(dia_h)" in hist
    assert "comparar com a anterior" in hist
    diff = fonte.split("    def _serve_diff(")[1].split("\n    def ")[0]
    assert "a_quando" in diff and "b_quando" in diff and "capture_at(" in diff


# --- F-253 / F-363: menu, tabs, breadcrumb, most severe of the day ---

def test_menu_tem_manager_e_um_calendario():
    rotulos = [r for _i, _d, r in sc._NAVEGACAO]
    assert rotulos[0] == "Manager"
    assert "Calendario" in rotulos
    assert "Linha do tempo" not in rotulos and "Capturas / Coletas" not in rotulos
    # The timeline is a tab of the calendar: the menu marks the calendar on it.
    assert "navlink atual' href='/calendario'" in sc._barra_navegacao("/timeline")


def test_abas_do_calendario_mantem_o_host():
    html = sc.abas_capturas_e_eventos("eventos", "u1")
    assert "/calendario?agent=u1" in html and "/timeline?agent=u1" in html
    assert html.count("aria-current='page'") == 1
    assert "btn btn-ativo' href='/timeline" in html


def test_trilha_host_dia_hora_captura_e_ir_para_data():
    cap = {"id": 42, "timestamp": _ts("2026-12-22 14:05:09")}
    html = sc.trilha_da_captura("u1", "srv01", cap)
    assert ">srv01</a>" in html
    # Readable on the executive page, which has no link color of its own.
    assert html.count(sc._COR_LINK_TRILHA) == 3
    assert "/calendario?agent=u1&amp;dia=2026-12-22" in html
    assert "/timeline?agent=u1&amp;dia=2026-12-22&amp;hora=14' style='%s'>14h" % sc._COR_LINK_TRILHA in html
    assert "#42 14:05:09" in html
    assert "name='quando'" in html and "value='2026-12-22T14:05:09'" in html


def test_relatorio_e_executivo_usam_a_trilha():
    fonte = _fonte()
    assert "trilha_da_captura(agent_uuid, _nome_do_host(controller, agent_uuid), escolhido, referencia)" in fonte
    execu = fonte.split("    def _serve_executivo(")[1].split("\n    def ")[0]
    assert "self._com_menu(" in execu and "trilha_da_captura(" in execu
    assert 'instante_do_formulario((args.get("quando")' in fonte


def test_no_inicio_do_corpo():
    assert sc.no_inicio_do_corpo("<html><body class='x'><p>a</p>", "<nav/>") == \
        "<html><body class='x'><nav/><p>a</p>"
    assert sc.no_inicio_do_corpo("<p>a</p>", "<nav/>") == "<nav/><p>a</p>"


def _item(ident, hora, tipo, criticos=0, altos=0, agente="u1"):
    sev = {s: 0 for s in calendario.SEVERIDADES}
    sev[calendario.SEVERIDADES[0]] = criticos
    sev[calendario.SEVERIDADES[1]] = altos
    momento = _ts("2026-12-22 %s" % hora)
    return {"id": ident, "agent_uuid": agente, "host": "srv01", "captured_at": momento,
            "collected_at": momento + 2, "atraso": 2.0, "capture_type": tipo, "sev": sev,
            "captura_estimada": False, "relevante": (criticos, altos), "fora_do_padrao": False,
            "mudou": True, "lacuna_antes": False, "anterior_sev": None}


def test_lista_do_dia_destaca_a_mais_grave_e_o_cenario():
    itens = [_item(1, "10:00:00", "full"), _item(2, "10:10:00", "full", altos=1),
             _item(3, "10:20:00", "chaos", criticos=2)]
    html = calendario.render_lista_do_dia(
        datetime.date(2026, 12, 22), itens, lambda t: t, lambda u, i: "/agent/%s?capture=%s" % (u, i),
        link_diff=lambda u, a, b: "/diff/%s?a=%s&amp;b=%s" % (u, a, b))
    assert "Captura mais grave do dia:" in html
    destaque = html.split("cal-mais-grave")[1].split("cal-cenario-do-dia")[0]
    assert "/agent/u1?capture=3" in destaque
    assert "relatorio do cenario" in html
    assert "comparar com antes do cenario" in html and "/diff/u1?a=2&amp;b=3" in html
    # Each row compares with the previous capture of the same host; the first has none.
    assert "/diff/u1?a=1&amp;b=2" in html
    assert html.count("comparar com a anterior") == 2


def test_lista_do_dia_sem_achado_nao_inventa_destaque():
    itens = [_item(1, "10:00:00", "full")]
    html = calendario.render_lista_do_dia(datetime.date(2026, 12, 22), itens, lambda t: t,
                                          lambda u, i: "/x")
    assert "Captura mais grave do dia" not in html
    assert "comparar com a anterior" not in html


# --- Routes, with a database: list of a day and the previous of its first row ---

from tests.test_etiquetas import A, _banco, _pedido  # noqa: E402
from tests.test_idioma_e_relatorio_executivo import servidor  # noqa: E402,F401 (fixture)


def _com_capturas(tmp_path, instantes):
    db = _banco(tmp_path)
    for _ in instantes:
        db.insert_snapshot({"x": 1}, agent_uuid=A)
    conn = db._get_conn()
    ids = [r[0] for r in conn.execute("SELECT id FROM snapshots ORDER BY id")]
    for ident, quando in zip(ids, instantes):
        conn.execute("UPDATE snapshots SET timestamp=? WHERE id=?", (_ts(quando), ident))
    conn.commit()
    conn.close()
    return db, ids


def test_lista_do_dia_mostra_so_o_dia_e_compara_o_primeiro_com_o_dia_anterior(servidor, tmp_path):  # noqa: F811
    db, ids = _com_capturas(tmp_path, ["2026-12-21 23:50:00", "2026-12-22 08:00:00", "2026-12-22 09:00:00"])
    servidor.controller.db = db
    servidor.controller.decrypt = lambda _blob: None
    r, html = _pedido(servidor, "GET", "/history/%s?dia=2026-12-22" % A)
    assert r.status == 200
    assert "/agent/%s?capture=%d" % (A, ids[0]) not in html
    # The first row of the day compares with the capture of the day before.
    assert "a=%d&b=%d" % (ids[0], ids[1]) in html
    assert "nenhuma anterior" not in html
    r, html = _pedido(servidor, "GET", "/history/%s?dia=2026-12-20" % A)
    assert r.status == 404 and "nesse dia" in html


def test_comparacao_por_data_e_hora_resolve_as_capturas(servidor, tmp_path):  # noqa: F811
    db, ids = _com_capturas(tmp_path, ["2026-12-22 08:00:00", "2026-12-22 09:00:00"])
    pedidas = []
    original = db.get_snapshot_details
    db.get_snapshot_details = lambda ident: pedidas.append(ident) or original(ident)
    servidor.controller.db = db
    servidor.controller.decrypt = lambda _blob: None
    # Without ids nor dates, the comparison asks for the two captures.
    assert _pedido(servidor, "GET", "/diff/%s" % A)[0].status == 400
    r, _html = _pedido(servidor, "GET", "/diff/%s?a_quando=2026-12-22T08:30&b_quando=2026-12-22T09:30" % A)
    # Each date became the capture at or before it; the test bundle does not decrypt.
    assert pedidas == [ids[0], ids[1]]
    assert r.status == 404


# --- Defects seen on 2026-12-22 checking the screens against the .161 database ---

def test_instante_digitado_vale_o_segundo_inteiro(tmp_path):
    """The list shows 06:58:36 for a capture stored at 06:58:36.4; typing that time must open it."""
    db, ids = _com_capturas(tmp_path, ["2026-12-12 06:58:08", "2026-12-12 06:58:36"])
    conn = db._get_conn()
    conn.execute("UPDATE snapshots SET timestamp = timestamp + 0.4")
    conn.commit()
    conn.close()
    assert db.capture_at(A, _ts("2026-12-12 06:58:36")) == ids[1]
    assert db.capture_at(A, _ts("2026-12-12 06:58:35")) == ids[0]


def test_antes_do_cenario_some_quando_repete_o_comparar():
    hist = [{"id": 30, "timestamp": _ts("2026-12-22 15:00:00"), "capture_type": "chaos"},
            {"id": 20, "timestamp": _ts("2026-12-22 14:30:00"), "capture_type": "full"}]
    html = sc.atalhos_de_comparacao("u1", hist[0], hist, "x")
    assert "atalho-comparar" in html and "atalho-antes-do-cenario" not in html
    # With a scenario capture in between, the two buttons lead to different pairs.
    hist.insert(1, {"id": 25, "timestamp": _ts("2026-12-22 14:45:00"), "capture_type": "chaos"})
    html = sc.atalhos_de_comparacao("u1", hist[0], hist, "x")
    assert "a=25&amp;b=30" in html and "a=20&amp;b=30" in html


def test_trilha_usa_o_instante_da_captura_quando_existe():
    cap = {"id": 42, "timestamp": _ts("2026-12-12 06:18:34")}
    html = sc.trilha_da_captura("u1", "srv01", cap, _ts("2026-12-12 06:18:26"))
    assert "#42 06:18:26" in html and "06:18:34" not in html
    html = sc.calendario_e_eventos_da_hora("u1", cap, "x", _ts("2026-12-12 05:59:58"))
    assert "hora=5" in html


# --- AUD-264 and AUD-267 ---

def test_busca_pontual_usa_o_indice_do_agente(tmp_path):
    """One row by (agent, timestamp), not the whole history of the host."""
    db, ids = _com_capturas(tmp_path, ["2026-12-22 08:00:00", "2026-12-22 09:00:00"])
    conn = db._get_conn()
    plano = " ".join(str(tuple(r)) for r in conn.execute(
        "EXPLAIN QUERY PLAN SELECT id FROM snapshots WHERE agent_uuid = ? AND timestamp < ? "
        "ORDER BY timestamp DESC LIMIT 1", (A, 1)))
    conn.close()
    assert "idx_snap_agent_ts" in plano and "TEMP B-TREE" not in plano
    assert db.capture_times(A, ids) == {ids[0]: _ts("2026-12-22 08:00:00"), ids[1]: _ts("2026-12-22 09:00:00")}
    assert db.capture_times("another-host", ids) == {}
    fonte = _fonte()
    for rota in ("_serve_diff", "_serve_detalhe", "_grava_referencia"):
        corpo = fonte.split("    def %s(" % rota)[1].split("\n    def ")[0]
        assert "get_history(0, time.time(), agent_filter=ref_agent)" not in corpo
        assert "capture_times(" in corpo, rota


def test_links_da_lista_do_dia_escapam_o_agente():
    corpo = _fonte().split("    def _serve_calendario(")[1].split("\n    def ")[0]
    assert '"/diff/%s?a=%s&amp;b=%s" % (urlparse.quote(str(u), safe=""), a, b)' in corpo
    assert '"/agent/%s?capture=%s" % (urlparse.quote(str(u), safe=""), i)' in corpo
