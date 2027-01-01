# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_captura_hostil_no_servidor.py
# DESCRIPTION: A compromised host keeps valid agent credentials, so the server
#              must survive any capture it sends. Covers the 2026-12-12 audit
#              findings on the server side:
#                REV-001  a text "pid" inside a process became script in the report
#                REV-002  a text value in a numeric process field (or in the package
#                         usage block) stopped the whole report or page
#                REV-022  text in the clear metrics or findings summary blanked the
#                         panel, the history and three reports for every host
#                REV-029  any of these failures showed "no capture received yet"
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import tempfile

import pytest

from src.collectors.process_tree import ProcessNode, ProcessTree
from src.core.entrada_do_agente import (reconstruir_arvore, sanear_metricas,
                                        sanear_resumo_achados)

MARCA = "<si-x a='1'>"
PID_HOSTIL = "1);alert(document.domain)//"

NUMERIC_FIELDS = ("cpu_usage_pct", "tcp_retrans", "io_ops_count", "rss", "vsz", "nice",
                  "anomaly_score", "read_bytes_delta", "net_tx_bytes", "io_latency_tot",
                  "tree_read", "tree_net_tx")


def _inventory():
    """Smallest inventory generate_report accepts."""
    return {"os": {"hostname": "lab", "fqdn": "lab.test", "distro": "Linux", "kernel": "6"},
            "hw": {}, "net": {}, "storage": {"mounts": {}}, "generated": "2026-12-12 10:00",
            "agent_uuid": "11111111-2222-3333-4444-555555555555", "findings": []}


def _capture(**fields):
    """Capture with PID 1 and PID 100; fields go into PID 100."""
    processo = {"ppid": 1, "cmd": "/usr/bin/worker", "uid": 0}
    processo.update(fields)
    return {"processes": {"1": {"ppid": 0, "cmd": "/usr/lib/systemd/systemd", "uid": 0},
                          "100": processo}}


def _render(tree):
    """Generates the full report; returns (generated, html)."""
    from src.exporters.html_report import generate_report
    fd, caminho = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        gerado = generate_report(_inventory(), tree, caminho, "test")
        with io.open(caminho, encoding="utf-8") as fh:
            return gerado, fh.read()
    finally:
        os.unlink(caminho)


# ------------------------------------------------------------------------------
# REV-001: the PID comes only from the dictionary key
# ------------------------------------------------------------------------------
def test_text_pid_inside_the_process_does_not_replace_the_key():
    tree = reconstruir_arvore(_capture(pid=PID_HOSTIL), ProcessTree, ProcessNode)
    assert tree.nodes[100].pid == 100
    assert isinstance(tree.nodes[100].pid, int)


def test_text_pid_never_reaches_the_report_as_script():
    tree = reconstruir_arvore(_capture(pid=PID_HOSTIL, ppid=PID_HOSTIL), ProcessTree,
                              ProcessNode)
    gerado, html = _render(tree)
    assert gerado
    assert "alert(document.domain)" not in html
    assert "toggleDet(100)" in html


def test_markup_in_pid_never_reaches_the_report():
    tree = reconstruir_arvore(_capture(pid="1" + MARCA), ProcessTree, ProcessNode)
    _gerado, html = _render(tree)
    assert MARCA not in html


def test_server_rebuild_uses_the_typed_rebuild():
    """The route helper delegates to reconstruir_arvore (no second copy of the rule)."""
    from src.controllers import server_controller as srv
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    tree = h._rehydrate_tree(_capture(pid=PID_HOSTIL, rss="x"))
    assert tree.nodes[100].pid == 100
    assert tree.nodes[100].rss == 0
    assert tree.nodes[100].invalid_fields == ["rss"]


# ------------------------------------------------------------------------------
# REV-002: a numeric field with text keeps the report and is reported
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("campo", NUMERIC_FIELDS)
def test_text_in_numeric_field_keeps_the_report(campo):
    tree = reconstruir_arvore(_capture(**{campo: "x" + MARCA}), ProcessTree, ProcessNode)
    assert tree.nodes[100].invalid_fields == [campo]
    gerado, html = _render(tree)
    assert gerado
    assert MARCA not in html
    assert "Inv\u00e1lido na captura" in html


@pytest.mark.parametrize("campo,valor", [("uid", "root"), ("prio", "x"), ("ppid", "1x"),
                                         ("loginuid", "x"), ("cmd", ["a"])])
def test_constructor_fields_with_wrong_type_do_not_stop_the_rebuild(campo, valor):
    tree = reconstruir_arvore(_capture(**{campo: valor}), ProcessTree, ProcessNode)
    assert campo in tree.nodes[100].invalid_fields
    gerado, _html = _render(tree)
    assert gerado


def test_legitimate_capture_has_no_invalid_fields():
    tree = reconstruir_arvore(_capture(rss=1024, cpu_usage_pct=1.5, open_files=["/etc/x"],
                                       context_tags=["SSH"], md5="abc", exited=True),
                              ProcessTree, ProcessNode)
    node = tree.nodes[100]
    assert not hasattr(node, "invalid_fields")
    assert node.rss == 1024 and node.cpu_usage_pct == 1.5
    assert node.open_files == {"/etc/x"} and node.context_tags == ["SSH"]
    assert node.exited is True


def test_non_numeric_pid_keys_and_non_dict_processes_are_skipped():
    tree = reconstruir_arvore({"processes": {"abc": {}, "7": "x", "8": {"cmd": "ok"}}},
                              ProcessTree, ProcessNode)
    assert list(tree.nodes) == [8]
    assert reconstruir_arvore({"processes": "x"}, ProcessTree, ProcessNode).nodes == {}


def test_package_usage_with_text_keeps_the_package_page():
    from src.exporters.pagina_pacotes import linhas_do_inventario
    bloco = {"fields": ["name", "version"], "items": [["bash", "5"]],
             "in_use": {"bash": {"n": "x", "pids": "12", "escuta": 5}}}
    linhas = linhas_do_inventario(bloco, {})
    assert linhas[0]["n_proc"] == 0
    assert linhas[0]["pids"] == [] and linhas[0]["escuta"] == []


# ------------------------------------------------------------------------------
# REV-022: metrics and findings summary checked on entry and on reading
# ------------------------------------------------------------------------------
def test_metrics_keep_only_known_keys_as_numbers():
    limpo = sanear_metricas({"cpu": "<b>", "mem": 12.5, "pids": "3", "score": True,
                             "extra": 1, "pids2": 4})
    assert limpo == {"cpu": 0.0, "mem": 12.5, "pids": 0, "score": 1}
    assert sanear_metricas("x") == {}


def test_findings_summary_keeps_only_severities_as_counts():
    limpo = sanear_resumo_achados({"High": "2", "Medium": 3, "Low": -1, "Info": float("nan"),
                                   "items": [1]})
    assert limpo == {"High": 0, "Medium": 3, "Low": 0, "Info": 0}
    assert sanear_resumo_achados(None) == {}


def _db(tmp_path):
    from src.core.database import DatabaseManager
    return DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0,
                           estado_dir=str(tmp_path))


def test_hostile_metrics_are_stored_as_numbers(tmp_path):
    db = _db(tmp_path)
    db.insert_snapshot({"x": 1}, agent_uuid="a1",
                       metrics={"cpu": "<b>", "score": "x", "pids": 5},
                       findings_summary={"High": "2", "Medium": "<i>"})
    linha = db.get_history(0, 4e9, agent_filter="a1")[0]
    assert linha["cpu_avg"] == 0.0 and linha["alert_score"] == 0
    agente = [a for a in db.get_fleet_status() if a.get("uuid") == "a1"][0]
    assert agente["findings"] == {"High": 0, "Medium": 0}


def test_rows_stored_before_the_check_are_read_as_numbers(tmp_path):
    """A row written by an older server, with text in the columns, must not break readers."""
    from contextlib import closing
    db = _db(tmp_path)
    db.insert_snapshot({"x": 1}, agent_uuid="a1", metrics={"cpu": 1.0})
    with closing(db._get_conn()) as conn:
        conn.execute("UPDATE snapshots SET cpu_avg = 'x', alert_score = 'y', "
                     "findings_summary = '{\"High\": \"2\", \"Low\": \"<b>\"}'")
        conn.commit()
    linha = db.get_history(0, 4e9, agent_filter="a1")[0]
    assert linha["cpu_avg"] == 0.0 and linha["alert_score"] == 0
    agente = [a for a in db.get_fleet_status() if a.get("uuid") == "a1"][0]
    assert agente["findings"] == {"High": 0, "Low": 0}
    assert db.get_capture_meta(linha["id"])["findings_summary"] == {"High": 0, "Low": 0}


def test_agent_without_capture_keeps_none_in_numeric_columns(tmp_path):
    """None means 'not recorded' on the screens; the check must not turn it into 0."""
    from contextlib import closing
    db = _db(tmp_path)
    with closing(db._get_conn()) as conn:
        conn.execute("INSERT INTO agents (uuid, hostname, last_seen, status) "
                     "VALUES ('a2', 'h', CURRENT_TIMESTAMP, 'ONLINE')")
        conn.commit()
    agente = [a for a in db.get_fleet_status() if a.get("uuid") == "a2"][0]
    assert agente["cpu_avg"] is None and agente["alert_score"] is None


def test_report_readers_tolerate_text_counts():
    from src.reports import catalogo
    assert catalogo._contagem_findings({"findings": {"High": "<b>", "low": 2}}) == {
        "critical": 0, "high": 0, "medium": 0, "low": 2}


# ------------------------------------------------------------------------------
# REV-029: the reason why a capture is not shown
# ------------------------------------------------------------------------------
class _Db:
    """Database stub for _dados_da_captura: one capture, id 7."""

    def __init__(self, purged=False):
        self.purged = purged

    def get_history(self, *_a, **_k):
        return [{"id": 7, "agent_uuid": "a1", "timestamp": 1.0}]

    def get_snapshot_details(self, _snap):
        return {"bundle": 1}

    def get_capture_meta(self, _snap):
        return {"purged_at": 123.0 if self.purged else None}


class _Controller:
    def __init__(self, db, data=None):
        self.db = db
        self._data = data

    def decrypt(self, _bundle):
        return self._data


def _handler():
    from src.controllers import server_controller as srv
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h.path = "/agent/a1"
    return h


def test_purged_capture_is_reported_as_purged():
    h = _handler()
    data, _t, _e, _h = h._dados_da_captura(_Controller(_Db(purged=True)), "a1")
    assert data is None
    assert h._falha_da_captura[0] == 410


def test_capture_that_does_not_decrypt_is_a_server_error():
    h = _handler()
    h._dados_da_captura(_Controller(_Db()), "a1")
    assert h._falha_da_captura[0] == 500


def test_requested_capture_of_another_host_is_not_replaced_by_the_latest():
    h = _handler()
    data, _t, escolhido, _h = h._dados_da_captura(_Controller(_Db(), data={"x": 1}), "a1",
                                                  captura_pedida="99")
    assert data is None and escolhido is None
    assert h._falha_da_captura[0] == 404


def test_failed_report_is_not_called_missing_capture(monkeypatch):
    from src.controllers import server_controller as srv
    h = _handler()
    monkeypatch.setattr(h, "_dados_da_captura",
                        lambda *a, **k: ({"x": 1}, ProcessTree(), {"id": 7}, []))
    monkeypatch.setattr(srv, "generate_report", lambda *a, **k: False)

    class _Log:
        def error(self, *a):
            pass
    controller = _Controller(_Db())
    controller.logger = _Log()
    html, _e, _h = h._relatorio_de(controller, "a1")
    assert html is None
    assert h._falha_da_captura[0] == 500


def test_each_failure_message_is_translated():
    from src.core.i18n import t
    for frase in ("A captura pedida nao existe para este host.",
                  "A captura foi expurgada: o conteudo saiu do banco, e a linha e o resumo "
                  "continuam na cadeia de custodia.",
                  "A captura existe, mas nao pode ser decifrada com a chave deste servidor. "
                  "O motivo esta no log do servidor.",
                  "A captura existe, mas o relatorio dela nao pode ser gerado. O motivo esta "
                  "no log do servidor."):
        assert t(frase, "en") != frase
        assert t(frase, "pt") != frase


@pytest.mark.parametrize("valor,recusado", [(None, False), (["mnt", "net"], False), ("mnt", True), (7, True)])
def test_namespaces_nao_lidos_nao_sao_tipo_errado(valor, recusado):
    """[F-568] The agent writes None when it could not read; until 2026-12-29 the log called it a wrong type."""
    no = reconstruir_arvore(_capture(ns_lidos=valor), ProcessTree, ProcessNode).nodes[100]
    assert ("ns_lidos" in (getattr(no, "invalid_fields", None) or [])) == recusado
    assert no.ns_lidos == ([] if recusado else valor)


def test_processo_que_o_agente_nao_consegue_ler_volta_sem_campo_recusado():
    """Every None the agent writes for a process already gone is "not read", in any field."""
    no = ProcessNode(4194303, 1, "x", 0)
    no.update_static_info()
    campos = dict((k, sorted(v) if isinstance(v, set) else v) for k, v in vars(no).items())
    assert campos["ns_lidos"] is None
    volta = reconstruir_arvore({"processes": {"4194303": campos}}, ProcessTree, ProcessNode).nodes[4194303]
    assert not getattr(volta, "invalid_fields", None)
