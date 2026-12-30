# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ajustes_ux_037.py
# DESCRIPTION: Follow-up of round 23: technical fixes (namespace fields kept
#              by the server rebuild, SIEM dropped metric, tar member with
#              negative size, mode set through the descriptor, token refusal
#              count under a lock, Info in the timeline select, host logs
#              masked again on the server) and the UX-037 interface package
#              (collapsible memory acquisition notice, Manager labels and list
#              filters, label button, column sorting, calendar legend above
#              the grid, Health screen in three blocks).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import inspect
import io
import os
import tarfile
import threading

import pytest

from src.collectors.process_tree import ProcessNode
from src.controllers import painel_acesso
from src.controllers import server_controller as srv
from src.core import calendario, events, metricas, tar_seguro
from src.exporters import html_report

UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


# ------------------------------------------------------------------------------
# Pendencias tecnicas
# ------------------------------------------------------------------------------
def test_reconstrucao_no_servidor_preserva_namespaces_lidos_e_ids():
    dados = {"processes": {"1": {"ppid": 0, "cmd": "/sbin/init", "uid": 0,
                                 "ns_lidos": ["mnt", "net"],
                                 "ns_ids": {"net": "net:[4026531840]"}}}}
    arvore = srv.ServerHTTPHandler._rehydrate_tree(None, dados)
    no = arvore.nodes[1]
    assert no.ns_lidos == ["mnt", "net"]
    assert no.ns_ids == {"net": "net:[4026531840]"}


def test_processnode_nasce_com_os_campos_de_namespace():
    no = ProcessNode(5, 1, "x", 0, 120, None)
    assert no.ns_lidos == [] and no.ns_ids == {}


class _Siem(object):
    enabled = True
    enviados_total = 3
    erros_total = 1
    descartados_total = 7


class _Ctl(object):
    def __init__(self):
        self.db = type("Db", (), {"get_fleet_status": lambda s: [],
                                  "count_snapshots": lambda s: 0, "db_path": "",
                                  "motor": "sqlite"})()
        self.siem = _Siem()


def test_metrica_de_descartes_do_siem_e_emitida():
    ms = metricas.coletar(_Ctl(), "2.0.0", agora=1000.0, epoch_do_last_seen=float)
    nomes = dict((m.nome, m.valor) for m in ms)
    assert nomes.get("sysinspector_siem_events_dropped_total") == 7


def _tar_com_tamanho(tamanho):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("m")
        info.size = 0
        tar.addfile(info, io.BytesIO(b""))
    buf.seek(0)
    tar = tarfile.open(fileobj=buf, mode="r")
    tar.getmember("m").size = tamanho
    return tar


def test_membro_com_tamanho_negativo_e_recusado():
    with pytest.raises(tar_seguro.ErroDeTar, match="negativo"):
        tar_seguro.ler_membro(_tar_com_tamanho(-5), "m", 100)


@pytest.mark.skipif(os.name != "posix", reason="modo POSIX so em Linux")
def test_modo_final_pelo_descritor(tmp_path):
    caminho = str(tmp_path / "x")
    tar_seguro.gravar_exclusivo(caminho, b"abc", 0o4640)
    assert os.stat(caminho).st_mode & 0o7777 == 0o640
    # Since REV-007 the descriptor work lives in the block writer.
    assert "os.fchmod(" in inspect.getsource(tar_seguro.gravar_exclusivo_em_blocos)


def test_contagem_de_recusas_sob_trava():
    assert isinstance(painel_acesso._trava_recusas, type(threading.Lock()))
    painel_acesso._recusas.clear()
    erros = []

    def bate():
        try:
            for _ in range(200):
                painel_acesso._recusas_demais("10.0.0.9", agora=1.0, somar=True)
        except Exception as exc:   # pragma: no cover
            erros.append(exc)
    th = [threading.Thread(target=bate) for _ in range(8)]
    for x in th:
        x.start()
    for x in th:
        x.join()
    assert not erros
    assert painel_acesso._recusas["10.0.0.9"][1] == 1600
    painel_acesso._recusas.clear()


def test_timeline_oferece_info_no_filtro_de_severidade():
    fonte = inspect.getsource(srv.ServerHTTPHandler._serve_timeline)
    assert '("Critical", "High", "Medium", "Low", "Info"))' in fonte


def test_servidor_mascara_log_de_agente_antigo():
    jd = events._evento_de_log({"fonte": "journald", "ts": 1.0, "prioridade": 6,
                                "mensagem": "login password=segredo123 ok"}, UUID, 0.0, 1)
    assert "segredo123" not in jd["subject"]
    au = events._evento_de_log({"fonte": "auditd", "ts": 1.0, "tipos": ["USER_AUTH"],
                                "campos": {"acct": "root", "cmd": "x token=abcd1234"},
                                "mensagem": "Authorization: Bearer abc.def"}, UUID, 0.0, 1)
    assert "abcd1234" not in str(au["detail"]["campos"])
    assert "abc.def" not in au["detail"]["mensagem"]


# ------------------------------------------------------------------------------
# UX-037
# ------------------------------------------------------------------------------
def _achado_memoria(pid):
    return {"severity": "High", "category": "memory", "title": "RWX",
            "target": "PID %d" % pid, "evidence": {"pid": pid}}


def test_aviso_de_aquisicao_e_retratil_e_recolhe_com_mais_de_3_motivos():
    poucos = html_report.render_apontamento_aquisicao([_achado_memoria(i) for i in (1, 2)])
    assert poucos.startswith("<details class='aquisicao-aviso' open>")
    assert "(2 motivos)" in poucos and "Copiar a mem\xf3ria antes de conter" in poucos
    assert "2 processos" in poucos and "se perde" in poucos
    muitos = html_report.render_apontamento_aquisicao([_achado_memoria(i) for i in range(1, 6)])
    assert muitos.startswith("<details class='aquisicao-aviso'><summary>")
    assert "(5 motivos)" in muitos


def test_bloco_de_etiquetas_e_filtros_da_lista():
    et = srv._filtro_de_etiquetas({}, {"ambiente": ["lab"]}, True)
    assert "Etiquetas do host:" in et and "Import\u00e2ncia" in et
    assert "Criticidade" not in et
    lista = srv._filtros_da_lista()
    for ident in ("f-status", "f-sev", "f-busca"):
        assert "id='%s'" % ident in lista
    for valor in ("'on'", "'off'", "'crit'", "'alta'", "'media'", "'com'"):
        assert "value=%s" % valor in lista


def test_manager_ordena_e_filtra_no_navegador():
    js = srv.JS_MANAGER_VIVO
    # Pinned ones stay on top before the chosen column.
    assert js.index("if(fa!==fb)return fa-fb;") < js.index("if(so&&so.col)")
    assert "ord-asc" in js and "ord-desc" in js and "aria-sort" in js
    assert "function passa(r)" in js and "data-busca" in js
    # Mover a mao desliga a ordenacao por coluna.
    assert "else{o.sort=null;" in js
    fonte = inspect.getsource(srv.ServerHTTPHandler)
    for col in ("host", "ip", "fqdn", "sev", "seen", "next", "uptime", "status"):
        assert 'data-ordem="%s"' % col in fonte
        assert "data-k-%s" % col in fonte


def test_botao_de_etiqueta_legivel():
    fonte = inspect.getsource(srv.ServerHTTPHandler)
    assert ".selo-etiqueta-editar {{ font-size:10px; text-decoration:none; color:#c8d6e5;" in fonte
    assert 't("+ etiqueta")' in fonte


def test_legenda_do_calendario_acima_da_grade():
    import datetime
    html = calendario._grade(2026, 12, {}, lambda a, m: "#", None, "LEGENDA")
    assert html.index("cal-legenda") < html.index("cal-grade")
    assert html.index("LEGENDA") < html.index("cal-grade")
    assert datetime  # a grid without days with data does not call the cell function


class _M(object):
    def __init__(self, nome, valor, rotulos=None):
        self.nome = metricas.PREFIXO + nome
        self.valor = valor
        self.rotulos = rotulos or {}
        self.ajuda = ""


def test_cartoes_da_saude_em_palavras():
    ms = [_M("build_info", 1, {"version": "2.0.0"}), _M("start_time_seconds", 1.0),
          _M("agents", 3, {"state": "online"}), _M("agents", 1, {"state": "offline"}),
          _M("findings", 2, {"severity": "Critical"}), _M("captures", 40),
          _M("siem_events_sent_total", 9), _M("siem_events_dropped_total", 4),
          _M("database_size_bytes", 10485760)]
    html = srv.cartoes_da_saude(ms)
    assert "2.0.0" in html and "3 / 4" in html and "Cr\u00edtica 2" in html
    assert ">40<" in html and "4 descartados" in html and "10.0 MB" in html
    sem_siem = srv.cartoes_da_saude([_M("agents", 0, {"state": "online"})])
    assert "desligado" in sem_siem


def test_saude_sem_tabela_crua_e_sem_titulo_repetido():
    fonte = inspect.getsource(srv.ServerHTTPHandler._serve_saude)
    assert "class='tabela'" not in fonte
    assert "<h2>" not in fonte
    assert "<details class='saude-tecnicas'>" in fonte
    assert "agent=%s" not in fonte


def test_cabecalho_da_manager_compacto_usa_a_classe_do_cabecalho():
    # The title band is '.hdr' (_cabecalho_identidade); '.header' does not exist.
    fonte = inspect.getsource(srv.ServerHTTPHandler)
    assert ".hdr {{ padding:4px 30px; }}" in fonte
    assert ".header {{" not in fonte
    assert "class='hdr'" in inspect.getsource(srv._cabecalho_identidade)


def test_saude_ultimo_contato_em_colunas():
    fonte = inspect.getsource(srv.ServerHTTPHandler._serve_saude)
    assert "<th>UTC</th>" in fonte and "colspan='6'" in fonte
    assert "_fmt_datahora(agora - idade)" not in fonte
