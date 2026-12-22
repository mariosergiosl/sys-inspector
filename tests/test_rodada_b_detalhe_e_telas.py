# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rodada_b_detalhe_e_telas.py
# DESCRIPTION: Round B (visual round), second block: process detail (probe
#              signals, libraries, files, close button), collapsed inventory,
#              reduced detail view, scenario-running notice, history and
#              comparison screens, command status sentence, live Manager and
#              keyboard access. Behaviour measured in headless Chrome where the
#              defect is in JavaScript.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
from tests.test_rodada_b_interface import _arvore, _relatorio, VISIVEIS

precisa_chrome = pytest.mark.skipif(caminho_do_chrome() is None,
                                    reason="Chrome ausente nesta maquina")


# ------------------------------------------------------------------------------
# Process detail
# ------------------------------------------------------------------------------
def test_sinais_que_dispararam_ficam_no_topo_e_os_demais_recolhidos():
    """UX-007, F-204: the whole list took three screen heights."""
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_probe_signals, _PROBE_SIGNAL_ROWS
    n = ProcessNode(10, 1, "x", 0)
    n.listening = ["0.0.0.0:4444"]
    html = _render_probe_signals(n)
    topo, recolhido = html.split("<details class='probe-calados'>")
    assert "Listening" in topo and "0.0.0.0:4444" in topo
    assert "Credential Changes" not in topo
    # D-020: every field stays on screen, collapsed with the count.
    for _campo, rotulo, _modo, _chave in _PROBE_SIGNAL_ROWS:
        if rotulo != "Listening":
            assert rotulo in recolhido, rotulo
    assert "sem disparo" in recolhido


def test_bibliotecas_do_sistema_recolhidas_e_suspeitas_no_topo():
    """UX-016."""
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _get_details_html
    n = ProcessNode(10, 1, "x", 0)
    n.libs = ["/usr/lib64/libc.so.6", "/tmp/evil.so", "/opt/app/libx.so"]
    n.open_files = ["socket:[123]", "/var/log/app.log", "pipe:[9]"]
    html = _get_details_html(n, {})
    topo, recolhido = html.split("Bibliotecas dos diretorios do sistema (1)")
    assert "/tmp/evil.so" in topo and "/opt/app/libx.so" in topo
    assert topo.index("/tmp/evil.so") < topo.index("/opt/app/libx.so")
    assert "/usr/lib64/libc.so.6" in recolhido
    assert "Sockets, pipes e descritores anonimos (2)" in html
    arquivos = html.split("Active Files")[1]
    assert arquivos.index("/var/log/app.log") < arquivos.index("socket:[123]")


def test_detalhe_tem_botao_de_fechar():
    html = _relatorio()
    assert "class='btn-fechar-det'" in html and "toggleDet(100)" in html


def test_celulas_sem_largura_redundante():
    """UX-010: the colgroup already defines the widths."""
    from src.exporters.html_report import render_process_rows
    assert ' width="' not in render_process_rows(_arvore(), {})


# ------------------------------------------------------------------------------
# Reduced view (F-236) and scenario notice (F-233)
# ------------------------------------------------------------------------------
def test_visualizacao_reduzida_omite_so_o_detalhe_sem_sinal():
    from src.exporters.html_report import render_process_rows, DETALHE_OMITIDO
    rows = render_process_rows(_arvore(), {}, so_com_sinal=True)
    d100 = rows.split('id="d-100"')[1].split("</tr>")[0]
    d101 = rows.split('id="d-101"')[1].split("</tr>")[0]
    assert DETALHE_OMITIDO not in d100
    assert DETALHE_OMITIDO in d101


def test_relatorio_padrao_e_completo():
    from src.exporters.html_report import DETALHE_OMITIDO
    assert DETALHE_OMITIDO not in _relatorio()


def test_download_nao_usa_a_visualizacao_reduzida(monkeypatch):
    """
    Revised on 2026-11-24 (AUD-071): an actual HTTP request on both routes, recording with which detail each one built
    the
    report.
    """
    import http.client
    import logging
    import threading
    from http.server import HTTPServer
    from src.controllers import server_controller as srv

    pedidos = []

    def _relatorio_de(self, controller, agent_uuid, captura_pedida=None,
                      detalhe_completo="PADRAO"):
        pedidos.append((self.path.split("?")[0].split("/")[1], detalhe_completo))
        return None, None, []

    class _Db(object):
        def get_agents(self):
            return []

    class _Ctl(object):
        auth_enabled = False
        auth_hash = auth_user = ""
        logger = logging.getLogger("teste")
        db = _Db()
        config = {"server": {}}

    srv_relatorio_original = srv.ServerHTTPHandler._relatorio_de
    monkeypatch.setattr(srv.ServerHTTPHandler, "_relatorio_de", _relatorio_de)
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    uuid = "7daf4613-bb13-46b2-b208-69b651fc1079"
    try:
        for caminho in ("/download/" + uuid, "/agent/" + uuid,
                        "/agent/%s?detalhe=todos" % uuid):
            c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
            c.request("GET", caminho)
            c.getresponse().read()
            c.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
    # The download does not choose: it stays at the _relatorio_de default, which is complete.
    assert pedidos == [("download", "PADRAO"), ("agent", False), ("agent", True)]
    import inspect
    assert inspect.signature(srv_relatorio_original).parameters[
        "detalhe_completo"].default is True


def test_aviso_de_cenario_pelo_nome_do_processo():
    """F-233, D-034: only the script name is mapped."""
    from src.collectors.process_tree import ProcessTree, ProcessNode
    from src.exporters.html_report import aviso_cenario_em_execucao
    t = _arvore()
    assert aviso_cenario_em_execucao(t) == ""
    t.nodes[300] = ProcessNode(300, 1, "/bin/bash /opt/x/tools/chaos_maker.sh --all", 0)
    aviso = aviso_cenario_em_execucao(t)
    assert "PID 300" in aviso and "chaos_maker" in aviso
    # AUD-071: only the script name counts; another process that mentions "chaos" does not.
    t.nodes[301] = ProcessNode(301, 1, "/usr/bin/vim /root/chaos-notas.txt", 0)
    assert "PID 300." in aviso_cenario_em_execucao(t)
    assert isinstance(t, ProcessTree)


def test_inventario_tem_resumo_e_abre_recolhido():
    """UX-017."""
    from src.exporters.web_assets import JS_BLOCK
    from src.core.i18n import sem_acento
    html = _relatorio()
    assert "class='inv-resumo'" in html and "nao informado" in sem_acento(html)
    assert "if (guardado !== '0') { alternarInventario(); }" in JS_BLOCK


# ------------------------------------------------------------------------------
# Server: history, comparison, command state
# ------------------------------------------------------------------------------
def test_seletor_de_comparacao_entre_quaisquer_capturas():
    """UX-009."""
    from src.controllers.server_controller import seletor_de_comparacao
    caps = [{"id": 30, "timestamp": 3000}, {"id": 20, "timestamp": 2000},
            {"id": 10, "timestamp": 1000}]
    html = seletor_de_comparacao("ag-1", caps)
    assert "action='/diff/ag-1'" in html
    assert "name='a'" in html and "name='b'" in html
    a = html.split("name='a'>")[1].split("</select>")[0]
    b = html.split("name='b'>")[1].split("</select>")[0]
    assert "value='20' selected" in a and "value='30' selected" in b
    assert seletor_de_comparacao("ag-1", []) == ""


@pytest.mark.parametrize("status, esperado", [
    ("PENDING", "aguardando o agente buscar"),
    ("SENT", "em execucao no agente"),
    ("DONE", "foi concluido"),
    ("FAILED", "falhou"),
    ("CANCELLED", "foi cancelado"),
])
def test_frase_diz_o_que_acontece_agora_ou_por_ultimo(status, esperado):
    """F-229."""
    from src.controllers.server_controller import frase_do_comando
    cmd = {"command": "restart", "status": status, "created_at": 1000.0,
           "delivered_at": 1010.0, "finished_at": 1020.0}
    from src.core.i18n import sem_acento
    # [AUD-215] In pt-BR the sentence comes out accented from the catalogue; the comparison is accent-free.
    f = sem_acento(frase_do_comando(cmd, agora=1020.0 + 2400))
    assert esperado in f and "reinicio do agente" in f
    if status in ("DONE", "FAILED", "CANCELLED"):
        assert "Nada em execucao agora" in f and "ha 40m" in f


def test_manager_sem_recarga_inteira():
    """UX-011: the refresh is partial, through fetch."""
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    painel = codigo.split("def _serve_dashboard")[1]
    assert 'http-equiv="refresh" content="30"' not in painel
    assert "{JS_MANAGER_VIVO}" in painel
    assert "fetch(" in srv.JS_MANAGER_VIVO and "\n" not in srv.JS_MANAGER_VIVO


@precisa_chrome
def test_manager_fixa_e_reordena_as_linhas():
    """F-214: pin to the top and move up/down, kept in the browser."""
    from src.controllers import server_controller as srv
    linha = ("<tr class='linha-agente' data-uuid='%s' data-nome='%s'><td>"
             "<span class='ordem-ctl'><a href='#' class='fixar'>f</a>"
             "<a href='#' class='mover' data-dir='up'>u</a>"
             "<a href='#' class='mover' data-dir='down'>d</a></span>%s</td></tr>")
    pagina = ("<html><body><table class='tab-manager'><tbody>%s%s%s</tbody></table>"
              "%s</body></html>" % (linha % ("a", "alfa", "alfa"),
                                    linha % ("b", "beta", "beta"),
                                    linha % ("c", "gama", "gama"),
                                    srv.JS_MANAGER_VIVO))
    r = rodar_no_navegador(pagina, r"""
      try { localStorage.clear(); } catch (e) {}
      function ordem(){ return Array.from(document.querySelectorAll('tr.linha-agente')).map(function(t){return t.dataset.uuid;}); }
      document.querySelector('tr[data-uuid="c"] .fixar').click();
      var depoisFixar = ordem();
      document.querySelector('tr[data-uuid="b"] .mover[data-dir="up"]').click();
      siResultado({fixar: depoisFixar, mover: ordem()});
    """)
    assert r["fixar"] == ["c", "a", "b"]
    assert r["mover"] == ["c", "b", "a"]


# ------------------------------------------------------------------------------
# Teclado (UX-012)
# ------------------------------------------------------------------------------
@precisa_chrome
def test_controles_do_relatorio_respondem_ao_teclado():
    r = rodar_no_navegador(_relatorio(), VISIVEIS + r"""
      var aba = document.querySelector('.tab[data-tab="processes"]');
      var foco = aba.getAttribute('tabindex');
      aba.focus();
      aba.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
      siResultado({foco: foco, papel: aba.getAttribute('role'),
                   ativa: aba.classList.contains('tab-active')});
    """)
    assert r["foco"] == "0" and r["papel"] == "button"
    assert r["ativa"] is True
