# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_volta_das_acoes_e_achados_da_rodada_4.py
# DESCRIPTION: Findings of round 4 of the external audit (AUD-058, AUD-064 to
#              AUD-071), measured by behaviour: the real HTTP handler on
#              loopback, the real collectors, the report opened in headless
#              Chrome and the container entrypoint run with temporary files.
#
#              Each case names the defect it exists for and was run against
#              fce886c, where it fails.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html as html_mod
import http.client
import logging
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
from http.server import HTTPServer

import pytest

from src.controllers import server_controller as srv
from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador

UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
precisa_chrome = pytest.mark.skipif(caminho_do_chrome() is None,
                                    reason="Chrome ausente nesta maquina")


# ------------------------------------------------------------------------------
# Actual server on loopback, with a fake controller
# ------------------------------------------------------------------------------
class _Comandos(object):
    """Fake command queue: records what the panel asked for."""

    def __init__(self):
        self.pedidos = []

    def enqueue(self, agent_uuid, command, params=None, requested_by=""):
        self.pedidos.append(("enqueue", agent_uuid, command))
        return 1

    def cancel(self, cmd_id, requested_by=""):
        self.pedidos.append(("cancel", cmd_id))
        return True

    def clear_pending(self, agent_uuid, requested_by=""):
        self.pedidos.append(("clear", agent_uuid))
        return 2


class _Fila(object):
    """Fake collection queue (priority)."""

    def __init__(self, comandos):
        self.comandos = comandos

    def set_priority(self, agent_uuid, valor):
        self.comandos.pedidos.append(("priority", agent_uuid, valor))


class _Controlador(object):
    def __init__(self):
        self.auth_enabled = False
        self.auth_hash = ""
        self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.commands = _Comandos()
        self.queue = _Fila(self.commands)
        self.config = {"server": {}}
        self.db = None


def _tela(nome):
    """Replaces the building of a screen with a marker carrying the requested path."""
    def _serve(self, *args, **kwargs):
        corpo = ("TELA:%s %s" % (nome, self.path)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)
    return _serve


@pytest.fixture
def servidor(monkeypatch):
    monkeypatch.setattr(srv.ServerHTTPHandler, "_serve_dashboard", _tela("dashboard"))
    monkeypatch.setattr(srv.ServerHTTPHandler, "_serve_queue", _tela("queue"))
    monkeypatch.setattr(srv.ServerHTTPHandler, "_serve_command_log", _tela("log"))
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Controlador()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _pede(httpd, metodo, caminho, referer=None):
    porta = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    cab = {"Host": "127.0.0.1:%d" % porta}
    if referer is not None:
        cab["Referer"] = referer.replace("{porta}", str(porta))
    c.request(metodo, caminho, body=b"" if metodo == "POST" else None, headers=cab)
    r = c.getresponse()
    corpo = r.read()
    c.close()
    return r.status, r.getheader("Location"), corpo


# ------------------------------------------------------------------------------
# AUD-064: returning from the action opens the screen, and not 404
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("acao, origem, tela", [
    ("/cmd/collect/" + UUID, "/", b"TELA:dashboard"),
    ("/priority/%s/5" % UUID, "/queue", b"TELA:queue"),
])
def test_volta_da_acao_abre_a_tela_de_origem(servidor, acao, origem, tela):
    """FAILS on fce886c: /?aviso=... and /queue?aviso=... fell into 404."""
    st, loc, _c = _pede(servidor, "POST", acao,
                        referer="http://127.0.0.1:{porta}" + origem)
    assert st == 302 and "aviso=" in loc
    st2, _l, corpo = _pede(servidor, "GET", loc)
    assert st2 == 200
    assert corpo.startswith(tela)


def test_capacidades_com_consulta_tambem_abre(servidor, monkeypatch):
    monkeypatch.setattr(srv.ServerHTTPHandler, "_serve_capabilities", _tela("cap"))
    st, _l, corpo = _pede(servidor, "GET", "/capabilities?aviso=x")
    assert st == 200 and corpo.startswith(b"TELA:cap")


# ------------------------------------------------------------------------------
# AUD-071: the four action routes, in the three outcomes
# ------------------------------------------------------------------------------
ACOES = [
    ("/cmdcancel/7", "/log?aviso=cancelado", ("cancel", 7)),
    ("/cmdclear/" + UUID, "/log?agent=%s&aviso=fila_limpa" % UUID, ("clear", UUID)),
    ("/priority/%s/3" % UUID, "/queue?aviso=prioridade", ("priority", UUID, 3)),
]


@pytest.mark.parametrize("acao, _volta, _pedido", ACOES)
def test_acao_por_get_e_405_e_nada_muda(servidor, acao, _volta, _pedido):
    st, _l, _c = _pede(servidor, "GET", acao, referer="http://127.0.0.1:{porta}/")
    assert st == 405
    assert servidor.controller.commands.pedidos == []


@pytest.mark.parametrize("acao, _volta, _pedido", ACOES)
def test_acao_de_outra_origem_e_403(servidor, acao, _volta, _pedido):
    st, _l, _c = _pede(servidor, "POST", acao, referer="https://atacante.test/")
    assert st == 403
    assert servidor.controller.commands.pedidos == []


@pytest.mark.parametrize("acao, volta, pedido", ACOES)
def test_acao_por_post_do_painel_e_302_e_executa(servidor, acao, volta, pedido):
    st, loc, _c = _pede(servidor, "POST", acao, referer="http://127.0.0.1:{porta}/")
    assert st == 302
    assert loc == volta
    assert servidor.controller.commands.pedidos == [pedido]
    st2, _l, _corpo = _pede(servidor, "GET", loc)
    assert st2 == 200


# ------------------------------------------------------------------------------
# AUD-067: a command name outside the map goes escaped
# ------------------------------------------------------------------------------
def test_frase_do_comando_escapa_comando_desconhecido():
    texto = srv.frase_do_comando({"command": "<img src=x onerror=alert(1)>",
                                  "status": "PENDING", "created_at": 0}, agora=10)
    assert "<img" not in texto
    assert "&lt;img" in texto


# ------------------------------------------------------------------------------
# AUD-065: option without an argument at the end of the excerpt
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("unit", [
    'ExecStart=/bin/sh -c "env -u"',
    'ExecStart=/bin/sh -c "timeout -s"',
    "ExecStart=/usr/bin/nice -n",
])
def test_opcao_sem_argumento_nao_levanta_erro(unit):
    """REPROVA fce886c: IndexError: pop from empty list."""
    from src.collectors import persistence as P
    assert P.unit_executa_de_caminho_inseguro(unit) is None


def test_opcao_com_argumento_continua_pulando_os_dois():
    from src.collectors import persistence as P
    assert P.unit_executa_de_caminho_inseguro(
        'ExecStart=/bin/sh -c "env -u A /tmp/x"') == "/tmp/x"


# ------------------------------------------------------------------------------
# AUD-058: the mediator name only counts with the binary installed in the system
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("exe, cmd", [
    ("/tmp/sshd", "sshd: root@pts/0"),
    ("/dev/shm/passwd", "passwd"),
    ("/usr/sbin/sshd (deleted)", "sshd: root@pts/0"),
    ("/memfd:x (deleted)", "sshd: root@pts/0"),
])
def test_mediador_falsificado_e_acusado(exe, cmd):
    """FAILS on fce886c: the basename was enough to enter the list."""
    from src.collectors.process_security import collect_process_security
    achados = [a for a in collect_process_security(
        {"9": {"cmd": cmd, "exe_path": exe, "open_files": ["/etc/shadow"]}})
        if a.category == "credentials"]
    assert [a.target for a in achados] == ["pid:9"]


@pytest.mark.parametrize("exe", ["/usr/sbin/sshd", "/usr/bin/passwd",
                                 "/usr/lib/systemd/systemd-logind"])
def test_mediador_instalado_nao_e_acusado(exe):
    from src.collectors.process_security import collect_process_security
    achados = [a for a in collect_process_security(
        {"9": {"cmd": "x", "exe_path": exe, "open_files": ["/etc/shadow"]}})
        if a.category == "credentials"]
    assert achados == []


# ------------------------------------------------------------------------------
# AUD-067: the technique value does not enter the onclick code
# ------------------------------------------------------------------------------
INJECAO = "T1');window.__si_injetado=1;//"


def _achado_injetado():
    return [{"title": "x", "severity": "High", "category": "memory",
             "target": "pid:100", "technique": INJECAO, "source": "heuristic",
             "rank": 1, "evidence": {"pid": 100}}]


def test_onclick_nao_carrega_valor_do_achado():
    from src.exporters.html_report import render_findings_panel, render_attack_panel
    pagina = render_findings_panel(_achado_injetado()) + render_attack_panel(_achado_injetado())
    handlers = re.findall(r'onclick="([^"]*)"', pagina) + re.findall(r"onclick='([^']*)'", pagina)
    assert handlers
    for h in handlers:
        assert "__si_injetado" not in html_mod.unescape(h), h


@precisa_chrome
def test_clique_na_tecnica_maliciosa_nao_executa_codigo():
    """FAILS on fce886c: &#x27; becomes a quote again before the JavaScript runs."""
    from tests.test_rodada_b_interface import _relatorio
    r = rodar_no_navegador(_relatorio(_achado_injetado()), r"""
      document.querySelectorAll('.fnd-tech, .atk-back').forEach(function (e) { e.click(); });
      siResultado({injetado: window.__si_injetado === 1});
    """)
    assert r["injetado"] is False


# ------------------------------------------------------------------------------
# AUD-068 and AUD-069: behavior in the browser
# ------------------------------------------------------------------------------
def _arvore_com_unsafe():
    from tests.test_rodada_b_interface import _arvore
    t = _arvore()
    t.nodes[101].context_tags = ["UNSAFE"]
    return t


def _relatorio_com_unsafe(findings=None):
    from src.exporters.html_report import generate_report
    from tests.test_rodada_b_interface import _inventario
    fd, arq = tempfile.mkstemp(suffix=".html", prefix="si-teste-relatorio-")
    os.close(fd)
    try:
        assert generate_report(_inventario(findings), _arvore_com_unsafe(), arq, "teste")
        with open(arq, encoding="utf-8") as f:
            return f.read()
    finally:
        os.unlink(arq)


@precisa_chrome
def test_expandir_ramo_atualiza_a_contagem():
    """FAILS on fce886c: the count was stuck at the load value."""
    r = rodar_no_navegador(_relatorio_com_unsafe(), r"""
      var antes = document.getElementById('contagem-processos').textContent;
      toggleBranch(1);
      siResultado({antes: antes, depois: document.getElementById('contagem-processos').textContent});
    """)
    assert r["antes"] != r["depois"]
    assert r["depois"].startswith("Exibindo 3 de 4")


@precisa_chrome
def test_pilula_remove_so_o_badge_e_mantem_a_busca():
    """FAILS on fce886c: closing the pill erased the search text."""
    r = rodar_no_navegador(_relatorio_com_unsafe(), r"""
      document.getElementById('search').value = 'sbin';
      filterTable();
      setFilter('SSH', document.querySelector('.filter-btn[data-badge="SSH"]'));
      document.getElementById('pilula-filtro').click();
      siResultado({busca: document.getElementById('search').value,
                   badge: state.badgeFilter,
                   ativos: document.querySelectorAll('.filter-btn.active').length,
                   pilula: document.getElementById('pilula-filtro').style.display});
    """)
    assert r == {"busca": "sbin", "badge": "", "ativos": 0, "pilula": "none"}


@precisa_chrome
def test_filtro_por_tecnica_desmarca_o_chip_de_severidade():
    from tests.test_rodada_b_interface import _achados
    r = rodar_no_navegador(_relatorio_com_unsafe(_achados()), r"""
      filterFindings('High');
      filterFindingsByTechnique('T1053.003');
      var marcados = Array.from(document.querySelectorAll('.fnd-chip'))
        .filter(function (c) { return c.style.background !== ''; }).length;
      siResultado({marcados: marcados});
    """)
    assert r["marcados"] == 0


@precisa_chrome
def test_contagem_dos_badges_numa_passada():
    r = rodar_no_navegador(_relatorio_com_unsafe(), r"""
      function n(t){ var b = document.querySelector('.filter-btn[data-badge="' + t + '"] .fb-n');
                     return b ? b.textContent : null; }
      siResultado({ssh: n('SSH'), unsafe: n('UNSAFE')});
    """)
    assert r == {"ssh": "1", "unsafe": "1"}


@precisa_chrome
def test_icone_unsafe_da_coluna_alerts_nao_encolhe():
    """FAILS on fce886c: .t-unsafe of the detail label shrank the badge to 11px."""
    r = rodar_no_navegador(_relatorio_com_unsafe(), r"""
      var b = document.querySelector('.proc-row .tag.t-unsafe[data-filter]');
      siResultado({achou: !!b, fonte: b ? getComputedStyle(b).fontSize : ''});
    """)
    assert r["achou"] is True
    assert r["fonte"] != "11px"


@precisa_chrome
def test_impressao_abre_os_blocos_recolhidos_e_devolve_depois():
    """FAILS on fce886c: the PDF came out without the content of the <details>."""
    r = rodar_no_navegador(_relatorio_com_unsafe(), r"""
      var fechados = document.querySelectorAll('details:not([open])').length;
      window.dispatchEvent(new Event('beforeprint'));
      var na_impressao = document.querySelectorAll('details:not([open])').length;
      window.dispatchEvent(new Event('afterprint'));
      siResultado({fechados: fechados, na_impressao: na_impressao,
                   depois: document.querySelectorAll('details:not([open])').length});
    """)
    assert r["fechados"] > 0
    assert r["na_impressao"] == 0
    assert r["depois"] == r["fechados"]


def test_tabela_de_evidencia_nao_divide_colunas_por_igual():
    from src.exporters.web_assets import CSS_BASE
    bloco = CSS_BASE.split(".fnd-ev-tab {")[1].split("}")[0]
    assert "table-layout:auto" in bloco


# ------------------------------------------------------------------------------
# AUD-070: detail of the parent that shows the alert, and an unnamed bit on the process itself
# ------------------------------------------------------------------------------
def test_pai_com_alerta_agregado_tem_detalhe():
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _tem_sinal
    pai = ProcessNode(1, 0, "/usr/lib/systemd/systemd", 0)
    pai.anomaly_score = 0
    pai.tree_max_score = 4
    assert _tem_sinal(pai)


def test_bit_sem_nome_sozinho_desenha_sinal_nao_reconhecido():
    """
    AUD-070 and F-397: without a known signal, risk.level returns None. Until 2026-11-27 the alert was not even drawn
    (measured on 2026-11-24 and recorded here as behavior); now the process gets the unrecognized signal badge, with
    the bit
    value in the hint, and never "aggregated from a child".
    """
    from src.collectors.process_tree import ProcessNode
    from src.core import risk
    from src.exporters.html_report import _render_badges
    bits = [1 << b for b in range(62) if not risk.decode(1 << b) and risk.unknown_bits(1 << b)]
    assert bits
    n = ProcessNode(5, 1, "/usr/bin/x", 0)
    n.anomaly_score = n.tree_max_score = bits[0]
    selos = _render_badges(n)
    assert "t-warn" in selos and "sinal nao reconhecido" in selos
    assert "+%d no campo de bits" % bits[0] in selos and "agregado de filho" not in selos
    # With a known signal along, the normal badge applies, with the row of the unnamed bit.
    n.anomaly_score = n.tree_max_score = bits[0] | 4
    selos = _render_badges(n)
    # [AUD-215] In pt-BR the row comes out accented from the catalogue.
    from src.core.i18n import sem_acento
    assert "sinal nao reconhecido" not in selos and "ainda nao sabe nomear" in sem_acento(selos)


# ------------------------------------------------------------------------------
# AUD-066: server container
# ------------------------------------------------------------------------------
def _ler(*partes):
    with open(os.path.join(RAIZ, *partes), encoding="utf-8") as f:
        return f.read()


def test_conteiner_sobe_com_login_do_painel():
    """FAILS on fce886c: auth.enabled false in the template."""
    import yaml
    modelo = yaml.safe_load(_ler("containers", "server", "config.yaml.template"))
    assert modelo["network"]["auth"]["enabled"] is True
    assert modelo["network"]["auth"]["password_hash"] == "__PASSWORD_HASH__"


@pytest.mark.skipif(os.name != "posix", reason="preexec_fn e umask so em POSIX (AUD-080)")
def test_primeira_subida_grava_senha_e_hash_que_confere(tmp_path):
    werkzeug = pytest.importorskip("werkzeug.security")
    import yaml
    script = _ler("containers", "server", "entrypoint.sh")
    codigo = script.split("<<'PYEOF'\n")[1].split("\nPYEOF")[0]
    prog = tmp_path / "escreve.py"
    prog.write_text(codigo)
    conf = tmp_path / "config.yaml"
    senha = tmp_path / "dashboard-password"
    modelo = os.path.join(RAIZ, "containers", "server", "config.yaml.template")
    subprocess.check_call([sys.executable, str(prog), modelo, str(conf), str(senha)],
                          preexec_fn=lambda: os.umask(0o077))
    dados = yaml.safe_load(conf.read_text())
    texto_senha = senha.read_text().strip()
    assert dados["network"]["auth"]["enabled"] is True
    assert werkzeug.check_password_hash(dados["network"]["auth"]["password_hash"], texto_senha)
    assert re.match(r"^[0-9a-f]{64}$", dados["server"]["auth_token"])
    for arq in (conf, senha):
        assert stat.S_IMODE(os.stat(str(arq)).st_mode) == 0o600


def test_umask_vale_para_toda_subida():
    """FAILS on fce886c: umask 077 only inside write_config."""
    script = _ler("containers", "server", "entrypoint.sh")
    assert script.index("\numask 077\n") < script.index('if [ ! -f "${CONFIG_FILE}" ]')
    assert subprocess.call(["bash", "-n", os.path.join(RAIZ, "containers", "server",
                                                       "entrypoint.sh")]) == 0


def test_imagem_leva_o_gerador_de_senha_e_ignora_estado_local():
    assert "COPY tools/gen_password.py" in _ler("containers", "server", "Containerfile")
    ignorados = _ler(".dockerignore").split("\n")
    for item in (".git", "**/__pycache__", "data", "conf/private_key.pem"):
        assert item in ignorados, item
