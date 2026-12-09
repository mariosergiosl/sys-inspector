"""
UX-042: tabelas ordenaveis, Host | IP | ID nas telas auxiliares, seletor de
host no calendario e na linha do tempo, abas do calendario e filtros do
registro de acessos.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from src.exporters import estilo_comum  # noqa: E402


def test_celulas_do_host_em_tres_colunas_com_id_curto():
    """Host 13px, IP mono ordenavel e os 8 primeiros caracteres do UUID."""
    html = estilo_comum.celulas_do_host("fedora45.lab", "192.168.56.180",
                                        "528e7f27-aaaa-bbbb-cccc-0123456789ab")
    assert html.count("<td") == 3
    assert "<td class='si-host' title='fedora45.lab'>fedora45.lab</td>" in html
    assert "class='si-ip' data-sort='192.168.56.180'" in html
    assert ">528e7f27</td>" in html and "title='528e7f27-aaaa-bbbb-cccc-0123456789ab'" in html
    sem = estilo_comum.celulas_do_host(None, None, "x" * 36)
    assert "agente ainda nao identificado" in sem and "&ndash;" in sem


def test_celulas_do_host_escapam_o_nome():
    html = estilo_comum.celulas_do_host("<b>x</b>", "1.2.3.4", "u")
    assert "<b>x</b>" not in html and "&lt;b&gt;" in html


def test_css_e_script_de_ordenacao():
    """Ordenacao em toda table.si-ordenavel, com seta e data-sort."""
    assert "table.si-ordenavel" in estilo_comum.CSS_COMUM
    assert "td.si-quebra{white-space:normal;overflow-wrap:break-word" in estilo_comum.CSS_COMUM
    js = estilo_comum.JS_ORDENAVEL
    assert "table.si-ordenavel" in js and "data-sort" in js
    assert "&#9650;" in js and "&#9660;" in js and "td[colspan]" in js
    assert all(ord(c) < 128 for c in js)


def _registro(tmp_path):
    from src.core.acessos import RegistroDeAcessos
    r = RegistroDeAcessos(str(tmp_path / "a.db"))
    r.registrar("ana", "10.0.0.1", "/agent/x", "abriu captura", "u1", 7, instante=86400 * 10,
                detalhe="captura 50%_teste")
    r.registrar("bia", "10.0.0.2", "/login", "login", "", None, instante=86400 * 20,
                tipo="autenticacao", resultado="senha errada")
    r.registrar("ana", "10.0.0.3", "/admin", "criou usuario", "", None, instante=86400 * 30,
                tipo="administracao")
    return r


def test_recentes_filtra_resultado_periodo_e_busca(tmp_path):
    """Filtros novos do registro de acessos, aplicados no SQL."""
    r = _registro(tmp_path)
    assert [l["usuario"] for l in r.recentes(resultado="erro")] == ["bia"]
    assert len(r.recentes(resultado="ok")) == 2
    assert [l["acao"] for l in r.recentes(desde=86400 * 15, ate=86400 * 25)] == ["login"]
    assert [l["acao"] for l in r.recentes(busca="CAPTURA")] == ["abriu captura"]
    assert [l["acao"] for l in r.recentes(busca="10.0.0.3")] == ["criou usuario"]
    # % e _ digitados sao literais, nao curingas.
    assert [l["acao"] for l in r.recentes(busca="50%_")] == ["abriu captura"]
    assert r.recentes(busca="5_%") == []
    assert r.usuarios() == ["ana", "bia"]


def test_dia_utc_do_filtro():
    from src.controllers.painel_acesso import _dia_utc
    assert _dia_utc("1970-01-02") == 86400.0
    assert _dia_utc("1970-01-02", fim=True) == 86400 + 86400.0
    assert _dia_utc("lixo") is None and _dia_utc("") is None


def test_tela_de_acessos_tem_filtros_e_ordenacao(tmp_path):
    """Usuario, resultado, periodo e busca no formulario; links mantem os filtros."""
    from src.controllers import painel_acesso
    r = _registro(tmp_path)

    class Ctl(object):
        acessos = r

    class H(object):
        path = "/admin/acessos?tipo=evidencia&usuario=ana&resultado=ok&q=captura&desde=1970-01-05"

        def _pagina(self, titulo, corpo, voltar="/"):
            return corpo
    saida = {}
    orig = painel_acesso._html
    painel_acesso._html = lambda h, cod, corpo: saida.setdefault("corpo", corpo)
    try:
        painel_acesso.tela_acessos(H(), Ctl(), {"perfil": "admin", "usuario": "a"})
    finally:
        painel_acesso._html = orig
    corpo = saida["corpo"]
    assert "si-tabela si-ordenavel" in corpo
    for campo in ("name='usuario'", "name='resultado'", "name='desde'", "name='ate'", "name='q'"):
        assert campo in corpo
    assert "<option value='ana' selected>" in corpo and "<option value='ok' selected>" in corpo
    assert "value='1970-01-05'" in corpo and "value='captura'" in corpo
    # Botao de tipo leva os outros filtros junto.
    assert "q=captura" in corpo and "resultado=ok" in corpo
    assert "abriu captura" in corpo and "criou usuario" not in corpo
    assert "Conferir a cadeia inteira" in corpo


def test_telas_auxiliares_usam_o_padrao():
    """Fonte das telas: Host | IP | ID, tabelas ordenaveis e seletor de host."""
    fonte = open(os.path.join(RAIZ, "src", "controllers", "server_controller.py"),
                 encoding="utf-8").read()
    # Rodada 43: tela /conformidade consolidada no mesmo padrao.
    assert fonte.count("<th>Host</th><th>IP</th><th>ID</th>") == 5
    assert "<th>Pedido (Local)</th><th>Pedido (UTC)</th>" in fonte
    assert "<th>Agente</th>" not in fonte.split("def _serve_queue")[1].split("def _serve_command_log")[0]
    assert "estilo_comum.JS_ORDENAVEL" in fonte
    assert "name='agent' class='si-campo' onchange='this.form.submit()'" in fonte
    assert ".cal-host a{color:#4ec9b0" in fonte
    ret = open(os.path.join(RAIZ, "src", "exporters", "tela_ocioso.py"), encoding="utf-8").read()
    assert "class='ret si-ordenavel'" in ret
