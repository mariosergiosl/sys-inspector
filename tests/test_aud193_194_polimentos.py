"""
AUD-193/194: TLS do Telegram, filtro de time da tela Relatorios, GDPR no
catalogo de controles, data-sort em segundos, filtro de data do registro de
acessos e aria-selected inicial das abas do calendario.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)


def _fonte(*partes):
    return open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


def test_telegram_usa_contexto_tls_minimo_12():
    fonte = _fonte("src", "core", "notify.py")
    trecho = fonte.split("def _telegram")[1].split("\n    def ")[0]
    assert "context=tls_minimo_12(ssl.create_default_context())" in trecho


def test_script_do_catalogo_protege_o_json_e_atualiza_contagem():
    from src.controllers.tela_relatorios import _SCRIPT_DO_CATALOGO as js
    assert "typeof e==='object'" in js
    assert "summary .n" in js and "n.textContent='('+vis+')'" in js
    assert "if(t&&vis){d.open=true}" in js


def test_controles_citam_gdpr():
    fonte = _fonte("src", "reports", "catalogo.py")
    assert '"PCI-DSS", "LGPD", "GDPR"),' in fonte


def test_celula_segundos_tem_data_sort():
    from src.controllers.server_controller import _celula_segundos
    assert _celula_segundos(42) == "<td style='width:60px' data-sort='42'>42s</td>"
    assert "data-sort='-1'" in _celula_segundos("<span>x</span>")


def test_saude_ordena_idade_em_segundos():
    fonte = _fonte("src", "controllers", "server_controller.py")
    assert "<td class='saude-fraco' data-sort='%d'>%s</td></tr>" in fonte


def test_abas_do_calendario_com_aria_selected_inicial():
    from src.controllers.server_controller import abas_do_calendario
    html = abas_do_calendario("M", "H")
    assert "aria-selected='true' data-aba='cal-mes'" in html
    assert "aria-selected='false' data-aba='cal-hosts'" in html


def test_ate_exclusivo_e_resultado_vazio_nao_e_erro(tmp_path):
    from src.core.acessos import RegistroDeAcessos
    from src.controllers.painel_acesso import _dia_utc
    r = RegistroDeAcessos(str(tmp_path / "a.db"))
    fim = _dia_utc("1970-01-02", fim=True)
    r.registrar("ana", "1", "/x", "no limite", "", None, instante=fim)
    r.registrar("bia", "2", "/y", "antes", "", None, instante=fim - 1, resultado="")
    assert [l["acao"] for l in r.recentes(ate=fim)] == ["antes"]
    assert r.recentes(resultado="erro") == []


def test_data_ecoada_normalizada(tmp_path):
    from src.controllers import painel_acesso
    from src.core.acessos import RegistroDeAcessos
    reg = RegistroDeAcessos(str(tmp_path / "a.db"))

    class Ctl(object):
        acessos = reg

    class H(object):
        path = "/admin/acessos?desde=1970-1-5&ate=1970-1-9"

        def _pagina(self, titulo, corpo, voltar="/"):
            return corpo
    saida = {}
    orig = painel_acesso._html
    painel_acesso._html = lambda h, cod, corpo: saida.setdefault("corpo", corpo)
    try:
        painel_acesso.tela_acessos(H(), Ctl(), {"perfil": "admin", "usuario": "a"})
    finally:
        painel_acesso._html = orig
    assert "value='1970-01-05'" in saida["corpo"] and "value='1970-01-09'" in saida["corpo"]
