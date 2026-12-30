# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_tela_configuracoes.py
# DESCRIPTION: [F-513] Settings screen: who may, the closed list of options, the check that changes
#              nothing, the password asked again, the waiting time of a shorter retention, undo, the
#              application without a restart, and the copy without credentials.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import copy
import html
import os
import re
import threading
import time
import urllib.parse as urlparse
from contextlib import closing

import pytest

from src.controllers import tela_configuracoes as tela
from src.core import autenticacao as aut
from src.core import config_painel as cp
from src.core import i18n, sqldb
from src.core.carimbo_tempo import FilaDeCarimbos, config_tsa
from src.core.database import DatabaseManager
from src.core.events import EventStore, make_event
from src.core.fila_de_saida import FilaDeSaida
from src.core.notify import Notifier
from src.core.retention import RetentionPolicy
from tests.test_login_perfis_e_certificados import SENHA, _login, _pedido, painel  # noqa: F401
from tests.test_telas_em_ingles_com_dados import vazamentos

CERTIFICADO = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def sem_dns(monkeypatch):
    """Names of the tests resolve to a documentation address, without the network."""
    class _Dns(object):
        """In place of the socket module in config_painel only: the test connects with the original."""
        @staticmethod
        def getaddrinfo(host, *_a, **_k):
            return [(2, 1, 6, "", ("127.0.0.1" if "loop" in host else "192.0.2.9", 0))]
    monkeypatch.setattr(cp, "socket", _Dns)


def _monta(ctl, pasta, extra=None):
    """The parts of the server the settings reach, on a controller that already has the login."""
    segredos = pasta / "etc"
    segredos.mkdir(exist_ok=True)
    for nome, texto in (("server_cert.pem", CERTIFICADO), ("tsa-ca.pem", CERTIFICADO), ("export-soar.key", "s1"),
                        ("export-outro.key", "s2"), ("auth-secret.key", "nunca"),
                        ("server_key.pem", "-----BEGIN PRIVATE KEY-----\n")):
        (segredos / nome).write_text(texto)
    banco = str(pasta / "srv.db")
    config = {"storage": {"type": "sqlite", "sqlite_path": banco},
              "server": {"ssl_cert": str(segredos / "server_cert.pem"), "auth_token": "segredo-dos-agentes"},
              "network": {"bind_port": 8443, "auth": {"password_hash": "hash-secreto"}},
              "notify": {"webhook_url": "https://hooks.example.org/T000/segredo-no-caminho"},
              "retention": {"mode": "security", "by_type": {"full": {"auto": True, "max_age_days": 90}}}}
    config.update(copy.deepcopy(extra or {}))
    ctl.config = config
    ctl.db = DatabaseManager(db_path=banco, max_snapshots=0)
    ctl.config_painel = cp.ConfigDoPainel(banco, config)
    ctl.config_painel.aplicada = ()
    ctl.notifier, ctl.tsa, ctl.carimbos = Notifier(config), config_tsa(config), None
    ctl.politica = RetentionPolicy(banco, config)
    ctl.saidas = FilaDeSaida(banco, config, "9.9.9")
    ctl.pasta = str(segredos)
    return ctl


@pytest.fixture
def cena(painel, tmp_path):  # noqa: F811
    _monta(painel.controller, tmp_path)
    return painel


def _envia(cena, cookie, cab=None, **campos):
    return _pedido(cena, "POST", tela.ROTA, urlparse.urlencode(campos), cab=dict({"Cookie": cookie}, **(cab or {})))


def _muda(cena, cookie, secao, op="editar", senha=SENHA, **campos):
    """Check and confirmation of a change, as the browser does it."""
    base = cena.controller.config_painel.base(secao)
    return _envia(cena, cookie, secao=secao, op=op, base=base, acao="aplicar", senha=senha, **campos)[0]


ALERTA = {"enabled": "1", "min_severity": "Critical", "repeat_window": "600", "max_per_round": "5"}
SOAR = {"type": "webhook", "name": "soar", "min_severity": "High", "url": "https://soar.example.org/in"}


def _retencao(**troca):
    campos = {"mode": "security", "events_max_age_days": 365}
    for tipo, limites in RetentionPolicy(None, {"retention": {"by_type": {"full": {"max_age_days": 90}}}}
                                         ).por_tipo.items():
        campos.update(("%s.%s" % (tipo, k), v) for k, v in limites.items() if k != "auto")
    campos.update((k.replace("__", "."), v) for k, v in troca.items())
    return campos


# ------------------------------------------------------------------------------
# WHO MAY
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("perfil", [aut.AUDITOR, aut.ANALISTA])
def test_so_o_administrador_ve_e_altera(cena, perfil):
    nome = "leitor" if perfil == aut.AUDITOR else "ana"
    if nome == "ana":
        cena.controller.autenticacao.criar_local("ana", SENHA, perfil)
    cookie = _login(cena, nome)
    for rota in (tela.ROTA, tela.ROTA_DA_COPIA):
        assert _pedido(cena, "GET", rota, cab={"Cookie": cookie})[0].status == 403
    assert _muda(cena, cookie, cp.ALERTAS, **ALERTA).status == 403
    assert cena.controller.config_painel.linhas() == []


def test_item_do_menu_so_para_o_administrador():
    from src.controllers import server_controller as sc
    assert tela.ROTA not in sc.menu_unico("/") and tela.ROTA in sc.menu_unico("/", admin=True)


def test_pedido_de_outra_origem_e_recusado(cena):
    cookie = _login(cena, "chefe")
    r, _ = _envia(cena, cookie, cab={"Sec-Fetch-Site": "cross-site"}, secao=cp.ALERTAS, op="editar", base=0,
                  acao="aplicar", senha=SENHA, **ALERTA)
    assert r.status == 403 and cena.controller.config_painel.linhas() == []


# ------------------------------------------------------------------------------
# CHECK, CONFIRMATION, APPLICATION, UNDO
# ------------------------------------------------------------------------------
def test_conferir_mostra_o_efeito_e_nao_muda_nada(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    antes = copy.deepcopy(ctl.config)
    r, corpo = _envia(cena, cookie, secao=cp.ALERTAS, op="editar", base=0, acao="conferir", **ALERTA)
    assert r.status == 200 and "alerts.min_severity" in corpo and "name='senha'" in corpo
    assert ctl.config == antes and ctl.config_painel.linhas() == [] and not ctl.notifier.enabled


@pytest.mark.parametrize("senha", ["", "errada-errada-1"])
def test_sem_a_senha_nada_muda(cena, senha):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    assert _muda(cena, cookie, cp.ALERTAS, senha=senha, **ALERTA).status == 403
    assert ctl.config_painel.linhas() == [] and not ctl.notifier.enabled
    assert any(x["acao"] == tela.CONFIRMACAO and x["resultado"] == "recusado" for x in _acessos(ctl))


def _acessos(ctl):
    with closing(ctl.acessos._conn()) as conn:
        return [dict(zip(("acao", "resultado", "detalhe", "usuario"), r)) for r in conn.execute(
            "SELECT acao, resultado, detalhe, usuario FROM evidence_access ORDER BY id").fetchall()]


def test_segundo_fator_e_pedido(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    chefe = ctl.autenticacao.entrar("chefe", SENHA)[0]
    segredo, _uri = ctl.autenticacao.iniciar_totp(chefe["id"])
    with closing(ctl.autenticacao._conn()) as conn:
        conn.execute("UPDATE painel_usuarios SET totp_ligado = 1 WHERE id = ?", (chefe["id"],))
        conn.commit()
    _r, corpo = _envia(cena, cookie, secao=cp.ALERTAS, op="editar", base=0, acao="conferir", **ALERTA)
    assert "name='codigo'" in corpo
    assert _muda(cena, cookie, cp.ALERTAS, codigo="000000", **ALERTA).status == 403
    assert ctl.config_painel.linhas() == []


def test_aplica_sem_reiniciar_registra_e_desfaz(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    r = _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    assert r.status == 303 and "feito=aplicada" in r.getheader("Location")
    assert ctl.notifier.enabled and ctl.notifier.maximo == 5 and ctl.config["notify"]["min_severity"] == "Critical"
    # What only the file sets is kept.
    assert ctl.config["notify"]["webhook_url"].endswith("segredo-no-caminho")
    linha = next(x for x in _acessos(ctl) if "alerts.min_severity" in x["detalhe"])
    assert linha["usuario"] == "chefe" and "High -> Critical" in linha["detalhe"]
    primeira = ctl.config_painel.base(cp.ALERTAS)
    assert _muda(cena, cookie, cp.ALERTAS, **dict(ALERTA, max_per_round="7")).status == 303
    assert ctl.notifier.maximo == 7
    assert _muda(cena, cookie, cp.ALERTAS, op="restaurar", id=primeira).status == 303
    assert ctl.notifier.maximo == 5
    assert _muda(cena, cookie, cp.ALERTAS, op="arquivo").status == 303
    assert not ctl.notifier.enabled and ctl.config["notify"] == ctl.config_painel.arquivo["notify"]


def test_valor_continua_depois_de_reiniciar(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    novo = cp.ConfigDoPainel(ctl.db.db_path, ctl.config_painel.arquivo)
    assert novo.efetiva()["notify"]["max_per_round"] == 5
    desligada = cp.ConfigDoPainel(ctl.db.db_path, dict(ctl.config_painel.arquivo, settings_screen={"enabled": False}))
    assert desligada.efetiva()["notify"] == ctl.config_painel.arquivo["notify"]
    with pytest.raises(cp.ErroDeConfig):
        desligada.propor("editar", cp.ALERTAS, ALERTA)


def test_servidor_inicia_com_o_que_a_tela_guardou(cena, monkeypatch):
    from src.controllers import server_controller as sc
    ctl, cookie = cena.controller, _login(cena, "chefe")
    _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    config = copy.deepcopy(ctl.config_painel.arquivo)
    config["network"]["auth"] = {}
    servidor = sc.ServerController(config, ctl.db, threading.Event())
    assert servidor.notifier.enabled and servidor.notifier.maximo == 5
    assert servidor.config_painel.sincronizar(servidor) is False


def test_outro_servidor_do_mesmo_banco_acompanha(cena, painel, tmp_path):  # noqa: F811
    ctl, cookie = cena.controller, _login(cena, "chefe")

    class _Outro(object):
        pass
    outro = _monta(_Outro(), tmp_path)
    _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    assert not outro.notifier.enabled
    assert outro.config_painel.sincronizar(outro) is True and outro.notifier.maximo == 5
    assert ctl.notifier.maximo == 5


def test_duas_pessoas_ao_mesmo_tempo(cena):
    cookie = _login(cena, "chefe")
    _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    r, corpo = _envia(cena, cookie, secao=cp.ALERTAS, op="editar", base=0, acao="aplicar", senha=SENHA,
                      **dict(ALERTA, max_per_round="9"))
    assert r.status == 400 and cena.controller.notifier.maximo == 5


def test_alteracao_que_nao_sobe_e_desfeita(cena, monkeypatch):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    antes, saidas = copy.deepcopy(ctl.config), ctl.saidas

    def falha(_antiga):
        raise RuntimeError("nao subiu")
    monkeypatch.setattr(FilaDeSaida, "suceder", lambda self, antiga: falha(antiga))
    r = _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=os.path.join(ctl.pasta, "export-soar.key"), **SOAR)
    assert r.status == 400 and ctl.config == antes and ctl.saidas is saidas
    assert ctl.config_painel.vigentes() == {} and ctl.config_painel.linhas()[0]["cancelled_at"]


def _duas(tmp_path):
    def de(*nomes):
        return {"exports": {"destinations": [{"name": n, "type": "webhook", "url": "https://%s.example.org/" % n,
                                              "secret_file": str(tmp_path / "s")} for n in nomes]}}
    (tmp_path / "s").write_text("x")
    uma = FilaDeSaida(str(tmp_path / "x.db"), de("a", "b"))
    assert not uma.recusados
    return uma, uma.outra(de("a", "c"))


@pytest.mark.parametrize("onde", ["banco", "thread"])
def test_fila_anterior_volta_a_trabalhar_quando_a_nova_nao_sobe(tmp_path, monkeypatch, onde):
    """[AUD-302] The previous queue came back to the server with its threads already ended."""
    from src.core import fila_de_saida as fs
    rodou, parar = [], threading.Event()
    monkeypatch.setattr(FilaDeSaida, "rodada", lambda self, d, agora=None: rodou.append((self, d.nome)) or False)
    monkeypatch.setattr(fs, "INTERVALO", 0.05)
    uma, outra = _duas(tmp_path)
    uma.iniciar(parar)
    velhas = dict(uma._trabalhos)
    try:
        if onde == "banco":
            monkeypatch.setattr(outra, "_conn", lambda: (_ for _ in ()).throw(RuntimeError("banco fora")))
        else:
            original = threading.Thread.start

            def start(self):
                if self.name == "export-c":
                    raise RuntimeError("sem thread")
                original(self)
            monkeypatch.setattr(threading.Thread, "start", start)
        with pytest.raises(RuntimeError):
            outra.suceder(uma)
        for th in list(velhas.values()) + [x for x in outra._trabalhos.values() if x.ident]:
            th.join(5)
            assert not th.is_alive()
        del rodou[:]
        fim = time.time() + 5
        while len(set(rodou)) < 2 and time.time() < fim:
            time.sleep(0.02)
        assert set(rodou) == {(uma, "a"), (uma, "b")}
        assert uma.estado("b") is not None            # the position of the destination is not lost
    finally:
        parar.set()


def test_carimbo_usa_uma_configuracao_do_pedido_a_conferencia(monkeypatch):
    """[AUD-303] The address of one TSA was checked with the certificate of the next one."""
    from src.core import carimbo_tempo as ct
    usados = []

    class _Banco(object):
        def get_custody_of(self, _i):
            return {"digest": "00"}, None

        def set_custody_timestamp(self, *_a):
            pass
    fila = FilaDeCarimbos(_Banco(), {"url": "u1", "ca_cert": "c1"})

    def obter(_registro, cfg, enviar=None):
        fila.cfg = {"url": "u2", "ca_cert": "c2"}
        usados.append(cfg["url"])
        return {"status": "falha"}
    monkeypatch.setattr(ct, "obter_carimbo", obter)
    monkeypatch.setattr(ct, "conferir_carimbo", lambda _r, ca: usados.append(ca))
    fila.processar(1)
    fila.encerrar()
    assert usados == ["u1", "c1"]


def test_limpeza_em_andamento_termina_com_os_limites_que_comecou(tmp_path, monkeypatch):
    banco = str(tmp_path / "r.db")
    DatabaseManager(db_path=banco, max_snapshots=0)
    p = RetentionPolicy(banco, {"retention": {"by_type": {"full": {"auto": True, "max_age_days": 30}}}})
    dentro, vistos = threading.Event(), []

    def por_idade(_conn, dias, _filtro):
        dentro.set()
        time.sleep(0.3)
        vistos.append(p.por_tipo["full"]["max_age_days"])
        return 0
    monkeypatch.setattr(p, "_por_idade", por_idade)
    th = threading.Thread(target=p.apply)
    th.start()
    assert dentro.wait(5)
    p.configurar({"retention": {"by_type": {"full": {"auto": True, "max_age_days": 90}}}})
    antes_da_troca = list(vistos)
    th.join(5)
    assert antes_da_troca and set(antes_da_troca) == {30} and vistos == antes_da_troca
    assert p.por_tipo["full"]["max_age_days"] == 90


def test_aviso_usa_uma_configuracao_do_comeco_ao_fim(monkeypatch):
    n = Notifier({"notify": {"enabled": True, "webhook_url": "https://um.example.org/", "min_severity": "High"}})
    original, usados = Notifier.compose, []

    def compose(self, *a, **k):
        n.configurar({"notify": {"enabled": True, "webhook_url": "https://dois.example.org/"}})
        return original(self, *a, **k)
    monkeypatch.setattr(Notifier, "compose", compose)
    monkeypatch.setattr(Notifier, "_webhook", lambda self, *_a: usados.append(self.webhook_url) or True)
    achado = [{"severity": "High", "title": "x", "fingerprint": "f"}]
    assert n.notify("h", achado)["sent"] == 1 and usados == ["https://um.example.org/"]
    assert n.webhook_url == "https://dois.example.org/"
    assert n.notify("h", achado)["sent"] == 0             # what was notified is still remembered


# ------------------------------------------------------------------------------
# CLOSED LIST
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("secao, op, campos", [
    ("network", "editar", {"bind_port": "1"}),
    ("storage", "editar", {}),
    (cp.ALERTAS, "destino", SOAR),
    (cp.ALERTAS, "yaml", {"texto": "a: b"}),
    (cp.ALERTAS, "editar", dict(ALERTA, max_per_round="0")),
    (cp.ALERTAS, "editar", dict(ALERTA, min_severity="Todas")),
    (cp.ALERTAS, "editar", dict(ALERTA, repeat_window="1e9")),
    (cp.RETENCAO, "editar", {"mode": "nada"}),
    (cp.SAIDAS, "destino", dict(SOAR, type="arquivo")),
    (cp.SAIDAS, "destino", dict(SOAR, name="a\nb")),
    (cp.SAIDAS, "remover", {"destino": "nao-existe"}),
    (cp.ALERTAS, "restaurar", {"id": "99"}),
])
def test_fora_da_lista_e_recusado(cena, secao, op, campos):
    cookie = _login(cena, "chefe")
    antes = copy.deepcopy(cena.controller.config)
    r, _ = _envia(cena, cookie, secao=secao, op=op, base=0, acao="aplicar", senha=SENHA, **campos)
    assert r.status == 400 and cena.controller.config == antes and cena.controller.config_painel.linhas() == []


def test_campo_extra_nao_entra_na_configuracao(cena):
    cookie = _login(cena, "chefe")
    _muda(cena, cookie, cp.ALERTAS, webhook_url="https://mal.example.org/", verify_tls="0", **ALERTA)
    aviso = cena.controller.config["notify"]
    assert "verify_tls" not in aviso and "mal.example" not in aviso["webhook_url"]


# ------------------------------------------------------------------------------
# DESTINATIONS
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["http://soar.example.org/in", "https://u:p@soar.example.org/", "https://127.0.0.1/",
                                 "https://[::1]/", "https://169.254.169.254/latest", "https://localhost:8080/",
                                 "https://loop.example.org/", "https://[::ffff:127.0.0.1]/", "file:///etc/passwd",
                                 "https://2130706433/", "https://0.0.0.0/"])
def test_endereco_perigoso_e_recusado(cena, url):
    cookie, ctl = _login(cena, "chefe"), cena.controller
    r = _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=os.path.join(ctl.pasta, "export-soar.key"),
              **dict(SOAR, url=url))
    assert r.status == 400 and not ctl.saidas.ligada


def test_lista_de_enderecos_do_arquivo_do_servidor():
    for host, aceito in (("soar.example.org", True), ("siem.int.example.org", True), ("example.org", False),
                         ("mal.example.net", False), ("soar.example.org.mal.net", False)):
        if aceito:
            cp.conferir_host(host, ["soar.example.org", "*.int.example.org"])
        else:
            with pytest.raises(cp.ErroDeConfig):
                cp.conferir_host(host, ["soar.example.org", "*.int.example.org"])


@pytest.mark.parametrize("arquivo", ["auth-secret.key", "server_key.pem", "../srv.db", "server_cert.pem"])
def test_so_arquivo_export_serve_de_segredo(cena, arquivo):
    """Any other file would leave the server inside a header."""
    ctl, cookie = cena.controller, _login(cena, "chefe")
    assert _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=os.path.join(ctl.pasta, arquivo),
                 **SOAR).status == 400


def test_segredo_de_um_endereco_nao_vai_a_outro(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    um, outro = (os.path.join(ctl.pasta, n) for n in ("export-soar.key", "export-outro.key"))
    assert _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=um, **SOAR).status == 303
    mal = dict(SOAR, url="https://mal.example.net/in")
    assert _muda(cena, cookie, cp.SAIDAS, op="destino", destino="soar", secret_file=um, **mal).status == 400
    assert _muda(cena, cookie, cp.SAIDAS, op="remover", destino="soar").status == 303
    assert _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=um, **mal).status == 400
    assert _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=outro, **mal).status == 303
    assert ctl.config["exports"]["destinations"][0]["url"].startswith("https://mal.example.net")


def test_destino_novo_entrega_e_a_fila_continua_de_onde_estava(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    parar = threading.Event()
    ctl.saidas.iniciar(parar)
    segredo = os.path.join(ctl.pasta, "export-soar.key")
    try:
        assert _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=segredo, **SOAR).status == 303
        primeira = ctl.saidas
        assert [d.nome for d in primeira.destinos] == ["soar"] and primeira._trabalhos["soar"].is_alive()
        with closing(sqldb.conectar(ctl.db.db_path)) as conn:
            conn.execute("UPDATE export_cursor SET last_id = 41, sent = 41 WHERE destination = 'soar'")
            conn.commit()
        assert _muda(cena, cookie, cp.SAIDAS, op="destino", destino="soar", secret_file=segredo,
                     **dict(SOAR, min_severity="Critical")).status == 303
        primeira._trabalhos["soar"].join(10)
        assert not primeira._trabalhos["soar"].is_alive()
        assert ctl.saidas is not primeira and ctl.saidas.destinos[0].min_severity == "Critical"
        assert ctl.saidas.estado("soar")["last_id"] == 41
        assert _muda(cena, cookie, cp.SAIDAS, op="remover", destino="soar").status == 303
        assert not ctl.saidas.ligada and primeira.estado("soar") is None
    finally:
        parar.set()


def test_a_substituta_espera_a_entrega_em_andamento(tmp_path):
    """The same destination is never served by two threads at once."""
    banco = str(tmp_path / "x.db")
    config = {"exports": {"destinations": [{"name": "c", "type": "taxii", "min_severity": "High"}]}}
    solta, dentro, vivos, maximo, parar = threading.Event(), threading.Event(), [0], [0], threading.Event()

    def rodada(self, _destino, agora=None):
        vivos[0] += 1
        maximo[0] = max(maximo[0], vivos[0])
        dentro.set()
        solta.wait(5)
        vivos[0] -= 1
        return False
    original, FilaDeSaida.rodada = FilaDeSaida.rodada, rodada
    try:
        uma = FilaDeSaida(banco, config)
        uma.iniciar(parar)
        assert dentro.wait(5)
        outra = uma.outra(config)
        outra.suceder(uma)
        time.sleep(0.8)
        assert vivos[0] == 1
        solta.set()
        uma._trabalhos["c"].join(3)       # less than INTERVALO: the notice given during a delivery counts
        assert not uma._trabalhos["c"].is_alive() and outra._trabalhos["c"].is_alive() and maximo[0] == 1
    finally:
        parar.set()
        FilaDeSaida.rodada = original


def test_duas_trocas_seguidas_nao_dobram_a_entrega(tmp_path, monkeypatch):
    """The third queue also waits for the delivery the first one still has in progress."""
    config = {"exports": {"destinations": [{"name": "c", "type": "taxii", "min_severity": "High"}]}}
    solta, dentro, vivos, maximo, parar = threading.Event(), threading.Event(), [0], [0], threading.Event()

    def rodada(self, _destino, agora=None):
        vivos[0] += 1
        maximo[0] = max(maximo[0], vivos[0])
        dentro.set()
        solta.wait(5)
        vivos[0] -= 1
        return False
    monkeypatch.setattr(FilaDeSaida, "rodada", rodada)
    try:
        uma = FilaDeSaida(str(tmp_path / "x.db"), config)
        uma.iniciar(parar)
        assert dentro.wait(5)
        duas = uma.outra(config)
        duas.suceder(uma)
        tres = duas.outra(config)
        tres.suceder(duas)
        time.sleep(1.5)
        assert maximo[0] == 1 and tres._trabalhos["c"].is_alive()
        solta.set()
        duas._trabalhos["c"].join(3)
        assert not uma._trabalhos["c"].is_alive() and not duas._trabalhos["c"].is_alive() and maximo[0] == 1
    finally:
        solta.set()
        parar.set()


# ------------------------------------------------------------------------------
# TIMESTAMP
# ------------------------------------------------------------------------------
def test_carimbo_liga_e_desliga_sem_perder_a_fila(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    ca = os.path.join(ctl.pasta, "tsa-ca.pem")
    campos = {"enabled": "1", "url": "http://tsa.example.org/tsr", "timeout": "7", "ca_cert": ca}
    assert _muda(cena, cookie, cp.CARIMBO, **campos).status == 303
    fila = ctl.carimbos
    assert fila and ctl.tsa["url"] == campos["url"] and ctl.tsa["ca_cert"] == ca
    assert _muda(cena, cookie, cp.CARIMBO, **dict(campos, timeout="9")).status == 303
    assert ctl.carimbos is fila and fila.cfg["timeout"] == 9
    feitos = []
    fila.processar = feitos.append
    for n in range(20):
        fila.pedir(n)
    campos.pop("enabled")
    assert _muda(cena, cookie, cp.CARIMBO, **campos).status == 303
    fila._thread.join(5)
    assert ctl.carimbos is None and feitos == list(range(20)) and not fila._thread.is_alive()


@pytest.mark.parametrize("troca", [{"url": ""}, {"url": "ftp://tsa.example.org"}, {"timeout": "0"},
                                   {"ca_cert": "/etc/shadow"}])
def test_carimbo_invalido(cena, troca):
    cookie = _login(cena, "chefe")
    campos = dict({"enabled": "1", "url": "https://tsa.example.org/tsr", "timeout": "5", "ca_cert": ""}, **troca)
    assert _muda(cena, cookie, cp.CARIMBO, **campos).status == 400 and cena.controller.carimbos is None


def _guarda(ctl, secao, valor):
    """A version written before the rules of today, as an upgraded server has it."""
    painel_ = ctl.config_painel
    return painel_.gravar(secao, valor, "editar", "chefe", painel_.base(secao), time.time())


def test_restaurar_carimbo_desligado_tambem_confere_o_endereco(cena):
    """[AUD-301] Turned off, the address outside the list came back and was turned on later."""
    ctl, cookie = cena.controller, _login(cena, "chefe")
    ruim = {"enabled": False, "url": "https://fora.example.net/tsr", "timeout": 5, "ca_cert": ""}
    numero = _guarda(ctl, cp.CARIMBO, ruim)
    ctl.config_painel.permitidos = ["*.example.org"]
    assert _muda(cena, cookie, cp.CARIMBO, op="restaurar", id=str(numero)).status == 400
    # The address already in use does not pass either when the stamp is turned on.
    assert _muda(cena, cookie, cp.CARIMBO, enabled="1", url=ruim["url"], timeout="5").status == 400
    assert _muda(cena, cookie, cp.CARIMBO, url=ruim["url"], timeout="6").status == 303


@pytest.mark.parametrize("fora", ["link", "outra_pasta", "sumiu"])
def test_restaurar_recusa_certificado_e_segredo_fora_da_lista(cena, tmp_path, fora):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    alvo = tmp_path / "fora.pem"
    alvo.write_text(CERTIFICADO)
    caminhos = {"ca": str(alvo), "segredo": str(alvo)}
    if fora != "outra_pasta":
        caminhos = {"ca": os.path.join(ctl.pasta, "x.pem"), "segredo": os.path.join(ctl.pasta, "export-x")}
    if fora == "link":
        for c in caminhos.values():
            os.symlink(str(alvo), c)
    n = _guarda(ctl, cp.CARIMBO, {"enabled": False, "url": "https://tsa.example.org/", "timeout": 5,
                                  "ca_cert": caminhos["ca"]})
    assert _muda(cena, cookie, cp.CARIMBO, op="restaurar", id=str(n)).status == 400
    for campo, c in (("ca_file", caminhos["ca"]), ("secret_file", caminhos["segredo"])):
        d = dict(SOAR, secret_file=os.path.join(ctl.pasta, "export-soar.key"))
        d[campo] = c
        n = _guarda(ctl, cp.SAIDAS, {"destinations": [d]})
        assert _muda(cena, cookie, cp.SAIDAS, op="restaurar", id=str(n)).status == 400, campo


def test_o_que_o_arquivo_do_servidor_diz_continua_aceito(painel, tmp_path):  # noqa: F811
    """A TSA in this machine, with the certificate in another folder, is a choice of who edits the file."""
    ca = tmp_path / "interna.pem"
    ca.write_text(CERTIFICADO)
    tsa = {"enabled": True, "url": "http://127.0.0.1:3161/", "ca_cert": str(ca), "timeout": 5}
    ctl = _monta(painel.controller, tmp_path, {"custody": {"tsa": tsa}})
    cookie = _login(painel, "chefe")
    campos = dict(url=tsa["url"], ca_cert=str(ca))
    assert _muda(painel, cookie, cp.CARIMBO, enabled="1", timeout="7", **campos).status == 303
    n = ctl.config_painel.base(cp.CARIMBO)
    assert _muda(painel, cookie, cp.CARIMBO, enabled="1", timeout="8", **campos).status == 303
    assert _muda(painel, cookie, cp.CARIMBO, op="restaurar", id=str(n)).status == 303
    assert ctl.tsa["timeout"] == 7
    ctl.carimbos.encerrar()


def test_encerrar_com_a_fila_cheia_termina():
    fila = FilaDeCarimbos(None, {}, teto=1)
    fila.processar = lambda _n: time.sleep(0.3)
    fila.pedir(1)
    time.sleep(0.1)
    fila.pedir(2)
    fila.encerrar()
    fila._thread.join(5)
    assert not fila._thread.is_alive()


# ------------------------------------------------------------------------------
# RETENTION
# ------------------------------------------------------------------------------
def _capturas(ctl, dias):
    ids = []
    for d in dias:
        ids.append(ctl.db.insert_snapshot("{}", agent_uuid="a" * 8))
        with closing(sqldb.conectar(ctl.db.db_path)) as conn:
            conn.execute("UPDATE snapshots SET timestamp = ? WHERE id = ?", (time.time() - d * 86400, ids[-1]))
            conn.commit()
    return ids


def test_retencao_menor_espera_e_pode_ser_cancelada(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    _capturas(ctl, (60, 40, 1))
    menor = _retencao(full__max_age_days=30)
    r, corpo = _envia(cena, cookie, secao=cp.RETENCAO, op="editar", base=0, acao="conferir", **menor)
    assert r.status == 200 and "2 captura(s)" in html.unescape(corpo)
    r = _muda(cena, cookie, cp.RETENCAO, **menor)
    assert "feito=agendada" in r.getheader("Location")
    assert ctl.politica.por_tipo["full"]["max_age_days"] == 90 and ctl.politica.apply()["purged"] == 0
    espera = ctl.config_painel.pendentes()[cp.RETENCAO]
    assert abs(espera["effective_at"] - espera["created_at"] - cp.CARENCIA) < 1
    assert "feito=cancelada" in _envia(cena, cookie, acao="cancelar", id=espera["id"])[0].getheader("Location")
    assert ctl.config_painel.sincronizar(ctl, time.time() + cp.CARENCIA + 1) is False
    assert ctl.politica.apply()["purged"] == 0


def test_retencao_menor_vale_depois_do_prazo(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    _capturas(ctl, (60, 40, 1))
    _muda(cena, cookie, cp.RETENCAO, **_retencao(full__max_age_days=30))
    assert ctl.config_painel.sincronizar(ctl, time.time() + cp.CARENCIA + 1) is True
    assert ctl.politica.por_tipo["full"]["max_age_days"] == 30
    # The automatic cleanup of each type stays as it was.
    assert ctl.politica.por_tipo["full"]["auto"] and not ctl.politica.por_tipo["chaos"]["auto"]
    assert ctl.politica.apply()["purged"] == 2


def test_shorter_period_of_the_events_waits_and_the_check_says_how_many_leave(cena):
    """[F-538] Same rule as the captures: a shorter period can still be cancelled."""
    ctl, cookie = cena.controller, _login(cena, "chefe")
    velhos = [make_event(time.time() - 60 * 86400, "process.start", "a1", "/bin/x%d" % i) for i in range(4)]
    assert EventStore(ctl.db.db_path).add(velhos) == 4
    with closing(sqldb.conectar(ctl.db.db_path)) as conn:       # [F-679] the period counts from the reception
        conn.execute("UPDATE events SET received_at = corrected_ts")
        conn.commit()
    campos = _retencao(events_max_age_days=30)
    base = ctl.config_painel.base(cp.RETENCAO)
    _r, pagina = _envia(cena, cookie, secao=cp.RETENCAO, op="editar", base=base, acao="conferir", **campos)
    assert "events_max_age_days" in pagina and re.search(r"\b3 (evento|Timeline event)", pagina)
    r = _muda(cena, cookie, cp.RETENCAO, **campos)
    assert "feito=agendada" in r.getheader("Location") and ctl.politica.events_max_age_days == 365


def test_retencao_maior_vale_na_hora(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    r = _muda(cena, cookie, cp.RETENCAO, **_retencao(full__max_age_days=120))
    assert "feito=aplicada" in r.getheader("Location") and ctl.politica.por_tipo["full"]["max_age_days"] == 120


@pytest.mark.parametrize("antes, depois, menor", [
    ({"mode": "forensic"}, {"mode": "security"}, True), ({"mode": "security"}, {"mode": "forensic"}, False),
    ({"max_total_mb": 0}, {"max_total_mb": 9000}, True), ({"max_total_mb": 9000}, {"max_total_mb": 0}, False),
    ({"max_per_agent": 10}, {"max_per_agent": 9}, True), ({}, {}, False)])
def test_quando_a_retencao_diminui(antes, depois, menor):
    def config(c):
        c = dict(c)
        modo = c.pop("mode", "security")
        return {"retention": {"mode": modo, "by_type": {"full": c}}}
    assert cp.retencao_menor(config(antes), config(depois)) is menor


@pytest.mark.parametrize("antes, depois, menor", [(365, 90, True), (90, 365, False), (0, 365, True), (365, 0, False),
                                                  (90, 90, False)])
def test_shorter_period_of_the_events_is_a_shorter_retention(antes, depois, menor):
    assert cp.retencao_menor({"retention": {"events_max_age_days": antes}},
                             {"retention": {"events_max_age_days": depois}}) is menor


@pytest.mark.parametrize("limites", [{"max_age_days": 30}, {"max_per_agent": 2}, {"max_total_mb": 1},
                                     {"max_age_days": 50, "max_per_agent": 3, "max_total_mb": 1}])
def test_previsao_bate_com_a_limpeza(tmp_path, limites):
    class _C(object):
        pass
    ctl = _C()
    ctl.db = DatabaseManager(db_path=str(tmp_path / "p.db"), max_snapshots=0)
    _capturas(ctl, (60, 40, 20, 10, 1))
    with closing(sqldb.conectar(ctl.db.db_path)) as conn:
        conn.execute("UPDATE snapshots SET json_blob = ?", ("x" * 600000,))
        conn.commit()
    regra = dict({"auto": True, "max_age_days": 0, "max_per_agent": 0, "max_total_mb": 0}, **limites)
    p = RetentionPolicy(ctl.db.db_path, {"retention": {"by_type": {"full": regra}}})
    previsto = p.previsao()["full"]
    assert previsto > 0 and p.apply()["purged"] == previsto


# ------------------------------------------------------------------------------
# WHAT THE SCREEN AND THE COPY SHOW
# ------------------------------------------------------------------------------
def test_segredo_nao_aparece_na_tela_nem_na_copia(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    _muda(cena, cookie, cp.SAIDAS, op="destino", secret_file=os.path.join(ctl.pasta, "export-soar.key"), **SOAR)
    _r, pagina = _pedido(cena, "GET", tela.ROTA, cab={"Cookie": cookie})
    r, copia = _pedido(cena, "GET", tela.ROTA_DA_COPIA, cab={"Cookie": cookie})
    assert r.status == 200 and "attachment" in r.getheader("Content-Disposition")
    for texto in (pagina, copia):
        for segredo in ("segredo-dos-agentes", "hash-secreto", "segredo-no-caminho", "auth-secret.key"):
            assert segredo not in texto, segredo
    # [F-741] The path of a webhook address is its credential.
    assert ctl.pasta not in copia and "url: https://soar.example.org\n" in copia and "bind_port: 8443" in copia
    assert any(x["acao"] == "baixou a configuracao sanitizada" for x in _acessos(ctl))


@pytest.mark.parametrize("chave, valor, sai", [
    ("telegram_chat_id", -100123456789, False), ("auth_token", 12345678, False), ("telegram_chat", 7.5, False),
    ("tokens", [123456], False), ("bind_port", 8443, True), ("max_age_days", 90, True), ("token_enabled", True, True)])
def test_segredo_numerico_tambem_e_omitido(chave, valor, sai):
    """[AUD-300] YAML reads an id without quotes as a number, and numbers left before the check of the name."""
    assert (cp.mascarar(chave, valor) == valor) is sai
    texto = str(valor[0] if isinstance(valor, list) else valor)
    assert (texto in cp.copia_sanitizada({"notify": {chave: valor}}) or valor is True) is sai


def test_taxii_vale_sem_depender_de_quem_importou_antes():
    """[AUD-304] The type is registered by the module taxii: this module alone did not know it."""
    import subprocess
    import sys
    codigo = ("import sys\n"
              "from src.core import config_painel as cp\n"
              "assert 'src.core.taxii' not in sys.modules\n"
              "p = cp.ConfigDoPainel.__new__(cp.ConfigDoPainel)\n"
              "p.arquivo, p.permitidos, p._ler = {}, [], lambda *_a: []\n"
              "v = {'name': 'c', 'type': 'taxii', 'min_severity': 'High'}\n"
              "p._conferir_restaurada(cp.SAIDAS, {'destinations': [v]})\n"
              "assert p._destino(dict(v), [])['name'] == 'c'\n")
    r = subprocess.run([sys.executable, "-c", codigo], cwd=RAIZ, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert r.returncode == 0, r.stdout


@pytest.mark.parametrize("consulta", ["", "?novo=webhook", "?novo=syslog", "?novo=email", "?novo=taxii",
                                      "?feito=agendada"])
def test_tela_em_ingles_sem_portugues(cena, consulta):
    cookie = _login(cena, "chefe")
    _muda(cena, cookie, cp.ALERTAS, **ALERTA)
    _muda(cena, cookie, cp.RETENCAO, **_retencao(full__max_age_days=30))
    r, corpo = _pedido(cena, "GET", tela.ROTA + consulta, cab={"Cookie": cookie + "; si_lang=en"})
    assert r.status == 200 and vazamentos(corpo) == [] and "Settings" in corpo


def test_conferencia_em_ingles_sem_portugues(cena):
    cookie = _login(cena, "chefe") + "; si_lang=en"
    _capturas(cena.controller, (60,))
    for secao, op, campos in ((cp.RETENCAO, "editar", _retencao(full__max_age_days=30)),
                              (cp.CARIMBO, "editar", {"enabled": "1", "url": "http://tsa.example.org/", "timeout": "5"}),
                              (cp.SAIDAS, "destino", {"type": "syslog", "name": "q", "min_severity": "High",
                                                      "host": "siem.example.org", "protocol": "tcp", "format": "leef"}),
                              (cp.SAIDAS, "destino", dict(SOAR, url="https://127.0.0.1/"))):
        _r, corpo = _envia(cena, cookie, secao=secao, op=op, base=0, acao="conferir", **campos)
        assert vazamentos(corpo) == [], (secao, op)


def test_ajuda_em_texto_corrido_sem_rotulos(cena):
    """In 2026-12-23 the help had "Why:", "Affects:" and "What changes:" as labels, and no example of a TSA."""
    cookie = _login(cena, "chefe")
    for lingua, rotulos in (("pt-BR", ("Por qu\u00ea:", "Afeta:", "O que muda:", "Normas e prova:")),
                            ("en", ("Why:", "Affects:", "What changes:", "Standards and evidence:"))):
        _r, corpo = _pedido(cena, "GET", tela.ROTA, cab={"Cookie": cookie + "; si_lang=" + lingua})
        assert [x for x in rotulos if x in corpo] == [] and "<dl>" not in corpo
        assert "<code>https://freetsa.org/tsr</code>" in corpo and "http://timestamp.digicert.com" in corpo
        assert "{pasta}" not in corpo and "`" not in corpo.split("cf-s", 1)[1].split("<script", 1)[0]


@pytest.mark.parametrize("tipo", sorted(cp.CAMPOS_DO_DESTINO))
def test_formulario_de_cada_destino_explica_todos_os_campos(cena, tipo):
    cookie = _login(cena, "chefe")
    _r, corpo = _pedido(cena, "GET", tela.ROTA + "?novo=" + tipo, cab={"Cookie": cookie + "; si_lang=en"})
    assert vazamentos(corpo) == [] and "{pasta}" not in corpo
    for campo in cp.CAMPOS_DO_DESTINO[tipo]:
        linha = corpo.split("name='%s'" % campo, 1)[1].split("<div class='cf-o'>", 1)[0]
        assert "<div class='cf-p'><p>" in linha, campo


def test_ligar_sem_endereco_diz_o_que_e_a_tsa_e_da_um_exemplo(cena):
    _r, corpo = _envia(cena, _login(cena, "chefe"), secao=cp.CARIMBO, op="editar", base=0, acao="conferir",
                       enabled="1", url="", timeout="5")
    assert "https://freetsa.org/tsr" in corpo


def test_lista_distingue_a_autoridade_do_certificado_do_servico(tmp_path):
    """Choosing the certificate of the TSA instead of its authority makes every timestamp invalid."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    chave = ec.generate_private_key(ec.SECP256R1(), default_backend())
    for nome, ca in (("raiz", True), ("folha", False)):
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome + " <b>")])
        cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(chave.public_key())
                .serial_number(1).not_valid_before(datetime.datetime(2026, 1, 1))
                .not_valid_after(datetime.datetime(2040, 1, 1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
                .sign(chave, hashes.SHA256(), default_backend()))
        (tmp_path / (nome + ".pem")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "ruim.pem").write_text("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    i18n.definir("en")
    try:
        assert tela._dono(str(tmp_path / "raiz.pem")) == " (raiz <b>, authority)"
        assert tela._dono(str(tmp_path / "folha.pem")) == " (folha <b>, not an authority)"
        assert tela._dono(str(tmp_path / "ruim.pem")) == "" and tela._dono(str(tmp_path / "export-x")) == ""
        assert "<b>" not in tela._arquivos("ca_cert", [str(tmp_path / "raiz.pem")], "")
    finally:
        i18n.definir("pt-BR")


def test_todo_texto_da_tela_tem_traducao():
    textos = [x for d in (tela.INTRODUCOES, tela.EXPLICACOES, tela.SOBRE_O_DESTINO) for v in d.values() for x in v]
    assert all(isinstance(v, tuple) and v for d in (tela.INTRODUCOES, tela.EXPLICACOES, tela.SOBRE_O_DESTINO)
               for v in d.values())
    textos += [v for d in (tela.ROTULOS, tela.ROTULOS_DO_DESTINO, tela.TITULOS, tela.TIPOS, tela.RECUSAS, tela.ACOES)
               for v in d.values()]
    textos += [v[1] for v in tela.RESULTADOS.values()] + [x for v in tela.SO_NO_SERVIDOR for x in (v[0], v[2], v[3])]
    assert [x for x in textos if x not in i18n.INGLES] == []


def test_links_dos_manuais_apontam_para_secoes_que_existem():
    def ancora(titulo):
        titulo = i18n.sem_acento(titulo).lower()
        return re.sub(r"\s+", "-", re.sub(r"[^a-z0-9\s-]", "", titulo).strip())
    for (manual, secao), ancoras in tela._ANCORAS.items():
        for (arquivo, _nome), alvo in zip(tela._MANUAIS[manual], ancoras):
            with open(os.path.join(RAIZ, "docs", *arquivo.split("/")), encoding="utf-8") as f:
                titulos = [ancora(x.lstrip("#").strip()) for x in f if x.startswith("### " + secao)]
            assert titulos == [alvo], (arquivo, secao)
    usados = set(x for v in tela.SO_NO_SERVIDOR for x in v[4])
    assert usados <= set(tela._ANCORAS)


@pytest.mark.skipif(not os.environ.get("SI_PG_DSN") or sqldb.psycopg2 is None,
                    reason="SI_PG_DSN nao definido ou psycopg2 ausente")
def test_historico_no_postgresql():
    """The same writing, waiting, cancelling and prediction on a disposable PostgreSQL database."""
    dsn = os.environ["SI_PG_DSN"]
    with closing(sqldb.conectar(dsn)) as conn:
        conn.execute("DROP TABLE IF EXISTS panel_settings")
        conn.commit()
    p = cp.ConfigDoPainel(dsn, {"retention": {"mode": "security"}})
    valor = p.propor("editar", cp.ALERTAS, ALERTA)
    p.gravar(cp.ALERTAS, valor, "editar", "chefe", 0, time.time())
    assert p.efetiva()["notify"]["max_per_round"] == 5
    with pytest.raises(cp.ErroDeConfig):
        p.gravar(cp.ALERTAS, valor, "editar", "chefe", 0, time.time())
    futuro = p.gravar(cp.RETENCAO, {"mode": "forensic"}, "editar", "chefe", 0, time.time() + 60)
    assert p.pendentes()[cp.RETENCAO]["id"] == futuro
    assert p.cancelar(futuro) and not p.cancelar(futuro) and p.pendentes() == {}
    DatabaseManager(db_path=dsn, max_snapshots=0)
    assert RetentionPolicy(dsn, {}).previsao() is not None
