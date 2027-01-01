# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rotas_registro_e_formularios.py
# DESCRIPTION: Server fixes of the 2026-12-12 audit, panel and agent API side:
#                REV-003  an unbound registration token replaced the certificate
#                         of an agent already enrolled
#                REV-004  prefix routes: GET /logout opened the command log and
#                         kept the session open
#                REV-006  the digest confirmation and the ingest queue
#                         deduplication ignored which agent asked
#                REV-044  a label or escalation form with one invalid field
#                         erased the previous values and reported success
#                REV-052  an action asked with an expired session came back from
#                         the login as a GET and was refused with 405
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import logging

import pytest

UUID = "0b1c2d3e-0000-4000-8000-000000000001"
OUTRO = "0b1c2d3e-0000-4000-8000-000000000002"


@pytest.fixture
def srv():
    from src.controllers import server_controller
    return server_controller


# ------------------------------------------------------------------------------
# REV-004: exact routes and GET /logout
# ------------------------------------------------------------------------------
def test_no_prefix_match_for_log_and_timeline(srv):
    import inspect
    fonte = inspect.getsource(srv.ServerHTTPHandler.do_GET)
    assert "startswith('/log')" not in fonte
    assert "startswith('/timeline')" not in fonte
    assert "rota == '/log'" in fonte and "rota == '/timeline'" in fonte
    assert "rota == '/logout'" in fonte


def test_get_logout_page_offers_a_post_button(srv):
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h.request_version = "HTTP/1.1"
    h.requestline = "GET /logout HTTP/1.1"
    h.log_message = lambda *a: None
    h._headers_buffer = []
    h.wfile = io.BytesIO()
    h.path = "/logout"
    h._pagina = lambda titulo, corpo, **k: "<html>%s</html>" % corpo
    h._serve_sair()
    pagina = h.wfile.getvalue().decode("utf-8", "replace")
    assert "method='post' action='/logout'" in pagina
    assert "200" in pagina.split("\r\n")[0]


# ------------------------------------------------------------------------------
# REV-052: return after the login
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("caminho,volta", [
    ("/cmd/chaos/" + UUID, "/agent/" + UUID + "?aviso=repetir"),
    ("/cmdcadencia/" + UUID, "/agent/" + UUID + "?aviso=repetir"),
    ("/cmdescalada/" + UUID, "/ocioso/" + UUID + "?aviso=repetir"),
    ("/priority/" + UUID, "/queue?aviso=repetir"),
    ("/cmdcancel/12?agent=" + UUID, "/log?aviso=repetir"),
    ("/cmdretencao", "/retencao?aviso=repetir"),
    ("/cmd/chaos/<script>", "/?aviso=repetir"),
])
def test_action_path_returns_to_its_screen(srv, caminho, volta):
    assert srv.volta_depois_do_login(caminho) == volta


def test_screen_path_returns_unchanged(srv):
    assert srv.volta_depois_do_login("/agent/%s?capture=3" % UUID) == "/agent/%s?capture=3" % UUID
    assert srv.volta_depois_do_login("/log?agent=x") == "/log?agent=x"


def test_repeat_notice_is_known_and_translated(srv):
    from src.core.i18n import t
    assert "repetir" in srv.AVISOS_DA_ACAO
    texto = srv.AVISOS_DA_ACAO["repetir"][0]
    assert t(texto, "en") != texto
    assert "aviso-acao" in srv.aviso_da_acao("/agent/x?aviso=repetir")


def test_gatekeeper_sends_action_paths_back_to_the_screen():
    import inspect
    from src.controllers import painel_acesso
    fonte = inspect.getsource(painel_acesso.porteiro)
    assert "volta_depois_do_login(h.path)" in fonte


# ------------------------------------------------------------------------------
# REV-044: refused forms keep the previous values
# ------------------------------------------------------------------------------
def test_label_fields_refused_only_when_filled_and_invalid():
    from src.core.etiquetas import campos_recusados
    assert campos_recusados({"ambiente": "\"><b>", "dono": "ana", "criticidade": "alta"}) == [
        "ambiente"]
    assert campos_recusados({"criticidade": "xpto"}) == ["criticidade"]
    assert campos_recusados({"ambiente": "", "dono": "  ", "criticidade": ""}) == []
    assert campos_recusados({"ambiente": "lab 1", "dono": "ana@x", "criticidade": "Alta"}) == []


def test_escalation_fields_refused_by_type_or_range():
    from src.core.heartbeat import ajustes_recusados
    assert ajustes_recusados({"min_interval": "-5", "max_chain": "abc",
                              "disk_percent": "500", "load_per_cpu": "0"}) == [
        "disk_percent", "load_per_cpu", "max_chain", "min_interval"]
    assert ajustes_recusados({"recipe": "rm", "enabled": "1"}) == ["recipe"]
    assert ajustes_recusados({"min_interval": "", "csrf": "x", "enabled": "on"}) == []


class _Form(object):
    """Handler stub for the label and escalation writers."""

    def __init__(self, srv, campos):
        self.h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
        self.h.request_version = "HTTP/1.1"
        self.h.requestline = "POST /form HTTP/1.1"
        self.h.log_message = lambda *a: None
        self.h._headers_buffer = []
        self.h.wfile = io.BytesIO()
        self.h._ler_formulario = lambda: campos
        self.h._usuario_do_pedido = lambda c: "admin"

    def location(self):
        for linha in self.h.wfile.getvalue().decode("latin-1").split("\r\n"):
            if linha.startswith("Location:"):
                return linha.split(":", 1)[1].strip()
        return ""


class _Db(object):
    def __init__(self):
        self.gravado = None

    def get_agents(self):
        return [{"uuid": UUID}]

    def set_agent_labels(self, uuid, etiquetas, quem=""):
        self.gravado = etiquetas
        return True

    def set_agent_settings(self, uuid, ajustes, quem=""):
        self.gravado = ajustes
        return True


class _Controller(object):
    def __init__(self):
        self.db = _Db()
        self.logger = logging.getLogger("test")


def test_invalid_label_form_writes_nothing(srv):
    form, controller = _Form(srv, {"ambiente": "<i>", "dono": "ana"}), _Controller()
    form.h._grava_etiquetas(controller, UUID)
    assert controller.db.gravado is None
    assert form.location().endswith("aviso=etiquetas_invalidas")


def test_valid_label_form_still_writes(srv):
    form, controller = _Form(srv, {"ambiente": "lab", "criticidade": "alta"}), _Controller()
    form.h._grava_etiquetas(controller, UUID)
    assert controller.db.gravado == {"ambiente": "lab", "criticidade": "alta"}
    assert form.location() == "/?aviso=etiquetas"


def test_invalid_escalation_form_writes_nothing(srv):
    form, controller = _Form(srv, {"min_interval": "-5"}), _Controller()
    form.h._grava_escalada(controller, UUID)
    assert controller.db.gravado is None
    assert form.location().endswith("aviso=escalada_invalida")


def test_valid_escalation_form_still_writes(srv):
    form, controller = _Form(srv, {"min_interval": "300", "enabled": "1"}), _Controller()
    form.h._grava_escalada(controller, UUID)
    assert controller.db.gravado == {"min_interval": 300, "enabled": True}
    assert form.location().endswith("aviso=escalada")


# ------------------------------------------------------------------------------
# REV-006: digests of the asking agent only
# ------------------------------------------------------------------------------
def test_digest_confirmation_ignores_other_agents(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    db.insert_snapshot({"x": 1}, agent_uuid=UUID, custody={"digest": "da"})
    db.insert_snapshot({"x": 2}, agent_uuid=OUTRO, custody={"digest": "db"})
    assert db.digests_present(["da", "db"], UUID) == ["da"]
    assert db.digests_present(["da", "db"], OUTRO) == ["db"]
    assert db.digests_present(["da"], "") == []


def test_checkin_passes_the_agent_to_the_confirmation(srv):
    import inspect
    fonte = inspect.getsource(srv.ServerHTTPHandler)
    assert "digests_present(pedidos, agent_uuid)" in fonte


def test_queue_deduplicates_per_agent(tmp_path):
    from src.core.ingest import IngestQueue
    fila = IngestQueue(str(tmp_path / "q.db"))
    carga = {"bundle": {"x": 1}, "custody": {"digest": "d1"}}
    assert fila.enqueue(UUID, carga) == "received"
    assert fila.enqueue(UUID, carga) == "duplicate"
    assert fila.enqueue(OUTRO, carga) == "received"


def test_queue_upgrade_drops_the_global_index(tmp_path):
    """A database created with the old global index accepts the same digest of another agent."""
    import sqlite3
    from src.core.ingest import IngestQueue
    caminho = str(tmp_path / "q.db")
    IngestQueue(caminho)
    conn = sqlite3.connect(caminho)
    conn.execute("DROP INDEX IF EXISTS idx_queue_agent_digest")
    conn.execute("CREATE UNIQUE INDEX idx_queue_digest ON ingest_queue(digest) "
                 "WHERE digest IS NOT NULL")
    conn.commit()
    conn.close()
    fila = IngestQueue(caminho)
    carga = {"bundle": {}, "custody": {"digest": "d9"}}
    assert fila.enqueue(UUID, carga) == "received"
    assert fila.enqueue(OUTRO, carga) == "received"


# ------------------------------------------------------------------------------
# REV-003: registration of an agent that already has a certificate
# ------------------------------------------------------------------------------
def _certificados(tmp_path):
    from src.core import mtls
    ca = (str(tmp_path / "ca.pem"), str(tmp_path / "ca.key"))
    assert mtls.garantir_ca(*ca)
    cert = mtls.Certificados(str(tmp_path / "c.db"))
    pem, meta = mtls.assinar_pedido(mtls.gerar_pedido(UUID)[0], open(ca[0], "rb").read(),
                                    open(ca[1], "rb").read(), UUID)
    cert.registrar(meta)
    return cert, ca


def test_unbound_token_is_refused_and_not_spent_for_an_enrolled_agent(tmp_path):
    cert, _ca = _certificados(tmp_path)
    assert cert.tem_ativo(UUID) and not cert.tem_ativo(OUTRO)
    livre = cert.criar_token("admin")
    assert not cert.consumir_token(livre, UUID, exigir_vinculo=True)
    assert cert.consumir_token(livre, OUTRO)
    vinculado = cert.criar_token("admin", so_uuid=UUID)
    assert cert.consumir_token(vinculado, UUID, exigir_vinculo=True)


class _Acessos(object):
    def __init__(self):
        self.linhas = []

    def registrar(self, *a, **k):
        self.linhas.append(k)


def _enroll(tmp_path, token):
    from types import SimpleNamespace
    from src.controllers import agentes_mtls
    from src.core import mtls
    cert, ca = _certificados(tmp_path)
    corpo = json.dumps({"agent_uuid": UUID,
                        "csr_pem": mtls.gerar_pedido(UUID)[0].decode("ascii")}).encode("utf-8")
    respostas = []
    h = SimpleNamespace(server=SimpleNamespace(papel="agentes"), client_address=("10.0.0.9", 1),
                        headers={"Content-Length": str(len(corpo)),
                                 "Authorization": "Bearer " + token(cert)},
                        rfile=io.BytesIO(corpo),
                        _reply=lambda dados, status=200: respostas.append((status, dados)))
    controller = SimpleNamespace(certificados=cert, config={}, acessos=_Acessos(),
                                 logger=logging.getLogger("test"), ca_dos_agentes=ca,
                                 validade_do_certificado=30)
    agentes_mtls.registrar_agente(h, controller)
    return respostas[0], cert, controller


def test_enroll_refuses_unbound_token_for_enrolled_agent(tmp_path):
    (status, dados), cert, controller = _enroll(tmp_path, lambda c: c.criar_token("admin"))
    assert status == 409 and dados["status"] == "agent_already_enrolled"
    assert len([c for c in cert.do_agente(UUID) if c["situacao"] == "ativo"]) == 1
    assert controller.acessos.linhas[0]["resultado"] == "recusado"


def test_enroll_with_bound_token_replaces_the_certificate(tmp_path):
    (status, _dados), cert, _c = _enroll(tmp_path, lambda c: c.criar_token("admin", so_uuid=UUID))
    assert status == 201
    situacoes = sorted(c["situacao"] for c in cert.do_agente(UUID))
    # The previous one is replaced by the first use of the new one, not by the answer (2026-12-29).
    assert situacoes == ["ativo", "ativo"]
    novo = cert.do_agente(UUID)[0]
    assert cert.autorizar(novo)[0]
    situacoes = sorted(c["situacao"] for c in cert.do_agente(UUID))
    assert situacoes.count("ativo") == 1 and len(situacoes) == 2
