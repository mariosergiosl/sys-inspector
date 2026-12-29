# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_painel_e_desempenho.py
# DESCRIPTION: Panel and performance fixes of the 2026-12-12 audit:
#                REV-041  the Timeline calendar loaded every event of the month
#                         into memory (1.8 GB peak, OOM twice in the lab)
#                REV-040  a 6,526-row vulnerability table took 20 s to open
#                REV-050  second factor started, refused or turned off without
#                         a line in the access record
#                REV-051  profile buttons without the action, a stale click
#                         recorded as a change
#                REV-045  account and users screens in Portuguese on the English UI
#                REV-031  the Fontes screen asserted a timer it did not check
#                REV-033  OCSF attachment cut at the ceiling without a mark, and
#                         the hosts filter applied after the ceiling
#                REV-038  compliance list showed "0" failures without the total
#              plus the capture-now and cadence buttons of the queue screen.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import sqlite3
import time
import tracemalloc
import types

import pytest

from src.controllers import painel_acesso
from src.controllers import server_controller as srv
from src.core import autenticacao as aut
from src.core import calendario, i18n
from src.core.acessos import RegistroDeAcessos
from src.core.events import EventStore, make_event
from src.reports import catalogo

SENHA = "senha-de-teste-123"


def _nucleo(tmp_path):
    """Login core with its access record, like the server builds it."""
    destino = str(tmp_path / "srv.db")
    acessos = RegistroDeAcessos(destino)
    return aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "chave.key")), acessos,
                            {"max_attempts": 3, "lockout_minutes": 15}), acessos


def _linhas(acessos, acao):
    return [(r["acao"], r["resultado"]) for r in acessos.recentes(limite=50) if r["acao"] == acao]


def _em_ingles(func):
    anterior = i18n.atual()
    i18n.definir(i18n.EN)
    try:
        return func()
    finally:
        i18n.definir(anterior)


# ------------------------------------------------------------------------------
# REV-041: the calendar reads the events without keeping them
# ------------------------------------------------------------------------------
def test_daily_rows_is_read_as_a_stream(tmp_path):
    store = EventStore(str(tmp_path / "ev.db"))
    base = time.time() - 3600
    store.add([make_event(base + i, "finding.raised", "a", "x%d" % (i % 3), severity="High",
                          capture_id=i) for i in range(10)])
    linhas = store.daily_rows(base - 1, base + 100)
    assert isinstance(linhas, types.GeneratorType)
    assert len(list(linhas)) == 10


def test_month_calendar_memory_follows_the_aggregate_not_the_rows(tmp_path):
    """With 150,000 events the old list alone took about 100 MB."""
    caminho = str(tmp_path / "ev.db")
    store = EventStore(caminho)
    base = time.time() - 20 * 86400
    with sqlite3.connect(caminho) as con:
        con.executemany(
            "INSERT INTO events (fingerprint, ts, corrected_ts, type, agent_uuid, subject, "
            "detail, severity, clock_offset, capture_id, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, '{}', ?, 0, ?, ?)",
            (("f%d" % i, base + i * 10, base + i * 10,
              "finding.raised" if i % 2 else "kernel.observed", "agente-%d" % (i % 4),
              "achado %d" % (i % 20), "High", i // 100, base + i * 10)
             for i in range(150000)))
    tracemalloc.start()
    dias = calendario.resumir_dias_achados(store.daily_rows(base - 1, base + 30 * 86400))
    _atual, pico = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert sum(r["eventos"] for r in dias.values()) == 150000
    assert pico < 20 * 1024 * 1024, pico


# ------------------------------------------------------------------------------
# REV-040: a big table translates in time proportional to its distinct texts
# ------------------------------------------------------------------------------
def test_big_vulnerability_table_walks_the_templates_once_per_distinct_text(monkeypatch):
    """Each walk over the templates is about 500 checks; it was done for every cell."""
    linhas = "".join("<tr><td>CVE-2025-%05d</td><td title='Pacote em uso'>moderate</td>"
                     "<td>sem uso observado</td><td>5.5</td></tr>" % i for i in range(6000))
    pagina = "<table>%s</table>" % linhas
    real, voltas = i18n._moldes, []

    def _conta():
        voltas.append(1)
        return real()
    monkeypatch.setattr(i18n, "_moldes", _conta)
    saida = _em_ingles(lambda: i18n.traduzir_html(pagina))
    assert len(voltas) < 50, len(voltas)
    assert "CVE-2025-05999" in saida


def test_short_texts_still_translate_and_templates_still_match():
    saida = _em_ingles(lambda: i18n.traduzir_html(
        "<p>Abrir</p><p>%s</p>" % ("3 de 7 avaliadas")))
    assert "<p>Open</p>" in saida and "3 of 7 evaluated" in saida


# ------------------------------------------------------------------------------
# REV-050: every second-factor attempt leaves a line
# ------------------------------------------------------------------------------
def test_starting_again_with_the_factor_on_is_refused_and_recorded(tmp_path):
    a, acessos = _nucleo(tmp_path)
    uid = a.criar_local("bia", SENHA, aut.AUDITOR)
    segredo, _ = a.iniciar_totp(uid)
    a.confirmar_totp(uid, aut.codigo_totp(segredo, int(time.time() // 30)))
    with pytest.raises(ValueError, match="ja esta ligado"):
        a.iniciar_totp(uid)
    assert a.usuario(uid)["totp_ligado"]
    assert ("segundo fator iniciado", "recusado") in _linhas(acessos, "segundo fator iniciado")
    # The login still asks for the code.
    assert a.entrar("bia", SENHA)[1] == "segundo_fator"


def test_start_and_wrong_code_are_recorded(tmp_path):
    a, acessos = _nucleo(tmp_path)
    uid = a.criar_local("caio", SENHA, aut.AUDITOR)
    a.iniciar_totp(uid)
    with pytest.raises(ValueError):
        a.confirmar_totp(uid, "000000")
    assert ("segundo fator iniciado", "ok") in _linhas(acessos, "segundo fator iniciado")
    assert ("segundo fator ligado", "recusado") in _linhas(acessos, "segundo fator ligado")


class _Pedido(object):
    """Minimal POST /conta request for acao_da_conta."""

    def __init__(self, campos):
        corpo = "&".join("%s=%s" % kv for kv in campos.items()).encode("ascii")
        self.headers = {"Content-Length": str(len(corpo)),
                        "Content-Type": "application/x-www-form-urlencoded"}
        self.rfile = io.BytesIO(corpo)
        self.path = "/conta"
        self.telas = []


def test_wrong_password_on_the_account_screen_is_recorded(tmp_path, monkeypatch):
    a, acessos = _nucleo(tmp_path)
    uid = a.criar_local("dani", SENHA, aut.AUDITOR)
    principal = dict(a.usuario(uid), sessao_hash=None)
    monkeypatch.setattr(painel_acesso, "tela_conta",
                        lambda h, c, p, **kw: h.telas.append(kw.get("aviso")))
    h = _Pedido({"acao": "totp_iniciar", "senha": "errada"})
    painel_acesso.acao_da_conta(h, types.SimpleNamespace(autenticacao=a), principal)
    assert h.telas == ["Senha atual errada."]
    assert ("segundo fator iniciado", "recusado") in _linhas(acessos, "segundo fator iniciado")


# ------------------------------------------------------------------------------
# REV-051: profile change says what it did and refuses a stale click
# ------------------------------------------------------------------------------
def test_profile_change_returns_the_transition(tmp_path):
    a, acessos = _nucleo(tmp_path)
    a.criar_local("raiz", SENHA, aut.ADMIN)
    uid = a.criar_local("eva", SENHA, aut.ANALISTA)
    assert a.alterar_perfil(uid, aut.AUDITOR, "raiz", esperado=aut.ANALISTA) == (
        "eva", aut.ANALISTA, aut.AUDITOR)


def test_same_profile_and_stale_screen_change_nothing(tmp_path):
    a, acessos = _nucleo(tmp_path)
    a.criar_local("raiz", SENHA, aut.ADMIN)
    uid = a.criar_local("fabi", SENHA, aut.ANALISTA)
    token = a.abrir_sessao(a.entrar("fabi", SENHA)[0])
    with pytest.raises(ValueError, match="ja tem esse perfil"):
        a.alterar_perfil(uid, aut.ANALISTA, "raiz")
    with pytest.raises(ValueError, match="desatualizada"):
        a.alterar_perfil(uid, aut.ADMIN, "raiz", esperado=aut.AUDITOR)
    assert a.usuario(uid)["perfil"] == aut.ANALISTA
    assert a.sessao(token) is not None
    assert not _linhas(acessos, "usuario perfil alterado")


def test_profile_buttons_carry_the_action_and_the_shown_profile(tmp_path):
    a, _acessos = _nucleo(tmp_path)
    a.criar_local("raiz", SENHA, aut.ADMIN)
    for i in range(6):
        a.entrar("raiz", "errada", endereco="192.0.2.%d" % (i % 2))
    capturado = []
    h = types.SimpleNamespace(_pagina=lambda titulo, corpo, voltar="": corpo)
    monkeypatch_html = painel_acesso._html
    try:
        painel_acesso._html = lambda h_, codigo, pagina: capturado.append(pagina)
        painel_acesso.tela_usuarios(h, types.SimpleNamespace(autenticacao=a), {"id": 1})
    finally:
        painel_acesso._html = monkeypatch_html
    corpo = capturado[0]
    assert "tornar analista" in corpo and "tornar auditor" in corpo
    assert "name='atual' value='admin'" in corpo
    assert "travada para 2 endereco(s)" in corpo
    assert "locked for 2 address(es)" in _em_ingles(lambda: i18n.traduzir_html(corpo))


# ------------------------------------------------------------------------------
# REV-045: account screen texts are catalogued
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("texto,ingles", [
    ("O perfil administrador permite: tudo, inclusive usuarios, certificados e acoes de risco.",
     "The administrator profile allows"),
    ("desativar", "disable"), ("nova senha", "new password"),
    ("revogar tokens da API", "revoke API tokens"), ("encerrar sessoes", "end sessions"),
    ("tornar analista", "make analyst"),
    ("cadencia gravada em /etc/x.yaml: capture_every=60s, idle_mode=ligado",
     "cadence written to /etc/x.yaml"),
])
def test_account_texts_follow_the_language(texto, ingles):
    assert ingles in _em_ingles(lambda: i18n.traduzir_html("<p>%s</p>" % texto))


# ------------------------------------------------------------------------------
# REV-031: the Fontes screen says the measured timer state
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("estado,trecho", [
    ("enabled", "atualizacao diaria agendada"),
    ("disabled", "nao esta ligado neste servidor (estado: disabled)"),
    ("not-found", "nao esta ligado neste servidor (estado: not-found)"),
    (None, "Nao foi possivel consultar"),
])
def test_fontes_screen_reports_the_timer(estado, trecho):
    texto = i18n.sem_acento(srv._texto_do_timer(estado))
    assert trecho in texto


# ------------------------------------------------------------------------------
# REV-033: the ceiling reaches the attachment; hosts filtered before it
# ------------------------------------------------------------------------------
def _fontes_com_eventos(tmp_path, n):
    store = EventStore(str(tmp_path / "ev.db"))
    base = time.time() - 3600
    store.add([make_event(base + i, "process.start", "h1" if i % 2 else "h2", "p%d" % i,
                          capture_id=i) for i in range(n)])
    return types.SimpleNamespace(events=store, versao="t")


def test_ocsf_attachment_marks_the_ceiling(tmp_path, monkeypatch):
    monkeypatch.setattr(catalogo, "TETO_EVENTOS", 5)
    rel = catalogo.ocsf(_fontes_com_eventos(tmp_path, 8), {})
    marca = rel.anexo_linhas[-1]
    assert marca["sys_inspector_export"]["truncated"] is True
    assert sum(1 for x in rel.anexo_linhas if "class_uid" in x) == 5
    json.dumps(rel.anexo_linhas)


def test_ocsf_attachment_without_ceiling_has_only_events(tmp_path):
    rel = catalogo.ocsf(_fontes_com_eventos(tmp_path, 4), {})
    assert all("class_uid" in x for x in rel.anexo_linhas)


def test_host_filter_goes_into_the_query(tmp_path):
    fontes = _fontes_com_eventos(tmp_path, 12)
    lidos = fontes.events.timeline(limit=3, agentes={"h2"})
    assert len(lidos) == 3 and set(e["agent_uuid"] for e in lidos) == {"h2"}
    assert fontes.events.timeline(limit=3, agentes=set()) == []
    assert fontes.events.timeline(limit=50, tipos={"other.type"}) == []


# ------------------------------------------------------------------------------
# REV-038: failures shown with the number of evaluated rules
# ------------------------------------------------------------------------------
def test_compliance_list_shows_the_evaluated_total():
    rodadas = [{"id": 1, "agent_uuid": "u1", "ts": time.time(), "perfil": "standard",
                "resumo": {"contagem": {"pass": 3, "notselected": 331}}}]
    corpo = srv.corpo_da_conformidade_geral([{"uuid": "u1", "hostname": "h"}], rodadas, [])
    assert "0 de 3 avaliadas" in corpo


# ------------------------------------------------------------------------------
# Queue screen: common requests by profile
# ------------------------------------------------------------------------------
def _tela_da_fila(perfil):
    fila = types.SimpleNamespace(stats=lambda: {"pending": 0, "done": 0, "failed": 0, "exhausted": 0,
                                                "by_agent": {}},
                                 get_priority=lambda u: 50)
    controller = types.SimpleNamespace(
        queue=fila, db=types.SimpleNamespace(get_fleet_status=lambda: [{"uuid": "u1"}]))
    saida = io.BytesIO()
    h = types.SimpleNamespace(principal={"perfil": perfil}, wfile=saida,
                              _set_headers=lambda: None,
                              _pagina=lambda titulo, corpo: corpo)
    srv.ServerHTTPHandler._serve_queue(h, controller)
    return saida.getvalue().decode("utf-8")


def test_queue_screen_offers_capture_and_cadence_to_who_may_command():
    corpo = _tela_da_fila(aut.ANALISTA)
    assert "/cmd/collect/u1" in corpo and "/cadencia/u1" in corpo and "/priority/u1/10" in corpo
    assert "/cmd/chaos/" not in corpo and "/cmd/restart/" not in corpo


def test_queue_screen_has_no_request_buttons_for_the_auditor():
    corpo = _tela_da_fila(aut.AUDITOR)
    assert "/cmd/collect/" not in corpo and "/priority/" not in corpo
