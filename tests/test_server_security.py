# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_server_security.py
# DESCRIPTION: Security of the SERVER panel: identifier allowlist and authentication. The most exposed module of the
# product.
#
# ORIGIN: This file SUCCEEDS tests/test_web_security.py, removed on 2026-08-19 together with web_controller (C-134).
#         Those
# 14 tests were not disposable: they described required behavior, and removing the controller left the tool with the
# panel
# that did NOT have the protections. Recovered from `git show 16d9d9d^:tests/test_web_security.py` and adapted, as item
# C-141 asked.
#
# WHAT CHANGED: the original exercised Flask (`app.test_client()`). The server uses BaseHTTPRequestHandler, so here the
#               RULE
# is tested (allowlist, credential check) and the presence of the guards in the dispatch, instead of bringing up the
# whole
# HTTP stack for each case.
#
# WHY: The panel serves forensic evidence and binds to 0.0.0.0 by explicit choice. A failure here exposes the whole
# collection of all hosts, and not one host.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def _padrao():
    """
    The allowlist, without importing the controller.

    server_controller imports process_tree, which imports `pwd` (Linux-only). Compiling the pattern from the SOURCE
    keeps these
    tests running on any platform, which is what is wanted from a security lock: it must not depend on the environment
    being
    the right one to be enforced.
    """
    import re
    fonte = io.open(FONTE, encoding="utf-8").read()
    linha = [l for l in fonte.split("\n")
             if l.startswith("SAFE_ID_PATTERN = re.compile(")][0]
    return re.compile(eval(linha.split("re.compile(", 1)[1].rstrip(")")))


# ------------------------------------------------------------------------------
# IDENTIFIER ALLOWLIST (C-140)
# ------------------------------------------------------------------------------
def test_allowlist_aceita_identificador_normal():
    padrao = _padrao()
    for valor in ("03baa956-51c6-4af0-bb2d-e3d9850a50aa", "local", "AGENT-01"):
        assert padrao.match(valor), valor


def test_allowlist_recusa_travessia_e_injecao():
    """
    The identifier becomes a query and goes to the page; anything outside letters, digits and hyphen is refused BEFORE
    being
    used.
    """
    padrao = _padrao()
    for valor in ("../../etc/passwd", "a/b", "a'; DROP TABLE snapshots;--",
                  "<script>alert(1)</script>", "a b", "a;b", "a\x00b",
                  "%2e%2e%2f", ""):
        assert not padrao.match(valor), valor


def test_allowlist_recusa_entrada_longa_demais():
    padrao = _padrao()
    assert not padrao.match("a" * 65)
    assert padrao.match("a" * 64)


def test_toda_rota_que_recebe_identificador_passa_pela_allowlist(codigo):
    """
    The lock that actually matters: the allowlist existing is not enough, it must be CALLED. Before this fix the
    pattern did
    not even exist on the server, and the routes took the uuid with split('/')[-1] and used it directly.
    """
    despacho = codigo[codigo.index("def do_GET(self):"):
                      codigo.index("def do_POST(self):")]
    for rota in ("/cmdclear/", "/priority/", "/history/", "/agent/", "/cmd/"):
        assert rota in despacho, rota
    # One validation call per route that extracts an identifier.
    assert despacho.count("id_valido(") >= 5, (
        'some route that receives an identifier stopped validating')


def test_a_recusa_nao_ecoa_o_valor_recebido(codigo):
    """
    Repeating in the response an input already known to be hostile is how a reflected XSS is born. The refusal answers
    fixed
    text and logs only the LENGTH.
    """
    # Revised on 2026-11-24: the refusal is now a page inside the screens frame (F-063), with fixed text; the HTTP
    # request that
    # proves the value does not come back is in tests/test_telas_ajuda_erros_contraste_e_detalhe.py
    # (test_recusa_nao_ecoa_o_valor). Here only the length log stays.
    bloco = codigo[codigo.index("def _recusa_id"):codigo.index("def _responde_erro")]
    assert 'self._responde_erro(400, "Identificador invalido.")' in bloco
    assert "len(str(valor" in bloco


def test_a_validacao_nao_depende_do_numero_de_segmentos_da_url(codigo):
    """
    Found measuring against the running server (2026-08-20). With the guard INSIDE the arity test, a value containing
    a slash
    (`/priority/<script>x</script>/5`) became four segments and escaped the whole validation. It was not exploitable,
    because
    nothing is used when the arity does not match; the problem is that the protection came to depend on the URL SHAPE,
    and
    the next branch added there would be born without any validation.
    """
    inicio = codigo.index("elif self.path.startswith('/priority/'):")
    # The search for the END starts after the start: the block itself starts with "elif self.path.startswith", so
    # searching
    # from zero would return position 0 and the cut would come out empty.
    fim = codigo.index("elif self.path.startswith", inicio + 10)
    bloco = codigo[inicio:fim]
    pos_validacao = bloco.index("id_valido(")
    pos_aridade = bloco.index("len(partes) == 3")
    assert pos_validacao < pos_aridade, (
        'the validation went back inside the arity test')


def test_travessia_no_caminho_vira_chave_de_consulta_e_nao_arquivo(codigo):
    """
    Documents why `/agent/../../etc/passwd` answers 404 and not 400, so nobody "fixes" it thinking it is a hole.

    The route uses only the LAST segment (`split('/')[-1]`), so that path becomes the identifier "passwd", which is a
    database
    query key and never a file path. The traversal does not reach the file system because there is no file read at all
    in
    this flow.
    """
    assert "caminho.split('/')[-1]" in codigo
    assert "id_valido(agent_uuid)" in codigo


# ------------------------------------------------------------------------------
# PANEL AUTHENTICATION (C-139)
# ------------------------------------------------------------------------------
def test_a_guarda_de_auth_fica_antes_do_roteamento(codigo):
    """
    The guard at the start of do_GET, and not in each route, makes a NEW route be born protected by default. A new
    route that
    is born open until someone remembers to protect it is how this class of hole appears.
    """
    despacho = codigo[codigo.index("def do_GET(self):"):]
    # Revised on 2026-11-24 (AUD-064): routing compares the route without the query, and the first route became
    # "if rota == '/':". Revised on 2026-12-02 (F-037): the guard is the gatekeeper of the per-user login, which checks
    # session
    # and profile; the first route became /conta.
    antes_do_roteamento = despacho[:despacho.index("if rota == '/conta':")]
    assert "painel_acesso.porteiro(self, controller)" in antes_do_roteamento
    assert "if self.principal is None:" in antes_do_roteamento


def test_auth_ligada_sem_hash_falha_fechada(codigo):
    """
    The operator ASKED for protection. Staying open because the hash is missing would leave them believing they are
    protected, worse than refusing.
    """
    bloco = codigo[codigo.index("def _painel_autorizado"):
                   codigo.index("def _pede_credencial")]
    assert "if not controller.auth_hash:" in bloco
    assert "return False" in bloco


def test_o_desafio_declara_basic(codigo):
    bloco = codigo[codigo.index("def _pede_credencial"):
                   codigo.index("def _recusa_id")]
    assert "WWW-Authenticate" in bloco
    assert "Basic realm=" in bloco
    assert "self.send_response(401)" in bloco


def test_o_nome_de_usuario_e_comparado_em_tempo_constante(codigo):
    """
    Addition relative to the original. The password was already checked by check_password_hash, which is
    constant-time; the
    NAME was in a "==", which returns earlier at the first different character and so leaks, through response time,
    how many
    leading characters match.
    """
    bloco = codigo[codigo.index("def _painel_autorizado"):
                   codigo.index("def _pede_credencial")]
    assert "hmac.compare_digest" in bloco
    assert "auth.username ==" not in bloco


def test_sem_werkzeug_o_painel_recusa_em_vez_de_abrir(codigo):
    """
    A missing dependency must not become an open door. Without the library there is no way to check the password, and
    the
    only honest answer is to refuse.
    """
    bloco = codigo[codigo.index("def _painel_autorizado"):
                   codigo.index("def _pede_credencial")]
    assert "except ImportError:" in bloco
    trecho = bloco[bloco.index("except ImportError:"):]
    assert "return False" in trecho


def test_painel_sem_auth_avisa_no_log(codigo):
    """
    Revised on 2026-12-02 (F-449): an open panel no longer exists. Asking for network.auth.enabled=false only produces
    a
    warning in the log, and the login stays.
    """
    assert "[AUTH] Painel SEM autenticacao" not in codigo
    assert "network.auth.enabled=false ignorado" in codigo
    assert "self.auth_enabled = True" in codigo


# ------------------------------------------------------------------------------
# INGESTAO: OUTRA CONVERSA, OUTRO SEGREDO
# ------------------------------------------------------------------------------
def test_a_ingestao_continua_usando_o_token_do_agente(codigo):
    """
    Basic Auth protects HUMAN access. The agent has no user and password, it has the ingestion token: if the panel
    guard
    applied to the ingestion routes, every agent would stop delivering.
    """
    bloco = codigo[codigo.index("def do_POST(self):"):]
    assert "self._authorized(controller)" in bloco
    assert "_painel_autorizado" not in bloco


def test_a_rota_legada_de_upload_tambem_exige_token(codigo):
    """
    Found while migrating the protections: `/upload` (legacy from v0.60) was the ONLY ingestion route without a token
    check.
    Whoever reached the port could inject a capture into the hosts database, that is, PLANT evidence; in a forensic
    tool that
    is worse than reading without authorization.
    """
    # Revised on 2026-11-23 (C-143): the route was removed. The risk this test watched (writing a capture without a
    # token) now
    # goes away with it; what is checked is that no POST /upload exists again.
    assert "self.path == '/upload'" not in codigo
    assert "C-143] The legacy /upload route" in codigo
