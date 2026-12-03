# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_20.py
# DESCRIPTION: Correcoes da rodada 20 da auditoria (2026-12-02): certificado
#              recusado sem segunda chance pelo token (AUD-141), hash do login
#              fora da trava (AUD-142), dpkg/rpm sem resposta nao e integro
#              (AUD-143) e expressao regular do OVAL validada (AUD-144). Cada
#              caso reprova o codigo de 648f7fc.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import threading
import time

import pytest

from src.core import autenticacao as aut
from src.core.acessos import RegistroDeAcessos

SENHA = "senha-de-teste-123"


# ------------------------------------------------------------------------------
# AUD-141
# ------------------------------------------------------------------------------
class _Ctl(object):
    def __init__(self, modo, token):
        self.modo_dos_agentes = modo
        self.ingest_token = token
        self.token_anterior = ("", 0)
        self.certificados = None


class _Handler(object):
    def __init__(self, cabecalho="", recusado=False):
        self.headers = {"Authorization": cabecalho}
        self.server = type("S", (), {"papel": "agentes"})()
        self.recusado = recusado


def _autorizado(h, ctl, monkeypatch):
    from src.controllers import server_controller as srv
    from src.controllers import agentes_mtls

    def _falso(handler, controller):
        handler.certificado_recusado = handler.recusado
        return False
    monkeypatch.setattr(agentes_mtls, "autorizado_pelo_certificado", _falso)
    return srv.ServerHTTPHandler._authorized(h, ctl)


def test_aud_141_certificado_recusado_nao_cai_no_token(monkeypatch):
    ctl = _Ctl("hibrido", "abc")
    assert _autorizado(_Handler("Bearer abc"), ctl, monkeypatch)
    assert not _autorizado(_Handler("Bearer abc", recusado=True), ctl, monkeypatch)


def test_aud_141_hibrido_sem_token_nao_fica_aberto(monkeypatch):
    assert not _autorizado(_Handler(""), _Ctl("hibrido", ""), monkeypatch)
    assert not _autorizado(_Handler(""), _Ctl("mtls", ""), monkeypatch)
    assert _autorizado(_Handler(""), _Ctl("token", ""), monkeypatch)


# ------------------------------------------------------------------------------
# AUD-142
# ------------------------------------------------------------------------------
def test_aud_142_hash_fora_da_trava(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", SENHA, aut.ADMIN)
    original = aut.confere_senha
    trava_presa = []

    def _lento(guardado, senha):
        trava_presa.append(a._trava.locked())
        return original(guardado, senha)
    monkeypatch.setattr(aut, "confere_senha", _lento)
    assert a.entrar("ana", SENHA)[0] is not None
    assert a.entrar("ninguem", "x")[0] is None
    assert trava_presa and not any(trava_presa)


def test_aud_142_logins_simultaneos_nao_enfileiram(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", SENHA, aut.ADMIN)
    monkeypatch.setattr(aut, "confere_senha", lambda g, s: time.sleep(0.5) or False)
    inicio = time.time()
    fios = [threading.Thread(target=lambda: a.entrar("ana", "x", endereco="10.0.0.%d" % i))
            for i in range(4)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert time.time() - inicio < 1.6     # em serie seriam 2 s


def test_aud_142_senha_trocada_entre_as_leituras_nao_vale(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    uid = a.criar_local("ana", SENHA, aut.ADMIN)
    original = aut.confere_senha

    def _troca_no_meio(guardado, senha):
        r = original(guardado, senha)
        from contextlib import closing
        with closing(a._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET hash_senha = ? WHERE id = ?",
                         (aut.hash_da_senha("outra-senha-qualquer"), uid))
            conn.commit()
        return r
    monkeypatch.setattr(aut, "confere_senha", _troca_no_meio)
    assert a.entrar("ana", SENHA)[0] is None


# ------------------------------------------------------------------------------
# AUD-143
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("gerenciador", ["dpkg", "rpm"])
def test_aud_143_sem_resposta_e_desconhecido(monkeypatch, gerenciador):
    from src.collectors import integrity
    integrity.clear_cache()
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: gerenciador == "rpm")
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda p: "pacote")
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(integrity, "_run", lambda cmd: (integrity.RC_SEM_RESPOSTA, ""))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        assert integrity.verify_file("/usr/bin/x") is None
    finally:
        integrity.clear_cache()


def test_aud_143_tempo_esgotado_devolve_codigo_proprio(monkeypatch):
    from src.collectors import integrity
    monkeypatch.setattr(integrity, "_CMD_TIMEOUT", 0.2)
    rc, out = integrity._run(["sleep", "5"]) if integrity.shutil.which("sleep") else (-1, "")
    assert rc == integrity.RC_SEM_RESPOSTA and out == ""


# ------------------------------------------------------------------------------
# AUD-144
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("padrao", ["(a+)+$", "(.*)*x", "[", "x" * 500])
def test_aud_144_padrao_torto_fica_nao_avaliado(padrao):
    from src.core import vulndb
    assert vulndb.padrao_seguro(padrao) is None
    item = ["p", "0", "1", "1", "x86_64", "", "", None, ""]
    assert vulndb._satisfaz(item, {"arch": padrao}) is None
    assert vulndb._satisfaz(item, {"version_padrao": padrao}) is None


def test_aud_144_padroes_publicados_continuam_valendo():
    from src.core import vulndb
    item = ["p", "0", "9.5", "1.el9", "x86_64", "", "", None, ""]
    assert vulndb._satisfaz(item, {"arch": "aarch64|ppc64le|s390x|x86_64"}) is True
    assert vulndb._satisfaz(item, {"arch": "^x86_64$"}) is True
    assert vulndb._satisfaz(item, {"version_padrao": "^9"}) is True
    assert vulndb._satisfaz(item, {"release_padrao": "el8"}) is False
