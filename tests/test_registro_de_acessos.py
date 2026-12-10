# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_registro_de_acessos.py
# DESCRIPTION: Registro de quem acessou a evidencia (C-184, 2026-11-30): cada
#              decifragem de captura no servidor grava instante, usuario,
#              origem, rota e acao, em linhas encadeadas por SHA-256; alterar
#              ou apagar uma linha quebra a conferencia; a aba Coleta e
#              Custodia passa de "nao medido" a "atendido" ou "com problema".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import threading
from contextlib import closing

from src.core import sqldb, standards
from src.core.acessos import RegistroDeAcessos
from tests.test_idioma_e_relatorio_executivo import (  # noqa: F401 (fixture)
    UUID, _DbExec, _achados, _get, _inventario, servidor)


from src.core.i18n import sem_acento  # noqa: E402


def _reg(tmp_path):
    return RegistroDeAcessos(str(tmp_path / "acessos.db"))


def test_cadeia_confere_e_lista_por_captura(tmp_path):
    r = _reg(tmp_path)
    r.registrar("admin", "10.0.0.1", "/agent/u?capture=5", "abriu o relatorio", "u", 5)
    r.registrar("admin", "10.0.0.2", "/download/u?capture=5", "baixou o relatorio", "u", 5)
    r.registrar("admin", "10.0.0.1", "/agent/u?capture=6", "abriu o relatorio", "u", 6)
    assert r.conferir_cadeia() == (True, 3)
    linhas = r.da_captura(5)
    assert [l["acao"] for l in linhas] == ["abriu o relatorio", "baixou o relatorio"]
    assert linhas[1]["origem"] == "10.0.0.2"


def test_alterar_ou_apagar_uma_linha_quebra_a_cadeia(tmp_path):
    r = _reg(tmp_path)
    for i in range(3):
        r.registrar("admin", "10.0.0.%d" % i, "/agent/u", "abriu o relatorio", "u", 5)
    with closing(sqldb.conectar(r.destino)) as conn:
        # [F-450, ponto 12] O banco recusa a alteracao; quem tem acesso ao
        # arquivo pode tirar o gatilho, e a conferencia continua acusando.
        conn.execute("DROP TRIGGER trg_evidence_access_sem_update")
        conn.execute("UPDATE evidence_access SET usuario = 'outro' WHERE id = 2")
        conn.commit()
    assert r.conferir_cadeia() == (False, 2)
    r2 = RegistroDeAcessos(str(tmp_path / "b.db"))
    for i in range(3):
        r2.registrar("admin", "x%d" % i, "/agent/u", "abriu o relatorio", "u", 5)
    with closing(sqldb.conectar(r2.destino)) as conn:
        conn.execute("DROP TRIGGER trg_evidence_access_sem_delete")
        conn.execute("DELETE FROM evidence_access WHERE id = 2")
        conn.commit()
    assert r2.conferir_cadeia() == (False, 3)


def test_acessos_simultaneos_mantem_a_cadeia(tmp_path):
    r = _reg(tmp_path)
    fios = [threading.Thread(target=lambda i=i: r.registrar("admin", "x%d" % i, "/a",
                                                            "abriu", "u", i % 3))
            for i in range(20)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert r.conferir_cadeia() == (True, 20)


def test_medicao_na_aba_coleta_e_custodia():
    assert standards._medir_acesso({})[0] == standards.NAO_MEDIDO
    ok = {"acessos_registrados": {"linhas": [
        {"instante": 1796000000.0, "usuario": "admin", "origem": "10.0.0.1",
         "acao": "abriu o relatorio"}], "cadeia": (True, 4)}}
    estado, texto = standards._medir_acesso(ok)
    assert estado == standards.ATENDIDO
    assert "1 acesso(s)" in texto and "cadeia de 4 registro(s) conferida" in texto
    assert "2026-11-30 00:53:20 UTC, admin, 10.0.0.1, abriu o relatorio" in sem_acento(texto)
    ruim = {"acessos_registrados": {"linhas": [], "cadeia": (False, 7)}}
    assert standards._medir_acesso(ruim)[0] == standards.PROBLEMA


def test_rota_do_servidor_registra_quem_abriu(servidor, monkeypatch, tmp_path):  # noqa: F811
    from src.controllers import server_controller as srv
    servidor.controller.db = _DbExec()
    servidor.controller.decrypt = lambda b: _inventario(_achados()) if b else None
    servidor.controller.acessos = RegistroDeAcessos(str(tmp_path / "s.db"))
    monkeypatch.setattr(srv.ServerHTTPHandler, "_rehydrate_tree",
                        lambda self, d: __import__(
                            "src.collectors.process_tree", fromlist=["x"]).ProcessTree())
    r, _c = _get(servidor, "/executivo/%s?capture=5" % UUID)
    assert r.status == 200
    linhas = servidor.controller.acessos.da_captura(5)
    assert len(linhas) == 1 and linhas[0]["acao"] == "abriu o executivo"
    assert linhas[0]["origem"] == "127.0.0.1"
    assert linhas[0]["usuario"] in ("painel sem autenticacao", "admin")
    assert servidor.controller.acessos.conferir_cadeia() == (True, 1)


def test_repeticao_proxima_nao_gera_linha_nova(tmp_path):
    """[AUD-114] A linha do tempo repetia o registro a cada atualizacao da tela."""
    r = _reg(tmp_path)
    h1 = r.registrar("admin", "x", "/timeline", "leu para a linha do tempo", "u", 5,
                     instante=1000)
    assert r.registrar("admin", "x", "/timeline", "leu para a linha do tempo", "u", 5,
                       instante=1300) == h1
    r.registrar("admin", "x", "/timeline", "leu para a linha do tempo", "u", 5,
                instante=1000 + 601)
    r.registrar("admin", "y", "/timeline", "leu para a linha do tempo", "u", 5,
                instante=1302)
    assert r.conferir_cadeia() == (True, 3)
