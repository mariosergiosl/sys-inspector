# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_custodia_conferida_e_relogio.py
# DESCRIPTION: A cadeia e conferida, a copia tem hash, e a tela diz o que mede.
#
# WHY:         Itens de 2026-11-18 (D-038, referencia HexisForensics) e 2026-11-20:
#              - a cadeia de custodia era gerada e nunca conferida (C-171);
#              - a copia da aquisicao nao tinha hash proprio (C-172), e o
#                orcamento contava o recorte duas vezes;
#              - host parado mais de um mes nao ganhava lacuna (F-280);
#              - o relatorio nao dizia o desvio do relogio do host (F-281);
#              - src/storage, codigo morto com duas retencoes por DELETE (F-308).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import sqlite3
import time

import pytest

from src.core.custody import (conferir_na_ingestao, conferir_serie,
                              compute_digest, GENESIS)

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _registro(conteudo, anterior_digest=GENESIS, fp="fp1", evento="existing"):
    return {"digest": compute_digest(conteudo),
            "previous_digest": anterior_digest,
            "agent_key_fingerprint": fp, "agent_key_event": evento}


# ------------------------------------------------------------------------------
# CONFERENCIA NA GRAVACAO
# ------------------------------------------------------------------------------
def test_captura_integra_e_encadeada_passa():
    anterior = _registro({"a": 1})
    conteudo = {"b": 2}
    r = conferir_na_ingestao(_registro(conteudo, anterior["digest"]),
                             conteudo, anterior)
    assert (r["conteudo"], r["elo"], r["chave"]) == ("ok", "ok", "ok")
    assert r["problemas"] == []
    assert "nao conferida" in r["assinatura"]


def test_conteudo_alterado_e_acusado():
    reg = _registro({"b": 2})
    r = conferir_na_ingestao(reg, {"b": 3}, None)
    assert r["conteudo"] == "divergente"
    assert r["problemas"]


def test_elo_quebrado_e_acusado():
    anterior = _registro({"a": 1})
    r = conferir_na_ingestao(_registro({"b": 2}, "outro-digest"), {"b": 2},
                             anterior)
    assert r["elo"] == "quebrado"


def test_captura_anterior_que_nao_chegou_e_dita():
    r = conferir_na_ingestao(_registro({"b": 2}, "d-perdido"), {"b": 2}, None)
    assert r["elo"] == "anterior nao guardada aqui"
    assert r["problemas"]


def test_primeira_captura_nao_e_problema():
    r = conferir_na_ingestao(_registro({"b": 2}), {"b": 2}, None)
    assert r["elo"] == "primeira captura" and r["problemas"] == []


def test_troca_de_chave_sem_declaracao_e_acusada_e_a_declarada_nao():
    anterior = _registro({"a": 1}, fp="fp1")
    trocada = conferir_na_ingestao(_registro({"b": 2}, anterior["digest"],
                                             fp="fp2"), {"b": 2}, anterior)
    assert trocada["chave"] == "trocada sem declaracao"
    nova = conferir_na_ingestao(_registro({"b": 2}, anterior["digest"],
                                          fp="fp2", evento="created"),
                                {"b": 2}, anterior)
    assert nova["chave"] == "chave nova declarada" and nova["problemas"] == []


def test_sem_chave_do_analista_o_conteudo_fica_nao_conferido():
    r = conferir_na_ingestao(_registro({"b": 2}), None, None)
    assert r["conteudo"].startswith("nao conferido")


def test_sem_custodia_e_dito():
    assert conferir_na_ingestao(None, {"b": 2}, None)["problemas"]


def test_serie_acusa_troca_de_chave_sem_declaracao():
    a = _registro({"a": 1}, fp="fp1")
    b = _registro({"b": 2}, a["digest"], fp="fp2")
    ok, problemas = conferir_serie([a, b])
    assert ok is False and any("key changed" in p for p in problemas)


# ------------------------------------------------------------------------------
# GUARDA E TELA
# ------------------------------------------------------------------------------
def test_o_banco_guarda_e_devolve_a_conferencia(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=1)
    a = db.insert_snapshot({"x": 1}, agent_uuid="a", custody=_registro({"x": 1}))
    b = db.insert_snapshot({"x": 2}, agent_uuid="a",
                           custody=_registro({"x": 2}, compute_digest({"x": 1})))
    assert db.get_previous_custody("a", b)["digest"] == compute_digest({"x": 1})
    assert db.get_previous_custody("a", a) is None
    db.set_custody_check(b, {"conteudo": "ok", "problemas": []})
    linhas = db.get_custody_rows("a")
    assert [l["id"] for l in linhas] == [a, b]
    assert [l["has_payload"] for l in linhas] == [False, True]   # a e lapide
    assert linhas[1]["check"]["conteudo"] == "ok"


def test_o_servidor_confere_na_gravacao_e_tem_a_tela():
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "server_controller.py"),
                    encoding="utf-8").read()
    assert "conferir_na_ingestao(" in fonte
    assert "self.db.set_custody_check(snap_id, resultado)" in fonte
    rota = fonte[fonte.index("elif self.path.startswith('/custodia/'):"):]
    rota = rota[:rota.index("self._serve_custodia(")]
    assert "id_valido(alvo_cust)" in rota
    assert "href='/custodia/%s'" in fonte


# ------------------------------------------------------------------------------
# COPIA DA AQUISICAO
# ------------------------------------------------------------------------------
def _cfg(tmp_path):
    return {"forensics": {"acquisition": {"enabled": True,
                                          "dir": str(tmp_path / "acq")}}}


def test_copia_tem_hash_proprio_e_orcamento_sem_dupla_contagem(tmp_path):
    from src.core.acquisition import Acquirer
    alvo = str(tmp_path / "amostra.bin")
    conteudo = b"ELF" + b"x" * 9000
    with io.open(alvo, "wb") as fh:
        fh.write(conteudo)
    aq = Acquirer(_cfg(tmp_path))
    r = aq.acquire_file(alvo)
    assert r["copy_sha256"] == hashlib.sha256(conteudo).hexdigest()
    assert not r.get("copy_mismatch")
    assert aq.gasto == len(conteudo)        # era tamanho + recorte


def test_arquivo_trocado_entre_hash_e_copia_e_declarado(tmp_path, monkeypatch):
    """REPROVA a copia sem hash: nada dizia que ela nao era o objeto do sha256."""
    from src.core import acquisition
    alvo = str(tmp_path / "amostra.bin")
    outro = str(tmp_path / "trocado.bin")
    with io.open(alvo, "wb") as fh:
        fh.write(b"original" * 100)
    with io.open(outro, "wb") as fh:
        fh.write(b"trocado!" * 100)
    real = acquisition._abre_regular
    chamadas = []

    def abre(caminho):
        chamadas.append(caminho)
        return real(outro if len(chamadas) > 1 else caminho)
    monkeypatch.setattr(acquisition, "_abre_regular", abre)
    r = acquisition.Acquirer(_cfg(tmp_path)).acquire_file(alvo)
    assert r["copy_mismatch"] is True
    assert r["copy_sha256"] == hashlib.sha256(b"trocado!" * 100).hexdigest()
    assert r["sha256"] == hashlib.sha256(b"original" * 100).hexdigest()


# ------------------------------------------------------------------------------
# LACUNA NA VIRADA DO MES
# ------------------------------------------------------------------------------
def test_host_parado_um_mes_ganha_lacuna_na_primeira_do_mes(tmp_path):
    """REPROVA a janela so do mes: a primeira captura ficava sem anterior."""
    from src.core.database import DatabaseManager
    from src.core import calendario
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    inicio = time.mktime((2026, 11, 1, 0, 0, 0, 0, 0, -1))
    antes = inicio - 30 * 86400
    ids = []
    for k in range(6):                       # cadencia de 300 s em outubro
        ids.append(db.insert_snapshot({"k": k}, agent_uuid="h",
                                      custody={"captured_at": antes + k * 300}))
    novo = db.insert_snapshot({"k": 9}, agent_uuid="h",
                              custody={"captured_at": inicio + 86400 * 9})
    conn = sqlite3.connect(db.db_path)
    for k, i in enumerate(ids):
        conn.execute("UPDATE snapshots SET timestamp = ? WHERE id = ?",
                     (antes + k * 300, i))
    conn.execute("UPDATE snapshots SET timestamp = ? WHERE id = ?",
                 (inicio + 86400 * 9, novo))
    conn.commit()
    conn.close()

    janela = db.get_calendar_rows(inicio - 86400, inicio + 31 * 86400)
    contexto = db.get_calendar_rows_before(inicio - 86400,
                                           n=calendario.JANELA_INTERVALOS + 1)
    assert [l["id"] for l in janela] == [novo]
    assert len(contexto) == 6
    so_mes = calendario.preparar(janela, {})
    com_contexto = [i for i in calendario.preparar(contexto + janela, {})
                    if i["id"] == novo]
    assert so_mes[0]["lacuna_antes"] is False      # o defeito
    assert com_contexto[0]["lacuna_antes"] is True


def test_a_tela_de_capturas_usa_o_contexto():
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "server_controller.py"),
                    encoding="utf-8").read()
    assert "get_calendar_rows_before(" in fonte
    assert "if i[\"id\"] in na_janela" in fonte


# ------------------------------------------------------------------------------
# DESVIO DO RELOGIO NO RELATORIO
# ------------------------------------------------------------------------------
def test_relatorio_diz_o_desvio_do_relogio():
    from src.exporters.html_report import linha_desvio_relogio
    assert "atrasado" in linha_desvio_relogio(
        {"clock_measured": True, "clock_offset": -46588884})
    assert "539 d" in linha_desvio_relogio(
        {"clock_measured": True, "clock_offset": -46588884})
    assert "adiantado 12 s" in linha_desvio_relogio(
        {"clock_measured": True, "clock_offset": 12.0})
    # Revisto em 2026-11-23: medido e pequeno tambem e dito.
    assert "conferido" in linha_desvio_relogio(
        {"clock_measured": True, "clock_offset": 0.2})
    assert "nao medido" in linha_desvio_relogio({"clock_measured": False})
    assert linha_desvio_relogio({}) == ""


# ------------------------------------------------------------------------------
# CODIGO MORTO
# ------------------------------------------------------------------------------
def test_nao_existe_mais_retencao_por_delete_no_codigo():
    """REPROVA src/storage: duas retencoes que apagavam a linha inteira."""
    assert not os.path.exists(os.path.join(RAIZ, "src", "storage",
                                           "db_handler.py"))
    for raiz, _d, nomes in os.walk(os.path.join(RAIZ, "src")):
        for nome in nomes:
            if nome.endswith(".py"):
                texto = io.open(os.path.join(raiz, nome),
                                encoding="utf-8").read()
                assert "DELETE FROM snapshots" not in texto, nome
