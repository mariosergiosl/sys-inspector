# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_achados_da_rodada_8.py
# DESCRIPTION: [AUD-269 to AUD-272] Reading of the Red Hat archive interrupted by any
#              exception, score out of the format, ceilings of the open archive, and
#              PostgreSQL connection whose close fails.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import shutil
import subprocess
import tarfile
import threading
import time

import pytest

from src.core import avisos_rpm, sqldb, vulndb

sem_zstd = pytest.mark.skipif(not shutil.which("zstd"), reason="zstd program absent")
precisa_driver = pytest.mark.skipif(sqldb.psycopg2 is None, reason="psycopg2 ausente")


# ------------------------------------------------------------------------------
# AUD-269 and AUD-271: the zstd program and the ceilings
# ------------------------------------------------------------------------------
def _acervo_aberto(quantos=2):
    saco = io.BytesIO()
    with tarfile.open(fileobj=saco, mode="w") as tar:
        for n in range(quantos):
            info = tarfile.TarInfo("2026/cve-2026-%04d.json" % (1000 + n))
            info.size = 3
            tar.addfile(info, io.BytesIO(b"{}\n"))
    return saco.getvalue()


def _acervo(quantos=2):
    proc = subprocess.Popen(["zstd", "-cq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    return proc.communicate(_acervo_aberto(quantos))[0]


class _OrigemParada(object):
    """Delivers the archive and then stops, as a connection that no longer sends anything."""

    def __init__(self, dados):
        self.dados, self.solta = dados, threading.Event()

    def read(self, _tamanho):
        if self.dados:
            dados, self.dados = self.dados, b""
            return dados
        self.solta.wait(120)
        return b""


@pytest.mark.skipif(not shutil.which("sh"), reason="sh absent")
@pytest.mark.parametrize("erro", [vulndb.FonteInvalida("arquivo recusado"), ValueError("nota"), RuntimeError("x")])
def test_erro_na_leitura_encerra_o_zstd_mesmo_com_a_origem_parada(tmp_path, monkeypatch, erro):
    """FAILS on 3ee7bf4: only tar and system errors ended the program, and wait() stayed there."""
    programas, saida, abre = [], [], subprocess.Popen
    aberto = tmp_path / "acervo.tar"
    aberto.write_bytes(_acervo_aberto())

    def _abre(_programa, **k):
        # Stand-in for zstd: delivers what it has and waits for more data, like the program.
        programas.append(abre(["sh", "-c", 'cat "$1"; exec cat > /dev/null', "sh", str(aberto)], **k))
        return programas[-1]

    def _falha(*_a):
        raise erro

    origem = _OrigemParada(b"x" * 10)
    monkeypatch.setattr(avisos_rpm.subprocess, "Popen", _abre)
    monkeypatch.setattr(avisos_rpm, "ler_vex", _falha)

    def _reduz():
        try:
            avisos_rpm.reduzir_vex(origem, str(tmp_path / "r.gz"), "x")
        except Exception as exc:
            saida.append(exc)

    tarefa = threading.Thread(target=_reduz, daemon=True)
    inicio = time.time()
    tarefa.start()
    tarefa.join(20)
    try:
        assert saida == [erro] and time.time() - inicio < 20
        assert programas[0].poll() is not None
    finally:
        origem.solta.set()
        tarefa.join(70)


@sem_zstd
@pytest.mark.parametrize("teto,valor", [("TETO_ABERTO", 4096), ("TETO_DE_ARQUIVOS", 3)])
def test_acervo_que_abre_sem_fim_e_recusado(tmp_path, monkeypatch, teto, valor):
    """FAILS on 3ee7bf4: only the compressed size had a ceiling."""
    monkeypatch.setattr(avisos_rpm, teto, valor, raising=False)
    destino = tmp_path / "r.gz"
    with pytest.raises(vulndb.FonteInvalida) as erro:
        avisos_rpm.reduzir_vex(io.BytesIO(_acervo(5)), str(destino), "x")
    assert str(valor) in str(erro.value) and not destino.exists()


# ------------------------------------------------------------------------------
# AUD-270: score and vector
# ------------------------------------------------------------------------------
def _nota(nota, vetor=b"CVSS:3.1/AV:N/AC:L"):
    achado = avisos_rpm._NOTA.search(b'{"baseScore": %s, "version": "3.1", "vectorString": "%s"}' % (nota, vetor))
    return (float(achado.group(1)), achado.group(2).decode("ascii")) if achado else None


def test_nota_fora_do_formato_fica_sem_nota():
    """FAILS on 3ee7bf4: "9.8.1" went to float() and a vector outside ASCII to decode()."""
    assert _nota(b"9.8") == (9.8, "CVSS:3.1/AV:N/AC:L")
    assert [_nota(n)[0] for n in (b"10.0", b"10", b"0.0", b"7")] == [10.0, 10.0, 0.0, 7.0]
    assert [_nota(n) for n in (b"9.8.1", b"..", b"1e9", b"99.9", b"")] == [None] * 5
    assert _nota(b"9.8", b"CVSS:3.1/\xc3\xa7") is None


# ------------------------------------------------------------------------------
# AUD-272: closing a connection that fails
# ------------------------------------------------------------------------------
@precisa_driver
def test_fechamento_que_falha_nao_esconde_o_erro_original():
    """FAILS on 3ee7bf4: the error of close() took the place of the one being handled."""
    class _Bruta(object):
        fechada = 0

        def close(self):
            self.fechada += 1
            raise RuntimeError("socket ja fechado")

    conn = sqldb.ConexaoPg.__new__(sqldb.ConexaoPg)
    bruta = _Bruta()
    conn._c, conn._destino, conn._lotes, conn._em_transacao = bruta, None, 0, False
    with pytest.raises(KeyError):
        try:
            raise KeyError("original")
        finally:
            conn.close()
    assert bruta.fechada == 1
