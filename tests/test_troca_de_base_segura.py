# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_troca_de_base_segura.py
# DESCRIPTION: [F-533] Replacement of a vulnerability base: a stop at any point leaves
#              either the old base or the new one, whole, and two processes writing at
#              the same time do not lose an entry of the manifest.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import gzip
import json
import os
import subprocess
import sys

import pytest

from src.core import vulndb

fcntl = pytest.importorskip("fcntl")

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Parada(BaseException):
    """The process ends here: nothing after it runs, not even the error handling of the product."""


def _epss(caminho, nota):
    with gzip.open(str(caminho), "wt", encoding="utf-8") as arq:
        arq.write("#model_version:v2026.06.15,score_date:2026-11-2%dT12:00:20Z\n"
                  "cve,epss,percentile\nCVE-2026-0001,0.%d,0.5\n" % (nota, nota))
    return str(caminho)


def _estado(pasta):
    """(SHA-256 in the manifest, SHA-256 of the file, score of the index) seen by a new process."""
    fontes = vulndb.Fontes(pasta)
    entrada = fontes.manifesto()["epss"]
    return (entrada["sha256"], vulndb._sha256(os.path.join(pasta, "epss.raw")),
            str(fontes.indice("epss")["scores"]["CVE-2026-0001"]))


def _parar_na_troca(monkeypatch, numero):
    """os.replace and os.unlink stop working at the given call: what follows never happens."""
    feitas = {"n": 0}
    trocar, apagar = os.replace, os.unlink

    def replace(origem, destino):
        feitas["n"] += 1
        if feitas["n"] >= numero:
            raise Parada()
        trocar(origem, destino)

    def unlink(caminho):
        if feitas["n"] >= numero:
            raise Parada()
        apagar(caminho)
    monkeypatch.setattr(vulndb.os, "replace", replace)
    monkeypatch.setattr(vulndb.os, "unlink", unlink)


@pytest.mark.parametrize("numero", range(1, 7))
def test_stop_at_any_point_leaves_a_whole_base(tmp_path, monkeypatch, numero):
    pasta = str(tmp_path / "f")
    vulndb.Fontes(pasta).importar("epss", _epss(tmp_path / "a.gz", 1))
    antiga = _estado(pasta)
    with monkeypatch.context() as m:
        _parar_na_troca(m, numero)
        try:
            vulndb.Fontes(pasta).importar("epss", _epss(tmp_path / "b.gz", 2))
        except Parada:
            pass
    agora = _estado(pasta)
    assert agora[0] == agora[1], "the manifest describes another file"
    assert (agora == antiga) or (agora[0] != antiga[0] and "0.2" in agora[2]), agora
    assert [n for n in os.listdir(pasta) if n.startswith(".troca-")] == []
    # The base goes on accepting a new version after the stop.
    vulndb.Fontes(pasta).importar("epss", _epss(tmp_path / "c.gz", 3))
    assert "0.3" in _estado(pasta)[2]


def test_two_processes_do_not_lose_an_entry_of_the_manifest(tmp_path):
    pasta = str(tmp_path / "f")
    os.makedirs(pasta)
    codigo = ("import sys, time\n"
              "from src.core import vulndb\n"
              "f, gravar = vulndb.Fontes(sys.argv[1]), vulndb.Fontes._gravar_manifesto\n"
              "def devagar(self, dados):\n"
              "    time.sleep(0.03)\n"
              "    gravar(self, dados)\n"
              "vulndb.Fontes._gravar_manifesto = devagar\n"
              "vulndb.Fontes.LEITORES = {'oval': lambda a: {'meta': {'definitions': 1}}}\n"
              "for n in range(8):\n"
              "    f.guardar('oval', sys.argv[2], 'x', '%s-%d' % (sys.argv[3], n))\n")
    arquivo = _epss(tmp_path / "a.gz", 1)
    ambiente = dict(os.environ, PYTHONPATH=RAIZ)
    processos = [subprocess.Popen([sys.executable, "-c", codigo, pasta, arquivo, nome], env=ambiente, cwd=RAIZ)
                 for nome in ("um", "dois", "tres")]
    assert [p.wait() for p in processos] == [0, 0, 0]
    assert len(vulndb.Fontes(pasta).manifesto()) == 24


def test_unreadable_record_does_not_block_the_next_import(tmp_path):
    pasta = str(tmp_path / "f")
    fontes = vulndb.Fontes(pasta)
    fontes.importar("epss", _epss(tmp_path / "a.gz", 1))
    with open(os.path.join(pasta, ".troca-epss.json"), "w") as arq:
        arq.write("{")
    fontes.importar("epss", _epss(tmp_path / "b.gz", 2))
    assert "0.2" in _estado(pasta)[2]


_ENTRADA = {"sha256": "0" * 64}
_ARQUIVOS = [["x", "%s.raw"], ["y", "%s.idx.json.gz"]]


@pytest.mark.parametrize("registro", [
    {}, [], None, 7,
    {"chave": "%s"},
    {"chave": "%s", "entrada": _ENTRADA},
    {"chave": "%s", "arquivos": _ARQUIVOS},
    {"chave": "%s", "entrada": [1], "arquivos": _ARQUIVOS},
    {"chave": "%s", "entrada": _ENTRADA, "arquivos": 3},
    {"chave": "%s", "entrada": _ENTRADA, "arquivos": [["so-um"]]},
    {"chave": "%s", "entrada": _ENTRADA, "arquivos": [[1, 2]]},
    {"chave": "%s", "entrada": _ENTRADA, "arquivos": [["x", "%s.raw"]]},
    {"chave": "%s", "entrada": _ENTRADA, "arquivos": [["x", "../fora"], ["y", "%s.raw"]]},
    {"chave": ["%s"], "entrada": _ENTRADA, "arquivos": _ARQUIVOS},
    {"chave": "outra", "entrada": _ENTRADA, "arquivos": _ARQUIVOS},
])
@pytest.mark.parametrize("modulo,chave", [("vulndb", "epss"), ("controls", "olir")])
def test_incomplete_record_does_not_block_the_next_import(tmp_path, monkeypatch, modulo, chave, registro):
    """FAILS on 5fb652c: KeyError or TypeError in every import, of every base, until the file was removed by hand."""
    from src.core import controls
    classe = {"vulndb": vulndb.Fontes, "controls": controls.FontesDeControles}[modulo]
    monkeypatch.setattr(classe, "LEITORES", {chave: lambda _a: {"meta": {}}})
    monkeypatch.setattr(classe, "TIPOS", (chave,))
    pasta = str(tmp_path / "f")
    fontes = classe(pasta)
    fontes.guardar(chave, _epss(tmp_path / "a.gz", 1), "x")
    with open(os.path.join(pasta, ".troca-%s.json" % chave), "w") as arq:
        arq.write(json.dumps(registro).replace("%s", chave))
    fontes.guardar(chave, _epss(tmp_path / "b.gz", 2), "x")
    assert classe(pasta).manifesto()[chave]["sha256"] == vulndb._sha256(str(tmp_path / "b.gz"))
    assert [n for n in os.listdir(pasta) if n.startswith(".troca-")] == []


def test_failure_before_the_record_leaves_no_file_behind(tmp_path, monkeypatch):
    pasta = str(tmp_path / "f")
    fontes = vulndb.Fontes(pasta)

    def cheio(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(vulndb, "_gravar_json_gz", cheio)
    with pytest.raises(OSError):
        fontes.importar("epss", _epss(tmp_path / "a.gz", 1))
    assert os.listdir(pasta) == []
