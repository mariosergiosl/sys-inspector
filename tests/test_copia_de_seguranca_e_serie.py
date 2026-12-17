# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_copia_de_seguranca_e_serie.py
# DESCRIPTION: Backup and custody fixes of the 2026-12-12 audit:
#                REV-007  checking and restoring kept every item in memory
#                REV-008  the unauthenticated manifest chose where the restore
#                         wrote as root
#                REV-035  a file changed during the backup broke it, and the
#                         .parcial stayed in the destination
#                REV-036  the backup took and restored host files cited by the
#                         agent tripwires (/etc/shadow, /etc/sudoers, ...)
#                REV-039  a series that starts before the server database was
#                         reported as a break
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import os
import sqlite3
import sys
import tarfile

import pytest
import yaml

from src.core import backup, custody

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux paths")


def _servidor(tmp_path, extra=None):
    """Server layout: etc/ (config, keys) and lib/ (database)."""
    etc, lib = tmp_path / "etc", tmp_path / "lib"
    etc.mkdir()
    lib.mkdir()
    for nome in ("private_key.pem", "server_cert.pem", "server_key.pem"):
        (etc / nome).write_text(u"x-" + nome)
    (tmp_path / "watched").write_text(u"host file")
    banco = str(lib / "server.db")
    con = sqlite3.connect(banco)
    con.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, dado TEXT)")
    con.commit()
    con.close()
    config = {"storage": {"sqlite_path": banco},
              "security": {"private_key_path": str(etc / "private_key.pem")},
              "server": {"ssl_cert": str(etc / "server_cert.pem"),
                         "ssl_key": str(etc / "server_key.pem")},
              "daemon": {"heartbeat": {"tripwires": [str(tmp_path / "watched"), "/etc/shadow"]}}}
    config.update(extra or {})
    caminho = etc / "config-server.yaml"
    caminho.write_text(yaml.safe_dump(config))
    return config, str(caminho)


def _reescrever(arquivo, ajuste):
    """Copy of a backup with the manifest changed by ajuste(manifest)."""
    novo = arquivo + ".alterada.tar.gz"
    with tarfile.open(arquivo, "r:gz") as tar, tarfile.open(novo, "w:gz") as saida:
        for info in tar.getmembers():
            dado = tar.extractfile(info).read()
            if info.name == backup.MANIFESTO:
                m = json.loads(dado.decode("utf-8"))
                ajuste(m)
                dado = json.dumps(m).encode("utf-8")
                info.size = len(dado)
            saida.addfile(info, io.BytesIO(dado))
    return novo


# ------------------------------------------------------------------------------
# REV-036: only tool files
# ------------------------------------------------------------------------------
def test_tripwires_and_host_files_stay_out_of_the_copy(tmp_path):
    config, cfg = _servidor(tmp_path, {"x": {"extra_file": "/etc/shadow"}})
    _banco, arquivos = backup.itens_da_copia(config, cfg)
    assert str(tmp_path / "watched") not in arquivos
    assert "/etc/shadow" not in arquivos
    assert os.path.abspath(cfg) in arquivos
    assert str(tmp_path / "etc" / "private_key.pem") in arquivos


@pytest.mark.parametrize("caminho,esperado", [
    ("/etc/shadow", True), ("/etc/sudoers.d/ops", True), ("/root/.ssh/authorized_keys", True),
    ("/etc/cron.d/x", True), ("/etc/sys-inspector/server_key.pem", False),
    ("/var/lib/sys-inspector/server.db", False), ("/etc/pki/tls/server.pem", False),
])
def test_host_file_rule(caminho, esperado):
    assert backup.do_sistema(caminho) is esperado


# ------------------------------------------------------------------------------
# REV-035: file changed during the backup; .parcial removed on failure
# ------------------------------------------------------------------------------
def test_file_changed_during_the_backup_keeps_the_copy_consistent(tmp_path, monkeypatch):
    config, cfg = _servidor(tmp_path)
    alvo = str(tmp_path / "etc" / "server_cert.pem")
    real = backup._sha256
    vezes = []

    def _sha_e_altera(caminho):
        # The source changes (and grows) right after every hash, its own included.
        resumo = real(caminho)
        vezes.append(1)
        with io.open(alvo, "w") as fh:
            fh.write(u"rewritten by the agent while the backup runs" + u"!" * len(vezes))
        return resumo
    monkeypatch.setattr(backup, "_sha256", _sha_e_altera)
    arquivo, _m = backup.criar(config, cfg, str(tmp_path / "copias"))
    monkeypatch.setattr(backup, "_sha256", real)
    assert backup.conferir(arquivo)["itens"]


def test_failed_backup_leaves_no_partial_file(tmp_path, monkeypatch):
    config, cfg = _servidor(tmp_path)
    chamadas = []
    real = tarfile.TarFile.addfile

    def _falha(self, info, fileobj=None):
        chamadas.append(info.name)
        if len(chamadas) == 3:
            raise OSError("unexpected end of data")
        return real(self, info, fileobj)
    monkeypatch.setattr(tarfile.TarFile, "addfile", _falha)
    with pytest.raises(OSError):
        backup.criar(config, cfg, str(tmp_path / "copias"))
    assert os.listdir(str(tmp_path / "copias")) == []


# ------------------------------------------------------------------------------
# REV-007: items are hashed and written in blocks
# ------------------------------------------------------------------------------
def test_items_are_never_read_whole(tmp_path, monkeypatch):
    config, cfg = _servidor(tmp_path)
    arquivo, manifesto = backup.criar(config, cfg, str(tmp_path / "copias"))
    lidos = []
    real = backup.ler_membro

    def _registra(tar, nome, *a):
        lidos.append(nome)
        return real(tar, nome, *a)
    monkeypatch.setattr(backup, "ler_membro", _registra)
    resultado = backup.restaurar(arquivo, raiz=str(tmp_path / "ensaio"))
    banco = [it["nome"] for it in manifesto["itens"] if it["papel"] == "banco"][0]
    assert banco not in lidos
    assert resultado["banco"]["integrity_check"] == "ok"


# ------------------------------------------------------------------------------
# REV-008: destinations limited to the tool files of the copy configuration
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("destino", ["/etc/cron.d/x", "/root/.ssh/authorized_keys",
                                     "/usr/local/sbin/planted"])
def test_altered_manifest_cannot_write_elsewhere(tmp_path, destino):
    config, cfg = _servidor(tmp_path)
    arquivo, _m = backup.criar(config, cfg, str(tmp_path / "copias"))

    def _planta(m):
        [it for it in m["itens"] if it["papel"] == "arquivo"][-1]["origem"] = destino
    alterada = _reescrever(arquivo, _planta)
    with pytest.raises(backup.ErroDeBackup, match="fora dos arquivos da ferramenta"):
        backup.restaurar(alterada, raiz=str(tmp_path / "ensaio"))
    assert not os.path.exists(str(tmp_path / "ensaio"))


def test_config_destination_must_be_a_yaml_outside_host_folders(tmp_path):
    config, cfg = _servidor(tmp_path)
    arquivo, _m = backup.criar(config, cfg, str(tmp_path / "copias"))

    def _troca(m):
        for it in m["itens"]:
            if it["origem"] == m["config"]:
                it["origem"] = "/etc/cron.d/x"
        m["config"] = "/etc/cron.d/x"
    with pytest.raises(backup.ErroDeBackup, match="Configuracao com caminho recusado"):
        backup.conferir(_reescrever(arquivo, _troca))


def test_untouched_copy_still_restores(tmp_path):
    config, cfg = _servidor(tmp_path)
    arquivo, manifesto = backup.criar(config, cfg, str(tmp_path / "copias"))
    resultado = backup.restaurar(arquivo, raiz=str(tmp_path / "ensaio"))
    assert len(resultado["gravados"]) == len(manifesto["itens"])


# ------------------------------------------------------------------------------
# REV-039: series that starts before the database
# ------------------------------------------------------------------------------
def _serie(primeiro_anterior):
    a = {"digest": "d1", "previous_digest": primeiro_anterior}
    b = {"digest": "d2", "previous_digest": "d1"}
    return [a, b]


def test_series_starting_outside_the_database_is_not_a_break():
    ok, problemas = custody.conferir_serie(_serie("abcdef0123456789ffff"))
    assert ok is True and problemas == []
    assert "abcdef0123456789" in custody.inicio_da_serie(_serie("abcdef0123456789ffff"))


def test_series_starting_at_genesis_has_no_note():
    assert custody.inicio_da_serie(_serie(custody.GENESIS)) is None


def test_break_in_the_middle_is_still_reported():
    serie = _serie(custody.GENESIS) + [{"digest": "d3", "previous_digest": "other"}]
    ok, problemas = custody.conferir_serie(serie)
    assert ok is False and "record 2" in problemas[0]


def test_strict_chain_check_still_wants_the_genesis():
    assert custody.verify_chain(_serie("abc"))[0] is False
