# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_backup.py
# DESCRIPTION: Copia de seguranca e restauracao do servidor (rodada H,
#              2026-12-04): itens copiados (configuracao, banco, caminhos da
#              configuracao, pasta de segredos), copia do banco com outra
#              conexao gravando, restauracao debaixo de uma raiz com o banco
#              conferido, recusa de copia alterada antes de gravar qualquer
#              arquivo, recusa de sobrescrever sem forcar, guarda da versao
#              anterior ao forcar, banco PostgreSQL recusado e linha de comando.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import sqlite3
import subprocess
import sys
import tarfile

import pytest
import yaml

from src.core import backup


def _servidor(tmp_path):
    """Layout de um servidor: etc/ (config, chaves, segredos) e lib/ (banco)."""
    etc, lib = tmp_path / "etc", tmp_path / "lib"
    (etc / "segredos").mkdir(parents=True)
    (lib / "vuln").mkdir(parents=True)
    for nome, dado in (("private_key.pem", "PRIVADA"), ("public_key.pem", "PUBLICA"),
                       ("server_cert.pem", "CERT"), ("server_key.pem", "CHAVE-TLS"),
                       ("auth-secret.key", "SEGREDO-SESSAO")):
        (etc / nome).write_text(dado)
    (etc / "segredos" / "telegram_token").write_text("TOKEN")
    (lib / "vuln" / "base.json").write_text("{}")
    banco = str(lib / "server.db")
    con = sqlite3.connect(banco)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, dado TEXT)")
    con.executemany("INSERT INTO snapshots (dado) VALUES (?)", [("x" * 100,)] * 50)
    con.commit()
    con.close()
    config = {"storage": {"sqlite_path": banco},
              "security": {"public_key_path": str(etc / "public_key.pem"),
                           "private_key_path": str(etc / "private_key.pem")},
              "server": {"ssl_cert": str(etc / "server_cert.pem"),
                         "ssl_key": str(etc / "server_key.pem")},
              "notify": {"telegram_token_file": str(etc / "segredos" / "telegram_token")},
              "general": {"mode": "server", "nao_e_caminho": "texto"}}
    caminho = etc / "config-server.yaml"
    caminho.write_text(yaml.safe_dump(config))
    return config, str(caminho), etc, lib


def test_itens_da_copia(tmp_path):
    config, cfg, etc, lib = _servidor(tmp_path)
    banco, arquivos = backup.itens_da_copia(config, cfg)
    assert banco == os.path.abspath(str(lib / "server.db"))
    nomes = sorted(os.path.relpath(a, str(tmp_path)).replace("\\", "/") for a in arquivos)
    assert nomes == ["etc/auth-secret.key", "etc/config-server.yaml", "etc/private_key.pem",
                     "etc/public_key.pem", "etc/segredos/telegram_token",
                     "etc/server_cert.pem", "etc/server_key.pem"]


def test_copia_e_restauracao_em_outra_raiz(tmp_path):
    config, cfg, etc, lib = _servidor(tmp_path)
    # Outra conexao gravando no meio (WAL ainda nao consolidado no arquivo).
    escritor = sqlite3.connect(str(lib / "server.db"))
    escritor.execute("INSERT INTO snapshots (dado) VALUES ('em-andamento')")
    escritor.commit()
    arquivo, manifesto = backup.criar(config, cfg, str(tmp_path / "copias"), agora=1796000000)
    escritor.close()
    assert os.path.basename(arquivo) == "sys-inspector-backup-20261130-005320Z.tar.gz"
    if os.name == "posix":
        assert os.stat(arquivo).st_mode & 0o777 == 0o600
    assert len(manifesto["itens"]) == 8 and manifesto["itens"][0]["papel"] == "banco"
    assert backup.conferir(arquivo)["itens"] == manifesto["itens"]

    raiz = tmp_path / "ensaio"
    r = backup.restaurar(arquivo, raiz=str(raiz))
    assert len(r["gravados"]) == 8 and r["guardados"] == []
    assert r["banco"]["integrity_check"] == "ok" and r["banco"]["capturas"] == 51
    for it in manifesto["itens"][1:]:
        destino = backup._destino(it["origem"], str(raiz))
        assert open(destino, "rb").read() == open(it["origem"], "rb").read()


def _alterar(arquivo, nome_do_item):
    """Reescreve a copia com um byte trocado no item (manifesto intacto)."""
    saida = arquivo + ".alterada.tar.gz"
    with tarfile.open(arquivo, "r:gz") as ori, tarfile.open(saida, "w:gz") as dst:
        for m in ori.getmembers():
            dado = ori.extractfile(m).read()
            if m.name == nome_do_item:
                dado = b"Y" + dado[1:]
            m.size = len(dado)
            dst.addfile(m, io.BytesIO(dado))
    return saida


def test_copia_alterada_e_recusada_antes_de_gravar(tmp_path):
    config, cfg, etc, lib = _servidor(tmp_path)
    arquivo, manifesto = backup.criar(config, cfg, str(tmp_path / "copias"))
    alvo = [it for it in manifesto["itens"] if it["origem"].endswith("private_key.pem")][0]
    alterada = _alterar(arquivo, alvo["nome"])
    with pytest.raises(backup.ErroDeBackup, match="SHA-256 diferente"):
        backup.conferir(alterada)
    raiz = tmp_path / "ensaio"
    with pytest.raises(backup.ErroDeBackup):
        backup.restaurar(alterada, raiz=str(raiz))
    assert not raiz.exists()


def test_sobrescrever_so_com_forcar_e_a_versao_atual_fica_guardada(tmp_path):
    config, cfg, etc, lib = _servidor(tmp_path)
    arquivo, _m = backup.criar(config, cfg, str(tmp_path / "copias"))
    (etc / "private_key.pem").write_text("CHAVE-NOVA")
    with pytest.raises(backup.ErroDeBackup, match="Ja existem"):
        backup.restaurar(arquivo)
    assert (etc / "private_key.pem").read_text() == "CHAVE-NOVA"
    r = backup.restaurar(arquivo, forcar=True, agora=1796000000)
    assert (etc / "private_key.pem").read_text() == "PRIVADA"
    guarda = str(etc / "private_key.pem") + ".antes-restauracao-20261130-005320Z"
    assert guarda in r["guardados"] and open(guarda).read() == "CHAVE-NOVA"
    assert len(r["guardados"]) == 8


def test_banco_postgresql_e_recusado(tmp_path):
    config, cfg, _etc, _lib = _servidor(tmp_path)
    config["storage"] = {"type": "postgresql", "postgresql_dsn": "postgresql://u@h/b"}
    with pytest.raises(backup.ErroDeBackup, match="pg_dump"):
        backup.itens_da_copia(config, cfg)


def test_arquivo_que_nao_e_copia(tmp_path):
    falso = tmp_path / "x.tar.gz"
    with tarfile.open(str(falso), "w:gz") as tar:
        info = tarfile.TarInfo("outro.txt")
        tar.addfile(info, io.BytesIO(b""))
    with pytest.raises(backup.ErroDeBackup, match="MANIFESTO"):
        backup.conferir(str(falso))


def test_linha_de_comando(tmp_path):
    _config, cfg, _etc, _lib = _servidor(tmp_path)
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ambiente = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [raiz] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]))

    def rodar(*args):
        return subprocess.run([sys.executable, os.path.join(raiz, "main.py"), "--config", cfg]
                              + list(args), cwd=str(tmp_path), env=ambiente,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, timeout=120)

    copias = tmp_path / "copias"
    r = rodar("--backup", str(copias))
    assert r.returncode == 0, r.stdout
    arquivo = str(next(copias.iterdir()))
    assert "Copia gravada" in r.stdout and hashlib.sha256(b"PRIVADA").hexdigest() in r.stdout
    assert rodar("--backup-check", arquivo).returncode == 0
    r = rodar("--restore", arquivo, "--restore-root", str(tmp_path / "ensaio"))
    assert r.returncode == 0 and "integrity_check=ok, 50 captura(s)" in r.stdout
    r = rodar("--restore", arquivo)
    assert r.returncode == 1 and "Ja existem" in r.stdout
