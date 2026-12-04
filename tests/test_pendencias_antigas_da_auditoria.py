# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_pendencias_antigas_da_auditoria.py
# DESCRIPTION: Pendencias restantes da auditoria v1.4.1: varredura lsattr
#              repetida e stat em montagem remota (AUD-018B), dpkg e lista por
#              espaco no ld.so.preload (AUD-020), registro de comandos e
#              encaminhamento (AUD-024B), trava de escrita da fila de comandos
#              e conversa repetida com o servidor no mesmo ciclo (AUD-030).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import sqlite3
import threading
import time

import pytest


def _pt():
    return pytest.importorskip("src.collectors.process_tree",
                               reason="process_tree le /proc (Linux)")


# ------------------------------------------------------------------------------
# AUD-018B
# ------------------------------------------------------------------------------
def test_varredura_de_imutaveis_reaproveitada_na_mesma_captura(monkeypatch):
    pt = _pt()
    chamadas = []
    monkeypatch.setattr(pt, "_varrer_imutaveis",
                        lambda d, c, m, b: chamadas.append(d) or ["/tmp/x (i)"])
    monkeypatch.setattr(pt, "_CACHE_IMUTAVEIS", {"chave": None, "quando": 0.0, "lista": []})
    assert pt._immutable_files_in(["/tmp"]) == ["/tmp/x (i)"]
    assert pt._immutable_files_in(["/tmp"]) == ["/tmp/x (i)"]
    assert len(chamadas) == 1
    pt._immutable_files_in(["/var/tmp"])
    assert len(chamadas) == 2
    pt._CACHE_IMUTAVEIS["quando"] -= pt.VALIDADE_IMUTAVEIS + 1
    pt._immutable_files_in(["/var/tmp"])
    assert len(chamadas) == 3


def test_montagem_remota_sem_stat(tmp_path, monkeypatch):
    pt = _pt()
    info = tmp_path / "mountinfo"
    info.write_text(
        "22 1 8:2 / / rw - btrfs /dev/sda2 rw\n"
        "40 22 0:50 / /mnt/nfs rw - nfs4 srv:/x rw\n"
        "41 22 0:51 / /home/u/meu\\040disco rw - fuse.sshfs u@h: rw\n"
        "42 22 0:52 / /mnt/local rw - ext4 /dev/sdb1 rw\n")
    monkeypatch.setattr(pt, "_CACHE_MONTAGENS", {"quando": 0.0, "pontos": ()})
    pontos = pt._montagens_remotas(caminho=str(info))
    assert set(pontos) == {"/mnt/nfs", "/home/u/meu disco"}
    assert pt._em_montagem_remota("/mnt/nfs/a.txt", pontos)
    assert pt._em_montagem_remota("/home/u/meu disco/b", pontos)
    assert not pt._em_montagem_remota("/mnt/nfsx/a", pontos)
    assert not pt._em_montagem_remota("/mnt/local/a", pontos)
    assert not pt._em_montagem_remota("/etc/passwd", ("/",))


def test_add_or_update_acompanha_exec_pai_e_usuario():
    pt = _pt()
    arvore = pt.ProcessTree()
    eu = os.getpid()
    arvore.add_or_update(eu, 1, "python3", 1000, 120)
    no = arvore.add_or_update(eu, 1, "python3 -m pytest", 1000, 120)
    assert no.cmd == "python3 -m pytest"
    arvore.add_or_update(eu, 1, "python3", 1000, 120)       # comm truncado
    assert no.cmd == "python3 -m pytest"
    arvore.add_or_update(eu, 77, "/usr/bin/ssh-agent", 0, 120)   # execve
    assert (no.cmd, no.ppid, no.uid) == ("/usr/bin/ssh-agent", 77, 0)
    assert no.username == pt.get_username(0)


# ------------------------------------------------------------------------------
# AUD-020
# ------------------------------------------------------------------------------
def test_preload_com_duas_bibliotecas_na_mesma_linha(tmp_path):
    rk = pytest.importorskip("src.collectors.rootkit")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "ld.so.preload").write_text(
        "/lib/a.so /lib/b.so\n# /lib/c.so\n\t/lib/d.so\n")
    alvos = sorted(f.target for f in rk._camada_preload(raiz=str(tmp_path)))
    assert alvos == ["/lib/a.so", "/lib/b.so", "/lib/d.so"]


def test_pacote_pelo_dpkg_quando_o_rpm_nao_responde(tmp_path, monkeypatch):
    rk = pytest.importorskip("src.collectors.rootkit")
    from src.collectors import integrity
    arq = tmp_path / "lib.so"
    arq.write_text("x")
    monkeypatch.setattr(rk.shutil, "which", lambda n: "/usr/bin/dpkg" if n == "dpkg" else None)
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda c: "libc6")
    assert rk._tem_pacote(str(arq)) is True
    assert rk._pacote_dono(str(arq)) == "libc6"
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda c: None)
    assert rk._tem_pacote(str(arq)) is False
    assert rk._pacote_dono(str(arq)) is False
    monkeypatch.setattr(rk.shutil, "which", lambda n: None)
    assert rk._tem_pacote(str(arq)) is None
    assert rk._pacote_dono(str(arq)) is None


# ------------------------------------------------------------------------------
# AUD-024B
# ------------------------------------------------------------------------------
def test_registro_de_comandos_vencido_e_resultado_nulo(tmp_path):
    from src.core.executed import ExecutionLedger
    reg = ExecutionLedger(str(tmp_path / "x.db"), retencao=100)
    reg.remember(1, "collect", "ok")
    reg.remember(2, "collect", "ok")
    conn = sqlite3.connect(str(tmp_path / "x.db"))
    conn.execute("UPDATE executed_commands SET result = NULL WHERE command_id = 1")
    conn.execute("UPDATE executed_commands SET finished_at = ? WHERE command_id = 2",
                 (time.time() - 1000,))
    conn.commit()
    conn.close()
    assert reg.already_done(1) == ""
    assert reg.already_done(2) is None


def test_encaminhamento_so_completo_e_so_com_os_tres_campos():
    from src.core.findings import Finding
    f = Finding("t", "Low", "heuristic", referral={"analysis": "memoria", "reason": "r",
                                                   "object": 12, "extra": "x"})
    assert f.referral == {"analysis": "memoria", "reason": "r", "object": "12"}
    assert Finding("t", "Low", "heuristic", referral={"analysis": "memoria"}).referral == {}
    assert Finding("t", "Low", "heuristic", referral="texto").referral == {}


def test_rotulo_efemero_sem_uso_saiu():
    from src.core import snapshot_diff
    assert not hasattr(snapshot_diff, "ROTULO_EFEMERO")


# ------------------------------------------------------------------------------
# AUD-030
# ------------------------------------------------------------------------------
def test_trava_de_escrita_antes_da_conferencia(tmp_path):
    from src.core import sqldb
    caminho = str(tmp_path / "c.db")
    a = sqlite3.connect(caminho, timeout=0.2)
    a.execute("CREATE TABLE agent_commands (id INTEGER)")
    a.commit()
    sqldb.travar_para_escrita(a, "agent_commands")
    b = sqlite3.connect(caminho, timeout=0.2)
    with pytest.raises(sqlite3.OperationalError):
        sqldb.travar_para_escrita(b, "agent_commands")
    assert b.execute("SELECT COUNT(*) FROM agent_commands").fetchone()[0] == 0
    a.rollback()
    sqldb.travar_para_escrita(b, "agent_commands")
    b.rollback()
    with pytest.raises(ValueError):
        sqldb.travar_para_escrita(b, "x; DROP TABLE y")


def test_pedidos_simultaneos_nao_passam_os_dois(tmp_path):
    from src.core.commands import CommandQueue, CMD_COLLECT
    fila = CommandQueue(str(tmp_path / "cmd.db"))
    aceitos, recusados = [], []

    def pedir():
        try:
            aceitos.append(fila.enqueue("a1", CMD_COLLECT))
        except Exception as exc:
            recusados.append(exc)
    linhas = [threading.Thread(target=pedir) for _ in range(8)]
    for t in linhas:
        t.start()
    for t in linhas:
        t.join()
    assert len(aceitos) == 1 and len(recusados) == 7
    assert len(fila.take_for("a1")) == 1 and fila.take_for("a1") == []


def test_check_in_aproveita_a_conversa_da_entrega():
    from src.core import outbox as O

    class Banco(object):
        agent_id = "ag"

        def get_pending_snapshots(self, limit=10):
            return [{"id": 1, "data": "x"}]

        def mark_as_synced(self, ids):
            pass

    caixa = O.Outbox(Banco(), {"daemon": {"server_ip": "10.0.0.1", "auth_token": "t",
                                          "server_port": 8080, "use_tls": False}})
    caminhos = []

    def _post(path, payload):
        caminhos.append(path)
        if path == O.PATH_SLOT:
            return {"slots": 1, "commands": [{"id": 9, "command": "collect"}]}
        return {"status": "received"}
    caixa._post = _post
    assert caixa.deliver_once() == 1
    assert caixa.check_in() == [{"id": 9, "command": "collect"}]
    assert caminhos.count(O.PATH_SLOT) == 1 and caixa.ultimo_checkin_ok
    # No ciclo seguinte, sem entrega antes, o check-in conversa de novo.
    caixa.check_in()
    assert caminhos.count(O.PATH_SLOT) == 2
