# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_alarme_falso_em_host_limpo.py
# DESCRIPTION: [F-501] Findings that clean Debian, Ubuntu, Fedora and AlmaLinux
#              hosts produced in the lab on 2026-12-22, each one next to the case
#              that must stay a finding; and the renamed utility that a host with
#              many programs of the same size hid.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import time

import pytest

from src.collectors import memory_forensics as mf
from src.collectors import persistence as P
from src.collectors import rootkit
from src.collectors.process_security import collect_process_security
from src.detections import utilitario_renomeado
from src.detections import Contexto

COMENTARIO = "# DO NOT EDIT OR REMOVE\n# This file is a simple placeholder\n\n"


def _cron(monkeypatch, tmp_path, texto, nome=".placeholder"):
    """Findings of a cron folder with a single file."""
    arquivo = tmp_path / nome
    arquivo.write_text(texto)
    antigo = time.time() - 10 * 86400
    os.utime(str(arquivo), (antigo, antigo))
    isdir, listdir = os.path.isdir, os.listdir
    monkeypatch.setattr(P.os.path, "isdir", lambda p: p == "/etc/cron.d")
    monkeypatch.setattr(P.os, "listdir", lambda p: [str(arquivo)])
    monkeypatch.setattr(P.os.path, "isfile", lambda p: p == str(arquivo))
    try:
        return [f for f in P._collect_cron() if f.target == str(arquivo)]
    finally:
        monkeypatch.setattr(P.os.path, "isdir", isdir)
        monkeypatch.setattr(P.os, "listdir", listdir)


def test_placeholder_so_com_comentarios_nao_e_achado(monkeypatch, tmp_path):
    assert _cron(monkeypatch, tmp_path, COMENTARIO) == []


@pytest.mark.parametrize("texto", [
    COMENTARIO + "* * * * * root /usr/bin/id\n",
    COMENTARIO + "# x\n" * P.MAX_READ_BYTES + "* * * * * root /usr/bin/id\n",      # past what is read
    ""])
def test_arquivo_oculto_com_conteudo_continua_alto(monkeypatch, tmp_path, texto):
    achados = _cron(monkeypatch, tmp_path, texto)
    assert [f.severity for f in achados] == ["High"]


def test_unidade_escrita_na_partida_nao_e_alteracao_recente(monkeypatch):
    agora = time.time()
    monkeypatch.setattr(rootkit, "_boot_time", lambda raiz="": agora - 3600)
    meta = {"path": "/run/systemd/system/netplan-ovs-cleanup.service", "mtime": agora - 3590}
    assert P._escalate(meta, base=P.SEV_INFO) == (P.SEV_INFO, [])
    # Written later, or outside /run, or with no boot instant: still reported.
    assert P._escalate(dict(meta, mtime=agora - 60), base=P.SEV_INFO)[0] == P.SEV_MEDIUM
    assert P._escalate(dict(meta, path="/etc/systemd/system/x.service"), base=P.SEV_INFO)[0] == P.SEV_MEDIUM
    monkeypatch.setattr(rootkit, "_boot_time", lambda raiz="": 0)
    assert P._escalate(meta, base=P.SEV_INFO)[0] == P.SEV_MEDIUM


def test_cache_de_bibliotecas_trocado_nao_e_biblioteca(monkeypatch):
    def mapa(perms, caminho):
        return {"start": "1", "end": "2", "perms": perms, "inode": 5, "path": caminho, "size": 1}
    monkeypatch.setattr(mf, "_ler_mapas", lambda pid: [
        mapa("r--p", "/etc/ld.so.cache (deleted)"),
        mapa("r--p", "/home/x/mal.so (deleted)"), mapa("r-xp", "/home/x/mal.so (deleted)")])
    achadas = mf.find_foreign_libraries(42)
    assert [(a["path"], a.get("missing")) for a in achadas] == [("/home/x/mal.so (deleted)", True)]


def test_auxiliar_do_userdbd_pode_ler_o_shadow():
    def achados(exe):
        proc = {"cmd": "systemd-userwor", "exe_path": exe, "uid": 0, "open_files": ["/etc/shadow"]}
        return [f for f in collect_process_security({"791": proc}) if f.category == "credentials"]
    assert achados("/usr/lib/systemd/systemd-userwork") == []
    assert len(achados("/tmp/systemd-userwork")) == 1


def test_utilitario_renomeado_entre_muitos_do_mesmo_tamanho(tmp_path, monkeypatch):
    """FAILS on 2.0.3 when the original is not among the first eight of its size."""
    raiz = str(tmp_path)
    os.makedirs(os.path.join(raiz, "usr/bin"))
    os.makedirs(os.path.join(raiz, "tmp/c"))
    nomes = ["prog%02d" % n for n in range(20)]
    for nome in nomes:
        with open(os.path.join(raiz, "usr/bin", nome), "wb") as arq:
            arq.write(b"\x7fELF" + nome.encode("ascii") * 50)
    listdir = os.listdir
    monkeypatch.setattr(utilitario_renomeado.os, "listdir", lambda p: sorted(listdir(p)))
    shutil.copy(os.path.join(raiz, "usr/bin/prog19"), os.path.join(raiz, "tmp/c/outro"))
    procs = {"50": {"name": "outro", "exe_path": "/tmp/c/outro", "ppid": 1}}
    contexto = Contexto(processos=procs, raiz=raiz)
    assert [f.evidence["original"] for f in utilitario_renomeado.detectar(contexto)] == ["/usr/bin/prog19"]
    # The cost stays bounded: past the ceiling only the first eight are read.
    monkeypatch.setattr(utilitario_renomeado, "MAX_BYTES", 1000)
    assert utilitario_renomeado.detectar(contexto) == []
