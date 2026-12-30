# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_persistencia_arquivo_inteiro.py
# DESCRIPTION: [F-571] The persistence collectors analyze the whole file; only the evidence is
#              short. What comes after the old limit of 8 KB is found, and what a ceiling
#              still cuts is in the outcome.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import random
import shlex
import time

import pytest

from src.collectors import persistence as P
from src.collectors import process_tree as T
from src.core import i18n
from src.core.snapshot_diff import nao_conferido
from src.core.textos_do_agente import motivo_do_coletor

ENCHE = "# comment to fill the file\n" * 400         # more than the 8 KB read until 2026-12-29
MAU = "/dev/shm/.x/run"


@pytest.fixture
def host(monkeypatch, tmp_path):
    """
    The module sees only the files the test writes under tmp_path, by their names on the host.
    """
    raiz = str(tmp_path)

    def real(caminho):
        caminho = str(caminho)
        return caminho if caminho.startswith(raiz) else raiz + caminho

    class Pasta(object):
        def __getattr__(self, nome):
            return getattr(os.path, nome)

        @staticmethod
        def _troca(nome):
            return lambda caminho, *resto: getattr(os.path, nome)(real(caminho), *resto)
    pasta = Pasta()
    for nome in ("isfile", "isdir", "islink", "exists"):
        setattr(pasta, nome, Pasta._troca(nome))

    class Sistema(object):
        path = pasta

        def __getattr__(self, nome):
            return getattr(os, nome)

        @staticmethod
        def lstat(caminho):
            return os.lstat(real(caminho))

        stat = lstat

        @staticmethod
        def listdir(caminho):
            return os.listdir(real(caminho))

        @staticmethod
        def access(caminho, modo):
            return os.access(real(caminho), modo)
    monkeypatch.setattr(P, "os", Sistema())
    monkeypatch.setattr(P, "open", lambda c, *r, **n: open(real(c), *r, **n), raising=False)
    glob_glob = P.glob.glob
    monkeypatch.setattr(P.glob, "glob", lambda padrao: [
        c[len(raiz):].replace(os.sep, "/") for c in glob_glob(real(padrao))])
    monkeypatch.setattr(P, "describe_provenance", lambda _p: {"package": None, "packaged": False})

    def ler(caminho, teto, conta=None):
        if not os.path.isfile(real(caminho)):
            return None
        with open(real(caminho), "rb") as arq:
            return arq.read(teto).decode("utf-8", "replace")
    monkeypatch.setattr("src.detections.contas_e_chaves.ler_arquivo_comum", ler)
    monkeypatch.setattr(T, "_varrer_imutaveis", lambda *a, **k: [])

    def grava(caminho, texto):
        cheio = real(caminho)
        os.makedirs(os.path.dirname(cheio), exist_ok=True)
        with open(cheio, "w", newline="") as arq:
            arq.write(texto)
        velho = time.time() - 30 * 86400
        os.utime(cheio, (velho, velho))
    return grava


def _colhe():
    desfecho = []
    achados = P.collect_persistence(desfecho)
    return achados, dict((d["coletor"].split(": ")[1], d) for d in desfecho)


CASOS = [
    ("/etc/sudoers", "ana ALL=(ALL) NOPASSWD: %s\n" % MAU, "sudoers"),
    ("/etc/systemd/system/x.service", "[Service]\nExecStart=%s\n" % MAU, "systemd"),
    ("/etc/cron.d/x", "* * * * * root %s\n" % MAU, "cron"),
    ("/var/spool/cron/crontabs/ana", "* * * * * %s\n" % MAU, "cron"),
    ("/etc/profile", ". %s\n" % MAU, "startup scripts"),
    ("/etc/bashrc", ". %s\n" % MAU, "user shell init"),
    ("/etc/udev/rules.d/x.rules", 'ACTION=="add", RUN+="%s"\n' % MAU, "udev"),
    ("/etc/pam.d/x", "auth required %s\n" % MAU, "pam"),
]


@pytest.mark.parametrize("arquivo,linha,coletor", CASOS)
def test_achado_depois_dos_8_kb(host, arquivo, linha, coletor):
    """The line comes after the old limit, and after a comment that only mentions the same path."""
    host(arquivo, "# " + MAU + "\n" + ENCHE + linha)
    achados, desfecho = _colhe()
    nosso = [a for a in achados if a.target == arquivo and a.evidence.get("reference") == MAU]
    assert len(nosso) == 1, [a.title for a in achados]
    evidencia = nosso[0].evidence
    if arquivo == "/etc/sudoers":
        assert evidencia["rules"] == [linha.strip()]
    else:
        assert len(evidencia["content"]) == P.MAX_READ_BYTES
        assert evidencia["matched_line"] == "%d: %s" % (402 + linha.count("\n") - 1, linha.strip().splitlines()[-1])
    assert set(d["situacao"] for d in desfecho.values()) == {"concluido"}


def test_regra_sem_senha_depois_dos_8_kb(host):
    host("/etc/sudoers", ENCHE + "ana ALL=(ALL) NOPASSWD: ALL\n")
    achados, _d = _colhe()
    assert [a.evidence["rules"] for a in achados if "sem senha" in a.title] == [["ana ALL=(ALL) NOPASSWD: ALL"]]


def test_regra_insegura_depois_das_20_primeiras_vai_na_evidencia(host):
    host("/etc/sudoers", "".join("u%d ALL=(ALL) /usr/bin/id\n" % n for n in range(30)) + "ana ALL=(ALL) %s\n" % MAU)
    regras = [a.evidence["rules"] for a in _colhe()[0] if a.evidence.get("reference") == MAU][0]
    assert len(regras) == 21 and regras[-1] == "ana ALL=(ALL) %s" % MAU


def test_chaves_e_shell_da_ultima_conta_de_um_passwd_grande(host):
    """_iter_user_homes read 64 KB of /etc/passwd: the last accounts were never checked."""
    linhas = ["u%05d:x:%d:100:a comment to fill the line:/nonexistent/u%05d:/bin/sh" % (n, 2000 + n, n)
              for n in range(3000)]
    host("/etc/passwd", "\n".join(linhas) + "\nzoe:x:9999:100::/home/zoe:/bin/bash\n")
    chave = "ssh-ed25519 AAAA%05d dono\n"
    host("/home/zoe/.ssh/authorized_keys", "".join(chave % n for n in range(1000)))
    host("/home/zoe/.bashrc", ENCHE + ". /tmp/.x\n")
    achados, desfecho = _colhe()
    chaves = [a for a in achados if a.target == "/home/zoe/.ssh/authorized_keys"][0]
    assert chaves.evidence["key_count"] == 1000 and len(chaves.evidence["key_comments"]) == P.MAX_COMENTARIOS
    assert [a.evidence["matched_line"] for a in achados if a.target == "/home/zoe/.bashrc"] == ["401: . /tmp/.x"]
    assert desfecho["authorized_keys"]["situacao"] == "concluido"


def test_arquivo_acima_do_teto_so_deixa_ele_mesmo_sem_conferir(host, monkeypatch):
    """The huge file of a common user leaves the findings on the files of root with an answer."""
    monkeypatch.setattr(P, "MAX_ANALISE", 20000)
    monkeypatch.setattr(P._read_text, "__defaults__", (20000,))
    monkeypatch.setattr(P._read_user_text, "__defaults__", (20000, None))
    host("/etc/passwd", "root:x:0:0::/root:/bin/sh\nana:x:1000:100::/home/ana:/bin/sh\n")
    host("/home/ana/.bashrc", "# x\n" * 8000)
    host("/etc/cron.d/grande", "# x\n" * 8000)
    _a, desfecho = _colhe()
    assert desfecho["user shell init"]["nao_lidas"] == ["/home/ana/.bashrc"]
    assert desfecho["cron"]["nao_lidas"] == ["/etc/cron.d/grande"]
    assert "arquivo(s) nao analisado(s) por inteiro: /home/ana/.bashrc" in desfecho["user shell init"]["motivo"]
    assert "not analyzed whole: /home/ana/.bashrc" in motivo_do_coletor(desfecho["user shell init"], i18n.EN)
    payload = {"collector_outcome": list(desfecho.values())}
    achado = {"coletor": "persistence: user shell init", "source": "persistence"}
    assert nao_conferido(dict(achado, target="/home/ana/.bashrc"), payload)
    assert not nao_conferido(dict(achado, target="/root/.bashrc"), payload)


def test_passwd_acima_do_teto_vale_para_o_coletor_inteiro(host, monkeypatch):
    monkeypatch.setattr(P, "MAX_CONTAS", 100)
    host("/etc/passwd", "root:x:0:0::/root:/bin/sh\n" * 10)
    _a, desfecho = _colhe()
    assert desfecho["authorized_keys"]["situacao"] == "incompleto" and "nao_lidas" not in desfecho["authorized_keys"]
    assert "100 bytes" in desfecho["user shell init"]["motivo"]


def test_a_evidencia_nao_cresce_com_o_arquivo(host):
    host("/etc/cron.d/x", ENCHE * 40 + "* * * * * root %s %s\n" % (MAU, "a" * 300000))
    host("/etc/sudoers", ENCHE * 40 + "ana ALL=(ALL) NOPASSWD: ALL, %s\n" % ("a" * 300000))
    achados, _d = _colhe()
    assert len([a for a in achados if a.severity in ("Critical", "Low")]) >= 2
    assert max(len(json.dumps(a.to_dict())) for a in achados) < 12000


def test_palavras_de_uma_linha_longa_como_o_shlex():
    sorteio = random.Random(7)

    def resposta(funcao, texto):
        try:
            return funcao(texto)
        except ValueError:
            return "aspas abertas"
    for _ in range(20000):
        texto = "".join(sorteio.choice("ab \t'\"\\/x;") for _ in range(sorteio.randint(0, 12)))
        assert resposta(P._palavras_longas, texto) == resposta(shlex.split, texto), repr(texto)


@pytest.mark.parametrize("texto", [
    "ExecStart=/bin/sh -c '%s'" % ("-u x " * 200000), "ExecStart=/usr/bin/env " + "A=1 " * 250000,
    "ExecStart=" + "'" * 999999, "A=" + '"\n"' * 300000])
def test_texto_de_1_mb_em_poucos_segundos(texto):
    inicio = time.time()
    P.unit_executa_de_caminho_inseguro(texto)
    P._comandos_do_at(texto)
    assert time.time() - inicio < 15
