# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_donos_de_pacote_em_lote.py
# DESCRIPTION: [F-580] Owner of many files in one run of the package manager.
#
#              A common user could leave 500 setuid files in /tmp and add 11 to 32
#              seconds to every capture, one run of rpm or dpkg per file. The answer
#              of the batch must be the one each file gets alone, and a file with a
#              strange name, or that vanished, must not change the answer of the others.
#
#              The two package managers are imitated from their measured output (rpm
#              4.14 and 4.16, dpkg 1.22, 2026-12-29); on a host that has one, the last
#              test compares both ways with the files of the host.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import shutil

import pytest

from src.collectors import integrity
from src.detections import Contexto, setid_fora_de_pacote as M

RPM = {"/usr/bin/su": ["util-linux-2.37-1"], "/usr/lib/dois": ["a-1-1", "b-2-1"], "/opt/com espaco": ["app-1-1"]}
DPKG = {"/usr/bin/su": "util-linux", "/bin/mount": "mount", "/usr/bin/[": "coreutils", "/lib/x/libc.so": "libc6:amd64",
        "/usr/share/a, b": "pkg-a, pkg-b"}
ESTRANHOS = ["/tmp/a b", "/tmp/a\nb", "/tmp/x\nutil-linux-2.37-1", "/tmp/*", "/usr/bin/*", "/tmp/x[1]", "/tmp/b\\c",
             "/tmp/z\udcff", "/tmp/%{NAME}", "/tmp/- is not owned by any package", "/tmp/c: d"]


class Falso(object):
    """rpm and dpkg over a fixed database, counting the runs."""

    def __init__(self, monkeypatch, tmp_path, rpm=None, dpkg=None, some=(), links=None):
        self.rpm, self.dpkg, self.some, self.feitas = rpm, dpkg, set(some), []
        links = links or {}
        tem = {"rpm": rpm is not None, "dpkg": dpkg is not None}
        monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/" + n if tem.get(n) else None)
        monkeypatch.setattr(integrity.os.path, "realpath", lambda p: links.get(p, p))
        monkeypatch.setattr(integrity, "_run", self.roda)
        integrity.clear_cache()

    @staticmethod
    def _texto(caminho):
        return caminho.encode("utf-8", "surrogateescape").decode("utf-8", "replace")

    def roda(self, cmd, ambiente=None):
        self.feitas.append(cmd)
        if cmd[0] == "rpm":
            formato, saida, rc = cmd[3].replace("\\n", "\n"), "", 0
            fim = "\n" if formato.endswith("\n") else ""
            for c in cmd[4:]:
                if c in self.some:
                    rc += 1
                elif c in self.rpm:
                    saida += "".join(p + fim for p in self.rpm[c])
                else:
                    saida, rc = saida + "file %s is not owned by any package\n" % self._texto(c), rc + 1
            return rc, saida
        saida, rc = "", 0
        for padrao in cmd[2:]:
            if any(x in padrao for x in "*?[\\"):
                # fnmatch(3) with the backslash as escape.
                partes, i = [], 0
                while i < len(padrao):
                    if padrao[i] == "\\" and i + 1 < len(padrao):
                        partes.append(re.escape(padrao[i + 1]))
                        i += 2
                        continue
                    partes.append({"*": ".*", "?": "."}.get(padrao[i], re.escape(padrao[i])))
                    i += 1
                exp = "".join(partes)
                achou = [c for c in self.dpkg if re.match("(?s)" + exp + r"\Z", c)]
            else:
                achou = [padrao] if padrao in self.dpkg else []
            rc = rc if achou else 1
            for c in achou:
                if c == "/usr/bin/su":
                    saida += "diversion by outro from: %s\ndiversion by outro to: %s.distrib\n" % (c, c)
                saida += "%s: %s\n" % (self.dpkg[c], c)
        return rc, saida


def _um_a_um(caminhos):
    integrity.clear_cache()
    return dict((c, integrity.package_owner(c)) for c in caminhos)


def _em_lote(caminhos):
    integrity.clear_cache()
    integrity.preparar_donos(caminhos)
    return dict((c, integrity.package_owner(c)) for c in caminhos)


LINKS = {"/etc/alternatives/sh": "/usr/bin/su", "/usr/bin/mount": "/usr/bin/mount"}
CAMINHOS = ESTRANHOS + ["/usr/bin/su", "/usr/lib/dois", "/opt/com espaco", "/usr/bin/mount", "/usr/bin/[",
                        "/usr/lib/x/libc.so", "/usr/share/a, b", "/etc/alternatives/sh", "/tmp/sumiu", "/tmp/comum"]


@pytest.mark.parametrize("rpm,dpkg", [(RPM, None), (None, DPKG), (RPM, DPKG), ({}, DPKG)])
def test_lote_responde_como_um_a_um(monkeypatch, tmp_path, rpm, dpkg):
    falso = Falso(monkeypatch, tmp_path, rpm, dpkg, some=["/tmp/sumiu"], links=LINKS)
    sozinhos = _um_a_um(CAMINHOS)
    antes = len(falso.feitas)
    assert _em_lote(CAMINHOS) == sozinhos
    assert len(falso.feitas) - antes <= 6 < antes
    assert sozinhos["/usr/bin/su"] and sozinhos["/etc/alternatives/sh"] == sozinhos["/usr/bin/su"]
    assert [c for c in ESTRANHOS if sozinhos[c]] == []
    assert integrity.sem_resposta() == 0


def test_nome_com_asterisco_nao_e_padrao_do_dpkg(monkeypatch, tmp_path):
    """FAILS on 9d43442: a setuid file called "*" got the package of its neighbours."""
    Falso(monkeypatch, tmp_path, dpkg=DPKG)
    assert integrity.package_owner("/usr/bin/*") is None and integrity.package_owner("/usr/bin/[") == "coreutils"


def test_quinhentos_arquivos_em_dez_perguntas(monkeypatch, tmp_path):
    falso = Falso(monkeypatch, tmp_path, dpkg=DPKG)
    caminhos = ["/tmp/f%d" % i for i in range(500)]
    integrity.preparar_donos(caminhos)
    assert [integrity.package_owner(c) for c in caminhos] == [None] * 500 and len(falso.feitas) == 10


@pytest.mark.parametrize("gerenciador", ["rpm", "dpkg"])
def test_lote_sem_resposta_nao_vira_sem_dono(monkeypatch, tmp_path, gerenciador):
    falso = Falso(monkeypatch, tmp_path, **{gerenciador: {}})
    monkeypatch.setattr(integrity, "_run", lambda c, a=None: falso.feitas.append(c) or (integrity.RC_SEM_RESPOSTA, ""))
    monkeypatch.setattr(integrity.os.path, "exists", lambda p: True)
    caminhos = ["/tmp/f%d" % i for i in range(1200)]
    integrity.preparar_donos(caminhos)
    assert integrity._owner_cache == {} and len(falso.feitas) == 1
    assert M._dono_de_pacote("/tmp/f1") == M.SEM_RESPOSTA
    # Known to be silent: not even the batch asks again.
    for c in caminhos[:5]:
        integrity.package_owner(c)
    feitas = len(falso.feitas)
    integrity.preparar_donos(caminhos)
    assert len(falso.feitas) == feitas


def test_saida_do_rpm_fora_do_formato_nao_responde_por_ninguem(monkeypatch, tmp_path):
    Falso(monkeypatch, tmp_path, rpm=RPM)
    monkeypatch.setattr(integrity, "_run", lambda c, a=None: (1, "util-linux-2.37-1\n"))
    integrity.preparar_donos(["/tmp/a", "/tmp/b"])
    assert integrity._owner_cache == {}


@pytest.fixture
def varredura(tmp_path, monkeypatch):
    raiz = tmp_path / "raiz"
    (raiz / "tmp").mkdir(parents=True)
    itens = []
    for i in range(700):
        arq = raiz / "tmp" / ("f%03d" % i)
        arq.write_text(u"x")
        arq.chmod(0o4755)
        itens.append({"arquivo": "/tmp/f%03d" % i, "modo": "0o4755", "uid": 1000, "gid": 1000, "setuid": True,
                      "mtime": 1.0})
    monkeypatch.setattr(M, "varrer", lambda *a, **k: (list(itens), True))
    falso = Falso(monkeypatch, tmp_path, dpkg=DPKG)
    return falso, lambda agora: M.detectar(Contexto(raiz=str(raiz), estado_dir=str(tmp_path), agora=agora))


def test_varredura_e_segunda_pergunta_em_lote(varredura):
    """FAILS on 9d43442: 500 runs in the scan and 500 in the next capture."""
    falso, detectar = varredura
    assert len(detectar(1000.0)) == M.MAX_ACHADOS and len(falso.feitas) <= 20
    del falso.feitas[:]
    integrity.clear_cache()
    assert len(detectar(1030.0)) == M.MAX_ACHADOS and len(falso.feitas) == 10
    del falso.feitas[:]
    integrity.clear_cache()
    assert len(detectar(1060.0)) == M.MAX_ACHADOS and falso.feitas == []


@pytest.mark.skipif(not (shutil.which("rpm") or shutil.which("dpkg")), reason="no package manager")
def test_arquivos_deste_host_respondem_igual(tmp_path):
    caminhos = [os.path.join("/usr/bin", n) for n in sorted(os.listdir("/usr/bin"))[:40]]
    for nome in ("a b", "a\nb", "x[1]", "*", "%{NAME}"):
        (tmp_path / nome).write_text(u"x")
        caminhos.append(str(tmp_path / nome))
    caminhos.append(str(tmp_path / "nao existe"))
    assert _em_lote(caminhos) == _um_a_um(caminhos)
