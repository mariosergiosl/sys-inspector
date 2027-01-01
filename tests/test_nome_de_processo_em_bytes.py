# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE:        tests/test_nome_de_processo_em_bytes.py
# DESCRIPTION: Process whose name is not valid UTF-8, created for real (F-829). The cases
#              marked FAILS do so on b0858dc.
# AUTHOR:      Mario Luz
# ==============================================================================
import ast
import ctypes
import glob
import os
import signal
import subprocess
import sys

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
so_linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc")
PR_SET_NAME = 15
NOMES = [(b"\xffoculto", "\\xffoculto"), (u"relatorio-acao\u00e7".encode("utf-8")[:15], "relatorio-acao\\xc3"),
         (b"a\rPPid:\t1", "a\rPPid:\t1"), (b"a\x0cUid:\t0", "a\x0cUid:\t0"), (b"comum", "comum")]


@pytest.fixture
def processo():
    """Creates a child with that name, of a common user when the test runs as root, with no command line."""
    vivos = []

    def _cria(nome):
        le, escreve = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                if os.getuid() == 0:
                    os.setgid(65534)
                    os.setuid(65534)
                libc = ctypes.CDLL(None)
                libc.prctl(PR_SET_NAME, nome, 0, 0, 0)
                os.write(escreve, b"1")
                signal.pause()
            finally:
                os._exit(0)
        vivos.append(pid)
        os.read(le, 1)
        os.close(le)
        os.close(escreve)
        return pid
    yield _cria
    for pid in vivos:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


def _sem_comando(monkeypatch, pid):
    """The command line of the child is the one of pytest: leaves the name as the only source."""
    import builtins
    from src.collectors import process_tree as T
    abre = open
    monkeypatch.setattr(T, "open", lambda c, *a, **k: abre(
        os.devnull if c == "/proc/%d/cmdline" % pid else c, *a, **k), raising=False)
    assert builtins.open is abre


@so_linux
@pytest.mark.parametrize("nome,visto", NOMES)
def test_processo_entra_na_arvore_com_qualquer_nome(monkeypatch, processo, nome, visto):
    """FAILS with the first four: the process was in no list, or its command was another, and nothing said so."""
    from src.collectors import process_tree as T
    pid = processo(nome)
    _sem_comando(monkeypatch, pid)
    arvore = T.ProcessTree()
    monkeypatch.setattr(arvore, "_check_global_anomalies", lambda: None)
    monkeypatch.setattr(T.glob, "glob", lambda _p: ["/proc/%d" % pid])
    arvore.scan_proc_fs()
    no = arvore.nodes[pid]
    assert (no.cmd, no.ppid, no.uid) == (visto, os.getpid(), os.stat("/proc/%d" % pid).st_uid)
    assert T.ticks_de_inicio(pid) and arvore.completar_proc_fs() == [] and arvore.limites == []


@so_linux
def test_demais_leituras_do_mesmo_processo(processo):
    """FAILS: the start, the threads, the groups, the security fields and the CPU time were not read."""
    from src.collectors import hidden, process_security, process_tree as T
    from src.core.engine import SysInspectorEngine
    from src.detections import _comum

    class Contexto(object):
        raiz = "/"
    pid = processo(b"\xffoculto")
    assert T.ticks_de_inicio(pid) is not None
    assert hidden._divergencia_de_threads(pid) is None
    with open("/proc/%d/stat" % pid, "rb") as arq:
        assert b"\xffoculto" in arq.read()
    texto = process_security._le("/proc/%d/status" % pid)
    assert "\\xffoculto" in texto and process_security.ler_status_seguranca(texto)["cap_eff"]
    assert _comum._grupos(Contexto(), pid, {}) is not None
    motor = SysInspectorEngine.__new__(SysInspectorEngine)
    assert motor._get_cpu_ticks(pid) == 0


@so_linux
def test_processo_que_nao_pode_ser_lido_vira_limite(monkeypatch, processo):
    """FAILS: it was left out with nothing in the report. One that ended is no limit."""
    from src.collectors import process_tree as T
    from src.core.i18n import t
    pid = processo(b"comum")
    abre = open

    def _falha(caminho, *a, **k):
        if caminho == "/proc/%d/status" % pid:
            raise OSError(5, "erro de leitura")
        return abre(caminho, *a, **k)
    monkeypatch.setattr(T, "open", _falha, raising=False)
    arvore = T.ProcessTree()
    monkeypatch.setattr(arvore, "_check_global_anomalies", lambda: None)
    monkeypatch.setattr(T.glob, "glob", lambda _p: ["/proc/%d" % pid, "/proc/4194999"])
    arvore.scan_proc_fs()
    arvore.completar_proc_fs()
    assert arvore.limites == [(T.MOTIVO_PROCESSO_SEM_LEITURA, [1, str(pid)])]
    assert "out of the tree" in t(T.MOTIVO_PROCESSO_SEM_LEITURA, "en")


@so_linux
def test_saida_do_lsattr_com_nome_em_bytes(tmp_path, monkeypatch):
    """FAILS: an immutable file with such a name gave no finding."""
    from src.collectors import process_tree as T
    falso = tmp_path / "lsattr"
    falso.write_bytes(b"#!/bin/sh\nprintf -- '----i--- /tmp/\\377x\\n'\n")
    falso.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":" + os.environ["PATH"])
    assert "i" in (T._check_immutable_path("/tmp") or "")


VARRE = """
import os, sys
from src.collectors import process_tree as T
T._sem_atributo = lambda _c: False
pasta = sys.argv[1]
nomes = [b"a\\rb", b"c\\n----i---- /etc/passwd", b"x\\xffy", b"a\\xc3\\xa7\\xc3\\xa3o"]
for n in nomes:
    arquivo = os.path.join(os.fsencode(pasta), n)
    os.makedirs(os.path.dirname(arquivo), exist_ok=True)
    os.close(os.open(arquivo, os.O_CREAT | os.O_WRONLY))
print(ascii(sorted(a[len(pasta) + 1:] if a.startswith(pasta) else a for a in T._immutable_files_in([pasta]))))
"""


@so_linux
@pytest.mark.parametrize("local", ["C", "en_US.UTF-8"])
def test_arquivo_imutavel_sai_com_o_nome_que_tem(tmp_path, local):
    """FAILS on c8923ce: the name was cut at the return, and one with a line break accused /etc/passwd."""
    pasta, falso = tmp_path / "alvo", tmp_path / "lsattr"
    pasta.mkdir()
    falso.write_bytes(b"#!/bin/sh\nprintf '%s %s\\n' ----i---- \"$2\"\n")
    falso.chmod(0o755)
    ambiente = dict(os.environ, LC_ALL=local, PYTHONCOERCECLOCALE="0", PYTHONUTF8="0", PYTHONPATH=RAIZ,
                    PATH=str(tmp_path) + ":" + os.environ["PATH"])
    saida = subprocess.check_output([sys.executable, "-c", VARRE, str(pasta)], env=ambiente, cwd=RAIZ)
    assert ast.literal_eval(saida.decode("ascii")) == [
        n + " (----i----)" for n in ("a\rb", u"a\u00e7\u00e3o", "c\n----i---- /etc/passwd", "x\\xffy")]


def _leituras_estritas(fonte):
    """Lines that read text, from a file or a command, and fail with any invalid byte."""
    for no in ast.walk(ast.parse(fonte)):
        if not isinstance(no, ast.Call):
            continue
        chaves = dict((k.arg, k.value) for k in no.keywords)
        nome = getattr(no.func, "id", None) or getattr(no.func, "attr", "")
        dono = getattr(getattr(no.func, "value", None), "id", None)
        if nome == "open" and dono in (None, "io") and (isinstance(no.func, ast.Name) or dono):
            modo = no.args[1] if len(no.args) > 1 else chaves.get("mode")
            modo = "r" if modo is None else getattr(modo, "value", getattr(modo, "s", "r"))
            if "errors" not in chaves and not set(str(modo)) & set("bwax"):
                yield no.lineno
        elif {"universal_newlines", "text"} & set(chaves) and "errors" not in chaves:
            yield no.lineno


def test_nenhum_coletor_le_texto_de_forma_estrita():
    """FAILS: a byte chosen by a user ended the reading, and the fact was left out of the report."""
    assert list(_leituras_estritas("open(a)\nopen(a, 'rb')\nrun(c, text=True)\nopen(a, errors='replace')\n")) == [1, 3]
    achadas = []
    for arq in sorted(glob.glob(os.path.join(RAIZ, "src", "collectors", "*.py")) +
                      glob.glob(os.path.join(RAIZ, "src", "detections", "*.py"))):
        with open(arq, encoding="utf-8") as f:
            achadas += ["%s:%d" % (os.path.basename(arq), n) for n in _leituras_estritas(f.read())]
    assert achadas == []


@so_linux
def test_prova_usa_processo_de_verdade(processo):
    pid = processo(b"\xffoculto")
    assert subprocess.check_output(["cat", "/proc/%d/comm" % pid]) == b"\xffoculto\n"
