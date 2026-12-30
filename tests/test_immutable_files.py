# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_immutable_files.py
# DESCRIPTION: Detection of immutable FILES in writable directories.
#
# WHY: The detector only looked at the attribute of the directory ITSELF (lsattr -d), and so did not see the common
#      case:
# a file made immutable inside a writable directory, an anti-removal technique.
#
# The chaos certification revealed a chain of holes, each one fixed: (1) `lsattr -R` hit the timeout on a full /tmp; (2)
# a
# socket in the batch hung lsattr; (3) scanning everything before lsattr used up the budget; (4) the freshly created
# artifact was left for the end of the scan. The current version visits RECENT FIRST (os.scandir sorted by mtime) and
# closes the batch at the end of each directory, so the artifact goes in a small, clean batch.
#
# NOTES: Does not depend on root nor on an actual chattr: injects the tree (scandir) and the lsattr output.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import stat as stat_mod
import struct
import subprocess

import pytest

from src.collectors import process_tree as pt


class _FakeStat(object):
    def __init__(self, mode, mtime=0.0):
        self.st_mode = mode
        self.st_mtime = mtime


class _FakeEntry(object):
    """Imitates os.DirEntry: path, is_dir/is_file/is_symlink and stat."""

    def __init__(self, path, kind="file", mtime=0.0):
        self.path = path
        self.name = path.rstrip("/").rsplit("/", 1)[-1]
        self._kind = kind
        self._mtime = mtime

    def is_symlink(self):
        return self._kind == "symlink"

    def is_dir(self, follow_symlinks=True):
        return self._kind == "dir"

    def is_file(self, follow_symlinks=True):
        return self._kind == "file"

    def stat(self, follow_symlinks=True):
        modo = {"dir": stat_mod.S_IFDIR, "file": stat_mod.S_IFREG,
                "socket": stat_mod.S_IFSOCK}.get(self._kind, stat_mod.S_IFREG)
        return _FakeStat(modo | 0o644, self._mtime)


class _FakeProc(object):
    def __init__(self, saida):
        self._saida = saida

    def communicate(self, timeout=None):
        return (self._saida, b"")

    def kill(self):
        pass


@pytest.fixture
def lab(monkeypatch):
    """
    lsattr exists; the tree is a map dir -> list of _FakeEntry; the fake Popen returns one lsattr line per queried
    path, from
    an attrs map.
    """
    monkeypatch.setattr(pt.shutil, "which", lambda _n: "/usr/bin/lsattr")
    monkeypatch.setattr(pt.os.path, "isdir", lambda _d: True)

    estado = {"arvore": {}, "attrs": {}}

    def _scandir(d):
        return list(estado["arvore"].get(d, []))

    def _popen(cmd, **kwargs):
        # Now it is "lsattr -d <file>", one at a time.
        caminhos = [c for c in cmd[1:] if c != "-d"]
        linhas = []
        for c in caminhos:
            a = estado["attrs"].get(c, "--------------e----")
            linhas.append("%s %s" % (a, c))
        return _FakeProc("\n".join(linhas).encode("utf-8"))

    monkeypatch.setattr(pt.os, "scandir", _scandir)
    monkeypatch.setattr(pt.subprocess, "Popen", _popen)
    return estado


def test_arquivo_imutavel_em_subdiretorio_e_detectado(lab):
    """The case the scenario planted and that went unnoticed."""
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/chaos_artifacts", "dir")]
    lab["arvore"]["/tmp/chaos_artifacts"] = [
        _FakeEntry("/tmp/chaos_artifacts/immutable.dat", "file"),
        _FakeEntry("/tmp/chaos_artifacts/normal.txt", "file")]
    lab["attrs"]["/tmp/chaos_artifacts/immutable.dat"] = "----i---------e----"
    lab["attrs"]["/tmp/chaos_artifacts/normal.txt"] = "--------------e----"

    achados = pt._immutable_files_in(["/tmp"])
    assert any("immutable.dat" in a for a in achados)
    assert all("normal.txt" not in a for a in achados)


def test_recentes_sao_visitados_primeiro(lab):
    """
    The freshly created artifact (high mtime) is checked before the old directories, so detection does not depend on
    how many
    old files fill /tmp.
    """
    lab["arvore"]["/tmp"] = [
        _FakeEntry("/tmp/antigo", "dir", mtime=1),
        _FakeEntry("/tmp/chaos_artifacts", "dir", mtime=9999)]
    lab["arvore"]["/tmp/chaos_artifacts"] = [
        _FakeEntry("/tmp/chaos_artifacts/immutable.dat", "file", mtime=9999)]
    lab["arvore"]["/tmp/antigo"] = [
        _FakeEntry("/tmp/antigo/x", "file", mtime=1)]
    lab["attrs"]["/tmp/chaos_artifacts/immutable.dat"] = "----i---------e----"

    achados = pt._immutable_files_in(["/tmp"])
    assert any("immutable.dat" in a for a in achados)


def test_append_only_tambem_conta(lab):
    lab["arvore"]["/var/tmp"] = [_FakeEntry("/var/tmp/log.dat", "file")]
    lab["attrs"]["/var/tmp/log.dat"] = "-----a--------e----"
    achados = pt._immutable_files_in(["/var/tmp"])
    assert any("log.dat" in a for a in achados)


def test_arquivo_normal_nao_dispara(lab):
    """The 'e' flag (extents) is on almost every ext4 file and is not an alarm."""
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/qualquer.txt", "file")]
    lab["attrs"]["/tmp/qualquer.txt"] = "--------------e----"
    assert pt._immutable_files_in(["/tmp"]) == []


def test_socket_e_ignorado_e_nao_trava(lab):
    """
    A socket (dbus) in /tmp made the batch lsattr hang until the timeout. Immutability does not apply to a socket; it
    must not
    even reach lsattr.
    """
    lab["arvore"]["/tmp"] = [
        _FakeEntry("/tmp/dbus-ABC", "socket"),
        _FakeEntry("/tmp/immutable.dat", "file")]
    lab["attrs"]["/tmp/immutable.dat"] = "----i---------e----"
    achados = pt._immutable_files_in(["/tmp"])
    assert any("immutable.dat" in a for a in achados)
    assert all("dbus-ABC" not in a for a in achados)


def test_symlink_e_ignorado(lab):
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/link", "symlink")]
    assert pt._immutable_files_in(["/tmp"]) == []


def test_o_teto_de_resultados_limita(lab):
    """An attacker must not drown detection with thousands of immutable files."""
    entradas = []
    for i in range(100):
        p = "/tmp/f%d" % i
        entradas.append(_FakeEntry(p, "file"))
        lab["attrs"][p] = "----i---------e----"
    lab["arvore"]["/tmp"] = entradas
    achados = pt._immutable_files_in(["/tmp"], cap=20)
    assert len(achados) == 20


def test_sem_lsattr_nao_quebra(monkeypatch):
    monkeypatch.setattr(pt.shutil, "which", lambda _n: None)
    assert pt._immutable_files_in(["/tmp"]) == []


def test_timeout_do_lsattr_nao_derruba_a_coleta(lab, monkeypatch):
    """lsattr may hang; the timeout must not propagate."""
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/x", "file")]
    lab["attrs"]["/tmp/x"] = "----i---------e----"

    def _trava(cmd, **kwargs):
        class _T(object):
            def communicate(self, timeout=None):
                raise pt.subprocess.TimeoutExpired("lsattr", timeout)

            def kill(self):
                pass
        return _T()

    monkeypatch.setattr(pt.subprocess, "Popen", _trava)
    assert pt._immutable_files_in(["/tmp"]) == []


def test_diretorio_inacessivel_nao_quebra(lab, monkeypatch):
    """scandir on a directory without permission must not bring collection down."""
    def _scandir_erro(_d):
        raise OSError("permission denied")
    monkeypatch.setattr(pt.os, "scandir", _scandir_erro)
    assert pt._immutable_files_in(["/tmp"]) == []


# ------------------------------------------------------------------------------
# [F-540] LARGE FOLDER: ONE lsattr PER FILE DID NOT FIT IN THE TIME OF THE SCAN
# ------------------------------------------------------------------------------
def test_unmarked_files_do_not_reach_lsattr(lab, monkeypatch):
    """With 10 thousand files in /tmp the scan took 17 s and stopped at 2.5 s, before the marked file."""
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/f%d" % i, "file") for i in range(3000)] + [_FakeEntry("/tmp/novo", "dir")]
    lab["arvore"]["/tmp/novo"] = [_FakeEntry("/tmp/novo/preso.dat", "file")]
    lab["attrs"]["/tmp/novo/preso.dat"] = "----i---------e----"
    chamadas, original = [], pt.subprocess.Popen
    monkeypatch.setattr(pt.subprocess, "Popen", lambda cmd, **k: chamadas.append(cmd[-1]) or original(cmd, **k))
    monkeypatch.setattr(pt, "_sem_atributo", lambda c: not c.endswith("preso.dat"), raising=False)
    assert pt._immutable_files_in(["/tmp"]) == ["/tmp/novo/preso.dat (----i---------e----)"]
    assert chamadas == ["/tmp/novo/preso.dat"]


@pytest.mark.parametrize("atributos, conhecidos, retorno, esperado", [
    (0x0, 0x74, 0, True), (0x10, 0x74, 0, False), (0x20, 0x74, 0, False),
    (0x0, 0x0, 0, False),       # the filesystem does not report them: lsattr decides
    (0x0, 0x74, -1, False)])    # the call failed
def test_answer_of_the_kernel(monkeypatch, atributos, conhecidos, retorno, esperado):
    class _Libc(object):
        @staticmethod
        def syscall(numero, pasta, caminho, flags, mascara, resposta):
            struct.pack_into("=Q", resposta, 8, atributos)
            struct.pack_into("=Q", resposta, 56, conhecidos)
            return retorno
    monkeypatch.setattr(pt, "_LIBC", [_Libc])
    monkeypatch.setattr(pt.os, "uname", lambda: type("U", (), {"machine": "x86_64"}), raising=False)
    assert pt._sem_atributo("/tmp/x") is esperado


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0 or not shutil.which("chattr"), reason="needs root")
def test_marked_file_of_the_filesystem_is_seen(tmp_path):
    alvo = tmp_path / "preso.dat"
    alvo.write_text("x")
    assert pt._varrer_imutaveis([str(tmp_path)]) == []
    if subprocess.call(["chattr", "+i", str(alvo)], stderr=subprocess.DEVNULL):
        pytest.skip("the filesystem has no immutable attribute")
    try:
        assert not pt._sem_atributo(str(alvo))
        assert str(alvo) in pt._varrer_imutaveis([str(tmp_path)])[0]
    finally:
        subprocess.call(["chattr", "-i", str(alvo)])


# ------------------------------------------------------------------------------
# [F-571] CEILINGS OF THE SEARCH
# ------------------------------------------------------------------------------
def _muitos(lab, quantos):
    """A folder full of files of a common user, and the marked file at the end."""
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/f%d" % n) for n in range(quantos)] + [_FakeEntry("/tmp/marcado")]
    lab["attrs"]["/tmp/marcado"] = "----i---------e----"


def test_arquivo_marcado_depois_dos_50_mil_e_achado(lab, monkeypatch):
    """The search stopped at 50 thousand files and ended as complete."""
    monkeypatch.setattr(pt, "_sem_atributo", lambda caminho: not caminho.endswith("marcado"))
    _muitos(lab, 50001)
    limites = []
    assert pt._immutable_files_in(["/tmp"], limites=limites) == ["/tmp/marcado (----i---------e----)"]
    assert limites == []


def test_mais_de_20_achados(lab):
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/m%02d" % n) for n in range(30)]
    lab["attrs"].update(("/tmp/m%02d" % n, "----i---------e----") for n in range(30))
    limites = []
    assert len(pt._immutable_files_in(["/tmp"], limites=limites)) == 30 and limites == []


@pytest.mark.parametrize("tetos,trecho", [
    ({"max_scan": 5}, "parou no limite de 5 arquivos"), ({"budget_s": -1}, "parou no limite de -1 segundos"),
    ({"cap": 1}, "parou no limite de 1 achados")])
def test_teto_da_busca_aparece_no_desfecho(lab, monkeypatch, tetos, trecho):
    from src.collectors import persistence
    _muitos(lab, 10)
    lab["arvore"]["/tmp"].insert(0, _FakeEntry("/tmp/outro"))
    lab["attrs"]["/tmp/outro"] = "----i---------e----"
    busca = pt._varrer_imutaveis
    monkeypatch.setattr(pt, "_varrer_imutaveis", lambda dirs, cap, maximo, prazo, limites: busca(
        dirs, tetos.get("cap", cap), tetos.get("max_scan", maximo), tetos.get("budget_s", prazo), limites))
    for nome in dir(persistence):
        if nome.startswith("_collect_") and nome != "_collect_immutable_files":
            monkeypatch.setattr(persistence, nome, lambda: [])
    desfecho = []
    persistence.collect_persistence(desfecho)
    meu = [d for d in desfecho if d["coletor"] == "persistence: immutable files"][0]
    assert meu["situacao"] == "incompleto" and trecho in meu["motivo"] and "nao_lidas" not in meu


def test_pasta_do_root_vem_antes_da_do_usuario_mais_recente(lab, monkeypatch):
    """A common user who keeps creating files does not use up the ceiling before the folder of root."""
    usuario, root = _FakeEntry("/tmp/usuario", "dir", mtime=9999), _FakeEntry("/tmp/root", "dir", mtime=1)
    for entrada, uid in ((usuario, 1000), (root, 0)):
        st = entrada.stat()
        st.st_uid = uid
        entrada.stat = lambda follow_symlinks=True, st=st: st
    lab["arvore"].update({"/tmp": [usuario, root], "/tmp/root": [_FakeEntry("/tmp/root/marcado")],
                          "/tmp/usuario": [_FakeEntry("/tmp/usuario/f%d" % n) for n in range(100)]})
    lab["attrs"]["/tmp/root/marcado"] = "----i---------e----"
    assert pt._varrer_imutaveis(["/tmp"], max_scan=20) == ["/tmp/root/marcado (----i---------e----)"]


def test_sem_lsattr_ou_sem_resposta_nao_e_concluido(lab, monkeypatch):
    lab["arvore"]["/tmp"] = [_FakeEntry("/tmp/x")]
    monkeypatch.setattr(pt.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("sem processo")))
    limites = []
    assert pt._varrer_imutaveis(["/tmp"], limites=limites) == []
    assert [m % tuple(p) for m, p in limites] == ["1 arquivo(s) sem resposta do lsattr"]
    monkeypatch.setattr(pt.shutil, "which", lambda _n: None)
    limites = []
    pt._varrer_imutaveis(["/tmp"], limites=limites)
    assert "o host nao tem o lsattr" in limites[0][0] % tuple(limites[0][1])


def test_so_pastas_tambem_param_no_limite_de_tempo(monkeypatch, tmp_path):
    """[F-576] The time was only checked at each file: a tree of folders alone had no end."""
    monkeypatch.setattr(pt.shutil, "which", lambda _n: "/usr/bin/lsattr")
    for n in range(30):
        os.makedirs(os.path.join(str(tmp_path), "d%02d" % n, "s"))
    limites = []
    pt._immutable_files_in([str(tmp_path)], budget_s=-1, limites=limites)
    assert limites and limites[0][0] == pt.MOTIVO_IMUTAVEIS_TEMPO


def test_pastas_de_usuario_esperando_tem_teto(monkeypatch, tmp_path):
    monkeypatch.setattr(pt.shutil, "which", lambda _n: "/usr/bin/lsattr")
    monkeypatch.setattr(pt, "MAX_PASTAS_ESPERANDO", 5)
    for n in range(30):
        os.makedirs(os.path.join(str(tmp_path), "d%02d" % n))
    if os.geteuid() == 0:
        for n in range(30):
            os.chown(os.path.join(str(tmp_path), "d%02d" % n), 1000, 1000)
    limites = []
    pt._immutable_files_in([str(tmp_path)], limites=limites)
    assert (pt.MOTIVO_IMUTAVEIS_PASTAS, [25]) in limites
