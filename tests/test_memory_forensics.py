# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_memory_forensics.py
# DESCRIPTION: What the process memory reveals.
#
# The tree answers "what is running". Forensics needs another answer: "is this process still what it claimed to be?". An
# attacker who has already run code does not need a new process: they inject into a legitimate one, swap the binary on
# disk, or run from memory without touching a file. In all three cases the process list keeps looking normal.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.collectors import memory_forensics as mf
from src.core.findings import SEV_HIGH, SEV_LOW


def _mapa(entradas):
    """entries: list of (perms, inode, path)."""
    linhas = []
    base = 0x400000
    for i, (perms, inode, caminho) in enumerate(entradas):
        ini = base + i * 0x1000
        linhas.append("%x-%x %s 00000000 08:01 %d    %s"
                      % (ini, ini + 0x1000, perms, inode, caminho))
    return "\n".join(linhas) + "\n"


@pytest.fixture
def proc_falso(tmp_path, monkeypatch):
    raiz = tmp_path / "proc"
    (raiz / "42").mkdir(parents=True)
    monkeypatch.setattr(mf, "PROC", str(raiz))
    return raiz


# ------------------------------------------------------------------------------
# 1. WRITABLE AND EXECUTABLE MEMORY
# ------------------------------------------------------------------------------
def test_writable_and_executable_region_is_found(proc_falso):
    """
    A compiled binary does not need this: code stays in a read-only region. W+X is the signature of code written and
    run at
    runtime.
    """
    (proc_falso / "42" / "maps").write_text(
        _mapa([("r-xp", 100, "/usr/bin/app"), ("rwxp", 0, "")]))

    assert len(mf.find_wx_regions(42)) == 1


def test_normal_regions_raise_nothing(proc_falso):
    (proc_falso / "42" / "maps").write_text(
        _mapa([("r-xp", 100, "/usr/bin/app"), ("rw-p", 0, "[heap]")]))

    assert mf.find_wx_regions(42) == []


def test_an_interpreter_is_explained_not_accused(proc_falso, monkeypatch):
    """
    Java, Python and browser JIT uses W+X legitimately. Flagging them all would fill the report with noise and train
    the
    analyst to ignore the signal.
    """
    (proc_falso / "42" / "maps").write_text(_mapa([("rwxp", 0, "")]))
    from src.collectors import integrity
    monkeypatch.setattr(integrity, "package_owner", lambda p: "java-17")
    programa = proc_falso / "java"
    programa.write_text("x")
    achados = mf.collect_memory_forensics({42: {"cmd": "/usr/bin/java -jar x", "exe_path": str(programa)}})

    assert achados[0].severity == SEV_LOW
    assert "JIT" in achados[0].description


def test_an_unexplained_wx_region_is_serious(proc_falso):
    (proc_falso / "42" / "maps").write_text(_mapa([("rwxp", 0, "")]))
    achados = mf.collect_memory_forensics({42: {"cmd": "/usr/sbin/sshd"}})

    assert achados[0].severity == SEV_HIGH
    assert achados[0].technique == "T1055"


def test_it_says_to_capture_memory_before_acting(proc_falso):
    """
    Ending the process erases exactly the content that would prove the injection. The recommendation exists so the
    first
    reaction does not destroy the evidence.
    """
    (proc_falso / "42" / "maps").write_text(_mapa([("rwxp", 0, "")]))
    achados = mf.collect_memory_forensics({42: {"cmd": "/usr/sbin/sshd"}})

    assert "memoria" in achados[0].recommendation.lower()


# ------------------------------------------------------------------------------
# 2. BINARIO SUBSTITUIDO
# ------------------------------------------------------------------------------
def test_a_replaced_binary_is_detected(proc_falso, tmp_path, monkeypatch):
    """
    The path now points to ANOTHER file: the binary was swapped with the process still running. A check done only on
    disk
    would not notice, because the disk already shows the new file, consistent with itself.
    """
    binario = tmp_path / "app"
    binario.write_text("novo")

    (proc_falso / "42" / "maps").write_text(
        _mapa([("r-xp", 999999, str(binario))]))
    monkeypatch.setattr(mf.os, "readlink", lambda p: str(binario))

    resultado = mf.check_executable_backing(42)
    assert resultado["replaced"] is True


def test_an_untouched_binary_is_not_flagged(proc_falso, tmp_path, monkeypatch):
    import os as _os
    binario = tmp_path / "app"
    binario.write_text("original")
    inode = _os.stat(str(binario)).st_ino

    (proc_falso / "42" / "maps").write_text(
        _mapa([("r-xp", inode, str(binario))]))
    monkeypatch.setattr(mf.os, "readlink", lambda p: str(binario))

    assert mf.check_executable_backing(42)["replaced"] is False


def test_a_deleted_executable_is_reported_as_such(proc_falso, monkeypatch):
    """Deleted and swapped are different things and must not be confused."""
    (proc_falso / "42" / "maps").write_text(_mapa([("r-xp", 1, "/tmp/x")]))
    monkeypatch.setattr(mf.os, "readlink", lambda p: "/tmp/x (deleted)")

    resultado = mf.check_executable_backing(42)
    assert resultado["deleted"] is True
    assert resultado["replaced"] is False


# ------------------------------------------------------------------------------
# 3. LIBRARY FROM OUTSIDE THE SYSTEM
# ------------------------------------------------------------------------------
def test_a_world_writable_library_is_flagged(proc_falso, tmp_path):
    """Whoever can write to that file runs code inside the process, with its privileges."""
    import os as _os
    lib = tmp_path / "mal.so"
    lib.write_text("x")
    _os.chmod(str(lib), 0o777)

    (proc_falso / "42" / "maps").write_text(_mapa([("r-xp", 5, str(lib))]))
    achadas = mf.find_foreign_libraries(42)

    assert achadas[0]["world_writable"] is True


def test_system_libraries_are_not_noise(proc_falso):
    """Listing every system libc would make the finding useless."""
    (proc_falso / "42" / "maps").write_text(
        _mapa([("r-xp", 5, "/usr/lib64/libc.so.6"),
               ("r-xp", 6, "/lib64/ld-linux-x86-64.so.2")]))

    assert mf.find_foreign_libraries(42) == []


def test_a_safe_foreign_library_does_not_become_a_finding(proc_falso, tmp_path):
    """
    Software installed in its own directory is common. Only what anyone can write, or what no longer exists, becomes a
    finding.
    """
    import os as _os
    lib = tmp_path / "ok.so"
    lib.write_text("x")
    _os.chmod(str(lib), 0o644)

    (proc_falso / "42" / "maps").write_text(_mapa([("r-xp", 5, str(lib))]))
    achados = mf.collect_memory_forensics({42: {"cmd": "/opt/app/bin/app"}})

    assert achados == []


# ------------------------------------------------------------------------------
# ROBUSTEZ
# ------------------------------------------------------------------------------
def test_a_process_that_ended_does_not_break_the_capture(proc_falso):
    """Reading a process that just died is common and proves nothing."""
    assert mf.find_wx_regions(999) == []
    assert mf.check_executable_backing(999) is None
    assert mf.collect_memory_forensics({999: {"cmd": "x"}}) == []


def test_a_malformed_maps_file_is_ignored(proc_falso):
    (proc_falso / "42" / "maps").write_text("lixo\nmais lixo\n")
    assert mf.find_wx_regions(42) == []


def test_nothing_is_presented_as_proof(proc_falso):
    """
    This produces an indication, not proof. Proof requires a memory capture with a dedicated tool, and the module says
    so
    instead of suggesting a guarantee the method does not give.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "collectors", "memory_forensics.py"),
                    encoding="utf-8").read()
    assert "LIMITS:" in fonte
    assert "is proof of compromise" in fonte and "INDICATION" in fonte
