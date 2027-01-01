# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""F-498: code mapped from /dev/shm appears among the libraries; shared data does not."""

import io
import mmap
import os
import shutil
import uuid

import pytest

from src.collectors import process_tree as pt
from src.exporters.html_report import is_suspicious_lib


@pytest.fixture
def em_shm():
    if not os.path.isdir("/dev/shm"):
        pytest.skip("no /dev/shm")
    caminho = "/dev/shm/si-teste-%s.so" % uuid.uuid4().hex
    shutil.copyfile("/proc/self/exe", caminho)
    yield caminho
    os.remove(caminho)


def _mapeado(caminho, prot):
    with open(caminho, "rb") as f:
        try:
            area = mmap.mmap(f.fileno(), 4096, flags=mmap.MAP_PRIVATE, prot=prot)
        except PermissionError:
            pytest.skip("/dev/shm mounted with noexec")
    try:
        return pt._read_maps(os.getpid())
    finally:
        area.close()


def test_codigo_de_dev_shm_aparece_e_e_suspeito(em_shm):
    assert em_shm in _mapeado(em_shm, mmap.PROT_READ | mmap.PROT_EXEC)
    assert is_suspicious_lib(em_shm)


def test_memoria_de_dados_em_dev_shm_nao_aparece(em_shm):
    assert em_shm not in _mapeado(em_shm, mmap.PROT_READ)


def test_run_shm_segue_a_mesma_regra(monkeypatch):
    """[AUD-254] /run/shm is the same place on older systems."""
    mapa = (u"7f00-7f01 r-xp 00000000 00:01 5 /run/shm/codigo.so\n"
            u"7f01-7f02 rw-s 00000000 00:01 6 /run/shm/dados.so\n")
    monkeypatch.setattr("builtins.open", lambda *a, **k: io.StringIO(mapa))
    libs = pt._read_maps(1)
    monkeypatch.undo()
    assert libs == ["/run/shm/codigo.so"]
    assert libs[0].startswith(pt.UNSAFE_EXEC_PREFIXES)


def test_bibliotecas_do_sistema_continuam():
    libs = pt._read_maps(os.getpid())
    assert any("/libc" in x for x in libs)
    assert not [x for x in libs if x.startswith("/dev/") and not x.startswith("/dev/shm/")]
