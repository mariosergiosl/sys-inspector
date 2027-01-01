# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_md5_do_executavel.py
# DESCRIPTION: [F-583] MD5 of the executable: read once per file, limited per capture, and the
#              report says why it is missing.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import hashlib
import json
import os
import shutil
import subprocess
import threading
import time

import pytest

from src.collectors import md5_do_executavel as M
from src.collectors import process_tree as P
from src.core import i18n
from src.core.entrada_do_agente import reconstruir_arvore
from src.exporters import html_report as H

MIB = M.MIB


@pytest.fixture
def calc(monkeypatch):
    """Calculator with the bytes read counted in calc.lidos."""
    c = M.MD5DosExecutaveis()
    c.lidos = []
    somar = c._somar

    def contar(fd, tamanho):
        c.lidos.append(tamanho)
        return somar(fd, tamanho)
    c._somar = contar
    return c


def _arquivo(pasta, nome, tamanho, inicio=b"x", assentado=True):
    caminho = str(pasta / nome)
    with open(caminho, "wb") as arq:
        arq.write(inicio)
        arq.truncate(tamanho)
    if assentado:
        # Older than one tick of the clock, as any program already installed.
        while not M._assentado(os.stat(caminho)):
            time.sleep(0.02)
    return caminho


def _md5(caminho):
    with open(caminho, "rb") as arq:
        return hashlib.md5(arq.read()).hexdigest()


def test_o_mesmo_arquivo_e_lido_uma_vez_e_continua_guardado(calc, tmp_path):
    alvo = _arquivo(tmp_path, "grande", 20 * MIB)
    for _captura in range(3):
        calc.nova_captura()
        for _i in range(10):
            assert calc.calcular(alvo, 1000)[0] == _md5(alvo)
    assert calc.lidos == [20 * MIB]


def test_trocado_com_o_mesmo_tamanho_e_a_data_restaurada(calc, tmp_path):
    alvo = _arquivo(tmp_path, "x", 4096, b"bom")
    antes = os.stat(alvo)
    primeiro = calc.calcular(alvo)[0]
    with open(alvo, "r+b") as arq:
        arq.write(b"mau")
    os.utime(alvo, ns=(antes.st_atime_ns, antes.st_mtime_ns))
    depois = os.stat(alvo)
    assert (depois.st_ino, depois.st_size, depois.st_mtime_ns) == (antes.st_ino, antes.st_size, antes.st_mtime_ns)
    assert calc.calcular(alvo)[0] == _md5(alvo) != primeiro


def test_arquivo_recem_mudado_nao_e_guardado(calc, tmp_path, monkeypatch):
    """A second change in the same tick of the clock would leave the same ctime."""
    alvo = _arquivo(tmp_path, "x", 4096)
    monkeypatch.setattr(M, "_assentado", lambda _st: False)
    calc.calcular(alvo)
    calc.calcular(alvo)
    assert len(calc.lidos) == 2 and not calc._memoria


@pytest.mark.parametrize("mudanca", ["conteudo", "ligacao"])
def test_mudou_durante_a_leitura(calc, tmp_path, mudanca):
    alvo = _arquivo(tmp_path, "x", 4096)
    esperado, somar = _md5(alvo), calc._somar

    def mexer(fd, tamanho):
        resposta = somar(fd, tamanho)
        if mudanca == "conteudo":
            with open(alvo, "ab") as arq:
                arq.write(b"mais")
        else:
            os.unlink(alvo)              # a program that deletes itself: the content is the same
        return resposta
    calc._somar = mexer
    md5, _st, motivo = calc.calcular(alvo)
    if mudanca == "conteudo":
        assert md5 is None and motivo == {"motivo": "mudou", "tamanho": 4096}
    else:
        assert md5 == esperado and motivo == {}
    assert not calc._memoria


def test_a_memoria_tem_teto(calc, tmp_path, monkeypatch):
    monkeypatch.setattr(M, "MAX_ENTRADAS", 3)
    alvos = [_arquivo(tmp_path, "x%d" % i, 10 + i) for i in range(5)]
    for alvo in alvos:
        calc.calcular(alvo)
    assert len(calc._memoria) == 3
    calc.calcular(alvos[4])
    assert len(calc.lidos) == 5


def test_arquivos_grandes_nao_tiram_o_md5_de_outro_programa(calc, tmp_path):
    """Many large files of one user, in /tmp and elsewhere; then small and large programs of others."""
    for reservado in (True, False):
        motivos = [calc.calcular(_arquivo(tmp_path, "g%d%s" % (i, reservado), 60 * MIB, assentado=False),
                                 1000, reservado)[2] for i in range(8)]
        assert [m.get("motivo") for m in motivos] == [None] * 4 + ["captura"] * 4
        assert motivos[-1]["tamanho"] == 60 * MIB
        for i in range(8):               # just under the next range
            calc.calcular(_arquivo(tmp_path, "m%d%s" % (i, reservado), 15 * MIB, assentado=False), 1000, reservado)
    assert sum(calc.lidos) <= 2 * (256 + 64) * MIB
    pequeno = _arquivo(tmp_path, "pequeno", 40000)
    assert calc.calcular(pequeno, 1000, True)[0] == _md5(pequeno)
    outro = _arquivo(tmp_path, "outro", 80 * MIB)
    assert calc.calcular(outro, 1001)[0] and calc.calcular(outro, 0)[0]
    calc.nova_captura()
    assert calc.calcular(str(tmp_path / "g7True"), 1000, True)[0]


def test_varios_usuarios_juntos_tem_teto_e_o_root_nao_depende_dele(calc, tmp_path):
    lidos = [calc.calcular(_arquivo(tmp_path, "u%d" % u, 200 * MIB, assentado=False), u)[0] for u in range(1000, 1004)]
    assert [bool(x) for x in lidos] == [True, True, False, False]
    assert calc.calcular(_arquivo(tmp_path, "root", 200 * MIB, assentado=False), 0)[0]


def test_acima_do_limite_por_arquivo_nao_e_lido(calc, tmp_path):
    alvo = _arquivo(tmp_path, "enorme", M.MAX_POR_ARQUIVO + 1)
    md5, st, motivo = calc.calcular(alvo)
    assert md5 is None and calc.lidos == [] and st.st_size == motivo["tamanho"] == M.MAX_POR_ARQUIVO + 1


def test_montagem_remota_que_nao_responde(calc, tmp_path, monkeypatch):
    """The capture goes on after the deadline, and only one thread stays held per mount."""
    alvo, solta, chamadas = _arquivo(tmp_path, "x", 4096), threading.Event(), []
    direto = calc._calcular

    def mudo(*a):
        chamadas.append(a)
        solta.wait(20)
        return direto(*a)
    calc._calcular = mudo
    monkeypatch.setattr(M, "PRAZO_REMOTO_S", 0.2)
    inicio = time.monotonic()
    for _i in range(20):
        assert calc.calcular(alvo, 0, False, "/dados") == (None, None, {"motivo": "montagem", "montagem": "/dados"})
    assert len(chamadas) == 1 and time.monotonic() - inicio < 5
    solta.set()
    calc._presas["/dados"].join(5)
    monkeypatch.setattr(M, "PRAZO_REMOTO_S", 5)
    assert calc.calcular(alvo, 0, False, "/dados")[0] == _md5(alvo) and not calc._memoria


# --- in the process tree -----------------------------------------------------
@pytest.fixture
def executar(tmp_path):
    vivos = []

    def abrir(caminho, *args):
        vivos.append(subprocess.Popen([caminho] + list(args), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        fim = time.monotonic() + 5
        while os.readlink("/proc/%d/exe" % vivos[-1].pid) != os.path.realpath(caminho) and time.monotonic() < fim:
            time.sleep(0.01)
        return vivos[-1].pid
    yield abrir
    for p in vivos:
        p.kill()
        p.wait()


@pytest.fixture
def programa(tmp_path):
    """Copy of sleep with a given size."""
    def fazer(nome, tamanho=0):
        caminho = str(tmp_path / nome)
        shutil.copy(shutil.which("sleep"), caminho)
        if tamanho:
            os.truncate(caminho, tamanho)
        return caminho
    return fazer


@pytest.fixture
def contador(monkeypatch):
    c = M.MD5DosExecutaveis()
    lidos, somar = [], c._somar
    c._somar = lambda fd, tamanho: lidos.append(tamanho) or somar(fd, tamanho)
    monkeypatch.setattr(P, "_EXECUTAVEIS", c)
    return lidos


def _no(pid):
    no = P.ProcessNode(pid, 1, "sleep 30", os.getuid(), 120, None)
    no._collect_exe_provenance()
    return no


def test_dez_processos_do_mesmo_arquivo_grande(executar, programa, contador):
    """FAILS on b781e62: each process read the whole file."""
    grande = programa("grande", 100 * MIB)
    time.sleep(0.1)
    nos = [_no(executar(grande, "30")) for _i in range(10)]
    assert set(n.md5 for n in nos) == {_md5(grande)} and contador == [100 * MIB]
    assert nos[0].exe_size == 100 * MIB


def test_apagado_do_disco_le_a_imagem_que_roda(executar, programa, contador):
    alvo = programa("x")
    esperado, pid = _md5(alvo), executar(alvo, "30")
    os.unlink(alvo)
    shutil.copy(shutil.which("true"), alvo)      # another program at the same path
    no = _no(pid)
    assert no.exe_deleted and no.md5 == esperado != _md5(alvo)


def test_sem_md5_o_relatorio_diz_o_motivo_e_o_tamanho(executar, programa, contador):
    """FAILS on b781e62: there was no limit."""
    no = _no(executar(programa("enorme", M.MAX_POR_ARQUIVO + MIB), "30"))
    assert no.md5 == M.NAO_CALCULADO and no.md5_motivo["motivo"] == "arquivo" and contador == []
    assert no.exe_size == M.MAX_POR_ARQUIVO + MIB
    arvore = P.ProcessTree()
    arvore.nodes[no.pid] = no
    volta = reconstruir_arvore(json.loads(json.dumps({"processes": arvore.to_json()}, default=str)),
                               P.ProcessTree, P.ProcessNode).nodes[no.pid]
    try:
        i18n.definir("pt-BR")
        assert "arquivo de 257.0M, acima do limite de 256.0M" in H._get_details_html(volta, {})
        i18n.definir("en")
        assert "file of 257.0M, above the limit of 256.0M" in H._get_details_html(volta, {})
    finally:
        i18n.definir("pt-BR")


@pytest.mark.parametrize("motivo,trecho", [
    ({"motivo": "captura", "tamanho": 60 * MIB}, "file of 60.0M; the read limit"),
    ({"motivo": "mudou", "tamanho": 2 * MIB}, "the file (2.0M) changed"),
    ({"motivo": "montagem", "montagem": "/dados"}, "mount /dados did not answer"),
    ({"motivo": "captura", "tamanho": "<b>"}, "file of 0; the read limit"), ({}, "abc")])
def test_cada_motivo_tem_frase(motivo, trecho):
    no = type("No", (), {"md5": "abc", "md5_motivo": motivo})()
    try:
        i18n.definir("en")
        assert trecho in H._texto_do_md5(no)
    finally:
        i18n.definir("pt-BR")


def test_nomes_guardados_so_durante_a_captura(monkeypatch):
    """FAILS on b781e62: one question to the directory service per process and per open file."""
    perguntas = []

    def pergunta(numero):
        perguntas.append(numero)
        if numero == 77:
            raise KeyError(numero)
        return ("nome%d" % numero,)
    monkeypatch.setattr(P.pwd, "getpwuid", pergunta)
    monkeypatch.setattr(P.grp, "getgrgid", pergunta)
    relogio = [100.0]
    monkeypatch.setattr(P.time, "monotonic", lambda: relogio[0])
    P.comecar_captura()
    try:
        assert [P.get_username(5) for _i in range(9)] == ["nome5"] * 9 and P.get_groupname(5) == "nome5"
        assert [P.get_username(77) for _i in range(9)] == ["77"] * 9 and perguntas == [5, 5, 77]
        relogio[0] += 1.1                        # an account created during the capture is found
        P.get_username(77)
        assert perguntas == [5, 5, 77, 77]
    finally:
        P.encerrar_captura()
    P.get_username(5)
    P.get_username(5)
    assert perguntas[-2:] == [5, 5] and len(perguntas) == 6


def test_a_captura_comeca_e_encerra_a_memoria_dos_nomes(monkeypatch):
    monkeypatch.setattr(P.glob, "glob", lambda _p: [])
    P.ProcessTree().scan_proc_fs()
    assert P._NOMES["vistos"] == {}
    P.encerrar_captura()
    assert P._NOMES["vistos"] is None


@pytest.fixture
def lenta(monkeypatch):
    """Calculator whose files answer just inside the deadline (0.19 s of 0.2 s), as 1.9 s of 2 s."""
    monkeypatch.setattr(M, "PRAZO_REMOTO_S", 0.2)
    monkeypatch.setattr(M, "ESPERA_REMOTA_S", 0.4, raising=False)
    c = M.MD5DosExecutaveis()

    def calcular(caminho, uid, reservado, guardar):
        time.sleep(0.15)
        return "abc", None, {}
    c._calcular = calcular
    return c


def test_montagem_que_responde_no_limite_do_prazo_nao_segura_a_captura(lenta):
    """FAILS on db906de: each process waited again, 40 of them for 40 times the answer."""
    inicio = time.monotonic()
    saidas = [lenta.calcular("/r/p", 1000, False, "/r") for _i in range(40)]
    assert time.monotonic() - inicio < 1.5
    assert saidas[0][0] == "abc" and saidas[-1] == (None, None, {"motivo": "espera", "montagem": "/r"})


def test_a_espera_de_um_usuario_nao_tira_a_do_outro_nem_a_do_root(lenta):
    for _i in range(5):
        lenta.calcular("/r/p", 1000, False, "/r1")
    assert lenta.calcular("/r/p", 0, False, "/r0")[0] == "abc"
    assert lenta.calcular("/r/p", 1001, False, "/r2")[0] == "abc"
    for uid in range(1002, 1012):
        lenta.calcular("/r/p", uid, False, "/m%d" % uid)
    assert lenta.calcular("/r/p", 2000, False, "/m")[2]["motivo"] == "espera"     # all the common users
    assert lenta.calcular("/r/p", 0, False, "/r3")[0] == "abc"
    time.sleep(0.3)
    lenta.nova_captura()
    assert lenta.calcular("/r/p", 1000, False, "/r1")[0] == "abc"


def test_o_relatorio_diz_que_a_espera_acabou():
    no = P.ProcessNode.__new__(P.ProcessNode)
    no.md5, no.md5_motivo = M.NAO_CALCULADO, {"motivo": "espera", "montagem": "/mnt/<nfs>"}
    antes = i18n.atual()
    try:
        i18n.definir("en")
        assert "already been used (mount /mnt/<nfs>)" in H._texto_do_md5(no)
    finally:
        i18n.definir(antes)
