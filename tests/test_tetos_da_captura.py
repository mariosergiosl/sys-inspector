# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
[F-587, F-590] Limits per user of what one capture keeps: what one user fills never
takes the room of root or of another user, and what did not fit is counted and said.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from src.collectors import process_tree as P
from src.collectors import tetos_da_captura as T
from src.core import engine as E
from src.core.findings import desfecho_da_leitura
from src.core.snapshot_diff import nao_conferido
from src.exporters import html_report

ANA, BIA = 1000, 1001


@pytest.fixture(autouse=True)
def _captura_nova(monkeypatch):
    monkeypatch.setitem(P._TETOS, "atual", T.Tetos([]))


def _no(pid=10, uid=ANA):
    return P.ProcessNode(pid, 1, "prog", uid)


def _evento(tipo, pid, uid=ANA, nome=b"", **extra):
    campos = dict(type_id=tipo, pid=pid, ppid=1, comm=b"prog", uid=uid, prio=120, loginuid=uid,
                  mem_peak_rss=0, filename=nome, proto=0, valor=0, quando=1, new_euid=uid)
    campos.update(extra)
    return SimpleNamespace(**campos)


def _motor(monkeypatch):
    monkeypatch.setattr(P.ProcessNode, "update_static_info", lambda self: None)
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    motor.tree, motor.em_janela, motor._execucoes = P.ProcessTree(), True, E.Execucoes()
    return motor


def test_arquivos_abertos_de_um_processo_param_no_teto(monkeypatch):
    motor = _motor(monkeypatch)
    for i in range(T.MAX_POR_PROCESSO + 500):
        motor._trata_evento_bpf(_evento(b"O", 10, nome=b"/home/ana/%d" % i))
    no = motor.tree.nodes[10]
    assert len(no.open_files) == T.MAX_POR_PROCESSO
    assert no.cut_counts == {"open_files": 500}


def test_credencial_aberta_depois_do_teto_continua_na_captura(monkeypatch):
    motor = _motor(monkeypatch)
    for i in range(T.MAX_POR_PROCESSO + 10):
        motor._trata_evento_bpf(_evento(b"O", 10, nome=b"/home/ana/%d" % i))
    for nome in (b"/etc/shadow", b"/etc/ssh/ssh_host_rsa_key", b"/home/bia/.ssh/id_rsa"):
        motor._trata_evento_bpf(_evento(b"O", 10, nome=nome))
        assert nome.decode() in motor.tree.nodes[10].open_files


def test_nomes_de_credencial_inventados_nao_tiram_o_shadow(monkeypatch):
    motor = _motor(monkeypatch)
    for i in range(T.MAX_POR_PROCESSO + 1000):
        motor._trata_evento_bpf(_evento(b"O", 10, nome=b"/tmp/%d/.ssh/id_rsa" % i))
    motor._trata_evento_bpf(_evento(b"O", 10, nome=b"/etc/shadow"))
    abertos = motor.tree.nodes[10].open_files
    assert "/etc/shadow" in abertos
    assert len(abertos) == T.MAX_POR_PROCESSO + T.MAX_IMPORTANTES + 1


def test_conexoes_param_no_teto(monkeypatch):
    motor = _motor(monkeypatch)
    for i in range(T.MAX_POR_PROCESSO + 7):
        motor._trata_evento_bpf(_evento(b"N", 10, ip_ver=4, daddr=i + 1, daddr6=b"", dport=443))
    no = motor.tree.nodes[10]
    assert len(no.connections) == T.MAX_POR_PROCESSO
    assert no.cut_counts == {"connections": 7}


def test_um_usuario_nao_tira_o_lugar_de_outro_nem_de_root(monkeypatch):
    motor = _motor(monkeypatch)
    nomes = T.POR_USUARIO["arquivos"][0]
    for n in range(nomes // T.MAX_POR_PROCESSO + 5):
        for i in range(T.MAX_POR_PROCESSO):
            motor._trata_evento_bpf(_evento(b"O", 100 + n, nome=b"/home/ana/%d/%d" % (n, i)))
    guardados = sum(len(no.open_files) for no in motor.tree.nodes.values())
    assert guardados == nomes
    motor._trata_evento_bpf(_evento(b"O", 5000, uid=BIA, nome=b"/home/bia/x"))
    motor._trata_evento_bpf(_evento(b"O", 5001, uid=0, nome=b"/root/x"))
    assert motor.tree.nodes[5000].open_files == {"/home/bia/x"}
    assert motor.tree.nodes[5001].open_files == {"/root/x"}


def test_dois_usuarios_cheios_deixam_a_parte_garantida_do_terceiro(monkeypatch):
    monkeypatch.setitem(T.POR_USUARIO, "rede", (100, T.MIB))
    tetos = T.Tetos([])
    for pid, uid in ((1, 2001), (2, 2002), (3, 2003)):
        no = _no(pid, uid)
        for i in range(200):
            tetos.guardar(no, "connections", "x%d" % i)
        assert len(no.connections) == {2001: 100, 2002: 100, 2003: 100 // T.FRACAO_GARANTIDA}[uid]
    root = _no(4, 0)
    for i in range(300):
        tetos.guardar(root, "connections", "x%d" % i)
    assert len(root.connections) == 200


def test_uids_de_namespace_contam_para_o_dono(tmp_path):
    contas, faixa = tmp_path / "passwd", tmp_path / "subuid"
    contas.write_text("root:x:0:0::/:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\n")
    faixa.write_text("ana:100000:65536\n1001:200000:10\nninguem:300000:10\nruim\n")
    faixas = T.ler_faixas_de_usuario((str(faixa), str(tmp_path / "nao-existe")), str(contas))
    tetos = T.Tetos(faixas)
    assert [tetos.dono(u) for u in (0, 1000, 100000, 165535, 165536, 200009, 300000)] == [
        0, 1000, 1000, 1000, 165536, 1001, 300000]
    for i in range(T.MAX_PROCESSOS):
        assert tetos.processo(10 + i, 100000 + i)
    assert not tetos.processo(9999999, ANA)
    assert tetos.processo(9999998, BIA)


def test_processos_acima_do_teto_nao_entram_e_sao_contados(monkeypatch):
    monkeypatch.setattr(T, "MAX_PROCESSOS", 50)
    monkeypatch.setattr(T, "MAX_PROCESSOS_COM_SINAL", 5)
    motor = _motor(monkeypatch)
    for i in range(80):
        for _ in range(2):                  # the same process again is not another one
            motor._trata_evento_bpf(_evento(b"E", 100 + i, nome=b"/usr/bin/true"))
    assert len(motor.tree.nodes) == 50
    assert P.tetos().limites() == [(T.MOTIVO_PROCESSOS, [30, "uid 1000: 30"])]
    # What matters for a detection still enters, and so does root.
    motor._trata_evento_bpf(_evento(b"E", 300, nome=b"/tmp/x"))
    motor._trata_evento_bpf(_evento(b"S", 301, new_uid=0))
    motor._trata_evento_bpf(_evento(b"E", 302, uid=0, nome=b"/usr/bin/true"))
    assert {300, 301, 302} <= set(motor.tree.nodes)
    assert motor.tree.nodes[301].cred_changes == ["1000->0"]


def test_linha_de_comando_guardada_ate_o_teto_com_tamanho_e_sha256():
    texto = "prog " + "a" * (2 * T.MAX_COMANDO)
    curto, corte = T.Tetos([]).comando(ANA, texto)
    assert curto == texto[:T.MAX_COMANDO]
    assert corte == {"tamanho": len(texto), "sha256": hashlib.sha256(texto.encode()).hexdigest()}
    assert T.Tetos([]).comando(ANA, "ls -l") == ("ls -l", {})


def test_linhas_de_comando_de_um_usuario_nao_gastam_a_parte_de_root():
    tetos = T.Tetos([])
    texto = "p " + "a" * T.MAX_COMANDO
    tamanhos = [len(tetos.comando(ANA, texto)[0]) for _ in range(200)]
    assert tamanhos.count(T.MAX_COMANDO) == T.POR_USUARIO["comandos"][1] // T.MAX_COMANDO
    assert set(tamanhos) == {T.MAX_COMANDO, T.COMANDO_CURTO}
    assert len(tetos.comando(0, texto)[0]) == T.MAX_COMANDO
    assert len(tetos.comando(BIA, texto)[0]) == T.MAX_COMANDO


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_processo_vivo_com_argumento_enorme():
    filho = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "a" * 120000])
    try:
        arvore = P.ProcessTree()
        for _ in range(50):
            arvore._ler_processo("/proc/%d" % filho.pid, 0, 0)
            if arvore.nodes[filho.pid].cmd_cut:
                break
            time.sleep(0.1)
        no = arvore.nodes[filho.pid]
        assert len(no.cmd) == T.MAX_COMANDO and no.cmd_cut["tamanho"] > 120000
        # The second pass of the capture does not take the cut line for another program.
        monkey = arvore._ler_processo
        lidos = []
        arvore._ler_processo = lambda path, *a: lidos.append(path) or monkey(path, *a)
        arvore.completar_proc_fs()
        assert "/proc/%d" % filho.pid not in lidos
    finally:
        filho.kill()
        filho.wait()


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_descritores_lidos_ate_o_teto(monkeypatch, tmp_path):
    monkeypatch.setattr(T, "MAX_DESCRITORES", 50)
    abertos = []
    try:
        for i in range(100):
            (tmp_path / str(i)).write_text("")
            abertos.append(open(str(tmp_path / str(i))))
        nomes, inspetores = P._ler_descritores(os.getpid(), ANA)
    finally:
        for arq in abertos:
            arq.close()
    assert 0 < len(nomes) <= 50 and inspetores == []
    assert P.tetos().limites() == [(T.MOTIVO_DESCRITORES, [1, "uid 1000: 1"])]


def test_fanotify_so_abre_o_descritor_que_e_dele(monkeypatch):
    abertos = []
    monkeypatch.setattr(P.os.path, "exists", lambda c: True)
    monkeypatch.setattr(P.os, "listdir", lambda c: abertos.append("todos") or [])
    P._check_fanotify(1, ["7"])
    assert abertos == []


def test_o_corte_chega_ao_relatorio_e_a_captura():
    no = _no()
    for i in range(T.MAX_POR_PROCESSO + 3):
        P.tetos().guardar(no, "open_files", "/x/%d" % i)
    no.cmd_cut = {"tamanho": 99999, "sha256": "ab" * 32}
    arvore = P.ProcessTree()
    arvore.nodes[10] = no
    dados = json.loads(json.dumps(arvore.to_json()))["10"]
    assert dados["cut_counts"] == {"open_files": 3} and "_importantes" not in dados
    html = html_report._get_details_html(no, {})
    assert "99999" in html and "ab" * 32 in html and ": 3 " in html


def test_achado_de_processo_nao_some_quando_a_lista_foi_cortada():
    captura = {"collector_outcome": [
        dict({"coletor": "processes"}, **desfecho_da_leitura([], [(T.MOTIVO_PROCESSOS, [30, "uid 1000: 30"])])),
        {"coletor": "deteccao bit_setid v1.0", "situacao": "concluido"}]}
    achado = {"title": "x", "coletor": "deteccao bit_setid v1.0", "source": "heuristic", "target": "pid:77"}
    assert nao_conferido(achado, captura)["coletor"] == "processes"
    assert nao_conferido(dict(achado, target="/etc/passwd"), captura) is None
