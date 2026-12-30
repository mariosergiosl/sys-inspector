# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_arvore_evidencia_e_nomes_por_fato.py
# DESCRIPTION: [F-639, F-646, F-648 to F-654, F-656 to F-660, F-663 to F-665, F-667, F-670, F-671,
#              F-673, F-674] Process tree, preserved evidence, names cut by the probe, modules.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import os
import struct
import time
import types

import pytest

from src.collectors import (host_posture, manager, medidas_da_janela as MJ, memory_forensics as MF,
                            process_security as PS, process_tree as T, rootkit as R)
from src.core import acquisition as A, eventfmt as F, heartbeat, scap
from src.core.findings import Finding, dedupe_findings

so_linux = pytest.mark.skipif(not hasattr(os, "getuid"), reason="needs Linux")
ACHADO = dict(source="heuristic", category="c", target="/x")


# ------------------------------------------------------------------------------
# Names cut by the copy of the probe
# ------------------------------------------------------------------------------
def _dns(*rotulos):
    return (b"\0\1\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes(bytearray([len(r)])) + r for r in rotulos)
            + b"\0\0\1\0\1")


def test_nome_de_dns_maior_que_a_copia():
    """[F-639] FAILS on 6a05f87: the long name, the one a tunnel uses, vanished."""
    inteiro = _dns(b"a" * 60, b"b" * 60, b"evil", b"example")
    nome = F.nome_dns(inteiro[:127], 127)
    assert nome == "a" * 60 + "." + "b" * 53 + "..."
    # The copy ends just between two labels.
    assert F.nome_dns(_dns(b"a" * 60, b"b" * 53, b"evil")[:127], 127) == "a" * 60 + "." + "b" * 53 + "...."
    assert F.nome_dns(inteiro[:100], 100) is None           # not cut by the probe: malformed
    assert F.nome_dns(_dns(b"a" * 60, b"\xff" * 60, b"x")[:127], 127) is None


def _hello(nome, enchimento):
    sni = struct.pack(">HBH", len(nome) + 3, 0, len(nome)) + nome
    ext = struct.pack(">HH", 21, enchimento) + b"\0" * enchimento + struct.pack(">HH", 0, len(sni)) + sni
    corpo = b"\3\3" + b"\0" * 32 + b"\0" + struct.pack(">H", 2) + b"\x13\1" + b"\1\0" + struct.pack(">H", len(ext)) + ext
    return b"\x16\3\1" + struct.pack(">H", len(corpo) + 4) + b"\1\0" + struct.pack(">H", len(corpo)) + corpo


def test_nome_de_tls_maior_que_a_copia():
    """[F-639] FAILS on 6a05f87."""
    inteiro = _hello(b"um.nome.comprido.example", F.TRECHO_TLS - 81)
    assert F.nome_sni(inteiro) == "um.nome.comprido.example"
    nome = F.nome_sni(inteiro[:F.TRECHO_TLS], F.TRECHO_TLS)
    assert nome and nome.endswith("...") and "um.nome.comprido.example".startswith(nome[:-3]) and len(nome) > 5
    assert F.nome_sni(inteiro[:F.TRECHO_TLS - 1]) is None


def test_argumento_e_caminho_cortados_levam_a_marca():
    """[F-658] FAILS on 6a05f87."""
    longo = b"x" * 47 + b"\0"
    assert F.junta_argumentos([b"-o", longo]) == "-o " + "x" * 47 + "..."
    assert F.junta_argumentos([b"y" * 46 + b"\0\0"]) == "y" * 46
    removido = (b"n" * 127).ljust(128, b"\0") + b"p" * 31 + b"\0"
    assert F.caminho_da_remocao(removido, 2, str) == "/" + "p" * 31 + ".../" + "n" * 127 + "..."
    segmentos = b"n" * 31 + b"\0" + b"var".ljust(32, b"\0")
    assert F.caminho_do_descritor(segmentos.ljust(256, b"\0"), 2) == "/var/" + "n" * 31 + "..."


# ------------------------------------------------------------------------------
# Process tree
# ------------------------------------------------------------------------------
def test_inspetor_dormindo_nao_e_processo_preso(monkeypatch):
    """[F-664] FAILS on 6a05f87: the antivirus waiting for work was reported as held."""
    import io
    texto = [""]
    monkeypatch.setattr(T, "open", lambda *a, **k: io.StringIO(texto[0]), raising=False)
    for texto[0], preso in (("fanotify_read", False), ("fanotify_handle_event", True), ("0", False)):
        assert T._check_wchan(1)[0] is preso


@so_linux
def test_cada_pasta_tem_parte_do_orcamento(tmp_path, monkeypatch):
    """[F-648] FAILS on 6a05f87: a full /tmp left /dev/shm and /var/tmp without a search."""
    monkeypatch.setattr(T.shutil, "which", lambda n: "/usr/bin/lsattr")
    vistos = []
    monkeypatch.setattr(T, "_sem_atributo", lambda c: vistos.append(c) or True)
    for nome, quantos in (("a", 100), ("b", 3), ("c", 3)):
        (tmp_path / nome).mkdir()
        for i in range(quantos):
            (tmp_path / nome / str(i)).write_text("")
    limites = []
    T._varrer_imutaveis([str(tmp_path / n) for n in "abc"], max_scan=30, limites=limites)
    por_pasta = dict((n, sum(1 for v in vistos if v.startswith(str(tmp_path / n)))) for n in "abc")
    assert por_pasta == {"a": 10, "b": 3, "c": 3} and limites == [(T.MOTIVO_IMUTAVEIS_ARQUIVOS, [30])]
    # What the first ones do not use goes to the next.
    del vistos[:]
    T._varrer_imutaveis([str(tmp_path / n) for n in "bca"], max_scan=30, limites=[])
    assert len(vistos) == 30


def _arvore(monkeypatch, inicio):
    monkeypatch.setattr(T, "ticks_de_inicio", lambda pid, proc="/proc": inicio[0])
    monkeypatch.setattr(T.ProcessNode, "update_static_info", lambda self: None)
    T.comecar_captura()
    return T.ProcessTree()


def test_corte_da_busca_de_imutaveis_e_dito(monkeypatch):
    """[F-654] FAILS on 6a05f87: this search did not pass the list of limits."""
    arvore = _arvore(monkeypatch, [1])
    monkeypatch.setattr(T, "_check_immutable_path", lambda p: False)
    monkeypatch.setattr(T, "_varrer_imutaveis", lambda d, c, m, b, limites: limites.append(("x", [1])) or [])
    arvore._check_global_anomalies()
    assert arvore.limites == [("x", [1])]
    arvore.reset()
    assert arvore.limites == []


def test_pid_reutilizado_e_outro_processo(monkeypatch):
    """[F-670] FAILS on 6a05f87: the activity of the two was added in one."""
    inicio = [100]
    arvore = _arvore(monkeypatch, inicio)
    velho = arvore.add_or_update(50, 1, "/usr/bin/a", 1000, 120)
    velho.connections.append("IPv4 -> 192.0.2.1:443")
    assert arvore.add_or_update(50, 1, "/usr/bin/b", 1000, 120) is velho       # execve of the same process
    inicio[0] = 900
    # The event of a thread does not ask; the next execve does.
    assert arvore.add_or_update(50, 1, "x", 1000, 120, troca_identidade=False) is velho
    novo = arvore.add_or_update(50, 1, "/usr/bin/c", 1001, 120)
    assert novo is not velho and novo.connections == [] and novo.uid == 1001
    resumo, = novo.pid_history
    assert (resumo["cmd"], resumo["uid"], resumo["connections"], resumo["total_connections"]) == (
        "/usr/bin/b", 1000, ["IPv4 -> 192.0.2.1:443"], 1)
    assert arvore.pids_reutilizados == 1 and arvore.to_json()[50]["pid_history"] == [resumo]
    inicio[0] = None        # already ended: nothing to compare
    assert arvore.add_or_update(50, 1, "/usr/bin/d", 1001, 120) is novo


def test_arquivo_de_conteiner_lido_pela_raiz_dele():
    """[F-671] FAILS on 6a05f87: the owner shown was that of the file with that name on the host."""
    assert T._raiz_do_processo(7, ["net"]) == ("", None) == T._raiz_do_processo(7, None)
    assert T._raiz_do_processo(7, ["mnt"])[0] == "/proc/7/root"


@so_linux
def test_dono_do_arquivo_aberto_no_conteiner(tmp_path, monkeypatch):
    lidos = []
    no = T.ProcessNode(os.getpid(), 1, "x", 0, 120, None)
    monkeypatch.setattr(T, "_ler_descritores", lambda pid, uid=0: (["/etc/x-do-conteiner"], []))
    monkeypatch.setattr(T, "_raiz_do_processo", lambda pid, ns: ("/proc/%d/root" % pid, ()))
    original = os.lstat
    monkeypatch.setattr(T.os, "lstat", lambda p, **k: lidos.append(p) or original(p, **k))
    no.update_static_info()
    assert "/proc/%d/root/etc/x-do-conteiner" % os.getpid() in lidos


def test_tempo_de_cpu_com_espaco_no_nome(monkeypatch):
    """[F-651] FAILS on 6a05f87."""
    import io
    from src.core import engine as E
    monkeypatch.setattr(E, "open", lambda *a, **k: io.StringIO(
        "5 (a b) c) S " + " ".join(str(i) for i in range(4, 53))), raising=False)
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    assert motor._get_cpu_ticks(5) == 14 + 15


# ------------------------------------------------------------------------------
# Threads held by an inspector
# ------------------------------------------------------------------------------
def _proc_com_fios(raiz, pid, fios, wchan):
    for i in range(fios):
        pasta = raiz / "proc" / str(pid) / "task" / str(i)
        pasta.mkdir(parents=True)
        (pasta / "wchan").write_text(wchan)
    (raiz / "proc" / str(pid) / "comm").write_text("p%d" % pid)


def test_processo_com_muitos_fios_nao_esconde_os_outros(tmp_path, monkeypatch):
    """[F-646] FAILS on 6a05f87: every reading stopped in the same process."""
    _proc_com_fios(tmp_path, 10, 500, "0")
    _proc_com_fios(tmp_path, 20, 1, "fanotify_handle_event")
    lidos = []
    original = MJ._ler
    monkeypatch.setattr(MJ, "_ler", lambda c, t=4096: lidos.append(c) or original(c, t))
    m = MJ.MedidasDaJanela(str(tmp_path), relogio=lambda: len(lidos) * 0.002)
    m._inspetores = [99]
    for _ in range(3):
        m.amostrar()
    assert m._esperas[20]["leituras"] >= 1 and m.incompletas >= 1
    # In turns, every thread of the big one is read.
    assert len(set(c for c in lidos if "/10/" in c.replace(os.sep, "/"))) > 200


# ------------------------------------------------------------------------------
# Preserved evidence
# ------------------------------------------------------------------------------
class _SemFaixas(object):
    @staticmethod
    def dono(uid):
        return uid


@so_linux
def test_evidencia_tem_parte_reservada_para_o_root(tmp_path, monkeypatch):
    """[F-649] FAILS on 6a05f87: one user took the whole budget of the capture."""
    monkeypatch.setattr(T, "tetos", lambda: _SemFaixas)
    dono = {}
    original = A._abre_regular

    def abre(caminho, seguir=False, inode=None):
        fh, st = original(caminho, seguir, inode)
        return fh, types.SimpleNamespace(**dict((n, getattr(st, n)) for n in dir(st) if n.startswith("st_")))
    monkeypatch.setattr(A, "_abre_regular", abre)
    lstat = os.lstat

    def com_dono(p):
        st = lstat(p)
        campos = dict((n, getattr(st, n)) for n in dir(st) if n.startswith("st_"))
        return types.SimpleNamespace(**dict(campos, st_uid=dono["uid"]))
    a = A.Acquirer({"forensics": {"acquisition": {
        "enabled": True, "capture_max_bytes": 40000, "excerpt_bytes": 1000, "copy_max_bytes": 0,
        "dir": str(tmp_path / "d")}}})
    alvo = tmp_path / "x"
    alvo.write_bytes(b"z" * 1000)

    def quantos(uid, vezes):
        dono["uid"] = uid
        feitos = 0
        for _ in range(vezes):
            if a._resta("capture_max_bytes", uid) > 0:
                a._gastar("capture_max_bytes", uid, 1000)
                feitos += 1
        return feitos
    assert [quantos(u, 100) for u in (1000, 1001, 1002, 1003)] == [10, 10, 10, 0]
    monkeypatch.setattr(A.os, "lstat", com_dono)
    dono["uid"] = 1003
    negado = a.acquire_file(str(alvo))
    assert negado["reason"] == A.SEM_ORCAMENTO and negado["uid"] == 1003
    dono["uid"] = 0
    assert a.acquire_file(str(alvo))["acquired"] or os.getuid() != 0


@so_linux
def test_leitura_para_o_hash_entra_no_orcamento(tmp_path, monkeypatch):
    """[F-657] FAILS on 6a05f87: 200 findings read 200 times 16 MiB."""
    monkeypatch.setattr(T, "tetos", lambda: _SemFaixas)
    a = A.Acquirer({"forensics": {"acquisition": {
        "enabled": True, "read_max_bytes": 400000, "copy_max_bytes": 0, "excerpt_bytes": 100,
        "dir": str(tmp_path / "d")}}})
    alvo = tmp_path / "x"
    alvo.write_bytes(b"z" * 90000)
    escopos = [a.acquire_file(str(alvo))["hash_scope"] for _ in range(6)]
    assert escopos[0] == "full" and escopos[-1] == "excerpt"
    assert sum(a._por_dono["read_max_bytes"].values()) <= 400000


# ------------------------------------------------------------------------------
# Findings
# ------------------------------------------------------------------------------
def test_um_achado_de_injecao_por_usuario_e_valor():
    """[F-650, F-660] FAILS on 6a05f87: 150 processes, 150 findings."""
    def proc(uid, valor):
        return {"cmd": "x", "uid": uid, "env_risco": {"LD_PRELOAD": valor}}
    processos = dict((str(i), proc(1000, "/opt/a.so")) for i in range(100, 250))
    processos.update({"9": proc(1001, "/opt/a.so"), "8": proc(1000, "/opt/b.so")})
    achados = PS.collect_process_security(processos)
    assert sorted(a.evidence["total_processes"] for a in achados) == [1, 1, 150]
    maior = max(achados, key=lambda a: a.evidence["total_processes"])
    assert maior.target == "pid:100" and len(maior.evidence["processes"]) == 50
    muitos = dict((str(i), proc(1000, "/opt/%d.so" % i)) for i in range(100, 250))
    muitos["9"] = proc(0, "/opt/r.so")
    achados = PS.collect_process_security(muitos)
    assert len(achados) == 51 and "pid:9" in [a.target for a in achados]
    assert achados[-1].evidence["processes_with_other_values_not_listed"] == 100
    valor = PS.ler_ambiente_de_risco(b"LD_PRELOAD=" + b"a" * 1000)["LD_PRELOAD"]
    assert valor == "a" * 300 + "... (1000)"


def test_achados_de_mesmo_titulo_guardam_a_evidencia_dos_dois():
    """[F-673] FAILS on 6a05f87: the second object was lost."""
    a, b, c = [Finding("t", g, evidence={"n": n}, **ACHADO) for g, n in (("Low", 1), ("High", 2), ("Low", 1))]
    fica, = dedupe_findings([a, b, c])
    assert fica.severity == "High" and fica.evidence["n"] == 2
    assert fica.evidence["other_occurrences"] == [{"n": 1}, {"n": 1}] and fica.evidence["total_occurrences"] == 3
    igual, = dedupe_findings([c, Finding("t", "Low", evidence={"n": 1}, **ACHADO)])
    assert igual.evidence == {"n": 1}


def test_cruzamento_com_processos_le_cada_linha_uma_vez():
    """[F-674] FAILS on 6a05f87: findings times processes."""
    lidas = [0]

    class Proc(dict):
        def get(self, chave, padrao=None):
            lidas[0] += 1
            return dict.get(self, chave, padrao)
    processos = dict((i, Proc(exe_path="/usr/bin/p%d" % i, cmd="/usr/bin/p%d -c /etc/x.conf" % i)) for i in range(200))
    achados = [{"target": "/usr/bin/p7", "evidence": {"reference": "/etc/x.conf"}} for _ in range(100)]
    achados.append({"target": "/usr/bin/p9", "evidence": {}})
    manager.correlate_findings_with_processes(achados, processos)
    assert len(achados[0]["related_pids"]) == 200 and achados[-1]["related_pids"] == [9]
    assert lidas[0] <= 200 * 3


def test_servico_proibido_so_conta_pelo_executavel():
    """[F-656] FAILS on 6a05f87: a program that calls itself telnetd counted."""
    bloco = {"regras": [{"id": "service_telnetd_disabled", "resultado": "fail"}]}
    falso = {"cmd": "/usr/sbin/telnetd", "exe_path": "/home/ana/x"}
    assert scap.cruzar_com_execucao(bloco, {"5": falso}) == []
    certos = dict((str(i), {"cmd": "outro nome", "exe_path": "/usr/sbin/telnetd"}) for i in range(1, 31))
    cruz, = scap.cruzar_com_execucao(bloco, certos)
    assert cruz["total"] == 30 and scap.pids_do_cruzamento(cruz).endswith("20 (+10)")
    assert scap.pids_do_cruzamento({"pids": [1, 2]}) == "1, 2"      # stored by an earlier version


@so_linux
def test_arquivo_vigiado_com_a_data_devolvida(tmp_path):
    """[F-653] FAILS on 6a05f87: same size and date, another content."""
    alvo = tmp_path / "shadow"
    alvo.write_text("aaaa")
    os.utime(str(alvo), (1000, 1000))
    vigia = heartbeat.Tripwires([str(alvo)])
    vigia.medir()
    assert vigia.medir() == (False, [])
    time.sleep(1.1)
    with open(str(alvo), "r+") as arq:
        arq.write("bbbb")
    os.utime(str(alvo), (1000, 1000))
    assert [m["mudanca"] for m in vigia.medir()[1]] == ["alterado"]


def test_linha_do_kernel_inteira(tmp_path):
    """[F-663] FAILS on 6a05f87: cut at 1,000 characters without saying so."""
    (tmp_path / "cmdline").write_text("a=1 " * 500 + "selinux=0\n")
    assert host_posture.ler_postura(str(tmp_path), str(tmp_path))["cmdline"].endswith("selinux=0")


# ------------------------------------------------------------------------------
# Libraries from outside the system
# ------------------------------------------------------------------------------
def test_codigo_mapeado_sem_nome_de_biblioteca(tmp_path, monkeypatch):
    """[F-659] FAILS on 6a05f87: only names with .so, and never /opt."""
    monkeypatch.setattr(MF, "PROC", str(tmp_path))
    monkeypatch.setattr(MF, "DIRETORIOS_DO_SISTEMA", ("/usr/lib", str(tmp_path / "opt")))
    (tmp_path / "opt").mkdir()
    for nome, modo in (("dados.bin", 0o755), ("opt/certa.so", 0o755), ("opt/aberta.so", 0o777)):
        (tmp_path / nome).write_text("x")
        os.chmod(str(tmp_path / nome), modo)
    (tmp_path / "7").mkdir()
    linhas = ["1000-2000 %s 0 0:0 1 %s" % (p, tmp_path / n) for p, n in (
        ("r-xp", "dados.bin"), ("r--p", "so-leitura.bin"), ("r-xp", "opt/certa.so"), ("r-xp", "opt/aberta.so"))]
    (tmp_path / "7/maps").write_text("\n".join(linhas + ["3000-4000 r-xp 0 0:0 1 /memfd:x (deleted)"]) + "\n")
    achadas = dict((os.path.basename(a["path"]), a) for a in MF.find_foreign_libraries(7))
    esperadas = {"dados.bin", "memfd:x (deleted)"} | ({"aberta.so"} if hasattr(os, "getuid") else set())
    assert set(achadas) == esperadas and achadas["memfd:x (deleted)"]["missing"]


# ------------------------------------------------------------------------------
# Kernel modules
# ------------------------------------------------------------------------------
@pytest.fixture
def modulos(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "_camadas_de_modulo", lambda *a: ([], {}))
    monkeypatch.setattr(R, "_camada_preload", lambda *a: [])
    monkeypatch.setattr(R, "_camada_taint", lambda *a: [])
    (tmp_path / "proc").mkdir()
    (tmp_path / "sys/module/vfat").mkdir(parents=True)
    (tmp_path / "sys/module/vfat/initstate").write_text("live\n")
    (tmp_path / "proc/kallsyms").write_text("0 t f\t[vfat]\n")
    return tmp_path


def test_lista_de_modulos_ilegivel_nao_e_modulo_escondido(modulos):
    """[F-665] FAILS on 6a05f87: without /proc/modules every module was a Critical finding."""
    falhas = []
    assert R.collect_rootkit(str(modulos), falhas=falhas) == []
    assert falhas == [R.MOTIVO_LISTA_ILEGIVEL % "/proc/modules"]


def test_modulo_que_carrega_entre_as_leituras(modulos, monkeypatch):
    """[F-667] FAILS on 6a05f87: one reading was enough to claim a hidden module."""
    (modulos / "proc/modules").write_text("")
    assert [a.severity for a in R.collect_rootkit(str(modulos))] == ["Critical"]
    respostas = [{}, {"vfat": {}}]
    monkeypatch.setattr(R, "modulos_em_proc", lambda raiz="": respostas.pop(0) if len(respostas) > 1 else respostas[0])
    respostas.insert(0, {})             # the first is the one of the inventory
    assert R.collect_rootkit(str(modulos)) == []


@so_linux
def test_faixa_alta_de_pids_sem_uma_excecao_por_pid_livre(monkeypatch):
    """[F-668] FAILS on 6a05f87: 4 million free PIDs took 12 seconds."""
    from src.collectors import hidden
    monkeypatch.setattr(hidden, "PID_MAX_PADRAO", 100)
    perguntados = []
    monkeypatch.setattr(hidden, "_pid_existe", lambda pid: perguntados.append(pid) or pid == os.getpid())
    monkeypatch.setattr(hidden, "_tarefas_conhecidas", lambda: set([1]))
    assert hidden.find_hidden_pids(pid_max=max(4194304, os.getpid())) == [os.getpid()]
    assert len(perguntados) < 5000


def test_mapas_lidos_uma_vez_e_com_teto_por_usuario(monkeypatch):
    """[F-675] FAILS on 6a05f87: three readings per process and no limit per user."""
    monkeypatch.setattr(T, "tetos", lambda: _SemFaixas)
    monkeypatch.setattr(MF, "MAX_LINHAS_POR_USUARIO", 10)
    abertos = []

    def abre(caminho, *a, **k):
        import io
        abertos.append(caminho)
        return io.StringIO("1000-2000 r--p 0 0:0 1 /x\n" * 6)
    monkeypatch.setattr(MF, "open", abre, raising=False)
    processos = dict((str(i), {"uid": 1000 if i < 8 else 0, "cmd": "x"}) for i in range(1, 13))
    limites = []
    assert MF.collect_memory_forensics(processos, None, limites) == []
    assert len(abertos) == 2 + 5 and limites == [(MF.MOTIVO_MAPAS, [5])]


def test_nomes_do_host_com_dns_fora_tem_prazo_total(monkeypatch):
    """[F-675] FAILS on 6a05f87: 3 seconds for each of up to 16 addresses."""
    from src.collectors import system_inventory as SI
    agora = [0.0]
    monkeypatch.setattr(SI.time, "monotonic", lambda: agora[0])
    chamadas = []

    def lento(funcao, prazo=3.0):
        chamadas.append(prazo)
        agora[0] += prazo
        return [(0, 0, 0, "", ("192.0.2.%d" % i, 0)) for i in range(40)] if len(chamadas) == 2 else None
    monkeypatch.setattr(SI, "_com_prazo", lento)
    SI.collect_host_names()
    assert sum(chamadas) <= 9.0
