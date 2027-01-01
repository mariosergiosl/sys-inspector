# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_deteccoes_por_usuario.py
# DESCRIPTION: [F-616 to F-619, F-622 to F-628, F-631, F-634, F-636, F-637] The detection modules
#              do not lose, repeat or stop because of what one common user does.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import io
import os
import stat
import time
from types import SimpleNamespace

import pytest

from src import detections
from src.core.findings import Finding, SEV_HIGH, SEV_LOW, SRC_HEURISTIC
from src.detections import (contas_e_chaves, conteiner_privilegiado, execucao_na_memoria, fuga_de_conteiner,
                            memoria_crescente, namespace_e_packet, primeira_execucao, setid_fora_de_pacote,
                            utilitario_renomeado, yara_arquivos)
from src.detections import _comum as C

pytestmark = pytest.mark.skipif(not hasattr(os, "getuid"), reason="needs Linux")


def _ctx(raiz, processos=None, **extra):
    estado = raiz / "estado"
    estado.mkdir(exist_ok=True)
    return detections.Contexto(processos=processos or {}, estado_dir=str(estado), raiz=str(raiz), **extra)


def _arq(raiz, rel, dados=b"x"):
    alvo = raiz / rel.lstrip("/")
    alvo.parent.mkdir(parents=True, exist_ok=True)
    alvo.write_bytes(dados)
    return alvo


# ------------------------------------------------------------------------------
# F-616: container by the name of the control group
# ------------------------------------------------------------------------------
NOME = "docker-%s.scope" % ("7319d8e0" * 8)


@pytest.mark.parametrize("grupo,montagem,tipo", [
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/" + NOME, "mnt:[1]", "host"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/" + NOME, "mnt:[2]", "docker"),
    ("/system.slice/" + NOME, "mnt:[1]", "docker")])
def test_grupo_nomeado_pelo_usuario_nao_cria_conteiner(monkeypatch, grupo, montagem, tipo):
    """FAILS on 6a05f87: systemd-run --user --scope --unit=docker-<64 hex> was a container."""
    pt = pytest.importorskip("src.collectors.process_tree", reason="needs Linux")
    monkeypatch.setattr(pt, "open", lambda *a, **k: io.StringIO("0::%s\n" % grupo), raising=False)
    monkeypatch.setattr(pt.os, "readlink", lambda p: "mnt:[1]" if p == "/proc/1/ns/mnt" else montagem)
    assert pt._get_container_info(1234)[1] == tipo


def test_conteiner_em_namespace_de_usuario_nao_tem_o_privilegio_do_host(tmp_path):
    seg = {"cap_bnd": "1ffffffffff", "seccomp": 0}
    procs = {"1": {"seguranca": seg}, "9": {"container_id": "c", "seguranca": seg, "ns_diff": ["user", "mnt"]}}
    assert conteiner_privilegiado.detectar(_ctx(tmp_path, procs)) == []
    procs["9"]["ns_diff"] = ["mnt"]
    assert [a.severity for a in conteiner_privilegiado.detectar(_ctx(tmp_path, procs))] == ["Medium"]


# ------------------------------------------------------------------------------
# F-617: hash of programs in memory
# ------------------------------------------------------------------------------
def test_programas_em_memoria_tem_teto_de_leitura_por_usuario(tmp_path, monkeypatch):
    """FAILS on 6a05f87: up to 64 MiB read for each process, with no total."""
    monkeypatch.setattr(execucao_na_memoria, "MAX_POR_USUARIO", 3000, raising=False)
    lidos, original = [], execucao_na_memoria._sha256
    monkeypatch.setattr(execucao_na_memoria, "_sha256", lambda a, t=None: lidos.append(a) or original(a, t))
    procs = {}
    for pid in range(100, 140):
        _arq(tmp_path, "proc/%d/exe" % pid, os.urandom(1000))
        procs[str(pid)] = {"exe_memfd": True, "exe_path": "/memfd:x", "uid": 0 if pid == 139 else 1000}
    ctx = _ctx(tmp_path, procs)
    achados = execucao_na_memoria.detectar(ctx)
    assert len(achados) == 40 and len(lidos) == 4 and "sha256" in achados[0].evidence
    assert achados[0].evidence["uid"] == 0 and ctx.limites[0][1][0] == 36


# ------------------------------------------------------------------------------
# F-618: script behind a long argument
# ------------------------------------------------------------------------------
def test_argumento_comprido_nao_esconde_o_script():
    """FAILS on 6a05f87: only 4,096 characters of the line were read."""
    from src.core.temp_exec import programa_em_pasta_temporaria as programa
    assert programa("env A=%s /tmp/x" % ("a" * 20000)) == "/tmp/x"
    inicio = time.time()
    programa(("env " * 8000) + ";" * 1000)
    programa("bash -c " * 4000)
    assert time.time() - inicio < 2


# ------------------------------------------------------------------------------
# F-619, F-622, F-631: SSH keys
# ------------------------------------------------------------------------------
def _contas(raiz):
    _arq(raiz, "etc/passwd", ("root:x:0:0::/root:/bin/sh\nana:x:%d:%d::/home/ana:/bin/sh\n"
                              % (os.getuid() or 1000, os.getgid() or 1000)).encode())


def test_estado_das_chaves_tem_teto_por_arquivo(tmp_path, monkeypatch):
    monkeypatch.setattr(contas_e_chaves, "MAX_LINHAS_DE_CHAVE", 50, raising=False)
    _contas(tmp_path)
    _arq(tmp_path, "home/ana/.ssh/authorized_keys", b"".join(b"k%d\n" % i for i in range(5000)))
    ctx = _ctx(tmp_path)
    contas_e_chaves.detectar(ctx)
    estado = C.ler_estado(ctx, "contas_e_chaves", {})
    assert len(estado["chaves"]["ana"]["/home/ana/.ssh/authorized_keys"]) == 50
    assert ctx.cortados == ["/home/ana/.ssh/authorized_keys"]


def test_chave_posta_com_o_arquivo_acima_do_teto_aparece(tmp_path, monkeypatch):
    """[F-622] FAILS on 6a05f87: a file above the ceiling in the previous capture was skipped in silence."""
    monkeypatch.setattr(contas_e_chaves, "MAX_CHAVES", 2000)
    _contas(tmp_path)
    grande = b"chave-antiga\n" + b"#" * 4000 + b"\n"
    _arq(tmp_path, "home/ana/.ssh/authorized_keys", grande)
    contas_e_chaves.detectar(_ctx(tmp_path))
    _arq(tmp_path, "home/ana/.ssh/authorized_keys", b"chave-antiga\nchave-nova\n")
    achados = contas_e_chaves.detectar(_ctx(tmp_path))
    assert [(a.severity, a.evidence["chaves_nao_lidas_antes"]) for a in achados] == [("Medium", 1)]
    assert contas_e_chaves.detectar(_ctx(tmp_path)) == []


def test_atalho_para_a_pasta_de_outra_conta(tmp_path):
    """[F-631] FAILS on 6a05f87: the keys of root counted as keys of the account with the link."""
    st = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o600)
    ana = {"uid": 1000, "gid": 100}
    assert not contas_e_chaves._a_conta_le(st, ana) and contas_e_chaves._a_conta_le(st, {"uid": 0, "gid": 0})
    st.st_mode = stat.S_IFREG | 0o640
    assert contas_e_chaves._a_conta_le(st, {"uid": 1000, "gid": 0}) and not contas_e_chaves._a_conta_le(st, ana)
    alvo = _arq(tmp_path, "root/.ssh/authorized_keys")
    os.chmod(str(alvo), 0o600)
    (tmp_path / "home/ana").mkdir(parents=True)
    os.symlink(str(tmp_path / "root/.ssh"), str(tmp_path / "home/ana/.ssh"))
    outra = {"uid": os.getuid() + 4321, "gid": os.getgid() + 4321}
    assert contas_e_chaves.ler_chaves(_ctx(tmp_path), "/home/ana", outra) == {}
    assert contas_e_chaves.ler_chaves(_ctx(tmp_path), "/root", {"uid": 0, "gid": 0})


# ------------------------------------------------------------------------------
# F-623, F-624: time of the modules
# ------------------------------------------------------------------------------
def _renomeados(raiz, monkeypatch, custo=0.0):
    _arq(raiz, "usr/bin/sleep", b"S" * 999)
    procs, lidos, original = {}, [], utilitario_renomeado._sha256
    for i, (uid, pasta) in enumerate([(1000, "a")] * 30 + [(1000, "b%d" % n) for n in range(30)] + [(1001, "c")]):
        exe = "home/%s/x" % pasta
        _arq(raiz, exe, b"S" * 999)
        procs[str(100 + i)] = {"exe_path": "/" + exe, "cmd": "x", "uid": uid}
    relogio = [100.0]
    monkeypatch.setattr(utilitario_renomeado.time, "time", lambda: relogio[0])

    def _sha(arquivo, teto=None):
        lidos.append(arquivo)
        relogio[0] += custo
        return original(arquivo, teto)
    monkeypatch.setattr(utilitario_renomeado, "_sha256", _sha)
    ctx = _ctx(raiz, procs)
    return utilitario_renomeado.detectar(ctx), lidos, ctx


def test_mesmo_arquivo_lido_uma_vez(tmp_path, monkeypatch):
    """[F-623] FAILS on 6a05f87: read again for each process that ran it."""
    achados, lidos, _ctx_ = _renomeados(tmp_path, monkeypatch)
    assert len(achados) == 61 and len(lidos) == 1 + 30 + 1 + 1


def test_um_usuario_nao_gasta_o_tempo_dos_outros(tmp_path, monkeypatch):
    achados, _lidos, ctx = _renomeados(tmp_path, monkeypatch, custo=1.0)
    uids = [a.evidence["uid"] for a in achados]
    assert 1001 in uids and 30 < uids.count(1000) < 60 and ctx.limites


def test_prazo_dentro_da_leitura_dos_descritores(tmp_path, monkeypatch):
    """[F-624] FAILS on 6a05f87: the deadline was looked at only between processes."""
    for i in range(600):
        _arq(tmp_path, "proc/50/fd/%d" % i)
    with pytest.raises(namespace_e_packet.Prazo):
        namespace_e_packet.sockets_do_processo(_ctx(tmp_path), 50, time.time() - 1)
    assert namespace_e_packet.sockets_do_processo(_ctx(tmp_path), 50, time.time() + 60) == set()


# ------------------------------------------------------------------------------
# F-625, F-626: YARA
# ------------------------------------------------------------------------------
def test_yara_nao_le_o_arquivo_novo_no_lugar_do_apagado(tmp_path):
    """[F-625] FAILS on 6a05f87: the file now at the path was read as the program."""
    _arq(tmp_path, "tmp/x", b"novo")
    ctx = _ctx(tmp_path)
    assert yara_arquivos.ler_executavel(ctx, 7, "/tmp/x", 100) == b"novo"
    assert yara_arquivos.ler_executavel(ctx, 7, "/tmp/x", 100, apagado=True) is None


def test_yara_dois_programas_com_o_mesmo_nome(tmp_path):
    """[F-626] FAILS on 6a05f87: the second program in memory was left out by its name."""
    procs = {}
    for pid in (5, 6, 7):
        _arq(tmp_path, "proc/%d/exe" % pid, b"%d" % pid)
        procs[str(pid)] = {"exe_path": "/memfd:x", "exe_memfd": True, "anomaly_score": 5, "uid": 1000}
    assert len(yara_arquivos.alvos(_ctx(tmp_path, procs), 10)) == 3
    for pid in (6, 7):
        os.unlink(str(tmp_path / ("proc/%d/exe" % pid)))
        os.link(str(tmp_path / "proc/5/exe"), str(tmp_path / ("proc/%d/exe" % pid)))
    assert len(yara_arquivos.alvos(_ctx(tmp_path, procs), 10)) == 1


# ------------------------------------------------------------------------------
# F-627, F-628: state between captures
# ------------------------------------------------------------------------------
def test_memoria_acompanhada_de_um_usuario_nao_tira_a_dos_outros(monkeypatch):
    """[F-627] FAILS on 6a05f87: only root was kept apart."""
    monkeypatch.setattr(memoria_crescente, "MAX_PROGRAMAS", 20)
    procs = dict((str(i), {"exe_path": "/x", "cmd": "%s" % chr(200 + i), "uid": 1000, "rss": 900 << 20})
                 for i in range(100))
    procs["500"] = {"exe_path": "/usr/bin/postgres", "cmd": "pg", "uid": 26, "rss": 60 << 20}
    procs["501"] = {"exe_path": "/usr/bin/r", "cmd": "r", "uid": 0, "rss": 60 << 20}
    programas = {}
    memoria_crescente.atualizar(programas, procs, 1000.0, [])
    assert len(programas) == 20 and {26, 0} <= set(p["uid"] for p in programas.values())


def test_programas_de_um_usuario_nao_tiram_os_antigos_da_base(tmp_path, monkeypatch):
    """[F-628] FAILS on 6a05f87: they left the base and came back as new."""
    monkeypatch.setattr(primeira_execucao, "MAX_VISTOS", 100)

    def captura(processos):
        ctx = _ctx(tmp_path, dict((str(i), p) for i, p in enumerate(processos)))
        novos = [a.evidence["executaveis"] for a in primeira_execucao.detectar(ctx)]
        return novos[0] if novos else []
    sistema = [{"exe_path": "/usr/bin/s%d" % i, "uid": 0} for i in range(20)]
    outro = [{"exe_path": "/home/b/%d" % i, "uid": 1001} for i in range(5)]
    for _ in range(6):
        captura(sistema + outro)
    for volta in range(5):
        captura([{"exe_path": "/tmp/%d-%d" % (volta, i), "uid": 1000} for i in range(90)])
    assert captura(sistema + outro) == []
    assert len(C.ler_estado(_ctx(tmp_path), "primeira_execucao", {})["vistos"]) == 100


# ------------------------------------------------------------------------------
# F-632, F-634: findings and their totals
# ------------------------------------------------------------------------------
def test_achados_de_um_usuario_tem_teto_e_os_de_root_nao(tmp_path):
    """FAILS on 6a05f87: no limit for the findings of a module."""
    def achado(uid, n, sev):
        return Finding(title="t %d" % n, severity=sev, source=SRC_HEURISTIC, target="%d-%d" % (uid, n),
                       evidence={"pid": n, "uid": uid})
    todos = ([achado(1000, i, SEV_LOW) for i in range(300)] + [achado(1000, 999, SEV_HIGH), achado(1001, 1, SEV_LOW)]
             + [achado(0, i, SEV_LOW) for i in range(200)])
    ctx = _ctx(tmp_path)
    ficam = detections.limitar_por_usuario(ctx, "x", todos)
    uids = [a.evidence["uid"] for a in ficam]
    assert (uids.count(0), uids.count(1000), uids.count(1001)) == (200, 50, 1)
    assert [a for a in ficam if a.severity == SEV_HIGH] and ctx.limites[0][1] == [251, "uid 1000: 251"]


def test_total_ao_lado_da_lista_cortada(tmp_path):
    """[F-634] FAILS on 6a05f87: five operations shown, with nothing about the others."""
    procs = {"5": {"container_id": "c", "mount_ops": ["m%d" % i for i in range(30)]}}
    evidencia = fuga_de_conteiner.detectar(_ctx(tmp_path, procs))[0].evidence
    assert len(evidencia["sinais"]["montagem"]) == 5 and evidencia["totais"] == {"montagem": 30}


# ------------------------------------------------------------------------------
# F-636, F-637: search of setuid files
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("modo,gid,protegida", [
    (0o755, 5, True), (0o775, 0, True), (0o775, 5, False), (0o757, 0, False), (0o1777, 0, False)])
def test_pasta_em_que_so_root_grava(modo, gid, protegida):
    """[F-636] FAILS on 6a05f87: a folder of root that a group writes in passed as protected."""
    st = SimpleNamespace(st_uid=0, st_gid=gid, st_mode=stat.S_IFDIR | modo)
    assert setid_fora_de_pacote._so_do_root(st) is protegida


def test_consulta_de_pacotes_tem_prazo_e_as_do_root_vem_primeiro(tmp_path, monkeypatch):
    """[F-637] FAILS on 6a05f87: one question after the other, with no total time."""
    M = setid_fora_de_pacote
    relogio, perguntados = [1000.0], []
    arquivos = [{"arquivo": "/home/u/%03d" % i, "uid": 1000, "gid": 100, "modo": "0o4755"} for i in range(300)]
    arquivos += [{"arquivo": "/home/v/x", "uid": 1001, "gid": 100, "modo": "0o4755"},
                 {"arquivo": "/usr/local/x", "uid": 0, "gid": 0, "modo": "0o4755"}]
    monkeypatch.setattr(M, "varrer", lambda ctx, teto: (arquivos, True))
    monkeypatch.setattr(M, "_preparar", lambda a: None)
    monkeypatch.setattr(M.time, "time", lambda: relogio[0])

    def dono(arquivo):
        perguntados.append(arquivo)
        relogio[0] += 1
        return None
    monkeypatch.setattr(M, "_dono_de_pacote", dono)
    ctx = _ctx(tmp_path)
    M.detectar(ctx)
    assert perguntados[0] == "/usr/local/x" and "/home/v/x" in perguntados[:3] and 60 <= len(perguntados) <= 62
    assert any(m == M.MOTIVO_TEMPO_DE_CONSULTA for m, _p in ctx.limites)
