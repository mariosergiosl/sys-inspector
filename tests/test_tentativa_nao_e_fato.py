# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_tentativa_nao_e_fato.py
# DESCRIPTION: [F-613, F-614, F-620, F-621, F-630, F-632] What the kernel refuses is an
#              attempt, and a name chosen by the process neither exempts nor proves.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import os
import stat
from types import SimpleNamespace

import pytest

from src.collectors.process_security import _programa, collect_process_security
from src.detections import Contexto, bit_setid, credenciais
from src.detections import _comum as C

pytestmark = pytest.mark.skipif(not hasattr(os, "listxattr"), reason="needs Linux")
COMUM = {"uid_efetivo": 1000, "cap_eff": "0000000000000000"}


@pytest.fixture
def host(tmp_path, monkeypatch):
    """Root folder with files whose owner and mode the test chooses, without being root."""
    donos, original = {}, os.stat
    prefixo = str(tmp_path)

    def _stat(caminho, **kw):
        st = original(caminho, **kw)
        rel = str(caminho)[len(prefixo):] if str(caminho).startswith(prefixo) else None
        if rel in donos:
            uid, gid, modo = donos[rel]
            return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=stat.S_IFREG | modo)
        return st
    monkeypatch.setattr(C.os, "stat", _stat)
    # The account of the process, whether or not the machine of the test has that UID.
    monkeypatch.setattr("pwd.getpwuid", lambda uid: SimpleNamespace(pw_name="ana", pw_gid=uid))
    monkeypatch.setattr(C.os, "getgrouplist", lambda nome, gid: [gid])

    def arquivo(rel, uid=0, gid=0, modo=0o600):
        alvo = tmp_path / rel.lstrip("/")
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text("x")
        donos[rel] = (uid, gid, modo)
    arquivo("/etc/shadow", 0, 15, 0o640)
    arquivo("/etc/ssh/ssh_host_rsa_key")
    arquivo("/home/ana/.ssh/id_rsa", 1000)
    arquivo("/usr/bin/cat", modo=0o755)
    arquivo("/usr/bin/leitor", modo=0o4755)
    (tmp_path / "etc/passwd").write_text("ana:x:1000:1000::/home/ana:/bin/bash\n")
    return SimpleNamespace(arquivo=arquivo, raiz=str(tmp_path), pasta=tmp_path)


def _ctx(host, **no):
    base = {"pid": 9, "uid": 1000, "cmd": "cat x", "exe_path": "/usr/bin/cat", "seguranca": COMUM}
    base.update(no)
    return Contexto(processos={"9": base}, raiz=host.raiz)


def _shadow(host, **no):
    ctx = _ctx(host, open_files=["/etc/shadow"], **no)
    return [(a.severity, a.title.split(" (")[0]) for a in collect_process_security(ctx.processos, ctx)
            if a.category == "credentials"]


TENTOU = [("Medium", "Attempt to open a credential file with no permission to read it")]
ABRIU = [("High", "Credential file opened by an unexpected program")]


@pytest.mark.parametrize("no", [{}, {"seguranca": None, "exited": True},
                                {"seguranca": None, "exe_path": "", "exec_path": "/usr/bin/cat", "exited": True}])
def test_leitura_recusada_do_shadow_e_tentativa(host, no):
    """FAILS on 6a05f87: High, "opened", for a request the kernel refused."""
    assert _shadow(host, **no) == TENTOU


@pytest.mark.parametrize("no", [
    {"uid": 0}, {"seguranca": {"uid_efetivo": 0, "cap_eff": "0"}},
    {"seguranca": {"uid_efetivo": 1000, "cap_eff": "0000000000000004"}},     # CAP_DAC_READ_SEARCH
    {"foi_root": True},                                                      # opened, then gave up root
    {"seguranca": None, "exe_path": "/usr/bin/leitor"},                      # ended, setuid program
    {"seguranca": None, "exe_path": ""}, {"seguranca": None, "exe_path": "/usr/bin/sumiu"},
    {"container_id": "abc"}, {"ns_diff": ["mnt"]}])
def test_com_permissao_ou_na_duvida_continua_aberto(host, no):
    assert _shadow(host, **no) == ABRIU


def test_grupo_do_processo_vale_como_permissao(host):
    (host.pasta / "proc/9").mkdir(parents=True)
    (host.pasta / "proc/9/status").write_text("Name:\tcat\nGid:\t100\t100\t100\t100\nGroups:\t15 100 \n")
    assert _shadow(host) == ABRIU
    (host.pasta / "proc/9/status").write_text("Name:\tcat\nGid:\t100\t100\t100\t100\nGroups:\t100 \n")
    assert _shadow(host) == TENTOU


def test_chave_do_host_recusada_e_a_do_proprio_usuario_aberta(host):
    achados = credenciais.detectar(_ctx(host, open_files=["/etc/ssh/ssh_host_rsa_key", "/home/ana/.ssh/id_rsa"]))
    assert sorted((a.severity, a.title.split(" by ")[0]) for a in achados) == [
        ("High", "Credential file opened"), ("Medium", "Attempt to open a credential file")]


@pytest.mark.parametrize("nome", ["scp", "sftp", "rsync", "git"])
def test_programa_que_so_transporta_a_chave_nao_e_dono(host, nome):
    """[F-621] FAILS on 6a05f87: a copy of the key by rsync or git gave no finding."""
    arquivos = ["/home/ana/.ssh/id_rsa"]
    assert len(credenciais.detectar(_ctx(host, exe_path="/usr/bin/" + nome, open_files=arquivos))) == 1
    assert credenciais.detectar(_ctx(host, exe_path="/usr/bin/ssh", open_files=arquivos)) == []


def test_nome_de_credencial_em_pasta_qualquer(host):
    """[F-632] FAILS on 6a05f87: one High for each file with that name, anywhere."""
    nomes = ["/tmp/%03d/.ssh/id_rsa" % i for i in range(500)]
    achados = credenciais.detectar(_ctx(host, open_files=nomes))
    assert [(a.severity, a.evidence["total"], len(a.evidence["arquivos"])) for a in achados] == [("Medium", 500, 20)]
    assert achados[0].target == "/tmp/000/.ssh/id_rsa (+499)"


@pytest.mark.parametrize("no", [{"cmd": "ssh x"}, {"cmd": "/usr/bin/ssh x"}, {"cmd": "ssh", "exec_path": "/tmp/ssh"},
                                {"cmd": "ssh", "exec_path": "/usr/bin/../../tmp/ssh"},
                                {"cmd": "ssh", "exe_path": "/usr/bin/ssh", "exe_deleted": True}])
def test_nome_na_linha_de_comando_nao_isenta(host, no):
    """[F-620] FAILS on 6a05f87: argv[0] stood for the program of a process already gone."""
    no = dict({"exe_path": "", "exited": True, "open_files": ["/home/ana/.ssh/id_rsa"]}, **no)
    assert len(credenciais.detectar(_ctx(host, **no))) == 1


def test_programa_pedido_ao_kernel_responde_pelo_processo_encerrado(host):
    no = {"exe_path": "", "exec_path": "/usr/bin/ssh", "exited": True, "open_files": ["/home/ana/.ssh/id_rsa"]}
    assert credenciais.detectar(_ctx(host, **no)) == []


def test_sshd_so_no_texto_nao_isenta():
    """[F-630] FAILS on 6a05f87: "sshd:" in the command line entered the list of mediators."""
    assert _programa({"cmd": "sshd: ana [priv]"}) == "" == _programa({"cmd": "/usr/sbin/sshd"})
    assert _programa({"cmd": "sshd: ana", "exe_path": "/usr/sbin/sshd"}) == "sshd"


# ------------------------------------------------------------------------------
# F-614: change of mode
# ------------------------------------------------------------------------------
def _modo(host, arquivos, **no):
    achados = bit_setid.detectar(_ctx(host, setid_changes=["%s (modo 4755)" % a for a in arquivos], **no))
    return [(a.severity, a.evidence["total"], a.evidence["sem_permissao"]) for a in achados]


def test_mudanca_de_modo_recusada_e_tentativa(host):
    """FAILS on 6a05f87: "Setuid or setgid bit set" for a file of root, by a common user."""
    assert _modo(host, ["/usr/bin/cat"]) == [("Low", 1, True)]
    assert _modo(host, ["/usr/bin/cat", "/home/ana/.ssh/id_rsa"]) == [("Medium", 1, False), ("Low", 1, True)]


@pytest.mark.parametrize("arquivo,no", [
    ("/usr/bin/cat", {"uid": 0}), ("/usr/bin/cat", {"seguranca": {"uid_efetivo": 1000, "cap_eff": "8"}}),
    ("/home/ana/.ssh/id_rsa", {}), ("/tmp/sumiu", {}), ("(descritor 3)", {}),
    ("/usr/bin/cat", {"seguranca": None, "exe_path": ""})])
def test_mudanca_possivel_ou_na_duvida_continua_fato(host, arquivo, no):
    assert _modo(host, [arquivo], **no) == [("Medium", 1, False)]


# ------------------------------------------------------------------------------
# What the tree keeps
# ------------------------------------------------------------------------------
def test_a_arvore_guarda_o_programa_pedido_e_quem_foi_root():
    from src.collectors.process_tree import ProcessTree
    arvore = ProcessTree()
    pid = 2 ** 22 + 77
    no = arvore.add_or_update(pid, 1, "x", 0, 120)
    no._exec_caminho = "/usr/bin/ssh"
    arvore.add_or_update(pid, 1, "x", 1000, 120)
    dado = arvore.to_json()[pid]
    assert dado["exec_path"] == "/usr/bin/ssh" and dado["foi_root"] is True and dado["uid"] == 1000
    no.exe_path = "/usr/bin/ssh"
    assert "exec_path" not in arvore.to_json()[pid]


def test_usuarios_em_turnos_depois_do_root():
    procs = dict((str(i), {"uid": 1000}) for i in range(100, 200))
    procs.update({"300": {"uid": 1001}, "301": {"uid": 0}, "302": {"uid": 1001, "exe_path": "/tmp/x"}})
    assert [p for p, _n in C.root_primeiro(procs)][:5] == ["301", "302", "100", "300", "101"]
