# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_persistencia_e_pacotes_por_fato.py
# DESCRIPTION: [F-640 to F-645, F-647, F-652, F-655, F-662, F-666, F-669, F-672] Persistence,
#              package owners and open connections: what runs, when it changed, who answered.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import os
import time

import pytest

from src.collectors import conexoes_abertas as CA, integrity, packages, persistence as P
from src.core.events import EV_PERSISTENCE, events_from_capture
from src.core.findings import Finding, SEV_HIGH, SEV_INFO, SEV_MEDIUM, SRC_PERSISTENCE

so_linux = pytest.mark.skipif(not hasattr(os, "getuid"), reason="needs Linux")
SEM_PACOTE = {"package": None, "packaged": False, "verified": None, "issues": []}


@pytest.fixture
def cron(tmp_path, monkeypatch):
    """The folders of cron inside tmp_path."""
    pastas = dict((nome, str(tmp_path / nome)) for nome in ("cron", "tabs"))
    for p in pastas.values():
        os.makedirs(p)
    monkeypatch.setattr(P, "PASTAS_DE_USUARIO_DO_CRON", tuple(pastas.values()), raising=False)
    monkeypatch.setattr(P, "PASTAS_DO_AT", ())
    monkeypatch.setattr(P, "describe_provenance", lambda p: dict(SEM_PACOTE))
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False, raising=False)
    uid = {"valor": 1000}
    original = P._stat_info
    monkeypatch.setattr(P, "_stat_info", lambda p: dict(original(p), uid=uid["valor"]))

    def colhe(texto, dono=1000, nome="ana", pasta="tabs"):
        uid["valor"] = dono
        arquivo = os.path.join(pastas[pasta], nome)
        with open(arquivo, "w") as arq:
            arq.write(texto)
        return [a.severity for a in P._collect_cron() if a.target == arquivo]
    return colhe


@so_linux
def test_comentario_no_crontab_nao_executa(cron):
    """[F-640] FAILS on 6a05f87: a path in a comment gave Critical."""
    assert cron("# antes: /tmp/x.sh\n0 5 * * * /usr/bin/true\n") == []
    assert cron("0 5 * * * /home/ana/bin/copia\n") == []
    assert cron("0 5 * * * /tmp/x.sh\n") == [SEV_HIGH]
    assert cron("0 5 * * * /tmp/x.sh\n", dono=0, nome="root") == ["Critical"]
    assert cron("0 5 * * * /home/ana/x\n", dono=0, nome="root", pasta="cron") == ["Critical"]


def test_crontabs_do_suse_sao_lidos():
    """FAILS on 6a05f87: /var/spool/cron/tabs was not in the list."""
    assert "/var/spool/cron/tabs" in P.PASTAS_DE_USUARIO_DO_CRON


@pytest.fixture
def unidades(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "PASTAS_DE_UNIT", (str(tmp_path / "etc"),), raising=False)
    monkeypatch.setattr(P, "_iter_user_homes", lambda: [("ana", str(tmp_path / "ana"), "/bin/sh")])
    monkeypatch.setattr(P, "describe_provenance", lambda p: dict(SEM_PACOTE))

    def grava(rel, texto, velho=True):
        alvo = tmp_path / rel
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text(texto)
        return str(alvo)
    return grava


@so_linux
def test_complemento_de_unidade_e_lido(unidades, monkeypatch):
    """[F-641] FAILS on 6a05f87: only *.service was read."""
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False, raising=False)
    alvo = unidades("etc/sshd.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/tmp/x\n")
    unidades("etc/cron.service.d/limite.conf", "[Service]\nTasksMax=100\n")
    achados = P._collect_systemd_units()
    assert [(a.severity, a.target) for a in achados if a.severity != SEV_INFO] == [("Critical", alvo)]
    assert [a.evidence["count"] for a in achados if a.severity == SEV_INFO] == [2]


@so_linux
def test_complemento_recente_so_conta_quando_executa(unidades, monkeypatch):
    unidades("etc/a.service.d/limite.conf", "[Service]\nTasksMax=100\n")
    unidades("etc/b.service.d/limite.conf", "# x\n[Unit]\nAfter=a.service\n[Service]\nLimitNOFILE=9\nMemoryMax=1G\n")
    alvo = unidades("etc/a.service.d/ld.conf", "[Service]\nEnvironment=LD_PRELOAD=/opt/x.so\n")
    achados = P._collect_systemd_units()
    assert [a.target for a in achados if a.severity == SEV_MEDIUM] == [alvo]


@so_linux
@pytest.mark.parametrize("linha", [
    "BindPaths=/opt/x:/usr/sbin/sshd", "BindReadOnlyPaths=/opt/x:/usr", "RootImage=/opt/x.img", "RootDirectory=/opt/x",
    "PassEnvironment=LD_PRELOAD", "OnSuccess=x.service", "OnFailure=x.service", "Wants=x.service", "Requires=x.service",
    "TasksMax=9\n" + "#" * P.MAX_ANALISE + "\nExecStart=/opt/x", "sem sinal de igual"])
def test_complemento_que_muda_o_que_roda_conta(unidades, linha):
    """[F-826] FAILS on d01c777: only five settings counted, and these changed the program in silence."""
    alvo = unidades("etc/a.service.d/x.conf", "[Service]\n%s\n" % linha)
    assert [a.target for a in P._collect_systemd_units() if a.severity == SEV_MEDIUM] == [alvo]


@so_linux
@pytest.mark.parametrize("fim", ["\0", "\r"])
@pytest.mark.parametrize("antes", ["TasksMax=9", "# x", "; x"])
def test_linha_que_so_o_systemd_ve_no_complemento(unidades, antes, fim):
    """[F-827] The null FAILS on b06a41f: it ends the line for systemd, and here it hid the command after it."""
    alvo = unidades("etc/a.service.d/x.conf", "[Service]\n%s%sExecStartPre=/usr/bin/xmal\n" % (antes, fim))
    assert [(a.severity, a.target) for a in P._collect_systemd_units() if a.severity != SEV_INFO] == [
        (SEV_HIGH if fim == "\0" else SEV_MEDIUM, alvo)]


@so_linux
@pytest.mark.parametrize("fim", ["\0", "\r"])
def test_linha_que_so_o_systemd_ve_na_unidade(unidades, monkeypatch, fim):
    """[F-827] FAILS on b06a41f, also in the unit of an account, where the carriage return hid it as well."""
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False)
    texto = "[Service]\nTimeoutStartSec=9%sExecStart=/tmp/xmal\n" % fim
    sistema, conta = unidades("etc/x.service", texto), unidades("ana/.config/systemd/user/y.service", texto)
    assert sorted((a.severity, a.target) for a in P._collect_systemd_units() if a.severity != SEV_INFO) == [
        ("Critical", sistema), (SEV_HIGH, conta)]
    calada = unidades("etc/z.service", "[Service]\nExecStart=/usr/bin/true\n# \0\n")
    assert [a.severity for a in P._collect_systemd_units() if a.target == calada] == [SEV_HIGH]


@so_linux
def test_nulo_na_regra_do_udev_e_no_arquivo_do_shell(tmp_path, monkeypatch):
    """[F-827] FAILS on b06a41f: udev ends the line at the null, and the shell skips it."""
    regra, perfil = tmp_path / "9.rules", tmp_path / "x.sh"
    regra.write_text('# x\0ACTION=="add", RUN+="/tmp/xmal"\n')
    perfil.write_text(". /t\0mp/xmal\n")
    monkeypatch.setattr(P, "_glob", lambda d, _p: [str(regra)] if d == "/etc/udev/rules.d" else (
        [str(perfil)] if d == "/etc/profile.d" else []))
    assert [(a.severity, a.target) for a in P._collect_udev_rules()] == [(SEV_HIGH, str(regra))]
    assert (SEV_HIGH, str(perfil)) in [(a.severity, a.target) for a in P._collect_startup_scripts()]
    monkeypatch.setattr(P, "ARQUIVOS_SHELL_SISTEMA", (str(perfil),))
    monkeypatch.setattr(P, "_iter_user_homes", lambda: [])
    monkeypatch.setattr(P, "describe_provenance", lambda p: dict(SEM_PACOTE))
    assert [a.severity for a in P._collect_user_shell_init() if a.target == str(perfil)] == [SEV_HIGH]


@so_linux
def test_ligacao_para_fora_da_pasta_das_unidades_conta(unidades, tmp_path):
    """[F-826] FAILS on d01c777: any target that began with /usr/lib or /lib was accepted, /usr/libexec too."""
    unidades("etc/y.service.d/vazio.conf", "")
    alvo = str(tmp_path / "etc" / "x.service")
    os.symlink("/usr/libexec/si-nao-existe/x.service", alvo)
    os.symlink("/usr/lib/systemd/system/getty@.service", str(tmp_path / "etc" / "g.service"))
    assert [a.target for a in P._collect_systemd_units() if a.severity == SEV_MEDIUM] == [alvo]


@so_linux
def test_unidade_da_conta_e_lida(unidades, monkeypatch):
    """[F-641] FAILS on 6a05f87: ~/.config/systemd/user was not looked at."""
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False, raising=False)
    alvo = unidades("ana/.config/systemd/user/x.service", "[Service]\nExecStart=/dev/shm/x\n")
    unidades("ana/.config/systemd/user/y.service", "[Service]\nExecStart=/home/ana/bin/y\n")
    os.symlink("/root/segredo", os.path.join(os.path.dirname(alvo), "z.service"))
    achados = P._collect_systemd_units()
    assert sorted((a.severity, os.path.basename(a.target)) for a in achados if a.severity != SEV_INFO) == [
        ("High", "x.service"), ("Low", "z.service")]
    assert [a.evidence["user_units"] for a in achados if a.severity == SEV_INFO] == [2]


@so_linux
def test_unidades_da_conta_tem_teto_declarado(unidades, monkeypatch):
    monkeypatch.setattr(P, "MAX_UNITS_POR_CONTA", 5)
    del P._LIMITES[:]
    for i in range(9):
        unidades("ana/.config/systemd/user/u%d.service" % i, "[Service]\nExecStart=/usr/bin/true\n")
    P._collect_systemd_units()
    assert P._LIMITES == [(P.MOTIVO_UNITS, ["ana", 5])]
    del P._LIMITES[:]


@pytest.mark.parametrize("uid,prov,marcado", [
    (1000, SEM_PACOTE, True), (0, SEM_PACOTE, True),
    (0, {"package": "p", "packaged": True, "verified": True}, False),
    (0, {"package": "p", "packaged": True, "verified": None}, False),
    (0, {"package": "p", "packaged": True, "verified": False}, True),
    (0, dict(SEM_PACOTE, unanswered=True), False)])
def test_data_devolvida_nao_esconde_a_mudanca(monkeypatch, uid, prov, marcado):
    """[F-655] FAILS on 6a05f87: only the date the owner sets was looked at."""
    monkeypatch.setattr(P, "describe_provenance", lambda p: prov)
    meta = {"path": "/x", "uid": uid, "mtime": time.time() - 90 * 86400, "ctime": time.time() - 60}
    severidade, motivos = P._escalate(meta, base=SEV_INFO)
    assert (severidade == SEV_MEDIUM) is marcado and bool(motivos) is marcado
    assert P._escalate(dict(meta, ctime=meta["mtime"]), base=SEV_INFO) == (SEV_INFO, [])


def test_evento_da_persistencia_usa_a_data_que_o_dono_nao_escolhe():
    """[F-642] FAILS on 6a05f87: "touch -d" moved the event away from the activity before it."""
    def evento(**meta):
        achado = {"source": "persistence", "title": "x", "target": "/x", "evidence": {"meta": meta}}
        evs = events_from_capture({"timestamp": 5000.0, "findings": [achado]}, "ag")
        return next(e for e in evs if e["type"] == EV_PERSISTENCE)
    forjada = evento(mtime=100.0, ctime=4000.0)
    assert forjada["ts"] == 4000.0 and (forjada["detail"]["mtime"], forjada["detail"]["ctime"]) == (100.0, 4000.0)
    assert evento(mtime=9e9, ctime=4000.0)["ts"] == 4000.0       # a date in the future
    assert evento(mtime="x", ctime=None)["ts"] == evento()["ts"] == 5000.0
    assert evento(mtime=100.0)["ts"] == 100.0                    # capture without the other date


# ------------------------------------------------------------------------------
# Package manager
# ------------------------------------------------------------------------------
@pytest.fixture
def gerenciador(monkeypatch):
    integrity.clear_cache()
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/rpm" if n == "rpm" else None)
    yield monkeypatch
    integrity.clear_cache()


def test_sem_resposta_nao_e_sem_pacote(gerenciador, tmp_path):
    """[F-647] FAILS on 6a05f87: the report said that the file belongs to no package."""
    gerenciador.setattr(integrity, "_run", lambda c, a=None: (integrity.RC_SEM_RESPOSTA, ""))
    (tmp_path / "x").write_text("x")
    achado = P._apply_provenance(Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE, target="/etc/x"),
                                 str(tmp_path / "x"))
    assert "did not answer" in achado.description and "does not belong" not in achado.description
    assert not achado.referral and achado.evidence["provenance"]["unanswered"]


def test_verificacao_sem_resposta_nao_fica_guardada(gerenciador, tmp_path):
    """[F-666] FAILS on 6a05f87: "unknown" was kept for the rest of the capture."""
    alvo = tmp_path / "x"
    alvo.write_text("x")
    respostas = [(0, "p"), (-1, ""), (-1, "")]
    gerenciador.setattr(integrity, "_run", lambda c, a=None: respostas.pop(0) if respostas else (0, ""))
    assert integrity.verify_file(str(alvo)) is None
    assert integrity.verify_file(str(alvo)) == []


def test_consultas_tem_tempo_total(gerenciador, tmp_path):
    """[F-669] FAILS on 6a05f87: slow answers had no total time."""
    relogio, feitas = [0.0], []
    gerenciador.setattr(integrity.time, "monotonic", lambda: relogio[0])

    def lento(c, a=None):
        feitas.append(c)
        relogio[0] += 9.0
        return 1, "file is not owned"
    gerenciador.setattr(integrity, "_run", lento)
    for i in range(60):
        integrity.package_owner(str(tmp_path / ("a%d" % i)))
    assert len(feitas) == 14 and integrity.sem_resposta() > 0
    integrity.clear_cache()
    integrity.package_owner(str(tmp_path / "b"))
    assert len(feitas) == 15


def test_nome_de_arquivo_nao_e_padrao_do_dpkg(monkeypatch):
    """[F-645] FAILS on 6a05f87: /tmp/* was asked as a pattern."""
    pedidos = []
    monkeypatch.setattr(integrity, "_run", lambda c, a=None: pedidos.extend(c[2:]) or (1, "bash: /usr/bin/bash\n"))
    assert packages._consultar_donos_dpkg(["/usr/bin/ba*", "/usr/bin/bash"]) == {
        "/usr/bin/ba*": None, "/usr/bin/bash": "bash"}
    assert "/usr/bin/ba*" not in pedidos


def test_donos_guardados_so_dos_arquivos_em_uso(monkeypatch):
    """[F-643, F-662] FAILS on 6a05f87: every path ever seen stayed in memory; a line break gave an owner."""
    pedidos = []
    monkeypatch.setattr(packages, "marca_do_banco", lambda t: "m")
    monkeypatch.setattr(packages, "_consultar_donos_rpm", lambda lote: pedidos.append(list(lote)) or
                        dict((c, "p") for c in lote))
    for volta in range(20):
        packages.donos_dos_arquivos("rpm", ["/usr/bin/a"] + ["/tmp/%d-%d" % (volta, i) for i in range(500)])
    assert len(packages._DONOS) == 501 and sum(p.count("/usr/bin/a") for p in pedidos) <= 1
    assert packages.donos_dos_arquivos("rpm", ["/tmp/x\nbash"]) == {"/tmp/x\nbash": None}
    packages.donos_dos_arquivos("rpm", ["/" + "a" * 4000 + str(i) for i in range(150)])
    assert max(sum(len(c) for c in p) for p in pedidos) < 110000
    packages._DONOS.clear()


@so_linux
def test_arquivo_que_se_chama_deleted(tmp_path):
    """[F-652] FAILS on 6a05f87: the name was enough to count as deleted."""
    vivo = tmp_path / "x (deleted)"
    vivo.write_text("x")
    st = os.stat(str(vivo))
    proc = tmp_path / "proc"
    (proc / "42").mkdir(parents=True)
    os.symlink(str(vivo), str(proc / "42/exe"))
    linha = "7f-8f r-xp 0 %x:%x %d %s\n" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino, vivo)
    (proc / "42/maps").write_text(linha + "7f-8f r-xp 0 1:1 99 /usr/lib/y.so (deleted)\n")
    uso = packages.arquivos_em_uso(str(proc))
    assert uso[str(vivo)]["apagado"] is False and uso["/usr/lib/y.so"]["apagado"] is True


@so_linux
def test_mapas_de_um_usuario_tem_teto(tmp_path, monkeypatch):
    monkeypatch.setattr(packages, "MAX_LINHAS_POR_USUARIO", 100)
    monkeypatch.setattr(packages, "_dono_do_pid", lambda proc, nome: 0 if nome == "9" else 1000)
    for pid in range(1, 10):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "maps").write_text("".join("0-1 r 0 0:0 1 /l/%s-%d\n" % (pid, i) for i in range(80)))
    cortes = []
    uso = packages.arquivos_em_uso(str(tmp_path), cortes)
    assert len(cortes) == 6 and "/l/9-0" in uso and len(uso) == 240


# ------------------------------------------------------------------------------
# Open connections
# ------------------------------------------------------------------------------
def _hex(ip, porta):
    return "%s:%04X" % ("".join("%02X" % int(p) for p in reversed(ip.split("."))), porta)


def _linha(local, remoto, estado, inode):
    return "0: %s %s %s 0 0 0 0 0 %s" % (_hex(*local), _hex(*remoto), estado, inode)


def test_escuta_local_nao_esconde_a_saida():
    """[F-644] FAILS on 6a05f87: any listening on the port hid the connection."""
    fora, eu = ("203.0.113.5", 8443), ("192.0.2.1", 5000)
    saida = _linha(eu, fora, "01", 7)
    assert CA.ler_saidas([[_linha(("127.0.0.1", 5000), ("0.0.0.0", 0), "0A", 6), saida]]) == {
        "7": "IPv4 -> 203.0.113.5:8443"}
    for escuta in ("0.0.0.0", "192.0.2.1"):
        assert CA.ler_saidas([[_linha((escuta, 5000), ("0.0.0.0", 0), "0A", 6), saida]]) == {}
    # A service on the other side is never a client.
    assert CA.ler_saidas([[_linha(("0.0.0.0", 5000), ("0.0.0.0", 0), "0A", 6),
                           _linha(eu, ("203.0.113.5", 443), "01", 8)]]) == {"8": "IPv4 -> 203.0.113.5:443"}


def test_redes_de_um_usuario_tem_tempo(monkeypatch):
    """[F-672] FAILS on 6a05f87: 1,024 namespaces with no total time."""
    class No(object):
        exited, connections = False, []

        def __init__(self, uid):
            self.uid = uid
    relogio, lidas = [0.0], []
    monkeypatch.setattr(CA.time, "monotonic", lambda: relogio[0])
    monkeypatch.setattr(CA, "_inodes_de_socket", lambda proc, pid: ["1"])
    monkeypatch.setattr(CA.os, "readlink", lambda p: "net:[%s]" % p.split("/")[-3])

    def tabelas(proc, pid, limites):
        lidas.append(pid)
        relogio[0] += 1.0
        return []
    monkeypatch.setattr(CA, "_tabelas", tabelas)
    nos = dict((i, No(1000)) for i in range(1, 50))
    nos.update(((60, No(1001)), (61, No(0))))
    limites = []
    CA.preencher(nos, "/proc", limites)
    assert 60 in lidas and 61 in lidas and len(lidas) == 8 and limites == [(CA.MOTIVO_TEMPO, [43, "5"])]
