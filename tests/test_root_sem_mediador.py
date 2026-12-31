# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_root_sem_mediador.py
# DESCRIPTION: [C-202] Root process of a common user's login session with no
#              sudo, su or other mediator in the parent chain (rule AM-001-L1).
#              The cases are the eight of the 2026-12-22 trial (four escalations,
#              four legitimate uses) and the services that receive the login user.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.core.findings import SEV_HIGH, SEV_INFO
from src.detections import Contexto, descobrir, executar
from src.detections import root_sem_mediador as R

SISTEMA = ("/usr/sbin/sshd", "/usr/bin/bash", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/systemd-run",
           "/usr/lib/systemd/systemd", "/usr/sbin/lightdm", "/usr/bin/pkexec", "/usr/bin/vim", "/usr/bin/xterm",
           "/usr/bin/crontab", "/usr/bin/gpg-agent")


@pytest.fixture(autouse=True)
def _pacotes(monkeypatch):
    """Every file under a system folder belongs to a package; the rest to none."""
    monkeypatch.setattr(R, "_dono_de_pacote", lambda exe: "pkg" if exe in SISTEMA else None)
    monkeypatch.setattr(R, "_setuid_root", lambda contexto, exe: exe == "/usr/bin/crontab")


def _ctx(tmp_path, processos):
    for exe in SISTEMA + ("/usr/local/bin/x",):
        alvo = tmp_path / exe.lstrip("/")
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text("x")
    return Contexto(processos={str(p["pid"]): p for p in processos}, raiz=str(tmp_path))


def _p(pid, ppid, exe, uid=1000, loginuid=1000, cmd=None, **extra):
    no = {"pid": pid, "ppid": ppid, "exe_path": exe, "cmd": cmd or exe, "uid": uid, "loginuid": loginuid}
    no.update(extra)
    return no


def _sessao():
    """systemd (1) -> sshd (500, root, login of 1000) -> bash (600, user 1000)."""
    return [_p(1, 0, "/usr/lib/systemd/systemd", uid=0, loginuid=None),
            _p(500, 1, "/usr/sbin/sshd", uid=0, loginuid=1000),
            _p(600, 500, "/usr/bin/bash")]


def _achados(tmp_path, extra):
    return R.detectar(_ctx(tmp_path, _sessao() + extra))


def test_root_completo_por_setuid_estranho_e_alto(tmp_path):
    """Escalation 1: a strange setuid copy outside the packages gives a root shell."""
    a = _achados(tmp_path, [_p(700, 600, "/tmp/.x", uid=0),
                            _p(701, 700, "/usr/bin/bash", uid=0)])
    alvos = sorted(f.evidence["pid"] for f in a)
    assert alvos == ["700", "701"]
    assert all(f.severity == SEV_HIGH and f.technique == "T1068" for f in a)
    f = [f for f in a if f.evidence["pid"] == "701"][0]
    assert f.evidence["desfecho"] == "login"
    assert [p["programa"] for p in f.evidence["cadeia"]] == [".x", "bash", "sshd"]


def test_root_por_falha_do_kernel_sem_arquivo_estranho_e_alto(tmp_path):
    """Escalation 2: the user's own bash turns root (kernel exploit); nothing strange on disk."""
    a = _achados(tmp_path, [_p(700, 600, "/usr/bin/bash", uid=0)])
    assert [(f.evidence["pid"], f.severity) for f in a] == [("700", SEV_HIGH)]


def test_root_so_efetivo_pelo_uid_efetivo(tmp_path):
    """Escalation 3: bash -p keeps the real UID of the caller; the effective UID is 0."""
    a = _achados(tmp_path, [_p(700, 600, "/usr/bin/bash", seguranca={"uid_efetivo": 0})])
    assert len(a) == 1 and a[0].severity == SEV_HIGH and a[0].evidence["so_efetivo"] is True


def test_processo_encerrado_na_janela_continua_achado(tmp_path):
    """Escalation 4: the root shell ended before the end of the capture."""
    a = _achados(tmp_path, [_p(700, 600, "/usr/bin/bash", uid=0, exited=True)])
    assert len(a) == 1 and a[0].evidence["encerrado"] is True


@pytest.mark.parametrize("mediador", ["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/systemd-run", "/usr/bin/pkexec",
                                      "/usr/bin/crontab"])
def test_mediador_legitimo_entre_os_pais_fica_fora(tmp_path, mediador):
    """Legitimate uses: sudo, su, systemd-run, pkexec, and a setuid-root program of a package (crontab here)."""
    a = _achados(tmp_path, [_p(700, 600, mediador, uid=0),
                            _p(701, 700, "/usr/bin/vim", uid=0)])
    assert a == []


def test_sudo_copiado_fora_do_pacote_nao_e_mediador(tmp_path):
    """A program named sudo outside a system folder, or of no package, proves nothing."""
    a = _achados(tmp_path, [_p(700, 600, "/usr/local/bin/sudo", uid=0),
                            _p(701, 700, "/usr/bin/vim", uid=0)])
    assert sorted(f.evidence["pid"] for f in a) == ["700", "701"]


def test_servicos_de_login_ficam_fora(tmp_path):
    """sshd and lightdm receive the login user and stay root: 331 of the 649 measured cases."""
    processos = [_p(1, 0, "/usr/lib/systemd/systemd", uid=0, loginuid=None),
                 _p(400, 1, "/usr/sbin/lightdm", uid=0, loginuid=1000),
                 _p(500, 1, "/usr/sbin/sshd", uid=0, loginuid=1000)]
    assert R.detectar(_ctx(tmp_path, processos)) == []


def test_orfao_adotado_pelo_systemd_e_informacao(tmp_path):
    """The orphan of a legitimate sudo and of an attack look the same: Info, without a technique."""
    a = _achados(tmp_path, [_p(800, 1, "/usr/bin/gpg-agent", uid=0)])
    assert len(a) == 1
    assert a[0].severity == SEV_INFO and a[0].technique == "" and a[0].evidence["desfecho"] == "adotado"


def test_pai_fora_da_captura_e_informacao(tmp_path):
    a = R.detectar(_ctx(tmp_path, [_p(700, 9999, "/usr/bin/bash", uid=0)]))
    assert [(f.severity, f.evidence["desfecho"]) for f in a] == [(SEV_INFO, "fora_da_captura")]


def _nascido(pid, ppid, exe, **extra):
    return _p(pid, ppid, exe, **dict(dict(uid=0, nasceu_na_captura=True, cred_changes=[]), **extra))


def test_programa_que_o_servico_de_login_roda_como_root(tmp_path):
    """[F-884] FAILS on be8aeb9: one High finding for each program of /etc/update-motd.d, at each SSH login."""
    a = _achados(tmp_path, [_nascido(700, 500, "/usr/bin/bash"), _nascido(701, 700, "/usr/bin/vim", exited=True),
                            _nascido(702, 701, "", cmd="uname -a")])
    assert [(f.severity, f.technique, f.evidence["quantos"]) for f in a] == [(SEV_INFO, "", 3)]
    assert [(p["pid"], p["servico"]) for p in a[0].evidence["processos"]] == [(n, "sshd") for n in ("700", "701", "702")]


@pytest.mark.parametrize("casca, filho", [
    ({"nasceu_na_captura": False}, {}),                     # the shell of a console login, older than the capture
    ({"cred_changes": ["0->1000"]}, {}),                    # it was already of the user
    ({"foi_root": True}, {}), ({"virou_root": True}, {}),
    ({"uid": 1000}, {}), ({"seguranca": {"uid_efetivo": 1000}}, {}),
    ({}, {"nasceu_na_captura": False}), ({}, {"cred_changes": ["1000->0"]}), ({}, {"virou_root": True})])
def test_escalada_sob_o_servico_de_login_continua_alta(tmp_path, casca, filho):
    """The opposite cases of F-884: each one breaks one fact of the proof."""
    a = _achados(tmp_path, [_nascido(700, 500, "/usr/bin/bash", **casca), _nascido(701, 700, "/usr/bin/vim", **filho)])
    assert [f.severity for f in a if f.evidence.get("pid") == "701"] == [SEV_HIGH]


def test_servico_de_login_do_usuario_nao_prova_nada(tmp_path):
    """The sshd of the session runs as the user: a root process under it is an escalation."""
    a = _achados(tmp_path, [_p(510, 500, "/usr/sbin/sshd"), _nascido(700, 510, "/usr/bin/bash")])
    assert [(f.evidence["pid"], f.severity) for f in a] == [("700", SEV_HIGH)]


def test_cadeia_maior_que_a_evidencia_nao_e_provada(tmp_path):
    """The parents beyond the ones kept were not looked at: the last program stays High."""
    fila = [_nascido(700, 500, "/usr/bin/bash")] + [_nascido(n, n - 1, "/usr/bin/bash") for n in range(701, 726)]
    a = _achados(tmp_path, fila)
    assert "725" in [f.evidence.get("pid") for f in a if f.severity == SEV_HIGH]


def test_comando_de_um_sudo_curto(tmp_path):
    """[F-886] FAILS on 9830fab: sudo ended before its program was read, and its command was a High finding."""
    def achados(**sudo):
        return _achados(tmp_path, [_p(510, 500, "/usr/bin/bash"), _p(600, 510, "", cmd="sudo -n id", **sudo),
                                   _nascido(601, 600, "/usr/bin/vim")])
    assert achados(programa_provado="/usr/bin/sudo") == []
    # The name chosen by the user, the path asked for and a program that is no mediator prove nothing.
    for sudo in ({}, {"exec_path": "/usr/bin/sudo"}, {"programa_provado": "/usr/bin/bash"}):
        assert [(f.evidence["pid"], f.severity) for f in achados(**sudo)] == [("601", SEV_HIGH)], sudo


@pytest.mark.parametrize("extra, achados", [
    ({"root_por": "/usr/bin/pkexec"}, []),
    ({"root_por": "/usr/bin/sudo"}, []),
    ({}, [SEV_HIGH]),                                                   # no change seen by the kernel
    ({"exec_path": "/usr/bin/pkexec"}, [SEV_HIGH]),                     # only the path asked for
    ({"root_por": "/usr/bin/bash"}, [SEV_HIGH]),
    ({"root_por": "/usr/bin/mount"}, [SEV_HIGH]),                       # does not run commands: it was exploited
    ({"root_por": "/tmp/pkexec"}, [SEV_HIGH]),
    ({"root_por": "/usr/bin/pkexec", "root_sem_oficio": 1000}, [SEV_HIGH])])
def test_pkexec_roda_o_comando_no_mesmo_processo(tmp_path, extra, achados):
    """[F-888] FAILS on 9830fab: the command given to pkexec was a High finding."""
    (tmp_path / "usr/bin").mkdir(parents=True)
    (tmp_path / "usr/bin/pkexec").write_text("x")
    (tmp_path / "usr/bin/mount").write_text("x")
    lista = [_p(510, 500, "/usr/bin/bash"), _nascido(600, 510, "/usr/bin/vim", **extra)]
    assert [f.severity for f in _achados(tmp_path, lista)] == achados
    filho = _achados(tmp_path, lista + [_nascido(601, 600, "/usr/bin/vim")])
    assert [f.severity for f in filho if f.evidence["pid"] == "601"] == achados


def test_su_depois_da_escalada_nao_explica_os_filhos(tmp_path):
    """[F-886] The kernel saw the parent reach root by no known way; the su it runs afterwards explains nothing."""
    lista = [_p(510, 500, "/usr/bin/bash"), _p(600, 510, "/usr/bin/sudo", root_sem_oficio=1000),
             _nascido(601, 600, "/usr/bin/vim")]
    assert "601" in [f.evidence["pid"] for f in _achados(tmp_path, lista) if f.severity == SEV_HIGH]


def test_troca_vista_pelo_kernel_vence_a_prova_do_login(tmp_path):
    a = _achados(tmp_path, [_nascido(700, 500, "/usr/bin/bash", root_sem_oficio=1000)])
    assert [f.severity for f in a] == [SEV_HIGH]


@pytest.mark.parametrize("loginuid", [None, -1, 4294967295, 0])
def test_sem_usuario_de_login_comum_nao_e_avaliado(tmp_path, loginuid):
    """Services with no login user and root's own login are out of the rule (stated in the description)."""
    a = _achados(tmp_path, [_p(700, 1, "/usr/bin/bash", uid=0, loginuid=loginuid)])
    assert a == []


def test_usuario_comum_sem_root_nao_e_avaliado(tmp_path):
    assert _achados(tmp_path, [_p(700, 600, "/usr/bin/vim")]) == []


def test_cadeia_em_laco_nao_trava(tmp_path):
    processos = [_p(700, 701, "/usr/bin/bash", uid=0), _p(701, 700, "/usr/bin/bash", uid=0)]
    a = R.detectar(_ctx(tmp_path, processos))
    assert len(a) == 2


def test_modulo_descoberto_e_executado(tmp_path):
    nomes = {n: (m, p) for n, m, p in descobrir()}
    assert "root_sem_mediador" in nomes and nomes["root_sem_mediador"][1] == []
    ctx = _ctx(tmp_path, _sessao() + [_p(700, 600, "/usr/bin/bash", uid=0)])
    achados, inventario = executar(ctx, modulos=[("root_sem_mediador", R, [])])
    item = [i for i in inventario if i["nome"] == "root_sem_mediador"][0]
    assert item["situacao"] == "concluido" and item["achados"] == 1
    assert achados[0].title.startswith("Root process in a user session")


def test_textos_nos_dois_idiomas():
    from src.core import i18n
    for texto in (R.DESCRICAO_ESCALADA, R.DESCRICAO_ORFAO, R.RECOMENDACAO):
        assert texto in i18n.FRASES_EM_INGLES
        assert i18n.traduzir_frase(texto, "pt-BR") != texto


def test_regra_deixou_de_ser_dita_como_nao_implementada():
    """badges.py and the catalogue said "ainda nao implementada" for AM-001-L1."""
    from src.core import badges, i18n
    import inspect
    assert "ainda nao implementada" not in inspect.getsource(badges)
    assert not [k for k in i18n.INGLES if "AM-" in k and "ainda nao implementada" in k]


@pytest.mark.parametrize("pai", [
    {"exe_path": "/tmp/systemd"}, {"exe_path": "", "cmd": "systemd --user"},
    {"exe_path": "/usr/lib/systemd/systemd"},                       # installed, started by the user
    {"exe_path": "/usr/lib/systemd/systemd", "exe_deleted": True}])
def test_pai_que_se_chama_systemd_nao_rebaixa_a_escalada(tmp_path, pai):
    """[F-609] FAILS on 6a05f87: the name of the parent was enough for Info."""
    no = _p(650, 600, "x", cmd="systemd")
    no.update(pai)
    a = _achados(tmp_path, [no, _p(700, 650, "/usr/bin/bash", uid=0)])
    assert [(f.severity, f.evidence["desfecho"]) for f in a] == [(SEV_HIGH, "login")]


def test_systemd_do_usuario_iniciado_pelo_pid_1_continua_adotando(tmp_path):
    a = _achados(tmp_path, [_p(650, 1, "/usr/lib/systemd/systemd", cmd="/usr/lib/systemd/systemd --user"),
                            _p(700, 650, "/usr/bin/bash", uid=0)])
    assert [(f.severity, f.evidence["desfecho"]) for f in a] == [(SEV_INFO, "adotado")]


@pytest.mark.parametrize("programa,exe,severidades", [
    ("bash", "/usr/bin/bash", [SEV_HIGH] * 300), ("sudo", "/usr/bin/sudo", [])])
def test_cadeia_comprida_nao_esconde_a_escalada(tmp_path, programa, exe, severidades):
    """[F-611] FAILS on 6a05f87: after 64 parents the outcome was "adopted", Info. Each parent is read once."""
    import time
    niveis = [_p(1000 + i, 999 + i if i else 600, exe if i == 0 else "/usr/bin/bash") for i in range(20000)]
    fim = 1000 + len(niveis) - 1
    raizes = [_p(50000 + i, fim, "/usr/bin/vim", uid=0) for i in range(300)]
    inicio = time.time()
    a = _achados(tmp_path, niveis + raizes)
    assert [f.severity for f in a] == severidades and time.time() - inicio < 5
    assert all(len(f.evidence["cadeia"]) == 20 for f in a)


def test_programa_apagado_nao_e_mediador(tmp_path):
    """[F-635] FAILS on 6a05f87: the path without the suffix passed for the installed program."""
    sudo = _p(700, 600, "/usr/bin/sudo", uid=0, exe_deleted=True)
    assert [(f.evidence["pid"], f.severity) for f in _achados(tmp_path, [sudo])] == [("700", SEV_HIGH)]


@pytest.mark.parametrize("dono,achados", [(0, 0), (1000, 1)])
def test_programa_trocado_por_atualizacao_continua_reconhecido(tmp_path, monkeypatch, dono, achados):
    """The sudo of an open session whose package was updated: the image in execution is of root."""
    from types import SimpleNamespace
    original = os.stat
    monkeypatch.setattr(R.os, "stat", lambda c, **k: SimpleNamespace(st_uid=dono) if str(c).endswith("/proc/700/exe")
                        else original(c, **k))
    assert len(_achados(tmp_path, [_p(700, 600, "/usr/bin/sudo", uid=0, exe_deleted=True)])) == achados
