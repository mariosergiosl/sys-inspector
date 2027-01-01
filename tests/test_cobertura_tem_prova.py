# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_cobertura_tem_prova.py
# DESCRIPTION: [F-539] Every technique the tool says it detects has a proof: a step of the test scenario, or a run of
#              the detection here, with simulated data, when the step would change the host. Until 2026-12-24 only 4 of
#              the 31 techniques had a step, and 4 had no proof of any kind.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import builtins
import glob
import io
import os

import pytest

from src.collectors import host_posture, persistence, rootkit
from src.core import cobertura, correlation, detection_check
from src.core.events import EV_CONNECTION, EV_PERSISTENCE, EV_PROCESS_START, make_event

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGORA = 1700000000.0


@pytest.fixture
def host(tmp_path, monkeypatch):
    """Returns a function that writes a file of an imaginary host; only that host is read by the collectors."""
    pastas = ("/etc", "/var", "/run", "/usr", "/lib", "/home", "/root")

    def aqui(caminho):
        texto = str(caminho)
        return str(tmp_path) + texto if texto.startswith(pastas) and not texto.startswith(str(tmp_path)) else caminho

    def troca(alvo, nome):
        original = getattr(alvo, nome)
        monkeypatch.setattr(alvo, nome, lambda c, *a, **k: original(aqui(c), *a, **k))
    for nome in ("isfile", "isdir", "exists", "islink"):
        troca(os.path, nome)
    for nome in ("listdir", "stat", "lstat", "access", "open"):
        troca(os, nome)
    troca(builtins, "open")
    original = glob.glob
    monkeypatch.setattr(glob, "glob", lambda p, *a, **k: [c.replace(str(tmp_path), "", 1)
                                                          for c in original(aqui(p), *a, **k)])
    monkeypatch.setattr(persistence, "_apply_provenance", lambda achado, _caminho: achado)

    def escreve(caminho, texto):
        completo = str(tmp_path) + caminho
        os.makedirs(os.path.dirname(completo), exist_ok=True)
        with io.open(completo, "w") as arq:
            arq.write(texto)
    return escreve


def _tecnicas(achados):
    return set(a.technique for a in achados if a.technique)


# ------------------------------------------------------------------------------
# FILES OF THE HOST
# ------------------------------------------------------------------------------
PASSWD = "ana:x:1000:1000::/home/ana:/bin/bash\n"
DE_ARQUIVO = {
    "T1037": ("/etc/profile.d/x.sh", "/tmp/.x/run\n", persistence._collect_startup_scripts),
    "T1053.003": ("/etc/cron.d/x", "* * * * * root /tmp/.x/run\n", persistence._collect_cron),
    "T1543.002": ("/etc/systemd/system/x.service", "[Service]\nExecStart=/tmp/.x/run\n",
                  persistence._collect_systemd_units),
    "T1546.004": ("/home/ana/.bashrc", "/tmp/.x/run &\n", persistence._collect_user_shell_init),
    "T1547": ("/etc/udev/rules.d/99-x.rules", 'ACTION=="add", RUN+="/tmp/.x/run"\n', persistence._collect_udev_rules),
    "T1548.003": ("/etc/sudoers.d/x", "ana ALL=(root) NOPASSWD: /tmp/.x/run\n", persistence._collect_sudoers),
    "T1556.003": ("/etc/pam.d/sshd", "auth required /tmp/.x/pam_x.so\n", persistence._collect_pam_modules),
    "T1098.004": ("/home/ana/.ssh/authorized_keys", "ssh-ed25519 AAAA estranha\n",
                  persistence._collect_authorized_keys),
}


def _prova_de_arquivo(tecnica, host):
    caminho, texto, coletor = DE_ARQUIVO[tecnica]
    host("/etc/passwd", PASSWD)
    assert tecnica not in _tecnicas(coletor()), "the empty host already has the finding"
    host(caminho, texto)
    assert tecnica in _tecnicas(coletor())


# ------------------------------------------------------------------------------
# ACCOUNTS, KERNEL AND THE COMPARISON THE SERVER MAKES
# ------------------------------------------------------------------------------
def _conta(nome, uid, shell="/bin/bash"):
    return {"name": nome, "uid": uid, "gid": uid, "home": "/", "shell": shell}


def _prova_t1136_001(_host):
    assert "T1136.001" not in _tecnicas(host_posture.analisar_contas([_conta("root", 0)], {}))
    assert "T1136.001" in _tecnicas(host_posture.analisar_contas([_conta("root", 0), _conta("reserva", 0)], {}))


def _prova_t1078_003(_host):
    contas = [_conta("root", 0), _conta("ana", 1000)]
    assert "T1078.003" not in _tecnicas(host_posture.analisar_contas(contas, {"ana": "password"}))
    assert "T1078.003" in _tecnicas(host_posture.analisar_contas(contas, {"ana": "empty"}))


def _prova_t1562_001(_host):
    assert "T1562.001" not in _tecnicas(host_posture.analisar_postura({"kernel.randomize_va_space": "2"}))
    assert "T1562.001" in _tecnicas(host_posture.analisar_postura({"kernel.randomize_va_space": "0"}))


def _kernel(tmp, marca, carga):
    for caminho, texto in (("proc/stat", "btime %d\n" % AGORA), ("proc/kallsyms", ""),
                           ("proc/modules", "xmod 16384 0 - Live 0x0\n"), ("proc/sys/kernel/tainted", "%d\n" % marca),
                           ("sys/module/xmod/initstate", "live\n")):
        completo = os.path.join(tmp, caminho)
        os.makedirs(os.path.dirname(completo), exist_ok=True)
        with io.open(completo, "w") as arq:
            arq.write(texto)
    os.utime(os.path.join(tmp, "sys/module/xmod"), (carga, carga))
    return _tecnicas(rootkit.collect_rootkit(tmp, agora=AGORA + 90000))


def _prova_t1014(tmp):
    assert "T1014" not in _kernel(tmp, 0, AGORA + 5)
    assert "T1014" in _kernel(tmp, 1 << 13, AGORA + 5)


def _prova_t1547_006(tmp):
    """Two captures of the same boot: the module is absent in the first and present in the second."""
    from py.path import local
    from tests.test_modulos_do_kernel import BOOT, Host
    host = Host(local(tmp))
    assert not host.captura(["xfs"], BOOT + 1000)
    assert "T1547.006" in _tecnicas(host.captura(["xfs", "tarde"], BOOT + 2000).values())


def _ev(segundos, tipo, assunto, host="h1", **detalhe):
    return make_event(AGORA + segundos, tipo, host, assunto, detail=detalhe)


def _prova_t1071(_host):
    cmd = "/tmp/.x/run"
    inicios = [_ev(i * 600, EV_PROCESS_START, cmd, cmd=cmd) for i in range(4)]
    assert not correlation.rule_active_c2(inicios)
    assert "T1071" in _tecnicas(correlation.rule_active_c2(
        inicios + [_ev(2000, EV_CONNECTION, "203.0.113.9:443", cmd=cmd)]))


def _prova_t1053(_host):
    planta = _ev(10, EV_PERSISTENCE, "/etc/cron.d/x")
    assert not correlation.rule_persistence_after_activity([planta])
    assert "T1053" in _tecnicas(correlation.rule_persistence_after_activity(
        [_ev(5, EV_PROCESS_START, "/tmp/.x/run"), planta]))


def _prova_t1078(_host):
    um = _ev(5, EV_PROCESS_START, "/tmp/.x/run")
    assert not correlation.rule_fleet_campaign([um])
    assert "T1078" in _tecnicas(correlation.rule_fleet_campaign([um, _ev(9, EV_PROCESS_START, "/tmp/.x/run", "h2")]))


PROVAS = {"T1136.001": _prova_t1136_001, "T1078.003": _prova_t1078_003, "T1562.001": _prova_t1562_001,
          "T1014": _prova_t1014, "T1547.006": _prova_t1547_006, "T1071": _prova_t1071, "T1053": _prova_t1053,
          "T1078": _prova_t1078}


@pytest.mark.parametrize("tecnica", sorted(cobertura.SEM_ETAPA))
def test_technique_without_a_step_is_proven_here(tecnica, request, tmp_path):
    if tecnica in DE_ARQUIVO:
        _prova_de_arquivo(tecnica, request.getfixturevalue("host"))
    else:
        PROVAS[tecnica](str(tmp_path))


# ------------------------------------------------------------------------------
# NOTHING IS LEFT WITHOUT PROOF
# ------------------------------------------------------------------------------
def test_every_detected_technique_has_a_step_or_a_proof():
    linhas = cobertura.matriz()
    assert [ln["tecnica"] for ln in linhas if ln["situacao"] in (cobertura.SO_DETECTADA, cobertura.LACUNA)] == []
    # An entry of the list that got a step, or that nothing detects any more, has to leave it.
    assert set(cobertura.SEM_ETAPA) == set(ln["tecnica"] for ln in linhas
                                           if ln["situacao"] == cobertura.PROVA_AUTOMATICA)


def test_a_new_detection_without_proof_is_noticed(monkeypatch):
    monkeypatch.setattr(cobertura, "tecnicas_detectadas", lambda: {"T9999": ["detections/nova.py"]})
    assert [ln["situacao"] for ln in cobertura.matriz() if ln["tecnica"] == "T9999"] == [cobertura.SO_DETECTADA]


@pytest.mark.parametrize("idioma, trecho", [("pt", "mudaria contas"), ("en", "it would change accounts")])
def test_coverage_screen_says_why_there_is_no_step(idioma, trecho):
    from src.core import i18n
    i18n.definir(idioma)
    try:
        tela = cobertura.corpo_da_tela(cobertura.matriz(), lambda x: str(x), i18n.t)
    finally:
        i18n.definir("pt")
    assert trecho in tela


# ------------------------------------------------------------------------------
# THE SCRIPT AND THE LIST OF THE CHECK
# ------------------------------------------------------------------------------
def _script():
    with io.open(os.path.join(RAIZ, "tools", "chaos_maker.sh"), encoding="utf-8") as arq:
        return arq.read()


def test_every_step_of_the_list_is_written_and_started_by_the_script():
    script = _script()
    laco = script[script.index("    for f in atomic_t1059_004"):]
    laco = laco[:laco.index("; do")]
    nomes = [a[0] for a in detection_check.ARTEFATOS if a[0].startswith("atomic_")]
    assert len(nomes) >= 17
    assert sorted(laco.replace("\\", " ").split()[3:]) == sorted(nomes)
    for nome in nomes:
        assert script.count('> "${TEMP_DIR}/%s.py"' % nome) == 1, nome


def test_steps_compile():
    script = _script()
    for parte in script.split("cat << 'EOF' > \"${TEMP_DIR}/")[1:]:
        nome, corpo = parte.split('"\n', 1)
        if nome.endswith(".py"):
            compile(corpo.split("\nEOF\n")[0], nome, "exec")


def test_the_password_file_of_the_host_is_never_read():
    """The fake file is mounted before the first opening, and the step ends when it is not in place."""
    script = _script()
    passo = script[script.index("atomic_t1003_008_senhas.py\""):]
    passo = passo[:passo.index("\nEOF\n")]
    ordem = [passo.index(x) for x in ("\nmontagens_proprias()", '\nmontar(FALSO, "/etc/shadow")', "samefile",
                                      'ler_sempre("/etc/shadow")')]
    assert ordem == sorted(ordem) and "raise SystemExit" in passo


def test_descriptions_are_translated():
    from src.core import i18n
    sem = [a[2] for a in detection_check.ARTEFATOS if a[2] not in i18n.INGLES]
    assert sem == []
