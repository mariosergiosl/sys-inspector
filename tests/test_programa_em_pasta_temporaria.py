# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_programa_em_pasta_temporaria.py
# DESCRIPTION: [F-398] A program running from /tmp, /dev/shm, /var/tmp or /run/shm
#              becomes a finding (it used to be only a badge), Medium alone and High
#              with an outgoing connection off the host or with the file gone. The
#              commands that only read or write there, and the package
#              installation scripts, stay out.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.detections import Contexto, descobrir, executar
from src.detections import pasta_temporaria as PT


def _ctx(tmp_path, processos, arquivos=()):
    """Context with an alternate root where the listed files exist."""
    for rel in arquivos:
        alvo = tmp_path / rel.lstrip("/")
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text("x")
    return Contexto(processos=processos, raiz=str(tmp_path))


def _p(pid, cmd, exe, ppid=1, **extra):
    no = {"pid": pid, "cmd": cmd, "exe_path": exe, "ppid": ppid, "uid": 1000}
    no.update(extra)
    return no


def _achados(tmp_path, processos, arquivos=()):
    return PT.detectar(_ctx(tmp_path, processos, arquivos))


def test_sleep_copiado_para_dev_shm_vira_achado_medio(tmp_path):
    """The case measured on .161 on 2026-11-24: badge only, no finding, escalation stopped."""
    achados = _achados(tmp_path, {"50": _p(50, "/dev/shm/sleep 600", "/dev/shm/sleep")}, ["/dev/shm/sleep"])
    assert [(a.severity, a.evidence["programa"]) for a in achados] == [("Medium", "/dev/shm/sleep")]
    assert achados[0].confidence == "confirmed" and achados[0].referral


def test_script_entregue_ao_interpretador(tmp_path):
    achados = _achados(tmp_path, {"60": _p(60, "/bin/bash /dev/shm/miner.sh", "/usr/bin/bash")},
                       ["/dev/shm/miner.sh"])
    assert [(a.severity, a.evidence["programa"]) for a in achados] == [("Medium", "/dev/shm/miner.sh")]


def test_conexao_para_fora_do_host_sobe_para_alto(tmp_path):
    no = _p(61, "/bin/bash /dev/shm/miner.sh", "/usr/bin/bash",
            connections=["IPv4 -> 203.0.113.9:4444", "IPv6 -> [::1]:22"])
    achados = _achados(tmp_path, {"61": no}, ["/dev/shm/miner.sh"])
    assert achados[0].severity == "High"
    assert achados[0].evidence["conexoes_fora_do_host"] == ["IPv4 -> 203.0.113.9:4444"]


def test_so_conexao_local_continua_medio(tmp_path):
    no = _p(62, "/tmp/agente", "/tmp/agente", connections=["IPv4 -> 127.0.0.1:8080", "IPv6 -> [::1]:22"])
    assert [a.severity for a in _achados(tmp_path, {"62": no}, ["/tmp/agente"])] == ["Medium"]


@pytest.mark.parametrize("no", [
    _p(70, "/tmp/x", "/tmp/x (deleted)"),
    _p(71, "/tmp/x", "/tmp/x", exe_deleted=True),
    _p(72, "python3 /tmp/sumiu.py", "/usr/bin/python3.11")])
def test_arquivo_ja_apagado_sobe_para_alto(tmp_path, no):
    achados = _achados(tmp_path, {str(no["pid"]): no})
    assert [a.severity for a in achados] == ["High"] and achados[0].evidence["arquivo_apagado"]


@pytest.mark.parametrize("cmd", [
    "mktemp -d /tmp/si.XXXX", "rm -rf /tmp/build", "vim /tmp/notas.txt", "tar czf /tmp/b.tgz /etc",
    "cp /dev/shm/a /dev/shm/b"])
def test_quem_so_le_ou_grava_na_pasta_nao_e_achado(tmp_path, cmd):
    exe = "/usr/bin/" + cmd.split()[0]
    assert _achados(tmp_path, {"80": _p(80, cmd, exe)}) == []


def test_script_de_instalacao_do_rpm_fica_de_fora(tmp_path):
    processos = {"90": _p(90, "/bin/sh /var/tmp/rpm-tmp.Ab12 1", "/usr/bin/bash", ppid=89),
                 "89": _p(89, "rpm -Uvh x.rpm", "/usr/bin/rpm", uid=0)}
    assert _achados(tmp_path, processos, ["/var/tmp/rpm-tmp.Ab12"]) == []


@pytest.mark.parametrize("exe,uid", [("/usr/bin/rpm", 1000), ("/usr/bin/rpmbuild", 0), ("/usr/bin/rpmbuild", 1000)])
def test_script_de_instalacao_de_usuario_comum_continua_achado(tmp_path, exe, uid):
    """[F-633] FAILS on 6a05f87: what a .spec of the user runs was left out."""
    processos = {"90": _p(90, "/bin/sh /var/tmp/rpm-tmp.Ab12 1", "/usr/bin/bash", ppid=89),
                 "89": _p(89, "rpmbuild -bb x.spec", exe, uid=uid)}
    assert len(_achados(tmp_path, processos, ["/var/tmp/rpm-tmp.Ab12"])) == 1


TRAVA = "/var/lib/rpm/.rpm.lock"


@pytest.mark.parametrize("exe,uid,abertos,esperados", [
    ("/usr/bin/python3.12", 0, ["/usr/lib/sysimage/rpm/.rpm.lock"], 0),
    ("/usr/bin/python3.9", 0, ["/etc/hosts", TRAVA], 0),
    ("/usr/libexec/platform-python3.6", 0, [TRAVA], 0),
    ("/usr/bin/python3.12", 0, [], 1),
    ("/usr/bin/python3.12", 0, None, 1),
    ("/usr/bin/python3.12", 0, ["/tmp/.rpm.lock"], 1),
    ("/usr/bin/python3.12", 1000, [TRAVA], 1),
    ("/tmp/python3.12", 0, [TRAVA], 2),
    ("/usr/bin/bash", 0, [TRAVA], 1),
    ("/usr/bin/python3.12-x", 0, [TRAVA], 1),
    ("/usr/bin/rpmbuild", 0, [TRAVA], 1)])
def test_script_de_instalacao_do_dnf_em_python(tmp_path, exe, uid, abertos, esperados):
    """
    [F-859] On AlmaLinux 10.3, on 2026-12-30, "dnf install" of one package gave a finding for its
    script: the dnf is a Python program. The command line "dnf" alone still gives the finding.
    """
    processos = {"90": _p(90, "/bin/sh /var/tmp/rpm-tmp.Ab12 1", "/usr/bin/bash", ppid=89, uid=0),
                 "89": _p(89, "/usr/bin/dnf -y install x", exe, uid=uid, open_files=abertos)}
    assert len(_achados(tmp_path, processos, ["/var/tmp/rpm-tmp.Ab12", "/tmp/python3.12"])) == esperados


def test_rpm_tmp_criado_por_outro_programa_continua_achado(tmp_path):
    processos = {"91": _p(91, "/bin/sh /var/tmp/rpm-tmp.Ab12", "/usr/bin/bash", ppid=88),
                 "88": _p(88, "/tmp/rpm", "/tmp/rpm")}
    achados = _achados(tmp_path, processos, ["/var/tmp/rpm-tmp.Ab12", "/tmp/rpm"])
    programas = sorted(a.evidence["programa"] for a in achados)
    assert programas == ["/tmp/rpm", "/var/tmp/rpm-tmp.Ab12"]


@pytest.mark.parametrize("cmd,exe,arquivo", [
    ("/tmp/.mount_EditorXz/AppRun", "/tmp/.mount_EditorXz/usr/bin/editor", "/tmp/.mount_EditorXz/usr/bin/editor"),
    ("sh /tmp/instalador.run", "/usr/bin/sh", "/tmp/instalador.run")])
def test_appimage_e_instalador_run_ficam_em_medio(tmp_path, cmd, exe, arquivo):
    """Design review of 2026-12-22: legitimate programs also run from /tmp; alone they are Medium."""
    assert [a.severity for a in _achados(tmp_path, {"95": _p(95, cmd, exe)}, [arquivo])] == ["Medium"]


def test_processo_encerrado_na_janela_continua_achado(tmp_path):
    """AUD-260: a short payload that ran from /tmp and ended before the end of the capture."""
    achados = _achados(tmp_path, {"96": _p(96, "/tmp/x", "/tmp/x", exited=True)}, ["/tmp/x"])
    assert [a.severity for a in achados] == ["Medium"] and achados[0].evidence["encerrado"] is True
    assert [a.severity for a in _achados(tmp_path, {"97": _p(97, "/tmp/y", "/tmp/y", exited=True)})] == ["High"]


@pytest.mark.parametrize("cmd,exe,esperada", [
    ("/bin/bash /dev/shm/miner.sh", "/usr/bin/bash", "T1059.004"),
    ("sh -c /tmp/a.sh", "/usr/bin/dash", "T1059.004"),
    ("/dev/shm/sleep 600", "/dev/shm/sleep", ""),
    ("python3 /tmp/a.py", "/usr/bin/python3.11", "")])
def test_tecnica_so_quando_o_fato_tem_uma(tmp_path, cmd, exe, esperada):
    """AUD-261: a script handed to a shell is T1059.004; no guessed technique for the folder."""
    programa = PT.programa_executado({"cmd": cmd, "exe_path": exe})
    achados = _achados(tmp_path, {"98": _p(98, cmd, exe)}, [programa])
    assert [a.technique for a in achados] == [esperada]


def test_modulo_descoberto_e_executado(tmp_path):
    nomes = {n: (m, p) for n, m, p in descobrir()}
    assert "pasta_temporaria" in nomes and nomes["pasta_temporaria"][1] == []
    ctx = _ctx(tmp_path, {"50": _p(50, "/dev/shm/sleep 600", "/dev/shm/sleep")}, ["/dev/shm/sleep"])
    achados, inventario = executar(ctx, modulos=[("pasta_temporaria", PT, [])])
    item = [i for i in inventario if i["nome"] == "pasta_temporaria"][0]
    assert item["situacao"] == "concluido" and item["achados"] == 1 and len(achados) == 1


def test_encaminhamento_traduzido_no_relatorio_em_ingles():
    from src.core import i18n
    for texto in ("Copia do programa da pasta temporaria e da linha do tempo da pasta",
                  "o conteudo do programa e quem o gravou dizem se e carga baixada ou instalador"):
        assert i18n.t(texto, "en") != texto
    assert os.path.basename(PT.__file__) == "pasta_temporaria.py"


def test_descricoes_e_recomendacao_nos_dois_idiomas():
    """Each description case is a whole sentence of the catalogue, so the Portuguese screen translates it."""
    from src.core import i18n
    for texto in list(PT.DESCRICOES.values()) + [PT.RECOMENDACAO]:
        assert texto in i18n.FRASES_EM_INGLES
        assert i18n.traduzir_frase(texto, "pt-BR") != texto
