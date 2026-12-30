# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_conformidade_scap.py
# DESCRIPTION: Compliance through OpenSCAP (C-060 to C-066): reading the ARF measured on SLES 15 SP6, choice of content
#              and
# profile, end-to-end evaluation with a fake oscap returning the measured outputs, crossing with the observed execution,
# findings, runs and drift on the server, screen and report section.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.i18n import sem_acento
import os
import stat
import sys

import pytest

from src.core import scap

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORTE = os.path.join(RAIZ, "tests", "fixtures", "scap", "arf-sle15-stig-recorte.xml")

# Output of 'oscap info --profiles' measured on .161 on 2026-12-01 (excerpt).
PERFIS_MEDIDOS = (
    "xccdf_org.ssgproject.content_profile_pci-dss-4:PCI-DSS v4 Control Baseline for SUSE "
    "Linux enterprise 15\n"
    "xccdf_org.ssgproject.content_profile_standard:Standard System Security Profile for "
    "SUSE Linux Enterprise 15\n"
    "xccdf_org.ssgproject.content_profile_stig:DISA STIG for SUSE Linux Enterprise 15\n")
AVISO_REMOTO = (
    "WARNING: Skipping 'https://ftp.suse.com/pub/projects/security/oval/suse.linux."
    "enterprise.15-patch.xml.bz2' file which is referenced from datastream\n")


def test_le_o_arf_medido():
    r = scap.ler_arf(RECORTE)
    assert r["contagem"] == {"fail": 5, "pass": 2, "notapplicable": 1, "notchecked": 1,
                             "notselected": 1}
    ids = [x["id"] for x in r["regras"]]
    assert len(ids) == 9 and "sshd_disable_root_login" in ids
    raiz = dict((x["id"], x) for x in r["regras"])
    assert raiz["no_empty_passwords"]["severidade"] == "high"
    assert raiz["no_empty_passwords"]["resultado"] == "fail"
    assert raiz["sshd_disable_root_login"]["titulo"] == "Disable SSH Root Login"
    assert raiz["sshd_disable_root_login"]["cce"] == "CCE-85557-7"
    assert abs(r["pontuacao"] - 45.037201) < 1e-6


def test_conteudo_pela_distribuicao(tmp_path):
    assert scap.candidatos_de_datastream({"id": "sles", "version_id": "15.6"}) == \
        ["ssg-sle15-ds.xml"]
    assert scap.candidatos_de_datastream({"id": "opensuse-leap", "version_id": "15.6"}) == \
        ["ssg-opensuse-ds.xml"]
    assert scap.candidatos_de_datastream({"id": "ubuntu", "version_id": "22.04"}) == \
        ["ssg-ubuntu2204-ds.xml"]
    assert scap.candidatos_de_datastream({}) == []
    (tmp_path / "ssg-sle16-ds.xml").write_text("x")
    assert scap.datastream_do_host({"id": "sles", "version_id": "16.0"}, str(tmp_path)) \
        .endswith("ssg-sle16-ds.xml")
    assert scap.datastream_do_host({"id": "sles", "version_id": "15.6"}, str(tmp_path)) is None


def test_perfil_curto_e_nome_fora_do_formato():
    perfis = scap.ler_perfis(PERFIS_MEDIDOS)
    assert len(perfis) == 3
    assert scap.resolver_perfil("stig", perfis) == scap.PREFIXO_PERFIL + "stig"
    assert scap.resolver_perfil(None, perfis) == scap.PREFIXO_PERFIL + "standard"
    assert scap.resolver_perfil("cis", perfis) is None
    assert scap.resolver_perfil("stig; rm -rf /", perfis) is None


def _bloco_do_recorte():
    bloco = {"situacao": "concluido", "perfil": {"id": "stig", "titulo": "DISA STIG"},
             "pedido_em": 1000.0}
    bloco.update(scap.ler_arf(RECORTE))
    return bloco


def test_cruzamento_com_a_execucao():
    bloco = _bloco_do_recorte()
    processos = {
        "10": {"cmd": "sshd: root@pts/0", "uid": 0, "context_tags": ["SSH"]},
        "11": {"cmd": "/usr/sbin/kdump", "exe_path": "/usr/sbin/kdump", "uid": 0, "context_tags": []},
        "12": {"cmd": "modprobe vfat", "uid": 0, "context_tags": ["KMOD_LOAD"]},
        "13": {"cmd": "/usr/sbin/sshd -D", "uid": 0, "context_tags": []},
    }
    cruz = dict((c["regra"], c) for c in scap.cruzar_com_execucao(bloco, processos))
    assert cruz["sshd_disable_root_login"]["pids"] == [10]
    assert cruz["service_kdump_disabled"]["pids"] == [11]
    # Loading another module proves nothing about the usb-storage rule.
    assert "kernel_module_usb-storage_disabled" not in cruz
    # A rule that passed does not cross, even with the service running.
    assert "service_sshd_enabled" not in cruz
    assert scap.cruzar_com_execucao(bloco, {}) == []


def test_achados_da_avaliacao():
    bloco = _bloco_do_recorte()
    bloco["cruzamentos"] = [{"regra": "sshd_disable_root_login",
                             "observado": "sessao SSH como root", "pids": [10]}]
    achados = dict((f.target, f) for f in scap.achados(bloco))
    assert achados["sshd_disable_root_login"].severity == "High"
    assert "PID 10" in achados["sshd_disable_root_login"].description
    assert achados["no_empty_passwords"].severity == "Medium"
    assert achados["is_fips_mode_enabled"].severity == "Medium"
    # An uncrossed Medium stays only in the compliance section.
    assert "service_kdump_disabled" not in achados
    f = achados["no_empty_passwords"]
    assert f.source == "scap" and f.category == "compliance" and f.referral
    assert "nao o executa" in f.recommendation
    assert scap.achados({"situacao": "falhou"}) == []


OSCAP_FALSO = r'''#!/usr/bin/env python3
import sys, shutil
a = sys.argv[1:]
if a[:1] == ["--version"]:
    print("OpenSCAP command line tool (oscap) 1.3.6"); sys.exit(0)
if a[:2] == ["info", "--profiles"]:
    sys.stdout.write(open(sys.argv[0] + ".perfis").read()); sys.exit(0)
if a[:2] == ["xccdf", "eval"]:
    destino = a[a.index("--results-arf") + 1]
    shutil.copy(open(sys.argv[0] + ".arf").read().strip(), destino)
    sys.stderr.write(open(sys.argv[0] + ".aviso").read())
    sys.exit(2)
if a[:3] == ["xccdf", "generate", "fix"]:
    tipo = a[a.index("--fix-type") + 1]
    open(a[a.index("--output") + 1], "w").write("# gerado pelo OpenSCAP (%s)\n" % tipo)
    sys.exit(0)
sys.exit(1)
'''


@pytest.fixture
def oscap_falso(tmp_path, monkeypatch):
    if sys.platform.startswith("win"):
        pytest.skip("oscap falso e script com shebang (Linux)")
    binario = tmp_path / "bin" / "oscap"
    binario.parent.mkdir()
    binario.write_text(OSCAP_FALSO)
    binario.chmod(binario.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "bin" / "oscap.perfis").write_text(PERFIS_MEDIDOS)
    (tmp_path / "bin" / "oscap.arf").write_text(RECORTE)
    (tmp_path / "bin" / "oscap.aviso").write_text(AVISO_REMOTO)
    monkeypatch.setenv("PATH", "%s:%s" % (binario.parent, os.environ.get("PATH", "")))
    ssg = tmp_path / "ssg"
    ssg.mkdir()
    (ssg / "ssg-sle15-ds.xml").write_text("<ds/>")
    dados = tmp_path / "dados"
    dados.mkdir()
    return {"ssg": str(ssg), "dados": str(dados)}


def test_avaliacao_de_ponta_a_ponta(oscap_falso):
    rel = {"id": "sles", "version_id": "15.6"}
    config = {"daemon": {"scap": {"keep_arf": 2}}}
    for _ in range(3):
        bloco = scap.avaliar(config, {"profile": "stig"}, oscap_falso["dados"], rel,
                             oscap_falso["ssg"])
        __import__("time").sleep(1.1)
    assert bloco["situacao"] == "concluido", bloco.get("motivo")
    assert bloco["codigo_oscap"] == 2 and bloco["perfil"]["id"] == "stig"
    assert bloco["contagem"]["fail"] == 5 and bloco["plataforma_aplicavel"]
    assert bloco["componentes_remotos_pulados"] == [
        "https://ftp.suse.com/pub/projects/security/oval/suse.linux.enterprise.15-patch.xml.bz2"]
    assert bloco["correcoes"]["bash"]["texto"].startswith("# gerado pelo OpenSCAP (bash)")
    assert bloco["correcoes"]["ansible"]["truncado"] is False
    guardados = sorted(os.listdir(os.path.join(oscap_falso["dados"], "scap")))
    assert len(guardados) == 2 and all(n.endswith("-stig.arf.xml.xz") for n in guardados)
    assert bloco["arf"]["guardado_em"].endswith(guardados[-1])
    import lzma
    with lzma.open(bloco["arf"]["guardado_em"]) as arq:
        assert scap._sha256(RECORTE) == __import__("hashlib").sha256(arq.read()).hexdigest()
    assert bloco["arf"]["sha256"] == scap._sha256(RECORTE)
    # The evaluation temporary folder is not left behind.
    assert [n for n in os.listdir(oscap_falso["dados"]) if n.startswith("si-scap-")] == []


def test_avaliacao_recusa_e_explica(oscap_falso, monkeypatch):
    rel = {"id": "sles", "version_id": "15.6"}
    b = scap.avaliar({}, {"profile": "cis"}, oscap_falso["dados"], rel, oscap_falso["ssg"])
    assert b["situacao"] == "falhou" and "pci-dss-4, standard, stig" in b["motivo"]
    b = scap.avaliar({}, {}, None, {"id": "sles", "version_id": "12"}, oscap_falso["ssg"])
    assert b["situacao"] == "nao_executado" and "ssg-sle12-ds.xml" in b["motivo"]
    monkeypatch.setattr(scap.shutil, "which", lambda n: None)
    b = scap.avaliar({}, {}, None, rel, oscap_falso["ssg"])
    assert b["situacao"] == "nao_executado" and "oscap ausente" in b["motivo"]
    assert "zypper install openscap-utils" in b["instrucao"]


def test_rodadas_e_deriva_no_servidor(tmp_path):
    loja = scap.ScapStore(str(tmp_path / "s.db"))
    b1 = _bloco_do_recorte()
    b1["correcoes"] = {"bash": {"texto": "# fix\n", "tamanho": 6, "truncado": False}}
    assert loja.add("ag", 1, b1)
    b2 = _bloco_do_recorte()
    b2["pedido_em"] = 2000.0
    for r in b2["regras"]:
        if r["id"] == "service_sshd_enabled":
            r["resultado"] = "fail"
        if r["id"] == "no_empty_passwords":
            r["resultado"] = "pass"
    assert loja.add("ag", 2, b2)
    assert not loja.add("ag", 3, {"situacao": "falhou"})
    rodadas = loja.rodadas("ag")
    assert [r["capture_id"] for r in rodadas] == [2, 1]
    d = scap.deriva(rodadas[1]["resumo"], rodadas[0]["resumo"])
    assert d["passou_a_falhar"] == ["service_sshd_enabled"]
    assert d["voltou_a_passar"] == ["no_empty_passwords"]
    assert loja.correcao("ag", rodadas[1]["id"], "bash")["texto"] == "# fix\n"
    assert loja.correcao("outro", rodadas[1]["id"], "bash") is None
    assert loja.correcao("ag", rodadas[1]["id"], "powershell") is None


def test_tela_e_relatorio():
    S = pytest.importorskip("src.controllers.server_controller",
                            reason="servidor importa o motor (Linux)")
    assert S.perfil_scap_pedido("/cmd/scap/x?perfil=stig", {}) == "stig"
    assert S.perfil_scap_pedido("/cmd/scap/x?perfil=a%3Brm", {}) == "standard"
    assert S.perfil_scap_pedido("/x", {"scap": {"profile": "pci-dss-4"}}) == "pci-dss-4"
    r1 = {"id": 1, "capture_id": 1, "ts": 1000.0, "perfil": "stig",
          "resumo": scap.resumo_para_guardar(_bloco_do_recorte())}
    r2 = dict(r1, id=2, capture_id=2, ts=2000.0,
              resumo=dict(r1["resumo"], regras=dict(r1["resumo"]["regras"],
                                                    service_sshd_enabled="fail")))
    html = S.corpo_da_conformidade("ag", [r2, r1], "standard", scap)
    assert "Passaram a falhar: <code>service_sshd_enabled</code>" in html
    assert "/scap-correcao/ag?rodada=2&amp;tipo=bash" in html
    assert "/cmd/scap/ag?perfil=standard" in html and "nao o executa" in html
    assert "Nenhuma avaliacao" in S.corpo_da_conformidade("ag", [], "standard", scap)
    from src.exporters.html_report import render_conformidade
    bloco = _bloco_do_recorte()
    bloco.update(cruzamentos=[{"regra": "sshd_disable_root_login",
                               "observado": "sessao SSH como root", "pids": [10]}],
                 componentes_remotos_pulados=["https://exemplo/oval.bz2"],
                 arf={"sha256": "ab", "tamanho": 3, "guardado_em": None})
    html = render_conformidade(bloco)
    assert "5 regra(s) violada(s), 1 vista(s) em execucao" in html
    assert "sessao SSH como root (PID 10)" in html and "nao avaliados" in sem_acento(html)
    # [F-469] Says who crosses what the remote components check: the server.
    assert "cruzadas pelo servidor na aba Vulnerabilidades" in sem_acento(html)
    from src.core import i18n
    i18n.definir(i18n.EN)
    try:
        ingles = render_conformidade(bloco)
    finally:
        i18n.definir(i18n.PT)
    assert ("Remote components of the content not evaluated (the agent does not fetch from the "
            "network): https://exemplo/oval.bz2. The package fixes they check are crossed by the "
            "server on the Vulnerabilities tab.") in ingles
    assert "keep_arf = 0" in html
    assert "nao_executado" in render_conformidade({"situacao": "nao_executado",
                                                   "motivo": "oscap ausente"})
    assert render_conformidade(None) == ""


def test_comando_previsto_na_fila():
    from src.core.commands import ALLOWED, CMD_SCAP
    assert CMD_SCAP == "scap" and CMD_SCAP in ALLOWED
