# ==============================================================================
# FILE: tests/test_textos_do_agente_no_idioma.py
# DESCRIPTION: [F-480] Textos que o agente grava prontos (motivo da verificacao
#              SCAP, achado de arquivo de credencial) aparecem no idioma da
#              interface, nos dois idiomas, inclusive em captura antiga sem molde;
#              o texto gravado (CSV, JSON, API) nao muda.
#              [AUD-219] Arquivos do site e do laboratorio Vagrant rastreados.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Agent-recorded texts in the interface language, and tracked site files."""

import io
import os
import subprocess
import tempfile

import pytest

from src.core import i18n, scap
from src.core.textos_do_agente import (ACHADOS_COM_MOLDE, achado_no_idioma, achados_no_idioma,
                                       no_idioma)

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MOTIVOS = [v for k, v in sorted(vars(scap).items())
           if (k.startswith("MOTIVO_") or k.startswith("INSTRUCAO_")) and isinstance(v, str)]
TITULO_EN = "Credential file opened by an unexpected program (PID 4242)"
DESCRICAO_EN = ("cat opened /etc/shadow during the capture. Only authentication and account tools "
                "have a reason to read password hashes; any other program doing it is a credential "
                "dump candidate.")


from src.core.i18n import sem_acento  # noqa: E402


@pytest.fixture
def idioma():
    """Restaura o idioma do pedido depois do teste."""
    anterior = i18n.atual()
    yield i18n.definir
    i18n.definir(anterior)


def _partes(molde):
    return ["p%d" % i for i in range(molde.count("%s"))]


# ------------------------------------------------------------------------------
# SCAP
# ------------------------------------------------------------------------------

def test_todo_motivo_scap_tem_ingles_e_mantem_o_texto():
    """Cada molde do agente tem ingles no catalogo, ASCII, com as mesmas partes."""
    assert len(MOTIVOS) >= 12
    for molde in MOTIVOS:
        ingles = i18n.INGLES.get(molde)
        assert ingles and ingles != molde, molde
        assert ingles.count("%s") == molde.count("%s"), molde
        assert all(ord(c) < 128 for c in ingles), molde
        bloco = scap._motivo({}, molde, *_partes(molde))
        assert bloco["motivo"] == molde % tuple(_partes(molde))
        assert no_idioma(bloco, "motivo", i18n.EN) == ingles % tuple(_partes(molde))


def test_oscap_ausente_grava_molde_e_mostra_nos_dois_idiomas(monkeypatch):
    monkeypatch.setattr(scap.shutil, "which", lambda n: None)
    bloco = scap.avaliar({}, os_release={"id": "rocky", "id_like": "rhel centos fedora"})
    # Texto gravado igual ao de antes do F-480.
    assert bloco["motivo"] == "oscap ausente no host (comando nao encontrado no PATH)"
    assert bloco["motivo_molde"] == scap.MOTIVO_SEM_OSCAP and bloco["motivo_partes"] == []
    assert no_idioma(bloco, "motivo", i18n.EN) == "oscap missing on the host (command not found in PATH)"
    assert no_idioma(bloco, "motivo", i18n.PT) == "oscap ausente no host (comando n\u00e3o encontrado no PATH)"


def test_conteudo_de_outra_versao_grava_motivo_e_instrucao(monkeypatch, tmp_path):
    monkeypatch.setattr(scap.shutil, "which", lambda n: "/usr/bin/oscap")
    (tmp_path / "ssg-debian12-ds.xml").write_text("x")
    bloco = scap.avaliar({}, os_release={"id": "debian", "version_id": "13"}, dir_ssg=str(tmp_path))
    assert bloco["motivo"] == ("conteudo SCAP ausente: nenhum de ssg-debian13-ds.xml, ssg-debian-ds.xml em %s; presentes, "
                               "de outras versoes ou distribuicoes: ssg-debian12-ds.xml" % tmp_path)
    en = no_idioma(bloco, "motivo", i18n.EN)
    assert en.startswith("SCAP content missing: none of ssg-debian13-ds.xml, ssg-debian-ds.xml in ") and "ssg-debian12" in en
    assert bloco["instrucao_molde"] == scap.INSTRUCAO_SEM_CONTEUDO_DA_VERSAO
    assert no_idioma(bloco, "instrucao", i18n.EN).startswith("the SCAP content package is installed")
    assert sem_acento(no_idioma(bloco, "instrucao", i18n.PT)) == sem_acento(bloco["instrucao"])


def test_captura_antiga_sem_molde_traduz_pelo_texto():
    antigo = {"situacao": "falhou", "motivo": "perfil 'stig' nao existe neste conteudo; disponiveis: cis"}
    assert no_idioma(antigo, "motivo", i18n.EN) == "profile 'stig' does not exist in this content; available: cis"
    assert no_idioma(antigo, "motivo", i18n.PT) == ("perfil 'stig' n\u00e3o existe neste conte\u00fado; "
                                                    "dispon\u00edveis: cis")
    # Motivo livre (excecao do Python) fica como veio.
    assert no_idioma({"motivo": "Errno 13"}, "motivo", i18n.EN) == "Errno 13"


def test_parte_e_dado_e_nao_se_traduz():
    """Nome de perfil igual a uma chave do catalogo continua como veio."""
    bloco = scap._motivo({}, scap.MOTIVO_SEM_PERFIL, "Hosts", "Fila")
    assert no_idioma(bloco, "motivo", i18n.EN) == "profile 'Hosts' does not exist in this content; available: Fila"


def test_bloco_scap_da_captura_em_ingles(idioma):
    from src.exporters.html_report import render_conformidade
    idioma(i18n.EN)
    novo = render_conformidade(scap._motivo({"situacao": "falhou"}, scap.MOTIVO_TEMPO_ESGOTADO, 900))
    antigo = render_conformidade({"situacao": "falhou", "motivo": "oscap terminou com 1: sem memoria"})
    assert "oscap took longer than 900s (daemon.scap.timeout)" in novo
    assert "oscap ended with 1: sem memoria" in antigo
    idioma(i18n.PT)
    assert "oscap passou de 900s (daemon.scap.timeout)" in render_conformidade(
        scap._motivo({"situacao": "falhou"}, scap.MOTIVO_TEMPO_ESGOTADO, 900))


def test_resultado_do_pedido_scap_em_ingles(idioma):
    from src.controllers.server_controller import estado_do_ultimo_pedido_scap
    idioma(i18n.EN)
    pedidos = [{"id": 3, "command": "scap", "status": "FAILED",
                "result": "avaliacao falhou: oscap ausente no host (comando nao encontrado no PATH). "
                          "Como resolver: oscap (avaliacao): instalar no host com 'dnf install openscap-scanner'."}]
    linha = estado_do_ultimo_pedido_scap(pedidos)
    assert "evaluation failed: oscap missing on the host (command not found in PATH)" in linha


def test_sem_conteudo_da_versao_no_idioma_do_pedido(idioma):
    idioma(i18n.EN)
    assert scap.sem_conteudo_da_versao(["a-ds.xml"], ["b-ds.xml"], "/x").startswith(
        "the SCAP content package is installed, but it does not ship the file")
    idioma(i18n.PT)
    assert scap.sem_conteudo_da_versao([], ["b-ds.xml"], "/x").startswith(
        "o pacote de conte")


# ------------------------------------------------------------------------------
# Achado de arquivo de credencial
# ------------------------------------------------------------------------------

def _achado_do_coletor():
    from src.collectors.process_security import collect_process_security
    procs = {"4242": {"cmd": "cat /etc/shadow", "exe_path": "/usr/bin/cat", "open_files": ["/etc/shadow"]}}
    achados = [a.to_dict() for a in collect_process_security(procs) if a.technique == "T1003.008"]
    assert len(achados) == 1
    return achados[0]


def test_achado_de_credencial_grava_ingles_e_molde():
    achado = _achado_do_coletor()
    # Texto gravado igual ao de antes do F-480 (CSV, JSON, API, impressao digital).
    assert achado["title"] == TITULO_EN
    assert achado["description"] == DESCRICAO_EN
    assert achado["textos"]["title"] == [ACHADOS_COM_MOLDE[0][0], ["4242"]]


def test_achado_de_credencial_nos_dois_idiomas():
    for achado in (_achado_do_coletor(), {"title": TITULO_EN, "description": DESCRICAO_EN}):
        pt = achado_no_idioma(achado, i18n.PT)
        assert pt["title"] == "Arquivo de credencial aberto por programa inesperado (PID 4242)"
        assert pt["description"].startswith("cat abriu /etc/shadow durante a captura. S\u00f3 ferramentas")
        en = achado_no_idioma(achado, i18n.EN)
        assert en["title"] == TITULO_EN and en["description"] == DESCRICAO_EN
        assert achado["title"] == TITULO_EN  # a copia muda, o original nao


def test_outros_achados_ficam_como_vieram():
    outro = {"title": "Library injection variable in process environment (PID 9)", "description": "x"}
    assert achados_no_idioma([outro], i18n.PT) == [outro]


def test_relatorio_da_captura_mostra_o_achado_no_idioma(idioma):
    from tests.test_i18n_en_sem_vazamento import _arvore, _inventario
    from src.exporters.html_report import generate_report
    inventario = _inventario()
    inventario["findings"] = [dict(_achado_do_coletor(), severity="High")]
    for lingua, esperado in ((i18n.PT, "Arquivo de credencial aberto por programa inesperado (PID 4242)"),
                             (i18n.EN, TITULO_EN)):
        idioma(lingua)
        fd, arq = tempfile.mkstemp(suffix=".html")
        os.close(fd)
        try:
            assert generate_report(inventario, _arvore(), arq, "teste")
            pagina = io.open(arq, encoding="utf-8").read()
        finally:
            os.unlink(arq)
        assert esperado in pagina, lingua
    assert inventario["findings"][0]["title"] == TITULO_EN


# ------------------------------------------------------------------------------
# AUD-219: arquivos do site e do laboratorio no repositorio
# ------------------------------------------------------------------------------

def test_site_e_laboratorio_vagrant_rastreados():
    """O .gitignore local pegava *.html e .gitignore: o site do Pages ficava sem index."""
    try:
        saida = subprocess.check_output(["git", "ls-files", "website", "examples/lab-vagrant"], cwd=RAIZ,
                                        stderr=subprocess.DEVNULL).decode("utf-8").split()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("sem git: copia de teste")
    if not saida:
        pytest.skip("copia sem o historico do git")
    esperados = {"website/.nojekyll", "website/index.html", "website/docs.html", "website/styles.css",
                 "website/app.js", "website/docs.js", "examples/lab-vagrant/.gitignore",
                 "examples/lab-vagrant/Vagrantfile", "examples/lab-vagrant/provision-agent.sh",
                 "examples/lab-vagrant/provision-server.sh", "examples/lab-vagrant/README.md",
                 "examples/lab-vagrant/README.pt-BR.md"}
    assert esperados <= set(saida), sorted(esperados - set(saida))
