# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sbom_e_tela_das_fontes.py
# DESCRIPTION: Rota do SBOM da captura (D-040, 2026-11-30): /sbom/<uuid> em
#              CycloneDX 1.5 ou SPDX 2.3, como arquivo, com recusa de formato,
#              de identificador e de captura sem inventario de pacotes; links
#              na barra do relatorio. Tela /fontes: cada base guardada no
#              servidor (itens, data do conteudo, ha quantos dias foi obtida,
#              SHA-256, origem, atribuicao) e o comando para a que falta.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import inspect
import json

from src.controllers import server_controller as srv
from src.core import controls, vulndb
from tests.test_idioma_e_relatorio_executivo import (  # noqa: F401 (fixture)
    UUID, _DbExec, _get, servidor)


def _pacotes():
    return {"manager": "rpm", "fields": ["name", "version", "release", "arch"],
            "items": [["openssl", "1.1.1", "150600.1", "x86_64"],
                      ["bash", "4.4", "150400.2", "x86_64"]],
            "os": {"id": "opensuse-leap", "version_id": "15.6"},
            "collected_at": 1796000000}


class _DbSbom(_DbExec):
    def get_agents(self):
        return [{"uuid": UUID, "hostname": "h1.lab"}]


def _servidor_com(servidor, dados):  # noqa: F811
    servidor.controller.db = _DbSbom()
    servidor.controller.decrypt = lambda b: dados if b else None


def test_sbom_nos_dois_formatos_como_arquivo(servidor):  # noqa: F811
    _servidor_com(servidor, {"packages": _pacotes()})
    r, corpo = _get(servidor, "/sbom/%s?capture=5&formato=cyclonedx" % UUID)
    assert r.status == 200 and r.getheader("Content-Type").startswith("application/json")
    assert 'attachment; filename="sys-inspector_h1.lab_' in r.getheader("Content-Disposition")
    assert r.getheader("Content-Disposition").endswith('_cyclonedx.json"')
    doc = json.loads(corpo)
    assert doc["bomFormat"] == "CycloneDX" and len(doc["components"]) == 2
    props = dict((p["name"], p["value"]) for p in doc["metadata"]["properties"])
    assert props["sys-inspector:agent_uuid"] == UUID and props["sys-inspector:snap_id"] == "5"
    r, corpo = _get(servidor, "/sbom/%s?formato=spdx" % UUID)
    assert r.status == 200 and json.loads(corpo)["spdxVersion"] == "SPDX-2.3"


def test_sbom_recusas(servidor):  # noqa: F811
    _servidor_com(servidor, {"packages": _pacotes()})
    assert _get(servidor, "/sbom/%s?formato=xml" % UUID)[0].status == 400
    assert _get(servidor, "/sbom/x%3Cy")[0].status == 400
    assert _get(servidor, "/sbom/lixo/%s" % UUID)[0].status == 400
    assert _get(servidor, "/sbom/%s?capture=999" % UUID)[0].status == 404
    assert _get(servidor, "/sbom/11111111-2222-3333-4444-555555555555")[0].status == 404
    _servidor_com(servidor, {"findings": []})
    r, corpo = _get(servidor, "/sbom/%s" % UUID)
    assert r.status == 404 and "nao traz o inventario de pacotes" in corpo


def test_sbom_nome_do_arquivo_sem_caractere_perigoso():
    assert srv.sbom_da_captura({}, "cyclonedx", "h", UUID, 1) is None
    fonte = inspect.getsource(srv.ServerHTTPHandler._serve_sbom)
    assert 're.sub(r"[^A-Za-z0-9._-]", "_", host)' in fonte


def test_barra_do_relatorio_leva_a_pagina_de_pacotes():
    # [UX-023] Um botao so na barra; os dois downloads ficam na pagina.
    fonte = inspect.getsource(srv)
    assert '<a href=\\"/pacotes/%s?capture=%d\\" target=\\"_blank\\" ' in fonte
    assert "Pacotes / SBOM</a>" in fonte
    assert "SBOM %s</a>" not in fonte


def test_tela_das_fontes_com_base_guardada_e_base_faltando(tmp_path):
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "2026.11.30", "dateReleased": "2026-11-30",
                               "count": 1, "vulnerabilities": [{"cveID": "CVE-1"}]}))
    fv = vulndb.Fontes(str(tmp_path / "vuln"))
    fv.importar("kev", str(kev))
    agora = fv.manifesto()["kev"]["obtido_em"] + 3 * 86400
    html = srv.corpo_da_tela_das_fontes(fv, None, agora=agora)
    assert "<b>kev</b>" in html and "(3 dia(s))" in html and "2026-11-30" in html
    assert fv.manifesto()["kev"]["sha256"][:16] in html
    assert "N" + chr(0xE3) + "o guardada(s): oval, epss." in html
    assert "--vuln-baixar &lt;produto&gt;" in html
    # Sem nenhuma base de controles: estado escrito e o comando de cada tipo.
    assert "Nenhuma base guardada" in html
    assert "N" + chr(0xE3) + "o guardada(s): %s." % ", ".join(controls.TIPOS) in html


def test_tela_das_fontes_no_menu_e_na_rota(servidor):  # noqa: F811
    assert ("&#128230;", "/fontes", "Fontes") in srv._NAVEGACAO
    servidor.controller.db = _DbSbom()
    r, corpo = _get(servidor, "/fontes")
    assert r.status == 200 and "Vulnerabilidades (OVAL, EPSS, KEV)" in corpo
    _r, corpo_en = _get(servidor, "/fontes", {"Cookie": "si_lang=en"})
    assert "Sources" in corpo_en


def test_tela_das_fontes_data_e_impressao_sem_quebra():
    html = srv._linha_da_fonte("kev", {"itens": 1, "obtido_em": 1796000000,
                                       "sha256": "ab" * 32, "origem": "baixado de x"}, 1796000000)
    assert html.count("white-space:nowrap") == 4 and "word-break:break-all'>baixado de x" in html


# ------------------------------------------------------------------------------
# AUD-106 (2026-11-30): itens vazios, idade negativa e nome do arquivo em UTC.
# ------------------------------------------------------------------------------
def test_tela_das_fontes_itens_vazios_e_idade_nunca_negativa():
    html = srv._linha_da_fonte("kev", {"itens": None, "obtido_em": 1796000000}, 1795990000)
    assert "<td style='white-space:nowrap'>nao informado</td>" in html
    assert "(0 dia(s))" in html and "-1 dia" not in html


def test_nome_dos_arquivos_baixados_em_utc():
    assert srv._momento_utc_do_arquivo(0) == "19700101-000000Z"
    assert srv._momento_utc_do_arquivo(1796000000) == "20261130-005320Z"
    fonte = inspect.getsource(srv)
    assert fonte.count("_momento_utc_do_arquivo(escolhido.get(\"timestamp\"))") == 3  # SBOM, 3 camadas, STIX


def test_sbom_nome_do_arquivo_termina_em_z(servidor):  # noqa: F811
    _servidor_com(servidor, {"packages": _pacotes()})
    r, _c = _get(servidor, "/sbom/%s?formato=spdx" % UUID)
    assert r.getheader("Content-Disposition").endswith('Z_spdx.json"')


def test_comandos_de_vulnerabilidade_e_controles_na_mesma_linha(tmp_path):
    """
    Ate 2026-11-30, --vuln-situacao --controles-situacao saia depois do
    primeiro e ignorava o segundo sem aviso. Roda o main.py de fato.
    """
    import os
    import subprocess
    import sys
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = tmp_path / "c.yaml"
    cfg.write_text("storage:\n  sqlite_path: \"%s/db.sqlite\"\nsecurity:\n"
                   "  public_key_path: \"%s/pub.pem\"\n  private_key_path: \"%s/priv.pem\"\n"
                   "server: {}\n" % (tmp_path, tmp_path, tmp_path))
    r = subprocess.run([sys.executable, "main.py", "--mode", "server", "--config", str(cfg),
                        "--vuln-situacao", "--controles-situacao"], cwd=raiz,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=120)
    assert r.returncode == 0, r.stdout[-800:]
    assert "Nenhuma fonte de vulnerabilidade guardada" in r.stdout
    assert "Nenhuma base de controles guardada" in r.stdout
