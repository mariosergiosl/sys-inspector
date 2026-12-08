# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_licenca_e_governanca.py
# DESCRIPTION: Licenca AGPL-3.0-only declarada igual em todo o repositorio,
#              CLA exigido no CONTRIBUTING, contato do projeto na marca, na
#              seguranca e nos READMEs, e nenhuma referencia restante a GPL-3.0
#              como licenca do produto.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTATO = "sys-inspector@nordico.club"
# SHA-256 de https://www.gnu.org/licenses/agpl-3.0.txt (sem CR), lido em 2026-12-08.
TEXTO_OFICIAL_AGPL_LINHAS = 661
TEXTO_OFICIAL_AGPL_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"


def _ler(nome):
    return io.open(os.path.join(RAIZ, nome), encoding="utf-8").read()


def test_license_md_e_a_agpl_v3_integral():
    texto = _ler("LICENSE.md").replace("\r", "")
    assert texto.startswith("                    GNU AFFERO GENERAL PUBLIC LICENSE\n"
                            "                       Version 3, 19 November 2007")
    assert len(texto.splitlines()) == TEXTO_OFICIAL_AGPL_LINHAS
    assert hashlib.sha256(texto.encode("utf-8")).hexdigest() == TEXTO_OFICIAL_AGPL_SHA256


def test_metadados_declaram_agpl_3_0_only():
    setup = _ler("setup.py")
    assert "license='AGPL-3.0-only'" in setup
    assert "GNU Affero General Public License v3 (AGPLv3)" in setup
    assert re.search(r"^License:\s+AGPL-3\.0-only$", _ler("sys-inspector.spec"), re.M)
    assert "AGPL-3.0-only" in _ler("NOTICE")


def test_nenhuma_gpl_3_como_licenca_do_produto():
    for nome in ("TRADEMARK.md", "CONTRIBUTING.md", "NOTICE", "README.md", "README.pt-BR.md",
                 "setup.py", "sys-inspector.spec", "SECURITY.md", "CLA.md"):
        assert not re.search(r"(?<!A)GPL-3\.0", _ler(nome)), nome


def test_cla_exigido_e_contato_publicado():
    assert "CLA.md" in _ler("CONTRIBUTING.md")
    cla = _ler("CLA.md")
    assert "AGPL-3.0-only" in cla and "commercial license" in cla
    for nome in ("CLA.md", "TRADEMARK.md", "SECURITY.md", "README.md", "README.pt-BR.md"):
        assert CONTATO in _ler(nome), nome
    assert "Commercial Licensing, Support & Services" in _ler("README.md")
    assert "Licenciamento Comercial, Suporte e Serviços" in _ler("README.pt-BR.md")


def test_funding_aponta_o_mantenedor():
    assert _ler(".github/FUNDING.yml").strip() == "github: [mariosergiosl]"
