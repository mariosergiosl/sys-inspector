"""OCI labels of the published container images.

In 2026-12-17 the server image built for publication showed the title,
description, vendor and URL of the openSUSE base image ("openSUSE Leap 15.6
Base Container"), because neither Containerfile set its own labels. These
tests read the final stage of each Containerfile.
"""

import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ESPERADOS = {
    "server": "Sys-Inspector server",
    "agent": "Sys-Inspector agent",
}


def _estagio_final(papel):
    """Return the text of the last FROM stage of containers/<papel>/Containerfile."""
    with open(os.path.join(RAIZ, "containers", papel, "Containerfile"), encoding="utf-8") as f:
        texto = f.read()
    return texto.rsplit("\nFROM ", 1)[-1]


def _rotulos(papel):
    """Return the dict of LABEL key="value" pairs of the final stage."""
    estagio = _estagio_final(papel).replace("\\\n", " ")
    rotulos = {}
    for linha in estagio.splitlines():
        if linha.startswith("LABEL "):
            for chave, valor in re.findall(r'([\w.-]+)="([^"]*)"', linha):
                rotulos[chave] = valor
    return rotulos


def test_cada_imagem_tem_titulo_proprio():
    """The title names the Sys-Inspector role, not the openSUSE base."""
    for papel, titulo in ESPERADOS.items():
        rotulos = _rotulos(papel)
        assert rotulos.get("org.opencontainers.image.title") == titulo, papel
        assert "openSUSE" not in rotulos.get("org.opencontainers.image.description", "openSUSE"), papel


def test_rotulos_de_origem_licenca_e_fornecedor():
    """Source, license, vendor and URL point to the project in both images."""
    with open(os.path.join(RAIZ, "setup.py"), encoding="utf-8") as f:
        setup = f.read()
    for papel in ESPERADOS:
        rotulos = _rotulos(papel)
        assert rotulos.get("org.opencontainers.image.source") == "https://github.com/mariosergiosl/sys-inspector"
        assert rotulos.get("org.opencontainers.image.licenses") == "AGPL-3.0-only"
        assert "AGPL" in setup
        assert rotulos.get("org.opencontainers.image.vendor") == "Sys-Inspector Project"
        assert rotulos.get("org.opencontainers.image.url", "").startswith("https://mariosergiosl.github.io/")
        assert rotulos.get("org.opencontainers.image.documentation", "").endswith("containers/" + papel)


def test_versao_fica_para_o_momento_da_construcao():
    """Version is passed with --label at build time, never fixed in the Containerfile."""
    for papel in ESPERADOS:
        assert "org.opencontainers.image.version" not in _rotulos(papel), papel
