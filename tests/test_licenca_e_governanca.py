# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_licenca_e_governanca.py
# DESCRIPTION: AGPL-3.0-only license declared the same way across the whole repository, CLA required in CONTRIBUTING,
# project contact in the trademark, security and READMEs, and no remaining reference to GPL-3.0 as the product license.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTATO = "sys-inspector@nordico.club"
# SHA-256 of https://www.gnu.org/licenses/agpl-3.0.txt (without CR), read on 2026-12-08.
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
    assert '"License :: OSI Approved :: GNU Affero General Public License v3",' in setup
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
    # License and commercial support section of the v2 documentation READMEs (new title); it still points to the CLA,
    # the
    # trademark and the security policy.
    for nome, titulo, comercial in (
            ("README.md", "## Licensing, Governance and Commercial Support", "commercial licensing"),
            ("README.pt-BR.md", "## Licença, governança e suporte comercial", "licenciamento comercial")):
        secao = _ler(nome).split(titulo)[1].split("\n## ")[0]
        assert comercial in secao and CONTATO in secao, nome
        assert all(doc in secao for doc in ("CLA.md", "TRADEMARK.md", "SECURITY.md")), nome


def test_funding_aponta_o_mantenedor():
    assert _ler(".github/FUNDING.yml").strip() == "github: [mariosergiosl]"


# Public text files where the license appears by name: the full SPDX form (AGPL-3.0-only), never the identifier without
# a
# suffix, which SPDX marks as deprecated. gnu.org URLs are left out (agpl-3.0.txt, agpl-3.0.html).
_EXT_PUBLICAS = (".md", ".py", ".spec", ".yaml", ".yml", ".toml", ".cfg", ".txt", ".sh", ".html", ".c", ".h")
_SEM_SUFIXO = re.compile(r"AGPL-3\.0(?![-\w.])")


def _arquivos_versionados():
    """Repository files: git ls-files, or the tree when there is no git (test copy)."""
    import subprocess
    try:
        saida = subprocess.check_output(["git", "ls-files"], cwd=RAIZ,
                                        stderr=subprocess.DEVNULL).decode("utf-8")
        return [p for p in saida.splitlines() if p]
    except (OSError, subprocess.CalledProcessError):
        fora = {".git", "data", "build", "dist", "venv", ".venv", "__pycache__", ".pytest_cache"}
        lista = []
        for pasta, subpastas, arquivos in os.walk(RAIZ):
            subpastas[:] = [d for d in subpastas if d not in fora and not d.endswith(".egg-info")]
            for nome in arquivos:
                lista.append(os.path.relpath(os.path.join(pasta, nome), RAIZ).replace(os.sep, "/"))
        return lista


def test_nenhum_arquivo_publico_usa_agpl_3_0_sem_sufixo():
    """Every license name follows SPDX: AGPL-3.0-only."""
    achados = []
    for rel in _arquivos_versionados():
        if rel.startswith(("docs/internal/", "tests/")) or rel == "LICENSE.md":
            continue
        if not (rel.endswith(_EXT_PUBLICAS) or os.path.basename(rel) in ("NOTICE", "COPYING")):
            continue
        caminho = os.path.join(RAIZ, rel)
        if not os.path.isfile(caminho):
            continue
        for n, linha in enumerate(io.open(caminho, encoding="utf-8", errors="replace"), 1):
            sem_url = re.sub(r"https?://\S*gnu\.org\S*", "", linha)
            if _SEM_SUFIXO.search(sem_url):
                achados.append("%s:%d" % (rel, n))
    assert not achados, achados


def test_py_de_src_e_tools_trazem_spdx():
    """SPDX header in every .py of src/ and tools/ (except tools/hooks/), main.py and setup.py."""
    faltam = []
    for rel in _arquivos_versionados():
        # tools/hooks/ is a byte-for-byte copy of the canonical hook (outside the project).
        if rel not in ("main.py", "setup.py") and (
                not (rel.startswith(("src/", "tools/")) and rel.endswith(".py")) or rel.startswith("tools/hooks/")):
            continue
        linhas = io.open(os.path.join(RAIZ, rel), encoding="utf-8").read().splitlines()[:3]
        if "# SPDX-License-Identifier: AGPL-3.0-only" not in linhas:
            faltam.append(rel)
        elif linhas and linhas[0].startswith("#!") is False and any(x.startswith("#!") for x in linhas):
            faltam.append(rel + " (shebang fora da linha 1)")
    assert not faltam, faltam


def test_sondas_ebpf_mantem_a_licenca_dupla():
    """O codigo carregado no kernel continua GPL-2.0-only OR AGPL-3.0-only."""
    for rel in ("src/probes/core/base_trace.bpf.c", "src/probes/core/common.h"):
        assert "GPL-2.0-only OR AGPL-3.0-only" in _ler(rel)


# Classifiers used by setup.py, copied from https://pypi.org/pypi?%3Aaction=list_classifiers
# on 2026-12-17. PyPI refuses the upload (HTTP 400) for any classifier outside that list.
CLASSIFICADORES_VALIDOS_PYPI = {
    "Programming Language :: Python :: 3",
    "License :: OSI Approved :: GNU Affero General Public License v3",
    "Operating System :: POSIX :: Linux",
    "Topic :: System :: Systems Administration",
}


def test_classificadores_do_setup_existem_no_pypi():
    """[2026-12-17] The 2.0.0 upload was refused for '... v3 (AGPLv3)', not a PyPI classifier."""
    setup = _ler("setup.py")
    bloco = setup[setup.index("classifiers=["):]
    bloco = bloco[:bloco.index("]")]
    usados = set(re.findall(r'"([^"]+ :: [^"]+)"', bloco))
    assert usados, "no classifiers found"
    assert usados <= CLASSIFICADORES_VALIDOS_PYPI, sorted(usados - CLASSIFICADORES_VALIDOS_PYPI)
