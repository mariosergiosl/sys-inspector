# -*- coding: utf-8 -*-
"""
generate_keys.py: output folder in the source tree and in the package, and permissions.

On 2026-12-08, installed as /usr/bin/generate_keys.py, the script wrote the keys to /usr/conf, because it computed the
folder from its own path.
"""

import importlib.util
import os
import stat
import sys

import pytest

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(RAIZ, "tools", "generate_keys.py")


def _carregar():
    """Load tools/generate_keys.py as a module."""
    spec = importlib.util.spec_from_file_location("generate_keys_teste", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_arvore_de_codigo_usa_conf():
    """With main.py at the root, the destination is still the project's conf/."""
    mod = _carregar()
    assert mod.default_output_dir(RAIZ) == os.path.join(RAIZ, "conf")


def test_instalado_usa_etc(tmp_path):
    """Without main.py (the /usr/bin/.. case), the destination is /etc/sys-inspector, never /usr/conf."""
    mod = _carregar()
    destino = mod.default_output_dir(str(tmp_path))
    assert destino == "/etc/sys-inspector"
    assert not destino.endswith("/conf")


@pytest.mark.skipif(sys.platform.startswith("win"), reason="permissoes POSIX")
def test_cria_pasta_0750_e_chave_privada_0600(tmp_path):
    """--output-dir creates the folder as 0750 and writes the private key as 0600."""
    mod = _carregar()
    destino = tmp_path / "novo" / "chaves"
    assert mod.main(["--output-dir", str(destino), "--force"]) == 0
    assert stat.S_IMODE(os.stat(str(destino)).st_mode) == 0o750
    assert stat.S_IMODE(os.stat(str(destino / "private_key.pem")).st_mode) == 0o600
    assert (destino / "public_key.pem").read_text().startswith("-----BEGIN PUBLIC KEY-----")


def test_opcoes_documentadas():
    """--output-dir, --force and --version exist on the command line."""
    mod = _carregar()
    args = mod.parse_args(["--output-dir", "/x", "--force"])
    assert args.output_dir == "/x" and args.force
    with pytest.raises(SystemExit):
        mod.parse_args(["--version"])
