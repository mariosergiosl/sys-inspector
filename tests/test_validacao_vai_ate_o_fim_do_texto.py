# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_validacao_vai_ate_o_fim_do_texto.py
# DESCRIPTION: [F-567] In Python "$" also accepts a line break at the end of the text.
#              In an identifier that goes to a Location header, the break ends the
#              headers early, and the security headers after it become body. A
#              validation ends in \Z.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import ast
import glob
import os

import pytest

from src.controllers import server_controller, tela_relatorios
from src.core import etiquetas, plano_coleta, provisionamento, taxii, vulndb
from src.exporters import stix

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Tela(object):
    """Records what the /relatorios screen answers."""
    def __init__(self, path):
        self.path, self.respostas, self.cabecalhos = path, [], []

    def _responde_erro(self, codigo, _texto):
        self.respostas.append(codigo)

    def send_response(self, codigo):
        self.respostas.append(codigo)

    def send_header(self, nome, valor):
        self.cabecalhos.append((nome, valor))

    def end_headers(self):
        pass


@pytest.mark.parametrize("host, codigo", [("abc", 302), ("abc%0A", 400), ("abc%0D%0AX-A:%20b", 400)])
def test_quebra_de_linha_no_host_do_relatorio_e_recusada(host, codigo):
    """FAILS on 2.0.3 with abc%0A: 302 and a Location with a line break."""
    chave = next(i.chave for i in tela_relatorios.catalogo.CATALOGO if i.rota_do_host and i.chave != "comparacao")
    tela = _Tela("/relatorios/abrir?r=%s&host=%s" % (chave, host))
    tela_relatorios.atender(tela, None, None)
    assert tela.respostas == [codigo]
    assert not any("\n" in valor for _nome, valor in tela.cabecalhos)


def _recusa(funcao, *args):
    try:
        return not funcao(*args)
    except ValueError:
        return True


@pytest.mark.parametrize("aceita, funcao", [
    ("standard", lambda v: server_controller.perfil_scap_pedido("/x?perfil=" + v.replace("\n", "%0A"), {}) == v),
    ("2026-12", server_controller.ServerHTTPHandler._RE_MES.match),
    ("2026-12-29", server_controller.ServerHTTPHandler._RE_DIA.match),
    ("lab", etiquetas._RE_TEXTO.match),
    ("10:30", lambda v: plano_coleta.proxima_hora(v, 0)),
    ("si_banco", provisionamento._identificador),
    ("2026-12-29T10:00:00Z", taxii._CARIMBO.match),
    ("T1059.004", stix.RE_TECNICA.match),
    ("39", lambda v: vulndb.produto_oval({"id": "fedora", "version_id": v}))])
def test_cada_validacao_recusa_a_quebra_no_fim(aceita, funcao):
    assert not _recusa(funcao, aceita)
    assert _recusa(funcao, aceita + "\n")


# Expressions that read a line or a stored text, and do not validate an input.
LEITURA = ("^(avaliacao (?:falhou|", "^(\\d+) de (\\d+) capturas;", "^(%s)(\\d+(", "^/proc/(\\d+)/mem$",
           "^<(script|style)", "^(.+?[.!?)]) (This", "^ld(-linux", "^-[abd-z]*c", "^(.*) \\((zerado", "^%s$")


def test_nenhuma_validacao_nova_termina_em_cifrao():
    achadas = []
    for pasta in ("controllers", "core", "exporters"):
        for arq in sorted(glob.glob(os.path.join(RAIZ, "src", pasta, "*.py"))):
            with open(arq, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read())
            for no in ast.walk(arvore):
                valor = getattr(no, "value", getattr(no, "s", None))
                if (isinstance(valor, str) and valor.startswith("^") and valor.endswith("$")
                        and not valor.startswith(LEITURA)):
                    achadas.append("%s:%d %s" % (os.path.basename(arq), no.lineno, valor))
    assert not achadas, "use \\Z: " + "; ".join(achadas)
