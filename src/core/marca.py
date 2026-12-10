# -*- coding: us-ascii -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
Visual identity of the panel and of the HTML reports: favicon, geometric
mark and mascot.

The images live in src/core/marca_ativos.py (generated from
docs/assets/branding/ by tools/gera_marca.py). Panel pages point the
favicon at /favicon.ico, served without login; exported reports carry the
favicon and the mark inline (data: URI), so they stay self-contained
offline and within the CSP (img-src 'self' data:).
"""

import base64

from src.core import marca_ativos

# Route name -> asset served by the panel without login.
ROTAS_PUBLICAS = {
    "/favicon.ico": "FAVICON_ICO",
    "/favicon-32.png": "FAVICON_32",
}

LINK_ICONE_PAINEL = ("<link rel='icon' href='/favicon.ico' sizes='any'>"
                     "<link rel='icon' type='image/png' href='/favicon-32.png'>")


def _ativo(nome):
    """(mime, sha256, base64) of an asset by constant name."""
    mime, sha, partes = getattr(marca_ativos, nome)
    return mime, sha, "".join(partes)


def conteudo(nome):
    """(mime, bytes) of an asset."""
    mime, _, texto = _ativo(nome)
    return mime, base64.b64decode(texto)


def data_uri(nome):
    """data: URI of an asset."""
    mime, _, texto = _ativo(nome)
    return "data:%s;base64,%s" % (mime, texto)


def link_icone_embutido():
    """Favicon link with the 32 px PNG inline, for self-contained reports."""
    return "<link rel='icon' type='image/png' href='%s'>" % data_uri("FAVICON_32")


def simbolo(tamanho=46):
    """Geometric mark, inline, to the left of the two title lines."""
    return ("<img class='marca-simbolo' src='%s' alt='Sys-Inspector' width='%d' height='%d' "
            "style='width:%dpx;height:%dpx;flex:0 0 auto;margin-right:12px;vertical-align:middle'>"
            % (data_uri("MARCA_64"), tamanho, tamanho, tamanho, tamanho))


def mascote(tamanho=120):
    """Mascot, inline, centered above the login form."""
    return ("<img class='marca-mascote' src='%s' alt='Sys-Inspector' width='%d' "
            "style='display:block;width:%dpx;height:auto;margin:0 auto 10px'>"
            % (data_uri("MASCOTE"), tamanho, tamanho))
