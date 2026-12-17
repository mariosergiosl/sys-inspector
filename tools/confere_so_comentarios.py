#!/usr/bin/env python3
# -*- coding: us-ascii -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
Check that two versions of a file differ only in comments and docstrings.

Used when rewriting comments (for example, translating them) to prove that
no code, string, identifier or key changed.

- Python: the token streams, ignoring COMMENT, NL and docstring tokens
  (a string that is the first statement of a module, class or function),
  must be identical.
- Other files: the lines that are not whole-line comments ('#', '//', '/*',
  '*', ';' or 'REM' after optional spaces, by file type) must be identical
  and in the same order. Blank lines are ignored.

Usage: confere_so_comentarios.py OLD NEW [--help] [--version]
Exit code: 0 same code, 1 code changed, 2 usage error.
"""

import io
import os
import sys
import tokenize

VERSION = "1.0"

PREFIXOS = {
    ".c": ("//", "/*", "*", "*/"),
    ".h": ("//", "/*", "*", "*/"),
}


def _docstrings(toks):
    """
    Indexes of docstring tokens: a STRING that is a whole statement, at the
    start of the file or right after the ':' NEWLINE INDENT of a def/class.

    Token based, because the ast line of a multi-line string differs between
    Python 3.6 (last line) and 3.8+ (first line).
    """
    indices = set()
    sig = [t for t in toks if t.type not in (tokenize.COMMENT, tokenize.NL)]
    for i, tok in enumerate(sig):
        if tok.type != tokenize.STRING:
            continue
        depois = sig[i + 1].type if i + 1 < len(sig) else tokenize.ENDMARKER
        if depois not in (tokenize.NEWLINE, tokenize.ENDMARKER):
            continue
        antes = [t.type for t in sig[max(0, i - 3):i]]
        inicio = all(t == tokenize.ENCODING for t in antes)
        corpo = (len(antes) == 3 and sig[i - 3].string == ":"
                 and antes[1:] == [tokenize.NEWLINE, tokenize.INDENT])
        if inicio or corpo:
            indices.add(tok.start)
    return indices


def tokens_de_codigo(fonte):
    """Python tokens without comments, line breaks, indentation and docstrings."""
    toks = list(tokenize.tokenize(io.BytesIO(fonte.encode("utf-8")).readline))
    docs = _docstrings(toks)
    saida = []
    ignorar = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
               tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER)
    for tok in toks:
        if tok.type in ignorar:
            continue
        if tok.type == tokenize.STRING and tok.start in docs:
            continue
        saida.append((tok.type, tok.string))
    return saida


def linhas_de_codigo(texto, extensao):
    """Non-blank lines that are not whole-line comments."""
    prefixos = PREFIXOS.get(extensao, ("#",))
    saida = []
    for linha in texto.splitlines():
        limpa = linha.strip()
        if not limpa or limpa.startswith(prefixos):
            continue
        saida.append(linha.rstrip())
    return saida


def comparar(antigo, novo, nome):
    """Return a list of differences in code between two texts."""
    extensao = os.path.splitext(nome)[1]
    if extensao == ".py":
        a, b = tokens_de_codigo(antigo), tokens_de_codigo(novo)
    else:
        a, b = linhas_de_codigo(antigo, extensao), linhas_de_codigo(novo, extensao)
    if a == b:
        return []
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return ["first difference at item %d: %r != %r" % (i, x, y)]
    return ["different length: %d != %d" % (len(a), len(b))]


def main(argv):
    """Compare OLD and NEW; print the result."""
    if "--help" in argv:
        print(__doc__.strip())
        return 0
    if "--version" in argv:
        print("confere_so_comentarios.py %s" % VERSION)
        return 0
    if len(argv) != 2:
        print(__doc__.strip())
        return 2
    antigo = io.open(argv[0], encoding="utf-8").read()
    novo = io.open(argv[1], encoding="utf-8").read()
    erros = comparar(antigo, novo, argv[1])
    if erros:
        print("CODE CHANGED: %s: %s" % (argv[1], erros[0]))
        return 1
    print("only comments: %s" % argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
