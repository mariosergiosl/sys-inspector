# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE:        src/core/linhas_de_texto.py
# DESCRIPTION: Lines of a configuration file as the program that uses it reads them
#              (F-828). splitlines(), strip() and the text mode of open() end a line or
#              skip a character where cron, sudo, sshd, PAM, glibc and the shell do not.
# AUTHOR:      Mario Luz
# NOTES:       Compatible with Python 3.6. Measured on 2026-12-30 on Ubuntu 24.04 and
#              Fedora 45: only the line feed ends a line. Text after a null, up to the
#              line feed, is ignored by cronie, sudo, sshd, PAM, modprobe and glibc.
# ==============================================================================
"""Lines of a text file, split where the program that uses the file splits them."""
import re

_RE_RESTO_DO_NULO = re.compile(r"\x00[^\n]*")


def ate_o_nulo(texto):
    """The text without what comes after a null in each line."""
    return _RE_RESTO_DO_NULO.sub("", texto or "")


def linhas_de_contas(texto):
    """
    Lines of passwd or shadow, without the ones glibc skips: blank and comments.

    glibc skips the spaces at the beginning and takes a line that stops at the group as an
    account: the fields that are missing are empty.
    """
    for linha in ate_o_nulo(texto).split("\n"):
        linha = linha.lstrip(" \t\r\x0b\x0c")
        if linha and not linha.startswith("#"):
            yield linha


def campos_da_conta(linha):
    """The seven fields of a line of passwd, or None when it is not an account."""
    campos = linha.split(":", 6)
    return campos + [""] * (7 - len(campos)) if len(campos) >= 4 else None
