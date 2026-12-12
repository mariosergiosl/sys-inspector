# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/tar_seguro.py
# DESCRIPTION: Tar reading with ceilings and exclusive file writing, used
#              by the backup and by cold archiving: only regular
#              members, limited count and size, and a new file created
#              without following a symbolic link and without special bits in the mode.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

# Default ceilings: they cover with room to spare the lab database (about 320 MB) and the
# largest measured cold archive (538 captures).
MAXIMO_DE_MEMBROS = 200000
TETO_DO_MEMBRO = 8 * 1024 * 1024 * 1024
TETO_DO_MANIFESTO = 64 * 1024 * 1024


class ErroDeTar(ValueError):
    """Member missing, not regular, too large, or a tar with too many members."""


def conferir_membros(tar, maximo=MAXIMO_DE_MEMBROS):
    """Refuses a tar with more members than the maximum or with a non-regular member."""
    membros = 0
    for info in tar:
        membros += 1
        if membros > maximo:
            raise ErroDeTar("Arquivo com mais de %d membros." % maximo)
        if not info.isfile():
            raise ErroDeTar("Membro que nao e arquivo regular: %s" % info.name)
    return membros


def ler_membro(tar, nome, teto=TETO_DO_MEMBRO):
    """Content of a regular member, with a size ceiling."""
    try:
        info = tar.getmember(nome)
    except KeyError:
        raise ErroDeTar("Membro ausente: %s" % nome)
    if not info.isfile():
        raise ErroDeTar("Membro que nao e arquivo regular: %s" % nome)
    if info.size < 0:
        raise ErroDeTar("Membro com tamanho negativo: %s" % nome)
    if info.size > teto:
        raise ErroDeTar("Membro maior que o teto (%d bytes): %s" % (teto, nome))
    # Reads the declared size (already within the ceiling): read(ceiling + 1) makes Python
    # 3.6 reserve the whole ceiling in memory (MemoryError with 8 GB).
    dado = tar.extractfile(info).read(info.size)
    if len(dado) != info.size or len(dado) > teto:
        raise ErroDeTar("Membro maior que o teto (%d bytes): %s" % (teto, nome))
    return dado


def blocos_do_membro(tar, nome, teto=TETO_DO_MEMBRO, bloco=1 << 20):
    """
    [REV-007] Content of a regular member in blocks, with the same checks as
    ler_membro: the caller never holds the whole member in memory.
    """
    try:
        info = tar.getmember(nome)
    except KeyError:
        raise ErroDeTar("Membro ausente: %s" % nome)
    if not info.isfile():
        raise ErroDeTar("Membro que nao e arquivo regular: %s" % nome)
    if info.size < 0 or info.size > teto:
        raise ErroDeTar("Membro maior que o teto (%d bytes): %s" % (teto, nome))
    origem = tar.extractfile(info)
    falta = info.size
    while falta > 0:
        dado = origem.read(min(bloco, falta))
        if not dado:
            raise ErroDeTar("Membro menor que o declarado: %s" % nome)
        falta -= len(dado)
        yield dado


def gravar_exclusivo(caminho, dado, modo=0o600):
    """
    Creates the file (fails if it already exists, without following a symbolic link) already with the
    final mode without setuid, setgid or sticky, and writes the content.
    """
    gravar_exclusivo_em_blocos(caminho, (dado,), modo)


def gravar_exclusivo_em_blocos(caminho, blocos, modo=0o600):
    """
    gravar_exclusivo for content that arrives in blocks (REV-007). Returns the
    SHA-256 of what was written.
    """
    import hashlib
    resumo = hashlib.sha256()
    modo = int(modo) & 0o777
    bandeiras = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    fd = os.open(caminho, bandeiras, modo)
    try:
        with os.fdopen(fd, "wb") as arq:
            fd = None
            # Final mode through the descriptor, before closing: no window in which the
            # path could be swapped between the close and the chmod.
            if hasattr(os, "fchmod"):
                os.fchmod(arq.fileno(), modo)
            for dado in blocos:
                resumo.update(dado)
                arq.write(dado)
    finally:
        if fd is not None:
            os.close(fd)
    if not hasattr(os, "fchmod"):
        os.chmod(caminho, modo)
    return resumo.hexdigest()
