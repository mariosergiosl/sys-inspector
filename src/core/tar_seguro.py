# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/tar_seguro.py
# DESCRIPTION: Leitura de tar com tetos e gravacao exclusiva de arquivo, usadas
#              pela copia de seguranca e pelo arquivamento frio: so membro
#              regular, quantidade e tamanho limitados, e arquivo novo criado
#              sem seguir link simbolico e sem bits especiais no modo.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

# Tetos padrao: cobrem com folga o banco do laboratorio (cerca de 320 MB) e o
# maior arquivo frio medido (538 capturas).
MAXIMO_DE_MEMBROS = 200000
TETO_DO_MEMBRO = 8 * 1024 * 1024 * 1024
TETO_DO_MANIFESTO = 64 * 1024 * 1024


class ErroDeTar(ValueError):
    """Membro ausente, nao regular, grande demais, ou tar com membros demais."""


def conferir_membros(tar, maximo=MAXIMO_DE_MEMBROS):
    """Recusa tar com mais membros que o maximo ou com membro nao regular."""
    membros = 0
    for info in tar:
        membros += 1
        if membros > maximo:
            raise ErroDeTar("Arquivo com mais de %d membros." % maximo)
        if not info.isfile():
            raise ErroDeTar("Membro que nao e arquivo regular: %s" % info.name)
    return membros


def ler_membro(tar, nome, teto=TETO_DO_MEMBRO):
    """Conteudo de um membro regular, com teto de tamanho."""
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
    # Le o tamanho declarado (ja dentro do teto): read(teto + 1) faz o Python
    # 3.6 reservar o teto inteiro na memoria (MemoryError com 8 GB).
    dado = tar.extractfile(info).read(info.size)
    if len(dado) != info.size or len(dado) > teto:
        raise ErroDeTar("Membro maior que o teto (%d bytes): %s" % (teto, nome))
    return dado


def gravar_exclusivo(caminho, dado, modo=0o600):
    """
    Cria o arquivo (falha se ja existir, sem seguir link simbolico) ja com o
    modo final sem setuid, setgid nem sticky, e grava o conteudo.
    """
    modo = int(modo) & 0o777
    bandeiras = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    fd = os.open(caminho, bandeiras, modo)
    try:
        with os.fdopen(fd, "wb") as arq:
            fd = None
            # Modo final pelo descritor, antes de fechar: sem janela em que o
            # caminho possa ser trocado entre o fechamento e o chmod.
            if hasattr(os, "fchmod"):
                os.fchmod(arq.fileno(), modo)
            arq.write(dado)
    finally:
        if fd is not None:
            os.close(fd)
    if not hasattr(os, "fchmod"):
        os.chmod(caminho, modo)
