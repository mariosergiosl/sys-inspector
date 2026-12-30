# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/identidade_do_programa.py
# DESCRIPTION: Identity of a program file, equal to the one the probes read in the kernel (F-593).
#
#              The inode number alone repeats: every file system has its own, and so has every
#              subvolume of btrfs. The identity is (device, inode, generation):
#                device      the one of the superblock. stat() does not give it on btrfs, where
#                            each subvolume has a device of its own; mountinfo does.
#                generation  number the file system gives the inode when it creates it, which
#                            tells apart two subvolumes, and an inode number used again.
#                            None when the file system does not say it.
#
# NOTES:       Compatible with Python 3.6. References: proc(5) (mountinfo, fdinfo) and
#              ioctl_iflags(2), FS_IOC_GETVERSION.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import platform
import struct

BITS_DO_MENOR = 20              # MKDEV() of the kernel
# _IOR('v', 1, long): the direction bits are others on PowerPC.
FS_IOC_GETVERSION = ((0x40000000 if platform.machine().startswith("ppc") else 0x80000000)
                     | (struct.calcsize("l") << 16) | (ord("v") << 8) | 1)


def _dispositivo(fd, mountinfo):
    """Device of the superblock of an open file, as the kernel writes it, or None."""
    try:
        with open("/proc/self/fdinfo/%d" % fd, errors="replace") as f:
            montagem = dict(linha.split(":", 1) for linha in f if ":" in linha)["mnt_id"].strip()
        with open(mountinfo, errors="replace", newline="\n") as f:
            for linha in f:
                partes = linha.split(" ", 3)
                if partes[0] == montagem:
                    maior, menor = partes[2].split(":")
                    return (int(maior) << BITS_DO_MENOR) | int(menor)
    except (OSError, KeyError, ValueError, IndexError):
        pass
    return None


def _geracao(fd):
    try:
        import fcntl
        return struct.unpack_from("=I", fcntl.ioctl(fd, FS_IOC_GETVERSION, b"\0" * struct.calcsize("l")))[0]
    except (ImportError, OSError):
        return None


def identidade(caminho, mountinfo="/proc/self/mountinfo"):
    """
    (device, inode, generation, stat) of a file, or None when it cannot be read.

    PARAMETER mountinfo: of a process in the mount namespace where the file is.
    """
    try:
        fd = os.open(caminho, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        dispositivo = _dispositivo(fd, mountinfo)
        if dispositivo is None:
            dispositivo = (os.major(st.st_dev) << BITS_DO_MENOR) | os.minor(st.st_dev)
        return dispositivo, st.st_ino, _geracao(fd), st
    except OSError:
        return None
    finally:
        os.close(fd)


def mesmo_programa(a, b):
    """True when the two identities (device, inode, generation) are of the same file."""
    return bool(a and b and a[1]) and tuple(a[:2]) == tuple(b[:2]) and (a[2] is None or b[2] is None or a[2] == b[2])
