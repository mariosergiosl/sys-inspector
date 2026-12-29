# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ===============================================================================
# FILE: src/probes/loader.py
# DESCRIPTION: Utility to load and prepare eBPF C source code.
#              Handles runtime variable replacement (like PID filtering).
#
# OPTIONS:
#
# PARAMETERS:
#
# AUTHOR: Mario Luz (Refactoring Sys-Inspector Project)
# CHANGELOG:
# ==============================================================================

import os

BTF_DO_KERNEL = "/sys/kernel/btf/vmlinux"


def definicoes_do_kernel(btf=BTF_DO_KERNEL):
    """
    #define lines about struct iov_iter, from the type names of the running kernel.
    A vendor kernel brings changes of newer ones under an old number (Enterprise
    Linux 9: 5.14 with the __iov of 6.4). "" without BTF: the version decides in the .c.
    """
    try:
        with open(btf, "rb") as f:
            tipos = f.read()
    except (IOError, OSError):
        return ""
    return "#define SI_IOV_NOVO %d\n#define SI_SO_VETOR %d\n" % (
        b"\0__iov\0" in tipos, b"\0ITER_UBUF\0" not in tipos)


def load_probe_source(probe_name="base_trace.c"):
    """
    Reads the C source file from the probes directory and prepares it for BCC.

    It performs necessary runtime replacements, such as injecting the current
    PID into the FILTER_PID macro to prevent the agent from tracing itself.

    Args:
        probe_name (str): Filename of the C source (default: base_trace.c).

    Returns:
        str: The complete, compiled-ready C source code.

    Raises:
        FileNotFoundError: If the .c file cannot be found.
    """
    # Determine absolute path relative to this module
    current_dir = os.path.dirname(os.path.abspath(__file__))
    source_path = os.path.join(current_dir, probe_name)

    if not os.path.exists(source_path):
        raise FileNotFoundError(f"eBPF source file not found: {source_path}")

    with open(source_path, 'r', encoding='utf-8') as f:
        source_code = f.read()

    # Runtime Injection: Ignore Own PID
    # We replace the C macro definition directly in the source string.
    # The replacement is checked: if the marker changes shape in the .c, the
    # replace changed nothing and the agent started tracing itself without warning
    # (every write to its own database became an event). A read error is raised to
    # the caller, instead of sys.exit(1) ending the agent from inside a
    # library (AUD-013).
    marcador = "#define FILTER_PID 00000"
    if source_code.count(marcador) != 1:
        raise ValueError("FILTER_PID marker not found exactly once in %s"
                         % source_path)
    current_pid = os.getpid()
    return source_code.replace(marcador,
                               "%s#define FILTER_PID %d" % (definicoes_do_kernel(), current_pid))
