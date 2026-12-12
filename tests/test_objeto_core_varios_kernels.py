"""
The CO-RE object compiles and loads on kernels from 5.15 to 7.3 and with clang 15 to 23.

Defects measured on 2026-12-08 on the lab VMs (packages for several distributions):
- Amazon Linux 2023 (kernel 6.1) and Oracle Linux UEK7 (5.15): vmlinux.h has neither msg_iter.__iov (Linux 6.4) nor
ITER_UBUF (Linux 6.0), and citing those names directly prevents compilation;
- Oracle Linux 9: the libbpf-devel outside CodeReady is 0.6.0, without BPF_KPROBE_SYSCALL;
- Fedora 45 (clang 23): the 512-byte memset on a field with alignment 2 becomes an external call to memset, and the
object stops loading.
"""

import io
import os
import re
import shutil
import subprocess

import pytest

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
CORE = os.path.join(RAIZ, "src", "probes", "core")


def _fonte():
    """Reads the source of the CO-RE probes."""
    with io.open(os.path.join(CORE, "base_trace.bpf.c"), encoding="utf-8") as arq:
        return arq.read()


def test_nomes_de_kernel_novo_so_por_flavor_local():
    fonte = _fonte()
    assert "msg_iter.__iov" not in fonte
    assert "enum iter_type," not in fonte
    assert re.search(r"struct iov_iter___new \{\s*void \*__iov;", fonte)
    assert re.search(r"enum iter_type___ubuf \{\s*ITER_UBUF___ubuf", fonte)
    assert fonte.count("bpf_core_enum_value_exists(enum iter_type___ubuf, ITER_UBUF___ubuf)") == 2


def test_sem_memset_em_campo_desalinhado_do_evento_tls():
    fonte = _fonte()
    assert "__builtin_memset(ev->payload" not in fonte
    assert "__builtin_memset(ev, 0, sizeof(*ev));" in fonte


def test_spec_exige_libbpf_1_0_para_construir():
    with io.open(os.path.join(RAIZ, "sys-inspector.spec"), encoding="utf-8") as arq:
        assert "BuildRequires:  libbpf-devel >= 1.0" in arq.read()


@pytest.mark.skipif(not (shutil.which("clang") and shutil.which("llvm-nm")
                         and os.path.exists("/sys/kernel/btf/vmlinux")
                         and (shutil.which("bpftool") or os.path.exists("/usr/sbin/bpftool"))),
                    reason="precisa de clang, llvm-nm, bpftool e BTF do kernel")
def test_objeto_compilado_sem_simbolo_externo(tmp_path):
    """The only accepted external symbol is LINUX_HAS_SYSCALL_WRAPPER, which libbpf resolves."""
    dest = str(tmp_path / "core")
    shutil.copytree(CORE, dest, ignore=shutil.ignore_patterns("*.o", "vmlinux.h"))
    bpftool = shutil.which("bpftool") or "/usr/sbin/bpftool"
    subprocess.check_call(["make", "-s", "-C", dest, "BPFTOOL=" + bpftool],
                          stdout=subprocess.DEVNULL)
    saida = subprocess.check_output(["llvm-nm", os.path.join(dest, "base_trace.bpf.o")],
                                    universal_newlines=True)
    externos = sorted(ln.split()[-1] for ln in saida.splitlines() if " U " in ln)
    assert externos == ["LINUX_HAS_SYSCALL_WRAPPER"]
