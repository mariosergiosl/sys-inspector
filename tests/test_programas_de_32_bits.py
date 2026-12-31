# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_programas_de_32_bits.py
# DESCRIPTION: Syscalls made by 32-bit programs, which enter the kernel through the __ia32_* functions (review of
# 2026-12-29): the entries chosen from the kernel symbols, and, as root, the same actions made by a 64-bit and by a
# 32-bit program, each recorded with its arguments by the CO-RE and by the BCC engine.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import platform
import shutil
import subprocess
import time

import pytest

from src.probes import backend

# Call number of each action in the 32-bit table (arch/x86/entry/syscalls/syscall_32.tbl), arguments, and what the
# event must carry: (letter, text in the file name or None, valor or None).
ACOES_DE_32_BITS = (
    ("memfd_create", 356, ("nome", 0), ("G", "marca32", None)),
    ("chmod", 15, ("alvo", 0o4755), ("F", "alvo", 0o4755)),
    ("truncate", 92, ("alvo", 7), ("J", "alvo", 7)),
    ("truncate64", 193, ("alvo", 5, 1), ("J", "alvo", (1 << 32) + 5)),
    ("ftruncate64", 194, (99, 3, 2), ("J", None, (2 << 32) + 3)),
    ("mknod", 14, ("fifo", 0o10600, 0), ("V", "fifo", 0o10600)),
    ("open", 5, ("alvo", 0), ("O", "alvo", None)),
    ("openat", 295, (-100, "alvo", 0), ("O", "alvo", None)),
    ("mprotect", 125, (0, 4096, 5), ("Z", None, 4096)),
    ("ptrace", 26, (16, 999999, 0), ("P", None, None)),
    ("setns", 346, (-1, 0), ("C", None, None)),
    ("bpf", 357, (77, 0, 0), ("B", None, None)),
    ("utimensat", 320, (-100, "alvo", 0, 0), ("H", "alvo", None)),
    ("socketcall", 102, (2, "chamada"), ("L", None, None)),
    ("move_mount", 429, (-1, "nome", -100, "ponto", 0x10), ("T", "ponto32", 0x10)),
    ("mount_setattr", 442, (-100, "opcoes", 0, "atributos", 32), ("T", "opcoes32", 0x200001)),
    ("fsconfig", 431, (-1, 7, 0, 0, 0), ("T", "", 0)),
    ("utime", 30, ("data1", 0), ("H", "data_a", None)),
    ("utimes", 271, ("data2", 0), ("H", "data_b", None)),
    ("futimesat", 299, (-100, "data3", 0), ("H", "data_c", None)),
    ("pkey_mprotect", 380, (0, 12288, 5, -1), ("Z", None, 12288)),
    # CLONE_NEWNS with CLONE_FS: refused after the probe saw it, so no other program is born.
    ("clone", 120, (0x20200, 0, 0, 0, 0), ("C", None, 0x20200)),
    ("clone3", 435, ("filho", 64), ("C", None, 0x4020200)),
)


def test_entradas_escolhidas_pelos_simbolos_do_kernel():
    linhas = ["0000000000000000 T __ia32_sys_chmod", "0000000000000000 T __ia32_sys_execve",
              "0000000000000000 T __ia32_compat_sys_execve", "0000000000000000 T __ia32_compat_sys_x86_truncate64",
              "0000000000000000 T __ia32_sys_utimensat_time32", "0000000000000000 T __ia32_sys_getpid",
              "0000000000000000 t __ia32_sys_mount [outro]"]
    assert sorted(backend.entradas_de_32_bits(lambda: linhas)) == sorted([
        ("si_32_chmod", "__ia32_sys_chmod"), ("si_32_execve", "__ia32_sys_execve"),
        ("si_32_execve", "__ia32_compat_sys_execve"), ("si_32_truncate64", "__ia32_compat_sys_x86_truncate64"),
        ("si_32_utimensat", "__ia32_sys_utimensat_time32"), ("si_32_mount", "__ia32_sys_mount")])
    assert backend.entradas_de_32_bits(lambda: ["0000000000000000 T __x64_sys_chmod"]) == []


def _programa(pasta):
    """32-bit program, without a C library, that makes every action and then execve with arguments."""
    regs = ("ebx", "ecx", "edx", "esi", "edi")
    textos = {"nome": "marca32", "alvo": pasta + "/alvo", "fifo": pasta + "/fifo", "prog": "/bin/true",
              "ponto": "/ponto32", "opcoes": "/opcoes32", "data1": "/data_a", "data2": "/data_b", "data3": "/data_c",
              "a1": "um", "a2": "dois", "a3": "tres", "a4": "quatro", "a5": "cinco"}
    s = ".globl _start\n.data\n" + "".join('%s: .asciz "%s"\n' % par for par in sorted(textos.items()))
    # sockaddr_in: AF_INET, port 4660 (0x1234), address 127.0.0.1.
    s += (".balign 8\nende: .short 2\n.byte 0x12,0x34,127,0,0,1\n.zero 8\nchamada: .long 99, ende, 16\n"
          "atributos: .quad 0x200001, 0, 0, 0\nfilho: .quad 0x4020200, 0, 0, 0, 0, 0, 0, 0\n"
          "argv: .long prog, a1, a2, a3, a4, a5, 0\n.text\n_start:\n"
          "  movb a1, %al\n  movb nome, %al\n  movb argv, %al\n")   # the pages in memory: a probe cannot wait

    def chama(numero, args):
        partes = ["mov $%s, %%%s" % (a, r) for a, r in zip(args, regs)]
        return "  " + "\n  ".join(partes + ["mov $%d, %%eax" % numero, "int $0x80"]) + "\n"
    for _nome, numero, args, _e in ACOES_DE_32_BITS:
        s += chama(numero, args)
    s += chama(11, ("prog", "argv", 0)) + chama(1, (1,))
    base = os.path.join(pasta, "x32")
    with open(base + ".s", "w") as arq:
        arq.write(s)
    subprocess.check_call(["as", "--32", "-o", base + ".o", base + ".s"])
    subprocess.check_call(["ld", "-m", "elf_i386", "-o", base, base + ".o"])
    return base


def _motor(nome):
    if nome == "core":
        from src.probes.backend_core import BackendCore, disponivel
        pode, motivo = disponivel()
        if not pode:
            pytest.skip("CO-RE: " + motivo)
        return BackendCore(log=lambda *_a: None)
    pytest.importorskip("bcc")
    return backend.BackendBcc(log=lambda *_a: None)


@pytest.mark.skipif(platform.machine() != "x86_64" or not hasattr(os, "geteuid") or os.geteuid() != 0,
                    reason="loading probes needs root on x86_64")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_acoes_de_um_programa_de_32_bits_sao_gravadas(tmp_path, nome):
    if not shutil.which("as") or not shutil.which("ld"):
        pytest.skip("binutils missing")
    if not backend.entradas_de_32_bits():
        pytest.skip("this kernel runs no 32-bit program")
    pasta = str(tmp_path)
    open(pasta + "/alvo", "w").close()
    programa = _programa(pasta)
    try:
        subprocess.call([programa])
    except OSError as exc:      # CONFIG_IA32_EMULATION_DEFAULT_DISABLED, as on SLES 16.1
        pytest.skip("this kernel refuses 32-bit programs: %s" % exc)
    os.remove(pasta + "/fifo")
    eventos, argumentos = collections.defaultdict(list), collections.defaultdict(list)
    b = _motor(nome)
    b.carregar()
    try:
        b.abrir_canais({
            "events": lambda e: eventos[e.pid].append(
                (e.type_id.decode(), e.filename.split(b"\0")[0].decode("utf-8", "replace"), int(e.valor),
                 int(e.dport), int(e.inspector_pid))),
            "args_events": lambda e: argumentos[e.pid].append(
                ([bytes(b.bytes_do_campo(e, "args", 192))[i * 48:(i + 1) * 48].split(b"\0")[0].decode()
                  for i in range(4)], int(e.mais), int(e.via_fd)))}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        p = subprocess.Popen([programa])
        p.wait()
        fim = time.time() + 5
        while time.time() < fim and len(argumentos[p.pid]) < 4:
            b.sondar(100)
        for _ in range(5):
            b.sondar(50)
    finally:
        b.descarregar()
    vistos = eventos[p.pid]
    faltam = [acao for acao, _n, _a, (letra, texto, valor) in ACOES_DE_32_BITS
              if not [e for e in vistos if e[0] == letra and (texto is None or texto in e[1])
                      and (valor is None or e[2] == valor)]]
    assert faltam == [], vistos
    assert [e for e in vistos if e[0] == "E" and e[1] == "/bin/true"]
    # The start of the program itself, and its execve: what each one asked (via 0) and what the new program
    # got (via 2, up to 8 arguments). In BCC there is one buffer for each CPU, and they may arrive in
    # another order; the agent pairs them by the time of the kernel.
    quatro = ["um", "dois", "tres", "quatro"]
    vazio, quatro = [""] * 4, ["um", "dois", "tres", "quatro"]
    assert sorted(argumentos[p.pid]) == [(vazio, 0, 0), (vazio, 0, 2), (quatro, 0, 2), (quatro, 1, 0)]
    assert [e for e in vistos if e[0] == "L"][0][3] == 0x3412       # the port, in network order
    assert [e for e in vistos if e[0] == "P"][0][4] == 999999
    # Each call is recorded once: a kernel with two entries of the same name uses one.
    assert len([e for e in vistos if e[0] == "G"]) == 1


def test_estrutura_do_kernel_que_o_bcc_nao_conhece(tmp_path, monkeypatch):
    """
    2026-12-29: on SLES 16.1 no BCC program compiled ("incomplete type 'struct bpf_task_work'"):
    the kernel uses it and the uapi/linux/bpf.h that BCC 0.36.0 carries does not have it.
    """
    from src.probes import loader
    btf, bcc = tmp_path / "vmlinux", tmp_path / "libbcc.so.0"

    def _falta(tipos, biblioteca):
        btf.write_bytes(tipos)
        bcc.write_bytes(biblioteca)
        return loader.estrutura_que_falta(str(btf), str(bcc))
    assert "struct bpf_task_work {" in _falta(b"\0bpf_task_work\0", b"struct bpf_timer")
    assert _falta(b"\0bpf_task_work\0", b"struct bpf_task_work") == "", "twice does not compile either"
    assert _falta(b"\0bpf_timer\0", b"struct bpf_timer") == ""
    assert _falta(b"\0bpf_task_work\0", b"") == ""
    assert loader.estrutura_que_falta(str(btf), str(tmp_path / "ausente")) == ""
    monkeypatch.setattr(loader, "estrutura_que_falta", lambda: "struct bpf_task_work {};\n")
    fonte = loader.load_probe_source()
    assert fonte.index("struct bpf_task_work {") < fonte.index("#include"), "before the headers that use it"


def test_campos_do_kernel_vem_dos_tipos_e_nao_so_da_versao(tmp_path):
    """
    2026-12-29: the BCC engine did not compile on Rocky Linux 9.9, whose kernel 5.14 has
    the __iov member of 6.4 ("no member named 'iov' in 'struct iov_iter'").
    """
    from src.probes import loader
    btf = tmp_path / "vmlinux"
    btf.write_bytes(b"\0iov_iter\0__iov\0ITER_UBUF\0start_boottime\0")
    texto = "#define SI_IOV_NOVO %d\n#define SI_SO_VETOR %d\n#define SI_INICIO_NOVO %d\n"
    assert loader.definicoes_do_kernel(str(btf)) == texto % (1, 0, 1)
    btf.write_bytes(b"\0iov_iter\0iov\0")
    assert loader.definicoes_do_kernel(str(btf)) == texto % (0, 1, 0)
    assert loader.definicoes_do_kernel(str(tmp_path / "ausente")) == ""
    fonte = loader.load_probe_source()
    trecho = fonte[fonte.index("*ponteiro_do_msg_iter("):]
    assert "LINUX_VERSION_CODE" not in trecho[:trecho.index("\n}")]
