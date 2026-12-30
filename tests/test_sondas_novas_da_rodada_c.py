# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sondas_novas_da_rodada_c.py
# DESCRIPTION: Rest of round C: execve arguments (C-168), name of the file
#              removed or renamed (F-202, F-207), file time change, truncate
#              and special file (C-170), event fields with explicit meaning
#              (F-211), strict DNS name (C-136), and the double attach of the
#              kprobe__ functions found while measuring.
#
#              The kernel side was measured on the .161 host, kernel 6.4
#              (backlog, items of the round C block); here the parsing, the
#              contract and the source rules are measured.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import io
import os
import re
import struct

import pytest

from src.core import eventfmt as F

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _c():
    return io.open(os.path.join(RAIZ, "src/probes/base_trace.c"), encoding="utf-8").read()


# ------------------------------------------------------------------------------
# Fields of the new events
# ------------------------------------------------------------------------------
def test_argumentos_juntados_e_corte_marcado():
    args = [b"-la\0lixo", b"/etc/x\0", b"", b"um"]
    assert F.junta_argumentos(args) == "-la /etc/x um"
    assert F.junta_argumentos([b"a", b"b", b"c", b"d"], mais=1) == "a b c d ..."
    assert F.junta_argumentos([]) == ""


def _removido(nome, *pastas):
    return nome.ljust(F.TAMANHO_DO_NOME, b"\0") + b"".join(p.ljust(32, b"\0") for p in pastas)


def test_caminho_do_arquivo_apagado():
    """[F-700] The folders come nearest first; the mount point is added when the walk reached the root."""
    assert F.caminho_da_remocao(_removido(b"auth.log\0resto", b"log"), 2, lambda c: "/var" + c) == "/var/log/auth.log"
    assert F.caminho_da_remocao(_removido(b"x"), 2, str) == "/x"
    assert F.caminho_da_remocao(_removido(b"shadow", b"etc"), 2 | 8, lambda c: "nao") == "/etc/shadow"
    assert F.caminho_da_remocao(_removido(b"", b"pasta"), 2, str) == ""
    fundo = _removido(b"f", b"d", b"c", b"b", b"a")
    assert F.caminho_da_remocao(fundo, 2 | 4, lambda c: "nao") == ".../a/b/c/d/f"


def test_ponto_de_montagem_pelo_dispositivo(tmp_path):
    """[F-700] Subvolumes, bind mounts, a space in the name, and a device with no mount in the host."""
    from src.core.montagens import Montagens
    tabela = tmp_path / "mountinfo"
    tabela.write_text("20 1 0:35 /@ / rw - btrfs /dev/vda2 rw\n"
                      "21 20 0:35 /@/var /var rw - btrfs /dev/vda2 rw\n"
                      "22 20 8:1 / /mnt/dois\\040nomes rw - ext4 /dev/sda1 rw\n"
                      "23 20 8:1 / /mnt/dois\\040nomes/longe rw - ext4 /dev/sda1 rw\n")
    m = Montagens((str(tmp_path / "ausente"), str(tabela)))
    assert m.no_host(35, "/@/var/log/x") == "/var/log/x"
    assert m.no_host(35, "/@/etc/x") == "/etc/x"
    assert m.no_host(35, "/@variavel/x") == ".../@variavel/x"
    assert m.no_host(8 << 20 | 1, "/a/x") == "/mnt/dois nomes/a/x"
    assert m.no_host(99, "/a/x") == ".../a/x"


@pytest.mark.parametrize("modo, tipo", [
    (0o010644, "fifo"), (0o020600, "dispositivo de caractere"),
    (0o060600, "dispositivo de bloco"), (0o140755, "socket"), (0o100644, "arquivo comum"),
])
def test_tipo_do_arquivo_especial(modo, tipo):
    assert F.descreve_mknod("/tmp/x", modo) == "/tmp/x (%s)" % tipo


def test_truncate_zerado_cortado_e_por_descritor():
    assert F.descreve_truncate("/var/log/auth.log", 0) == "/var/log/auth.log (zerado)"
    assert F.descreve_truncate("/x", 10) == "/x (cortado para 10 bytes)"
    assert F.descreve_truncate("", 0, fd=3) == "descritor 3 (zerado)"


class _Evento(ctypes.Structure):
    """Same field names as the event_data_t the engine reads."""
    _fields_ = [("filename", ctypes.c_char * 256), ("prio", ctypes.c_int),
                ("valor", ctypes.c_uint64)]


def test_motor_le_o_filename_inteiro_e_monta_o_alvo():
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc")
    ev = _Evento()
    bruto = _removido(b"auth.log", b"log")
    ctypes.memmove(ctypes.addressof(ev), bruto, len(bruto))
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    assert motor._texto_do_evento(ev, "U", "auth.log") == ".../log/auth.log"
    ev2 = _Evento(filename=b"", prio=3, valor=0)
    assert motor._texto_do_evento(ev2, "J", "") == "descritor 3 (zerado)"
    assert motor._texto_do_evento(ev2, "H", "") == "descritor 3"
    ev3 = _Evento(filename=b"/tmp/f", prio=0, valor=0o010644)
    assert motor._texto_do_evento(ev3, "V", "/tmp/f") == "/tmp/f (fifo)"


# ------------------------------------------------------------------------------
# Contract: signals, badges, detail rows, markers
# ------------------------------------------------------------------------------
def test_sinais_novos_no_contrato():
    from src.core import risk, badges
    from src.exporters.html_report import _PROBE_SIGNAL_ROWS
    chaves = {c for _b, c, _r, _s, _e in risk.SINAIS}
    for chave in ("time_change", "file_truncated", "special_file"):
        assert chave in chaves
    for tag in ("TIME_CHANGE", "FILE_TRUNCATED", "SPECIAL_FILE"):
        assert tag in badges.TAG_MAP
    icones = [v[0] for v in badges.TAG_MAP.values()]
    assert len(icones) == len(set(icones)), "icone repetido"
    bits = [b for b, *_ in risk.SINAIS]
    assert len(bits) == len(set(bits))
    campos = {c for c, *_ in _PROBE_SIGNAL_ROWS}
    assert {"time_changes", "truncations", "special_files"} <= campos
    modos = dict((c, m) for c, _r, m, _k in _PROBE_SIGNAL_ROWS)
    assert modos["files_deleted"] == "count_with_args:deleted_names"


def test_listas_novas_viram_marca_e_bit():
    pt = pytest.importorskip("src.collectors.process_tree",
                             reason="process_tree importa pwd (so Linux)")
    ProcessTree, ProcessNode = pt.ProcessTree, pt.ProcessNode
    t = ProcessTree()
    n = ProcessNode(10, 1, "touch", 0)
    n.time_changes = ["/etc/passwd"]
    n.truncations = ["/var/log/auth.log (zerado)"]
    n.special_files = ["/tmp/x (dispositivo de bloco)"]
    t.nodes[10] = n
    t.aggregate_stats()
    for tag in ("TIME_CHANGE", "FILE_TRUNCATED", "SPECIAL_FILE"):
        assert tag in n.context_tags
    assert n.anomaly_score & (33554432 | 67108864 | 134217728) == 33554432 | 67108864 | 134217728


def test_caminho_interno_do_execve_nao_vai_na_captura():
    pt = pytest.importorskip("src.collectors.process_tree",
                             reason="process_tree importa pwd (so Linux)")
    ProcessTree, ProcessNode = pt.ProcessTree, pt.ProcessNode
    t = ProcessTree()
    n = ProcessNode(10, 1, "/usr/bin/ls -la", 0)
    n._exec_caminho = "/usr/bin/ls"
    n.exec_args = "-la"
    t.nodes[10] = n
    d = t.to_json()[10]
    assert "_exec_caminho" not in d and d["exec_args"] == "-la"


def test_tipos_novos_entre_os_de_seguranca():
    from src.core import vigilancia as V
    for tipo in "HJV":
        assert tipo in V.TIPOS_SEGURANCA and tipo in V.NOME_DO_TIPO


# ------------------------------------------------------------------------------
# Rules of the probe code
# ------------------------------------------------------------------------------
def test_nenhuma_funcao_com_prefixo_de_anexacao_automatica():
    """FAILS on 05ff650: BCC attached by itself and the engine again; each event doubled."""
    c = _c()
    assert not re.findall(r"^int (kprobe__|kretprobe__)\w+\(", c, re.M)


def test_toda_funcao_de_sonda_do_c_e_anexada_pelo_motor():
    """Without automatic attachment, a function forgotten in the engine would never fire."""
    c = _c()
    # C-025: the attachment lives in the probe engine (src/probes/backend.py).
    motor = io.open(os.path.join(RAIZ, "src/probes/backend.py"), encoding="utf-8").read()
    for nome in re.findall(r"^int (si_k[pr]_\w+|syscall__\w+)\(", c, re.M):
        assert '"%s"' % nome in motor, nome


def test_estrutura_do_evento_cabe_na_pilha_da_sonda():
    """The event_data_t stays small, in its per-CPU area; the arguments go in their own channel."""
    c = _c()
    corpo = c[c.index("struct event_data_t {"):]
    corpo = corpo[:corpo.index("};")]
    assert "args[" not in corpo and "pasta[" not in corpo
    assert "BPF_PERCPU_ARRAY(args_rascunho" in c and "BPF_PERF_OUTPUT(args_events)" in c


def test_campo_valor_no_lugar_do_mem_vsz():
    """F-211: mount flags and mprotect length with a field of their own name."""
    c = _c()
    assert "data->mem_vsz = (u64)flags" not in c and "data->mem_vsz = (u64)tamanho" not in c
    assert "data->valor = (u64)flags;" in c and "data->valor = (u64)tamanho;" in c


def test_dentry_do_unlink_pela_versao_do_kernel():
    c = _c()
    corpo = c[c.index("int si_kp_vfs_unlink("):]
    corpo = corpo[:corpo.index("\n}\n")]
    assert "KERNEL_VERSION(5,12,0)" in corpo
    assert "PT_REGS_PARM3(ctx)" in corpo and "PT_REGS_PARM2(ctx)" in corpo


# ------------------------------------------------------------------------------
# C-136: DNS estrito
# ------------------------------------------------------------------------------
def _consulta(*rotulos):
    cabecalho = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    corpo = b"".join(bytes([len(r)]) + r for r in rotulos) + b"\0" + b"\0\1\0\1"
    return cabecalho + corpo


def test_dns_valido_continua_lido():
    assert F.nome_dns(_consulta(b"api", b"exemplo", b"com")) == "api.exemplo.com"
    assert F.nome_dns(_consulta(b"_ldap", b"_tcp", b"lab")) == "_ldap._tcp.lab"


@pytest.mark.parametrize("rotulo", [b"exemplo\xff", b"a\x01b", b"com espaco", b"\x7f"])
def test_dns_com_byte_invalido_e_recusado(rotulo):
    """FAILS on 05ff650: it became 'exemplo?', a domain that does not exist."""
    assert F.nome_dns(_consulta(rotulo, b"com")) is None
