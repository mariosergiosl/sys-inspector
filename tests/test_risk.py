# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_risk.py
# DESCRIPTION: Reading anomaly_score as a bit field.
#
# WHY: The test that matters here is not the formatting one, it is the INVERSION one: while the score was read as a
# magnitude, a defunct process was worth more than a deleted binary running from /dev/shm. The cases below lock that
# relation.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core import risk
from src.core.findings import (SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH,
                               SEV_CRITICAL)


# ------------------------------------------------------------------------------
# THE TABLE MUST NOT DIVERGE FROM THE SOURCE
# ------------------------------------------------------------------------------
def test_bits_batem_com_o_coletor():
    """
    The bits declared here are the same ones the collector assigns.

    Two lists of the same fact diverging silently have already cost dearly in this project more than once. This test
    is the
    lock: changing the collector without changing the reading breaks here, and not in someone's report.
    """
    pt = pytest.importorskip("src.collectors.process_tree")

    origem = {
        "unsafe_lib": pt.SCORE_UNSAFE_LIB,
        "unsafe_exec": pt.SCORE_MALWARE,
        "net_tool": pt.SCORE_NET_TOOL,
        "deleted_exe": pt.SCORE_DELETED,
        "inspector": pt.SCORE_INSPECTOR,
        "gpu_miner": pt.SCORE_GPU,
        "net_error": pt.SCORE_NET_ISSUE,
        "zombie": pt.SCORE_ZOMBIE,
        "immutable": pt.SCORE_IMMUTABLE,
        # [F-201] Signals of the 18 eBPF probes of 2026-08-17.
        "cred_change": pt.SCORE_CRED_CHANGE,
        "kmod_load": pt.SCORE_KMOD_LOAD,
        "new_listener": pt.SCORE_NEW_LISTENER,
        "accepted_conn": pt.SCORE_ACCEPTED_CONN,
        "mem_access": pt.SCORE_MEM_ACCESS,
        "memfd_create": pt.SCORE_MEMFD_CREATE,
        "exec_mem_grant": pt.SCORE_EXEC_MEM_GRANT,
        "bpf_use": pt.SCORE_BPF_USE,
        "file_deleted": pt.SCORE_FILE_DELETED,
        "file_renamed": pt.SCORE_FILE_RENAMED,
        "ns_change": pt.SCORE_NS_CHANGE,
        "kexec_load": pt.SCORE_KEXEC_LOAD,
        "dns_query": pt.SCORE_DNS_QUERY,
        # [Lot 2] Probes of 2026-08-19.
        "tls_sni": pt.SCORE_TLS_SNI,
        "mount_op": pt.SCORE_MOUNT_OP,
        "pivot_root": pt.SCORE_PIVOT_ROOT,
        # [C-170] Probes of 2026-11-24.
        "time_change": pt.SCORE_TIME_CHANGE,
        "file_truncated": pt.SCORE_FILE_TRUNCATED,
        "special_file": pt.SCORE_SPECIAL_FILE,
        # [F-436] Probes of 2026-12-01.
        "execveat": pt.SCORE_EXECVEAT,
        "setid_bit": pt.SCORE_SETID_BIT,
        "kernel_primitive": pt.SCORE_KERNEL_PRIMITIVE,
        "ns_child": pt.SCORE_NS_CHILD,
    }

    aqui = dict((chave, bit) for bit, chave, _r, _s, _e in risk.SINAIS)
    assert aqui == origem


# ------------------------------------------------------------------------------
# DECODIFICACAO
# ------------------------------------------------------------------------------
def test_score_zero_nao_produz_sinal_nem_nivel():
    assert risk.decode(0) == []
    assert risk.level(0) is None
    assert risk.summary(0) == ""


def test_score_invalido_nao_derruba_a_leitura():
    for valor in (None, "", "abc", [], {}):
        assert risk.decode(valor) == []
        assert risk.level(valor) is None


def test_decode_devolve_cada_bit_ligado():
    chaves = [s["key"] for s in risk.decode(2 + 8)]
    assert set(chaves) == {"unsafe_exec", "deleted_exe"}


def test_decode_ordena_do_que_mais_pesa_para_o_que_menos():
    sinais = risk.decode(2 + 128)   # caminho gravavel + defunto
    assert sinais[0]["key"] == "unsafe_exec"
    assert sinais[-1]["key"] == "zombie"


# ------------------------------------------------------------------------------
# THE INVERSION THAT MOTIVATED THE MODULE
# ------------------------------------------------------------------------------
def test_defunto_sozinho_e_informativo_e_nao_critico():
    """128 was the largest number of the table, and so it became the worst case."""
    assert risk.level(128) == SEV_INFO
    assert risk.needs_attention(128) is False


def test_binario_apagado_em_diretorio_gravavel_pede_atencao():
    """
    2 + 8 = 10 stayed below the threshold of 70 and was shown as mild, although it describes the signature that
    motivates an
    incident response.
    """
    assert risk.needs_attention(2 + 8) is True
    assert risk.rank(2 + 8) > risk.rank(128)


def test_dois_sinais_de_peso_elevam_um_degrau():
    assert risk.level(2) == SEV_HIGH
    assert risk.level(8) == SEV_HIGH
    assert risk.level(2 + 8) == SEV_CRITICAL


def test_sinal_fraco_nao_eleva_sinal_forte():
    """Network failure and defunct are noise; they promote nothing."""
    assert risk.level(2 + 64 + 128) == SEV_HIGH


def test_dois_sinais_fracos_nao_escalam():
    assert risk.level(4 + 64) == SEV_LOW


def test_edr_sozinho_nao_e_suspeita():
    assert risk.level(16) == SEV_INFO
    assert risk.needs_attention(16) is False


def test_dois_medios_viram_alto():
    assert risk.level(32) == SEV_MEDIUM
    assert risk.level(256) == SEV_MEDIUM
    assert risk.level(32 + 256) == SEV_HIGH


# ------------------------------------------------------------------------------
# APRESENTACAO
# ------------------------------------------------------------------------------
def test_summary_nomeia_todos_os_sinais():
    texto = risk.summary(2 + 8)
    assert "grav\u00e1vel" in texto
    assert "apagado" in texto
    assert "+" in texto


def test_o_que_vai_ao_banco_fica_no_texto_base():
    """The timeline keeps the base text; the screen shows it with accents or in English."""
    from src.core import i18n
    texto = risk.base_summary(2 + 8)
    assert texto == i18n.sem_acento(risk.summary(2 + 8)) and "gravavel" in texto
    assert all(parte in i18n.INGLES for parte in texto.split(" + "))


def test_cor_de_score_sem_sinal_e_neutra():
    assert risk.color(0) == "#555"
    assert risk.color(2) == risk.CORES[SEV_HIGH]


def test_toda_severidade_tem_cor():
    for _bit, _chave, _rotulo, severidade, _exp in risk.SINAIS:
        assert severidade in risk.CORES


def test_toda_explicacao_esta_preenchida():
    """A label without explanation forces the reader to deduce, which is what D-020 forbids."""
    for _bit, chave, rotulo, _sev, explicacao in risk.SINAIS:
        assert rotulo and explicacao, chave
        assert len(explicacao) > 40, chave


# ------------------------------------------------------------------------------
# A NEW SIGNAL MUST NOT VANISH
# ------------------------------------------------------------------------------
def test_bit_desconhecido_e_denunciado():
    """
    A new bit in the collector must appear as unknown, and not be discarded silently: a signal lost without a trace
    leads
    the analyst to conclude there was nothing.
    """
    # The bit is COMPUTED from the table itself, and not written by hand. The previous version fixed 4194304 ("above all
    # the
    # ones known today") and broke at the first new signal that took that bit, in Lot 2. A test that ages like that
    # teaches the
    # wrong lesson: the next maintainer swaps the number and moves on, when the question the test asks ("is a bit nobody
    # knows
    # reported?") depends on no number at all.
    livre = max(bit for bit, _c, _r, _s, _e in risk.SINAIS) << 1
    assert risk.unknown_bits(livre) == livre
    assert risk.unknown_bits(2 + 8) == 0


# ------------------------------------------------------------------------------
# F-201: SIGNALS OF THE 18 PROBES OF 2026-08-17
# ------------------------------------------------------------------------------
def test_kexec_sozinho_e_critico():
    """
    kexec_load swaps the running kernel. It is the only signal of this table that, alone, already justifies the
    highest level
    of the scale.
    """
    assert risk.level(1048576) == SEV_CRITICAL
    assert risk.needs_attention(1048576) is True


def test_dns_query_sozinho_e_informativo():
    """A DNS query is input (C-038, not implemented yet), not suspicion."""
    assert risk.level(2097152) == SEV_INFO
    assert risk.needs_attention(2097152) is False


def test_mem_access_e_ns_change_sao_altos_e_escalam_juntos():
    """
    ptrace/process_vm_readv on another pid + namespace escape in the same process describes more than the sum of the
    parts.
    """
    assert risk.level(8192) == SEV_HIGH
    assert risk.level(524288) == SEV_HIGH
    assert risk.level(8192 + 524288) == SEV_CRITICAL


def test_delete_e_rename_de_arquivo_sao_baixos_sozinhos():
    """Normal high volume (rm, mv, package manager); the fine judgment is left to the Lot 3 rule, not to F-201."""
    assert risk.level(131072) == SEV_LOW
    assert risk.level(262144) == SEV_LOW


def test_cred_change_sozinho_e_apenas_informativo():
    """
    commit_creds fires on every sudo/su/setuid binary/service that drops privilege at startup; it is the most common
    case on
    the host, not the exception. The discriminator that separates routine from escalation is the ABSENCE of a
    legitimate
    mediator in the ancestor tree (AM-001-L1), not this bit.
    """
    assert risk.level(512) == SEV_INFO
    assert risk.needs_attention(512) is False


def test_sudo_com_ld_preload_imutavel_nao_escala_por_causa_do_cred_change():
    """
    Regression (found on review): with cred_change at MEDIUM, every sudo (512) combined with ANY other MEDIUM signal
    of the
    host (for example ld.so.preload marked immutable, 256, "immutable") escalated by itself to HIGH through the
    coincidence
    rule, even without any sign of an actual privilege escalation. cred_change at INFO takes sudo out of that count:
    the level
    must stay the one of the meaningful signal (immutable, MEDIUM), without the extra step.
    """
    so_immutable = risk.level(256)
    com_sudo = risk.level(256 + 512)
    assert so_immutable == SEV_MEDIUM
    assert com_sudo == SEV_MEDIUM
    assert com_sudo == so_immutable


def test_memfd_create_sozinho_e_baixo():
    """
    memfd_create is common use of legitimate software (systemd, browsers, IPC through shared memory); only EXECUTION
    from
    there (its own signal, already existing) weighs.
    """
    assert risk.level(16384) == SEV_LOW


def test_conexao_v6_e_fim_de_processo_nao_tem_sinal_proprio():
    """
    tcp_v6_connect and sched_process_exit are data rendered elsewhere in the report (connection list, exit status),
    never an
    anomaly_score bit.
    """
    chaves = {chave for _bit, chave, _r, _s, _e in risk.SINAIS}
    assert "tcp_v6_connect" not in chaves
    assert "process_exit" not in chaves
    assert "sched_process_exit" not in chaves


def test_texto_de_tela_dos_sinais_e_selos_sem_codigo_interno():
    """FAILS on 65ec77c: the uid change signal cited rule AM-001-L1 and NIVEL_MINIMO_PARA_ESCALAR."""
    import re
    from src.core import badges, i18n
    textos = [s[4] for s in risk.SINAIS]
    textos += [v[3] for v in badges.TAG_MAP.values() if isinstance(v, tuple) and len(v) > 3]
    assert len(textos) > 40
    # Backlog codes and names of constants of this project; kernel flags (AT_EMPTY_PATH) stay.
    constantes = [n for n in list(vars(risk)) + list(vars(badges)) if re.match(r"^[A-Z]+(?:_[A-Z]+){2,}$", n)]
    interno = re.compile(r"\b(?:AM|AUD|UX|SEC|[CDF])-\d{3}\b|\b(?:%s)\b" % "|".join(constantes))
    for texto in textos:
        for idioma in ("pt-BR", "en"):
            tela = i18n.t(texto, idioma)
            assert not interno.search(tela), (idioma, tela)
