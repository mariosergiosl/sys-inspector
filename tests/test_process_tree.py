# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_process_tree.py
# DESCRIPTION: Tests the ProcessTree detection aggregation. It guards in particular the fix of item 1: kernel threads
#              (PID 2
# and subtree) must not get NET ERR even with TCP counters, because drops/retrans in softirq are charged to the running
# kernel thread, not to the socket owner.
#
# NOTE: process_tree imports pwd/grp; runs on Linux (VM/CI), not on Windows.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core import badges as badges_reg
from src.collectors.process_tree import (
    ProcessTree, ProcessNode, SCORE_NET_ISSUE, TAGS_QUE_SOBEM_NA_ARVORE,
    SCORE_CRED_CHANGE, SCORE_KMOD_LOAD, SCORE_NEW_LISTENER,
    SCORE_ACCEPTED_CONN, SCORE_MEM_ACCESS, SCORE_MEMFD_CREATE,
    SCORE_EXEC_MEM_GRANT, SCORE_BPF_USE, SCORE_FILE_DELETED,
    SCORE_FILE_RENAMED, SCORE_NS_CHANGE, SCORE_KEXEC_LOAD, SCORE_DNS_QUERY)


def _add(tree, pid, ppid, cmd="proc", uid=0):
    """Creates a ProcessNode and registers it in the tree."""
    node = ProcessNode(pid, ppid, cmd, uid)
    tree.nodes[pid] = node
    return node


def test_userspace_process_gets_net_err():
    """A userspace process with retransmissions gets NET ERR and score."""
    tree = ProcessTree()
    _add(tree, 1, 0, "systemd")
    proc = _add(tree, 100, 1, "artifact_net")
    proc.tcp_retrans = 5
    tree.aggregate_stats()
    assert "NET ERR" in tree.nodes[100].tags_accumulated
    assert tree.nodes[100].anomaly_score >= SCORE_NET_ISSUE


def test_kernel_thread_excluded_from_net_err():
    """Item 1: a kernel thread (under PID 2) gets neither NET ERR nor score."""
    tree = ProcessTree()
    _add(tree, 1, 0, "systemd")
    _add(tree, 2, 0, "kthreadd")
    ksoft = _add(tree, 50, 2, "ksoftirqd/0")
    ksoft.tcp_retrans = 999  # drops/retrans charged in softirq
    tree.aggregate_stats()
    assert "NET ERR" not in tree.nodes[50].tags_accumulated
    assert not (tree.nodes[50].anomaly_score & SCORE_NET_ISSUE)


def test_kernel_pids_set_covers_subtree():
    """kernel_pids abrange PID 2 e toda a sua subarvore."""
    tree = ProcessTree()
    _add(tree, 2, 0, "kthreadd")
    _add(tree, 50, 2, "ksoftirqd/0")
    _add(tree, 51, 50, "sub_kthread")
    tree.aggregate_stats()
    assert {2, 50, 51}.issubset(tree.kernel_pids)


def test_pre_existing_net_err_tag_discarded_on_kernel_thread():
    """A pre-existing NET ERR tag on a kernel thread is discarded (item 1)."""
    tree = ProcessTree()
    _add(tree, 2, 0, "kthreadd")
    kthread = _add(tree, 60, 2, "kworker")
    kthread.context_tags = ["NET ERR"]
    kthread.tcp_drops = 10
    tree.aggregate_stats()
    assert "NET ERR" not in tree.nodes[60].tags_accumulated


# ------------------------------------------------------------------------------
# F-201: SIGNALS OF THE 18 PROBES OF 2026-08-17
# ------------------------------------------------------------------------------
# Node field (filled by the probes through engine.py) -> (expected tag, expected bit, sample attribute to fill the field
# with data).
_CAMPOS_COM_SINAL = (
    ("cred_changes", "CRED_CHANGE", SCORE_CRED_CHANGE, ["1000->0"]),
    ("kernel_module_loads", "KMOD_LOAD", SCORE_KMOD_LOAD, 1),
    ("listening", "NEW_LISTENER", SCORE_NEW_LISTENER, ["IPv4 0.0.0.0:4444"]),
    ("accepted", "ACCEPTED_CONN", SCORE_ACCEPTED_CONN, ["aceita de 1.2.3.4 na porta 22"]),
    ("mem_access", "MEM_ACCESS", SCORE_MEM_ACCESS, ["ptrace -> pid 200"]),
    ("memfd_created", "MEMFD_CREATE", SCORE_MEMFD_CREATE, 1),
    ("exec_mem_grants", "EXEC_MEM_GRANT", SCORE_EXEC_MEM_GRANT, 1),
    ("bpf_calls", "BPF_USE", SCORE_BPF_USE, 1),
    ("files_deleted", "FILE_DELETED", SCORE_FILE_DELETED, 1),
    ("files_renamed", "FILE_RENAMED", SCORE_FILE_RENAMED, 1),
    ("ns_changes", "NS_CHANGE", SCORE_NS_CHANGE, 1),
    ("kexec_calls", "KEXEC_LOAD", SCORE_KEXEC_LOAD, 1),
    ("dns_queries", "DNS_QUERY", SCORE_DNS_QUERY, ["exfil.example.com"]),
)


def test_cada_sonda_nova_vira_tag_e_bit_quando_tem_dado():
    """
    Each of the 13 fields of the new probes, when filled, produces the matching tag and bit (F-201). An empty field
    produces
    nothing (D-020: silence is "looked and there was none", not omission).
    """
    for campo, tag, bit, valor_exemplo in _CAMPOS_COM_SINAL:
        tree = ProcessTree()
        proc = _add(tree, 100, 1, "proc")
        setattr(proc, campo, valor_exemplo)
        tree.aggregate_stats()
        node = tree.nodes[100]
        assert tag in node.tags_accumulated, campo
        assert node.anomaly_score & bit, campo


def test_sonda_sem_dado_nao_produz_tag_nem_bit():
    """A field at the default value (empty list / zero counter) generates no signal."""
    tree = ProcessTree()
    _add(tree, 100, 1, "proc")
    tree.aggregate_stats()
    node = tree.nodes[100]
    for _campo, tag, bit, _valor in _CAMPOS_COM_SINAL:
        assert tag not in node.tags_accumulated
        assert not (node.anomaly_score & bit)


def test_tags_das_sondas_novas_nao_duplicam_entre_ciclos():
    """
    aggregate_stats runs on every capture; the tag must not be added again each cycle, which would inflate
    context_tags
    without limit on a long-running agent.
    """
    tree = ProcessTree()
    proc = _add(tree, 100, 1, "proc")
    proc.cred_changes = ["1000->0"]
    tree.aggregate_stats()
    tree.aggregate_stats()
    tree.aggregate_stats()
    node = tree.nodes[100]
    assert node.context_tags.count("CRED_CHANGE") == 1


def test_connections_aceita_append_como_o_engine_faz():
    """
    Regression: connections was set() in __init__, but engine.py writes with .append() inside a try/except that
    silently
    swallowed the AttributeError (src/core/engine.py:247-249). Every TCP connection captured by the eBPF probe (v4 and
    v6) was
    never actually stored.
    """
    node = ProcessNode(100, 1, "proc", 0)
    node.connections.append("IPv4 -> 10.0.0.1:443")
    node.connections.append("IPv6 -> [::1]:443")
    assert node.connections == ["IPv4 -> 10.0.0.1:443", "IPv6 -> [::1]:443"]


def test_tcp_v6_connect_e_sched_process_exit_nao_geram_score():
    """
    The two probes without their own bit (data rendered elsewhere in the report) must not, by mistake, add to
    anomaly_score.
    """
    tree = ProcessTree()
    proc = _add(tree, 100, 1, "proc")
    proc.connections = ["IPv6 -> [::1]:443"]
    proc.exited = True
    proc.exit_code = 1
    tree.aggregate_stats()
    assert tree.nodes[100].anomaly_score == 0


# ------------------------------------------------------------------------------
# BADGE ACCUMULATION IN THE TREE (found on 2026-08-18, print/PDF)
# ------------------------------------------------------------------------------
# The root of a tree with hundreds of processes only shows the worst severity (number) by default; the BADGE that names
# that
# signal only appears if the leaf process is expanded. There was a third tag list written by hand, inside
# accumulate_recursive, controlling which badges rise: it had none of the 13 F-201 signals, nor DELETED/IMMUTABLE (which
# were already left out before F-201). The effect: the root showed the right maximum score, but without the icon that
# explains it, exactly the "finding without explanation" that was reported.
def test_todo_badge_do_registro_sobe_da_folha_para_a_raiz():
    """
    Each tag of badges.TAG_MAP, applied to a leaf process, also appears in tags_accumulated of the root process (PID
    1) after
    aggregate_stats. It tests against the REGISTRY, not a manual copy, so there is never again a tag with a badge and
    without
    accumulation.
    """
    for tag in badges_reg.TAG_MAP:
        tree = ProcessTree()
        _add(tree, 1, 0, "systemd")
        folha = _add(tree, 100, 1, "proc")
        folha.context_tags = [tag]
        tree.aggregate_stats()
        assert tag in tree.nodes[1].tags_accumulated, (
            "%s tem badge mas nao sobe ate a raiz da arvore" % tag)


def test_lista_de_acumulo_e_o_registro_de_badges_mais_os_marcadores_internos():
    """
    Locks the composition of TAGS_QUE_SOBEM_NA_ARVORE: the badge registry plus the four markers that have their own
    rendering
    (they are not TAG_MAP keys). If a new internal marker is created without entering here, this test warns instead of
    letting the badge vanish silently at the root.
    """
    esperado = set(badges_reg.TAG_MAP.keys()) | {"NET ERR", "NEW", "WARN", "🧊"}
    assert TAGS_QUE_SOBEM_NA_ARVORE == esperado


def test_zumbi_nao_duplica_o_motivo_com_duas_agregacoes():
    """
    F-424: the engine and the agent aggregate the same tree; the row came out twice in Security Forensics (seen on
    25/11/2026
    in artifact_zombie.py).
    """
    tree = ProcessTree()
    _add(tree, 1, 0, "systemd")
    _add(tree, 4120, 1, "python3 /tmp/chaos_artifacts/artifact_zombie.py")
    z = _add(tree, 4127, 4120, "python3")
    z.state = "Z"
    tree.aggregate_stats()
    tree.aggregate_stats()
    motivos = [m for m in tree.nodes[4127].detection_reasons if "ZOMBIE" in m]
    assert motivos == ["Process is ZOMBIE/DEFUNCT. Parent: 4120"]
