# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_exe_provenance.py
# DESCRIPTION: Tests the executable provenance and the ancestor chain in the detail panel.
#
# A regression found in use: the deleted binary detection looked for "(deleted)" in the COMMAND LINE, where that suffix
# never appears; it comes from the target of the /proc/PID/exe link. The DELETED tag existed in the code but was never
# produced.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time

from src.exporters.html_report import (_render_exe_provenance, _render_ancestry,
                                       _fmt_epoch)
from src.collectors.process_tree import ProcessTree, ProcessNode


def _node(pid=100, ppid=1, cmd="proc"):
    return ProcessNode(pid, ppid, cmd, 0)


# ------------------------------------------------------------------------------
# Executable provenance
# ------------------------------------------------------------------------------
def test_block_still_shows_when_exe_is_unknown():
    """
    [2026-08-20] Premise INVERTED by a decision of that date: "even without information, everything must always be
    visible". A kernel process has no binary on disk, and that is an ANSWER. Omitting the block left the analyst
    without
    knowing whether the process has no executable or whether the tool could not read the path, which are different
    things in
    a report (D-020).
    """
    node = ProcessNode(1, 0, "kthreadd", 0)
    node.exe_path = ""
    html = _render_exe_provenance(node)
    assert "Executable Provenance" in html, 'the block vanished again (D-020)'
    assert "sem binario em disco" in html, (
        'the block appears but does not say WHY it is empty')


def test_shows_path_and_mac_times():
    """Path, size and MAC times appear to support the temporal analysis."""
    n = _node()
    n.exe_path = "/usr/bin/sshd"
    n.exe_size = 900000
    n.exe_mtime = time.time()
    html = _render_exe_provenance(n)
    assert "/usr/bin/sshd" in html
    assert "Modified (mtime)" in html
    assert "Changed (ctime)" in html
    assert "Accessed (atime)" in html


def test_deleted_binary_is_flagged():
    """A deleted binary in execution gets explicit highlighting (anti-forensics)."""
    n = _node()
    n.exe_path = "/tmp/implant"
    n.exe_deleted = True
    html = _render_exe_provenance(n)
    assert "DELETED FROM DISK" in html


def test_fileless_execution_is_flagged():
    """Memory-only execution (memfd) is flagged."""
    n = _node()
    n.exe_path = "/memfd:payload"
    n.exe_memfd = True
    html = _render_exe_provenance(n)
    assert "FILELESS" in html


def test_exe_path_is_escaped():
    """The path comes from the analyzed host and must not inject markup."""
    n = _node()
    n.exe_path = "/tmp/<script>alert(1)</script>"
    html = _render_exe_provenance(n)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_epoch_formatting_handles_missing_values():
    """A missing or invalid timestamp does not break the report."""
    assert _fmt_epoch(0) == "-"
    assert _fmt_epoch(None) == "-"
    assert _fmt_epoch("abc") == "-"
    assert "20" in _fmt_epoch(time.time())


# ------------------------------------------------------------------------------
# Ancestor chain
# ------------------------------------------------------------------------------
def _tree_with_chain():
    """systemd -> cron -> bash -> implant, a typical intrusion chain."""
    tree = ProcessTree()
    for pid, ppid, cmd in ((1, 0, "/usr/lib/systemd/systemd"),
                           (50, 1, "/usr/sbin/cron"),
                           (80, 50, "/bin/bash"),
                           (99, 80, "/tmp/implant.sh")):
        tree.nodes[pid] = ProcessNode(pid, ppid, cmd, 0)
    return tree


def test_ancestry_shows_full_chain_in_order():
    """The chain goes from the oldest ancestor to the analyzed process."""
    tree = _tree_with_chain()
    html = _render_ancestry(tree.nodes[99], tree)
    assert html.index("systemd") < html.index("cron") < html.index("bash") < html.index("implant")


def test_ancestry_still_shows_for_root_process():
    """
    [2026-08-20] The premise of this test was INVERTED by a decision of that date: "even without information,
    everything
    must always be visible". Before, the block was omitted for a process without a chain, and the analyst did not know
    whether that process HAS no ancestor or whether the tool did not COLLECT the tree. In a forensic document these
    two
    answers are very different, and that is what D-020 fixes: every field visible, in one of three states.

    The test now requires the opposite: the block appears, saying why it is empty.
    """
    tree = ProcessTree()
    tree.nodes[1] = ProcessNode(1, 0, "init", 0)
    html = _render_ancestry(tree.nodes[1], tree)
    assert "Process Ancestry" in html, 'the block vanished again (D-020)'
    assert "sem ancestral capturado" in html, (
        'the block appears but does not say WHY it is empty')


def test_ancestry_survives_a_cycle():
    """A PPID cycle must not create an infinite loop."""
    tree = ProcessTree()
    tree.nodes[10] = ProcessNode(10, 11, "a", 0)
    tree.nodes[11] = ProcessNode(11, 10, "b", 0)
    html = _render_ancestry(tree.nodes[10], tree)
    assert "a" in html and "b" in html


def test_ancestry_escapes_command_lines():
    """Commands in the chain are escaped."""
    tree = ProcessTree()
    tree.nodes[1] = ProcessNode(1, 0, 'evil"><img src=x>', 0)
    tree.nodes[2] = ProcessNode(2, 1, "child", 0)
    html = _render_ancestry(tree.nodes[2], tree)
    assert "<img" not in html
    assert "&lt;img" in html
