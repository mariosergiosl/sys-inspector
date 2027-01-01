# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agente_cenario_e_arvore.py
# DESCRIPTION: Agent fixes of the 2026-12-12 audit:
#                REV-005  the lab-only test scenario was installed with the
#                         agent and ran on any host
#                REV-023  the scenario wrote and ran root scripts from a fixed
#                         /tmp folder with mode 777
#                REV-030  the user session helper "(systemd)" started an
#                         escalation chain on every common user login
#                REV-032  a restart in a command batch dropped the commands after it
#                REV-042  the server itself showed up as a High memory finding
#                REV-047  the name of a thread replaced the command line and
#                         the parent of its process
#                REV-048  an artifact that ended during the capture was called
#                         "not generated"
#                REV-049  the rootkit module was looked for next to /usr/bin
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHAOS = os.path.join(RAIZ, "tools", "chaos_maker.sh")


def _fonte(*partes):
    with io.open(os.path.join(RAIZ, *partes), encoding="utf-8") as fh:
        return fh.read()


# ------------------------------------------------------------------------------
# REV-005: scenario off by default, not installed with the agent
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("config,esperado", [
    (None, True), ({}, True), ({"daemon": {}}, True),
    ({"daemon": {"allow_scenarios": False}}, False),
    ({"daemon": {"allow_scenarios": "no"}}, False),
    ({"daemon": {"allow_scenarios": 1}}, False),
    ({"daemon": {"allow_scenarios": True}}, True),
    ({"daemon": {"allow_scenarios": "true"}}, True),
])
def test_scenario_switch(config, esperado):
    from src.core.capabilities import cenario_permitido
    assert cenario_permitido(config) is esperado


def test_agent_refuses_the_scenario_when_off():
    from src.controllers.daemon_controller import DaemonController

    class _Stub(object):
        config = {"daemon": {"allow_scenarios": False}}
        _run_chaos = DaemonController._run_chaos

    with pytest.raises(RuntimeError) as exc:
        _Stub()._run_chaos({"duration": 30})
    assert "allow_scenarios" in str(exc.value)


def test_shipped_config_allows_the_scenario():
    """[2026-12-12] The scenario is run at least once per host; false blocks it on a host."""
    import yaml
    config = yaml.safe_load(_fonte("conf", "config.yaml"))
    assert config["daemon"]["allow_scenarios"] is True


def test_scenario_installed_with_the_program_and_the_agent():
    """[2026-12-12] pip installs chaos_maker.sh with the program; the packages put it in the agent."""
    spec = _fonte("sys-inspector.spec")
    assert not re.search(r"^Recommends:.*-scenarios", spec, re.M)
    assert "'tools/chaos_maker.sh'" in _fonte("setup.py")
    assert "%{_bindir}/chaos_maker.sh" in spec.split("%files agent")[1].split("%files server")[0]


def test_panel_dims_the_button_only_when_the_agent_says_off():
    from src.controllers.server_controller import cenario_liberado

    class _Db(object):
        def __init__(self, caps):
            self.caps = caps

        def get_capabilities(self):
            return self.caps

    assert cenario_liberado(_Db({"a": {"scenarios_allowed": False}}), "a") is False
    assert cenario_liberado(_Db({"a": {"scenarios_allowed": True}}), "a") is True
    assert cenario_liberado(_Db({"a": {}}), "a") is True
    assert cenario_liberado(_Db({}), "a") is True


def test_checkin_declares_the_switch():
    assert "scenarios_allowed=cenario_permitido(self.config)" in _fonte("src", "core", "outbox.py")


# ------------------------------------------------------------------------------
# REV-023: work folder from mktemp, never a fixed 777 folder
# ------------------------------------------------------------------------------
def test_scenario_folder_is_private_and_unpredictable():
    fonte = _fonte("tools", "chaos_maker.sh")
    assert 'TEMP_DIR="/tmp/chaos_artifacts"' not in fonte
    assert "chmod 777" not in fonte
    assert 'mktemp -d /tmp/chaos_artifacts.XXXXXXXX' in fonte
    assert 'chmod 0700 "$TEMP_DIR"' in fonte
    assert 'export SI_CHAOS_DIR="$TEMP_DIR"' in fonte


def test_no_module_points_at_the_fixed_folder():
    fonte = _fonte("tools", "chaos_maker.sh")
    usos = [l for l in fonte.splitlines()
            if "/tmp/chaos_artifacts" in l and not l.lstrip().startswith("#")
            and "mktemp" not in l]
    assert usos == []


def test_every_python_module_imports_os_before_using_the_folder():
    fonte = _fonte("tools", "chaos_maker.sh")
    blocos = re.findall(r"cat << ?'?EOF'? > \"\$\{TEMP_DIR\}/([^\"]+\.py)\"\n(.*?)\nEOF\n", fonte, re.S)
    assert blocos
    for nome, corpo in blocos:
        if "SI_CHAOS_DIR" in corpo:
            antes = corpo[:corpo.index("SI_CHAOS_DIR")]
            assert re.search(r"^import os\b|^import .*\bos\b", antes, re.M), nome


def test_lab_persistence_marker_refuses_a_foreign_folder():
    fonte = _fonte("tools", "agent_chaos.sh")
    assert '[ -L "${MARK}" ]' in fonte
    assert 'mkdir -p -m 0700 "${MARK}"' in fonte


# ------------------------------------------------------------------------------
# REV-030: user session helpers are known changers
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("comm", ["(systemd)", "(sd-pam)"])
def test_session_helpers_are_known_changers(comm):
    """By what the kernel says (already root), and no longer by the name (F-593)."""
    from src.core import vigilancia as V
    registro = V.registro_do_evento("S", 10, 1, 1000, comm, uid_novo=0, euid_novo=0, marcas=V.M_PRIVILEGIADO)
    assert V.regra_disparada(registro) is None
    assert V.regra_disparada(dict(registro, marcas=0)) == "root_sem_trocador"


# ------------------------------------------------------------------------------
# REV-047: thread events do not rewrite the process
# ------------------------------------------------------------------------------
def _arvore():
    from src.collectors.process_tree import ProcessTree
    arvore = ProcessTree()
    arvore.add_or_update(4321, 100, "/usr/bin/python3 /tmp/x/artifact_net.py", 0, 20)
    return arvore


def test_thread_event_keeps_command_and_parent():
    arvore = _arvore()
    arvore.add_or_update(4321, 0, "Thread-1 (flood", 0, 20, troca_identidade=False)
    no = arvore.nodes[4321]
    assert no.cmd == "/usr/bin/python3 /tmp/x/artifact_net.py"
    assert no.ppid == 100


def test_exec_event_still_replaces_the_command():
    arvore = _arvore()
    arvore.add_or_update(4321, 100, "/usr/bin/other", 0, 20, troca_identidade=True)
    assert arvore.nodes[4321].cmd == "/usr/bin/other"


def test_parent_is_never_replaced_by_zero():
    arvore = _arvore()
    arvore.add_or_update(4321, 0, "python3", 0, 20)
    assert arvore.nodes[4321].ppid == 100


def test_adopted_orphan_still_changes_parent():
    arvore = _arvore()
    arvore.add_or_update(4321, 1, "/usr/bin/python3 /tmp/x/artifact_net.py", 0, 20)
    assert arvore.nodes[4321].ppid == 1


def test_engine_passes_the_event_type():
    assert "troca_identidade=(event.type_id[:1] == b'E')" in _fonte("src", "core", "engine.py")


# ------------------------------------------------------------------------------
# REV-048: an artifact in the captured tree was generated
# ------------------------------------------------------------------------------
def test_artifact_in_tree_but_gone_from_ps_is_not_called_not_generated():
    from src.core import detection_check as dc
    nome = dc._artefato(dc.ARTEFATOS[0])[0]
    arvore = {"10": {"cmd": "/tmp/a/%s" % nome, "context_tags": []}}
    linha = [r for r in dc.check_detection("", arvore)["results"] if r["artifact"] == nome][0]
    assert linha["state"] != dc.NAO_GERADO


def test_artifact_absent_everywhere_is_still_not_generated():
    from src.core import detection_check as dc
    nome = dc._artefato(dc.ARTEFATOS[0])[0]
    linha = [r for r in dc.check_detection("", {})["results"] if r["artifact"] == nome][0]
    assert linha["state"] == dc.NAO_GERADO


def test_reference_list_joins_start_and_end_of_the_window():
    from src.controllers.daemon_controller import DaemonController

    class _Stub(object):
        _rodada_chaos = {"ps_inicio": "1 victim_loader\n", "duracao": 30}
        _dados_da_afericao = DaemonController._dados_da_afericao

        def _ps_do_host(self):
            return "2 other\n"

    dados = _Stub()._dados_da_afericao()
    assert "victim_loader" in dados["ps"] and "other" in dados["ps"]


# ------------------------------------------------------------------------------
# REV-049: rootkit module found where an installed host can keep it
# ------------------------------------------------------------------------------
def test_rootkit_module_lookup_covers_the_installed_host():
    fonte = _fonte("tools", "chaos_maker.sh")
    assert '"${SI_ROOTKIT_KO:-}"' in fonte
    assert 'RK_PASTA_INSTALADA="/usr/share/sys-inspector/rootkit_demo"' in fonte
    assert "Compile antes: cd tools/rootkit_demo && make" not in fonte


# ------------------------------------------------------------------------------
# REV-042: interpreter decided by the executable too
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("dono,modo,pacote,esperado", [
    (0, 0o100755, None, True), (1000, 0o100755, None, False), (0, 0o100775, None, False), (1000, 0o100755, "p", True)])
def test_interpreter_found_by_the_executable(monkeypatch, dono, modo, pacote, esperado):
    """[F-615] FAILS on 6a05f87: the name was enough, for a file of any user."""
    from types import SimpleNamespace
    from src.collectors import integrity, memory_forensics as mf
    monkeypatch.setattr(mf.os, "readlink", lambda p: "/usr/bin/python3.11")
    monkeypatch.setattr(mf.os, "stat", lambda p: SimpleNamespace(st_uid=dono, st_mode=modo))
    monkeypatch.setattr(integrity, "package_owner", lambda p: pacote)
    assert mf._gerador_de_codigo(1234) is esperado


def test_name_in_the_command_line_does_not_lower_the_finding(monkeypatch):
    """[F-615] FAILS on 6a05f87: java or node as argv[0] made it Low."""
    from src.collectors import memory_forensics as mf
    monkeypatch.setattr(mf, "find_wx_regions", lambda pid: [
        {"start": "1", "end": "2", "size": 4096, "perms": "rwxp", "path": "", "inode": 0}])
    monkeypatch.setattr(mf.os, "readlink", lambda p: "/home/u/x")
    achados = mf.collect_memory_forensics({"999999999": {"cmd": "/usr/bin/java -jar x"}})
    assert [a.severity for a in achados if a.category == "memory"][:1] == ["High"]


# ------------------------------------------------------------------------------
# REV-032: restart after the rest of the batch
# ------------------------------------------------------------------------------
def test_restart_runs_after_the_other_commands(monkeypatch):
    from src.controllers.daemon_controller import DaemonController
    from src.core.commands import CMD_RESTART, CMD_CADENCE
    ordem = []

    class _Ledger(object):
        def already_done(self, ident):
            return None

        def remember(self, *a):
            pass

    class _Outbox(object):
        def report_command(self, ident, ok, texto):
            ordem.append(("report", ident, texto))

    class _Evento(object):
        def set(self):
            ordem.append(("shutdown",))

    class _Stub(object):
        ledger, outbox, shutdown_event = _Ledger(), _Outbox(), _Evento()
        _handle_commands = DaemonController._handle_commands
        _concluir = DaemonController._concluir

        def __init__(self):
            import logging
            self.logger = logging.getLogger("test")

        def _aplicar_cadencia(self, params):
            ordem.append(("cadence",))
            return "ok"

        def _reiniciar_processo(self):
            ordem.append(("restart",))

    _Stub()._handle_commands(None, [{"id": 1, "command": CMD_RESTART},
                                    {"id": 2, "command": CMD_CADENCE, "params": {}},
                                    {"id": 3, "command": CMD_RESTART}])
    passos = [p[0] for p in ordem]
    assert passos.index("cadence") < passos.index("restart")
    assert ("report", 3, "restart already in this batch") in ordem
    assert passos.count("restart") == 1
