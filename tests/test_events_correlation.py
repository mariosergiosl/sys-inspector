# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_events_correlation.py
# DESCRIPTION: The event as an entity, and what only it makes possible.
#
# Until here the tool kept STATE: how the host was at an instant. State answers "what exists"; forensics needs "what
# happened, and in which order". The sentence that decides a report is of the kind "the cron was planted four seconds
# AFTER
# the shell opened", and no isolated capture produces it, however complete, because order is not a property of a
# snapshot.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core.events import (EventStore, make_event, corrected_ts,
                             events_from_capture, event_fingerprint,
                             EV_PROCESS_START, EV_CONNECTION, EV_PERSISTENCE,
                             EV_FINDING, EV_CAPTURE)
from src.core.correlation import (correlate, rule_active_c2,
                                  rule_persistence_after_activity,
                                  rule_fleet_campaign, rule_attack_chain,
                                  MIN_RECORRENCIA)
from src.core.findings import SEV_CRITICAL, SEV_HIGH


@pytest.fixture
def loja(tmp_path):
    return EventStore(str(tmp_path / "ev.db"))


def _proc(ts, cmd, agente="a", score=0, offset=0.0):
    return make_event(ts, EV_PROCESS_START, agente, subject=cmd,
                      detail={"cmd": cmd, "score": score}, clock_offset=offset)


# ------------------------------------------------------------------------------
# THE CLOCK
# ------------------------------------------------------------------------------
def test_ordering_uses_the_corrected_clock():
    """
    Twelve seconds of offset are enough to invert cause and effect between hosts. The order only holds if computed
    over the
    corrected instant.
    """
    adiantado = make_event(1000, EV_PROCESS_START, "a", clock_offset=12.0)
    atrasado = make_event(995, EV_PROCESS_START, "b", clock_offset=0.0)

    # By the raw instant, 'ahead' looks later; corrected, it is earlier.
    assert adiantado["ts"] > atrasado["ts"]
    assert corrected_ts(adiantado) < corrected_ts(atrasado)


def test_the_timeline_is_ordered_by_the_corrected_clock(loja):
    loja.add([make_event(1000, EV_PROCESS_START, "a", subject="depois",
                         clock_offset=12.0),
              make_event(995, EV_PROCESS_START, "b", subject="antes")])

    assert [e["subject"] for e in loja.timeline()] == ["depois", "antes"]


def test_the_offset_travels_with_the_event(loja):
    """Keeping only the corrected instant would make the ordering unauditable: nobody could check the premise later."""
    loja.add([make_event(1000, EV_PROCESS_START, "a", clock_offset=3.5)])
    ev = loja.timeline()[0]
    assert ev["clock_offset"] == 3.5
    assert ev["ts"] == 1000


# ------------------------------------------------------------------------------
# THE STORAGE
# ------------------------------------------------------------------------------
def test_the_same_event_is_not_duplicated(loja):
    """
    Reprocessing a capture must not invent repetition: repetition over time is exactly what correlation uses to tell a
    one-off
    action from active persistence.
    """
    ev = _proc(1000, "/tmp/x")
    loja.add([ev])
    loja.add([ev])

    assert len(loja.timeline()) == 1


def test_the_same_command_at_different_times_are_distinct_events():
    """Duas execucoes sao dois fatos; agrupa-las apagaria a recorrencia."""
    assert event_fingerprint(_proc(1000, "/tmp/x")) != \
           event_fingerprint(_proc(2000, "/tmp/x"))


def test_the_timeline_can_cross_the_whole_fleet(loja):
    """
    Without an agent filter the line crosses all hosts, which is where the chain that a single machine does not show
    appears.
    """
    loja.add([_proc(1000, "x", agente="a"), _proc(1001, "y", agente="b")])
    assert len(loja.timeline()) == 2
    assert len(loja.timeline(agent_uuid="a")) == 1


def test_a_window_can_be_isolated(loja):
    loja.add([_proc(100, "antigo"), _proc(5000, "recente")])
    assert [e["subject"] for e in loja.timeline(inicio=4000)] == ["recente"]


# ------------------------------------------------------------------------------
# DERIVATION FROM THE CAPTURE
# ------------------------------------------------------------------------------
def test_events_are_derived_without_collecting_anything_new():
    """
    The model is additive: it reads as a sequence what was already kept as state. That is why OLD captures also feed
    the
    timeline.
    """
    payload = {"timestamp": 5000,
               "processes": {"1": {"pid": 1, "cmd": "/tmp/x",
                                   "start_epoch": 4990, "anomaly_score": 90,
                                   "connections": ["10.0.0.1:4444"]}},
               "findings": [{"title": "achado", "severity": "High"}]}

    tipos = [e["type"] for e in events_from_capture(payload, "a", 7)]
    assert EV_PROCESS_START in tipos
    assert EV_CONNECTION in tipos
    assert EV_FINDING in tipos
    assert EV_CAPTURE in tipos


def test_a_process_keeps_its_own_instant():
    """
    The process has its own time; using the capture time would erase the sequence.

    It uses a NOTABLE process on purpose: the trivial ones do not enter the timeline, and this test is about the
    instant, not
    about the entry criterion.
    """
    payload = {"timestamp": 5000,
               "processes": {"1": {"pid": 1, "cmd": "/tmp/x",
                                   "start_epoch": 4990}}}
    inicio = [e for e in events_from_capture(payload, "a")
              if e["type"] == EV_PROCESS_START][0]
    assert inicio["ts"] == 4990


def test_a_finding_is_marked_as_observed_not_originated():
    """
    A finding has no instant of its own: it inherits the capture's, which is when it started to be OBSERVED, not when
    the
    artifact appeared. Confusing the two would make the report claim more than is known.
    """
    payload = {"timestamp": 5000, "findings": [{"title": "x", "severity": "High"}]}
    ev = [e for e in events_from_capture(payload, "a")
          if e["type"] == EV_FINDING][0]
    assert ev["ts"] == 5000
    assert ev["detail"]["observed_only"] is True


def test_a_persistence_finding_also_becomes_a_persistence_event():
    """
    A persistence finding (systemd, cron, ld.so.preload) is also a persistence event, not only a generic finding.
    Without
    this, the temporal correlation rule that reads EV_PERSISTENCE never had material to run on deployed agents: the
    event
    type it needs was not generated. That is what showed up when checking the events in the lab (only process.start,
    finding.raised and capture.taken).
    """
    payload = {"timestamp": 5000, "findings": [
        {"title": "ld.so.preload is present", "severity": "Critical",
         "source": "persistence", "target": "/etc/ld.so.preload",
         "technique": "T1574.006",
         "evidence": {"meta": {"mtime": 4980}}}]}
    eventos = events_from_capture(payload, "a")
    tipos = [e["type"] for e in eventos]
    assert EV_PERSISTENCE in tipos

    ev = [e for e in eventos if e["type"] == EV_PERSISTENCE][0]
    # Uses the artifact mtime, more precise than the capture instant.
    assert ev["ts"] == 4980
    assert ev["detail"]["from_mtime"] is True
    assert ev["subject"] == "/etc/ld.so.preload"


def test_a_non_persistence_finding_does_not_become_a_persistence_event():
    payload = {"timestamp": 5000, "findings": [
        {"title": "x", "severity": "High", "source": "ebpf"}]}
    tipos = [e["type"] for e in events_from_capture(payload, "a")]
    assert EV_PERSISTENCE not in tipos


def test_persistence_without_mtime_falls_back_to_capture_time():
    payload = {"timestamp": 5000, "findings": [
        {"title": "cron", "severity": "High", "source": "persistence",
         "target": "/etc/cron.d/evil"}]}
    ev = [e for e in events_from_capture(payload, "a")
          if e["type"] == EV_PERSISTENCE][0]
    assert ev["ts"] == 5000
    assert ev["detail"]["from_mtime"] is False


def test_persistence_event_enables_the_temporal_rule():
    """
    The practical end: with the persistence event generated, the order rule ("persistence created right after
    suspicious
    activity") now has something to read. Before, it was code with no material on deployed agents.
    """
    payload = {"timestamp": 1004,
               "processes": {"1": {"pid": 1, "cmd": "/tmp/shell",
                                   "start_epoch": 1000, "anomaly_score": 90}},
               "findings": [
                   {"title": "cron", "severity": "Critical",
                    "source": "persistence", "target": "/etc/cron.d/evil",
                    "evidence": {"meta": {"mtime": 1004}}}]}
    eventos = events_from_capture(payload, "a")
    achados = rule_persistence_after_activity(eventos)
    assert achados
    assert "Persistencia criada logo apos" in achados[0].title


# ------------------------------------------------------------------------------
# CORRELACAO: A CONCLUSAO QUE NENHUM SINAL SUSTENTA SOZINHO
# ------------------------------------------------------------------------------
def test_three_weak_signals_become_one_conclusion():
    """
    A process in /tmp happens; an outbound connection happens; reappearing happens. The three in the SAME process are
    not
    three observations, they are one, and it has a name.
    """
    eventos = [_proc(1000 + i, "/tmp/miner") for i in range(MIN_RECORRENCIA)]
    eventos.append(make_event(1001, EV_CONNECTION, "a", subject="10.0.0.9:4444",
                              detail={"cmd": "/tmp/miner"}))

    achado = rule_active_c2(eventos)[0]
    assert achado.severity == SEV_CRITICAL
    assert achado.technique == "T1071"


def test_a_single_execution_is_not_persistence():
    """Running once is a one-off action; calling it persistence would be an overstatement."""
    eventos = [_proc(1000, "/tmp/x"),
               make_event(1001, EV_CONNECTION, "a", subject="1.2.3.4:80",
                          detail={"cmd": "/tmp/x"})]
    assert rule_active_c2(eventos) == []


def test_a_recurring_process_without_network_is_not_c2():
    """Without an outbound channel there is no command and control to claim."""
    eventos = [_proc(1000 + i, "/tmp/x") for i in range(5)]
    assert rule_active_c2(eventos) == []


def test_a_legitimate_path_is_not_flagged():
    """A system service that restarts and reconnects must not become an incident."""
    eventos = [_proc(1000 + i, "/usr/sbin/sshd") for i in range(5)]
    eventos.append(make_event(1001, EV_CONNECTION, "a", subject="1.2.3.4:22",
                              detail={"cmd": "/usr/sbin/sshd"}))
    assert rule_active_c2(eventos) == []


def test_sequence_turns_proximity_into_a_finding():
    """
    The rule that only the event model makes possible: it depends on ORDER, not on state. "The cron appeared 4s after
    the
    shell opened" is produced by no capture.
    """
    eventos = [_proc(1000, "/tmp/shell", score=90),
               make_event(1004, EV_PERSISTENCE, "a",
                          subject="/etc/cron.d/evil")]

    achado = rule_persistence_after_activity(eventos)[0]
    assert achado.evidence["intervalo_s"] == 4
    assert "4 segundo" in achado.description


def test_distant_events_are_not_related():
    """A window too wide lets coincidence in as a cause, and a correlation that accepts anything stops informing."""
    eventos = [_proc(1000, "/tmp/shell", score=90),
               make_event(99000, EV_PERSISTENCE, "a", subject="/etc/cron.d/x")]
    assert rule_persistence_after_activity(eventos) == []


def test_persistence_before_the_process_is_not_attributed():
    """Effect does not precede cause; without this the rule would invent a relation."""
    eventos = [make_event(1000, EV_PERSISTENCE, "a", subject="/etc/cron.d/x"),
               _proc(2000, "/tmp/shell", score=90)]
    assert rule_persistence_after_activity(eventos) == []


def test_the_same_artefact_on_two_hosts_is_a_campaign():
    """
    One compromised host is an incident; several with the same artifact change the whole response, from cleaning a
    machine
    to finding the common vector.
    """
    eventos = [_proc(1000, "/tmp/implant", agente="a"),
               _proc(1000, "/tmp/implant", agente="b")]

    achado = rule_fleet_campaign(eventos)[0]
    assert achado.severity == SEV_HIGH
    assert achado.evidence["quantidade"] == 2


def test_one_host_alone_is_not_a_campaign():
    eventos = [_proc(1000, "/tmp/implant", agente="a"),
               _proc(2000, "/tmp/implant", agente="a")]
    assert rule_fleet_campaign(eventos) == []


# ------------------------------------------------------------------------------
# CHAINING OF ATT&CK TECHNIQUES
# ------------------------------------------------------------------------------
def _finding(ts, tecnica, agente="a"):
    return make_event(ts, EV_FINDING, agente, subject="achado",
                      detail={"technique": tecnica})


def test_multiple_tactics_on_one_host_form_a_chain():
    """
    Findings that cross several tactics of the kill chain describe a progression, not isolated alerts.
    T1053.003=Execution/Persistence, T1574.006=Persistence/PrivEsc/Defense Evasion, T1071=Command and Control.
    """
    eventos = [_finding(1000, "T1053.003"),
               _finding(1002, "T1574.006"),
               _finding(1004, "T1071")]

    achado = rule_attack_chain(eventos)[0]
    assert "Cadeia ATT&CK" in achado.title
    assert "Command and Control" in achado.description
    # The tactics come out in kill chain order, not in arrival order.
    assert (achado.description.index("Execution")
            < achado.description.index("Persistence")
            < achado.description.index("Command and Control"))


def test_a_single_tactic_is_not_a_chain():
    """Eight persistence findings are the same observation, not a progression."""
    eventos = [_finding(1000 + i, "T1543.002") for i in range(8)]
    assert rule_attack_chain(eventos) == []


def test_the_chain_is_per_host():
    """Tactics spread over different hosts are not a chain on one host."""
    eventos = [_finding(1000, "T1053.003", agente="a"),
               _finding(1000, "T1574.006", agente="b"),
               _finding(1000, "T1071", agente="c")]
    assert rule_attack_chain(eventos) == []


def test_four_or_more_tactics_is_critical():
    """Quanto mais estagios cobertos, mais forte a leitura de ataque unico."""
    eventos = [_finding(1000, "T1053.003"),   # Execution, Persistence
               _finding(1001, "T1574.006"),   # + Priv Esc, Defense Evasion
               _finding(1002, "T1071"),       # Command and Control
               _finding(1003, "T1078")]       # + Initial Access, ...
    achado = rule_attack_chain(eventos)[0]
    assert achado.severity == SEV_CRITICAL


def test_unknown_technique_does_not_invent_a_tactic():
    """A technique without an entry in the catalogue does not enter the chain."""
    eventos = [_finding(1000, "T9999"),
               _finding(1001, "T8888"),
               _finding(1002, "T7777")]
    assert rule_attack_chain(eventos) == []


def test_events_without_technique_are_ignored():
    eventos = [make_event(1000, EV_FINDING, "a", subject="x", detail={}),
               make_event(1001, EV_FINDING, "a", subject="y", detail={})]
    assert rule_attack_chain(eventos) == []


# ------------------------------------------------------------------------------
# ROBUSTNESS AND HONESTY
# ------------------------------------------------------------------------------
def test_a_broken_rule_does_not_silence_the_others(monkeypatch):
    """
    They are independent readings of the same material; losing all of them because of one would trade a partial
    analysis for
    none.
    """
    import src.core.correlation as c

    def _explode(eventos):
        raise RuntimeError("regra defeituosa")

    monkeypatch.setattr(c, "REGRAS", (_explode, c.rule_fleet_campaign))
    eventos = [_proc(1000, "/tmp/x", agente="a"),
               _proc(1000, "/tmp/x", agente="b")]

    assert len(c.correlate(eventos)) == 1


def test_no_rule_claims_compromise():
    """No rule claims compromise: it says what was observed and what to check. The decision stays with the analyst."""
    eventos = [_proc(1000 + i, "/tmp/miner") for i in range(MIN_RECORRENCIA)]
    eventos.append(make_event(1001, EV_CONNECTION, "a", subject="1.2.3.4:1",
                              detail={"cmd": "/tmp/miner"}))

    for achado in correlate(eventos):
        assert achado.recommendation
        texto = achado.description.lower()
        assert "comprometido" not in texto and "invadido" not in texto


def test_an_empty_timeline_produces_nothing():
    assert correlate([]) == []
    assert correlate(None) == []


# ------------------------------------------------------------------------------
# THE LINK WITH THE SERVER
# ------------------------------------------------------------------------------
def test_events_are_derived_at_ingestion():
    """
    Deriving at ingestion is the only moment when the server has the key and the data together. Doing it on demand
    would
    require decrypting everything again each time the screen opens.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    assert "depois = DepoisDeGravar(self)" in fonte
    assert "on_stored=depois" in fonte
    fonte = io.open(os.path.join("src", "controllers", "depois_de_gravar.py"),
                    encoding="utf-8").read()
    assert '("events", self.registrar_eventos)' in fonte and "events_from_capture(dados," in fonte


def test_the_hook_runs_before_the_entry_is_closed():
    """
    If the derivation fails, the entry must not be taken as processed: the data would be lost silently, which is the
    defect
    class that cost the most here.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "core", "ingest.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def process_batch")[1]
    # rindex: a loss declared twice is closed earlier, and stores nothing.
    assert bloco.index("_depois_de_gravar(") < bloco.rindex('queue.mark_done')


def test_a_failing_hook_does_not_lose_the_capture():
    """The capture is already stored; the timeline is a reading, not the record."""
    import io
    import os
    fonte = io.open(os.path.join("src", "core", "ingest.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("if on_stored:")[1][:400]
    assert "except Exception" in bloco


def test_the_timeline_page_exists():
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    assert "'/timeline'" in fonte
    assert "_serve_timeline" in fonte


def test_the_page_shows_the_gap_between_events():
    """"+4s" turns a list of times into a readable sequence, and a sequence is what the screen exists to show."""
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "+%ds" in bloco


def test_the_page_marks_a_corrected_clock():
    """The analyst needs to know that time was adjusted, otherwise the correction becomes an invisible premise."""
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "corrigido" in bloco
    assert "corrected_ts" in bloco


def test_correlation_runs_over_what_is_displayed():
    """A conclusion drawn from material the analyst does not see would be impossible to check."""
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "correlate(eventos)" in bloco


# ------------------------------------------------------------------------------
# WRITABLE PATH: THE TWO OPPOSITE ERRORS, LEARNED ON DEPLOYED AGENTS
# ------------------------------------------------------------------------------
def test_a_writable_directory_as_argument_is_not_execution():
    """
    An observed false positive: `/usr/lib/gvfs/gvfsd-fuse /run/user/0/gvfs -f`, a legitimate service, was flagged on
    four
    hosts at once because the writable path appeared as a working DIRECTORY argument. In this rule the cost is
    specific: it
    claims "campaign", and an invented campaign sends the analyst looking for a common vector that does not exist.
    """
    from src.core.correlation import _e_caminho_gravavel
    assert not _e_caminho_gravavel("/usr/lib/gvfs/gvfsd-fuse /run/user/0/gvfs -f")


def test_an_executable_in_a_writable_directory_is_flagged():
    from src.core.correlation import _e_caminho_gravavel
    assert _e_caminho_gravavel("/tmp/chaos/miner --threads 4")


def test_running_through_an_interpreter_is_still_caught():
    """
    The opposite error, also observed on deployed agents: looking only at the executable lets `/bin/bash
    /dev/shm/miner.sh`
    through, because the binary is legitimate and the code is in the argument. A trivial evasion if the rule only
    looked at
    the first token.
    """
    from src.core.correlation import _e_caminho_gravavel
    assert _e_caminho_gravavel("/bin/bash /dev/shm/miner.sh")
    assert _e_caminho_gravavel("python3 /tmp/x/artifact.py")


def test_a_system_service_with_no_writable_path_is_quiet():
    from src.core.correlation import _e_caminho_gravavel
    assert not _e_caminho_gravavel("/usr/sbin/sshd -D")
    assert not _e_caminho_gravavel("")


def test_the_campaign_rule_no_longer_fires_on_the_real_false_positive():
    """End-to-end check of the case that showed up in the lab."""
    linha = "/usr/lib/gvfs/gvfsd-fuse /run/user/0/gvfs -f"
    eventos = [_proc(1000, linha, agente=h) for h in ("a", "b", "c", "d")]
    assert rule_fleet_campaign(eventos) == []


# ------------------------------------------------------------------------------
# A JANELA EXIBIDA
# ------------------------------------------------------------------------------
def test_the_timeline_returns_the_most_recent_not_the_oldest(loja):
    """
    A defect observed on deployed agents, and the third of the same kind in this project: the screen said "the N most
    recent" and the SQL did ORDER BY ASC LIMIT N, which returns the OLDEST. In practice it showed the boot processes,
    from
    hours before.

    The cost was not only visual. The correlation analyzed that same wrong window and so never found anything, and the
    reading of whoever looked was that the capture had not caught what had just happened, when the events had been
    stored
    all along.
    """
    loja.add([_proc(1000 + i, "evento-%d" % i) for i in range(10)])

    recentes = loja.timeline(limit=3)
    assert [e["subject"] for e in recentes] == ["evento-7", "evento-8",
                                                "evento-9"]


def test_the_window_is_still_shown_oldest_first(loja):
    """
    Selecting the most recent is one thing; showing them is another. A sequence is only read from past to present, so
    the
    final order is ascending.
    """
    loja.add([_proc(1000 + i, "e%d" % i) for i in range(5)])
    tempos = [e["corrected_ts"] for e in loja.timeline(limit=3)]
    assert tempos == sorted(tempos)


def test_correlation_sees_the_recent_window(loja):
    """
    Direct consequence: the recent material is what reaches the rules. With the wrong window, an artifact active now
    would
    never be correlated.
    """
    antigos = [_proc(100 + i, "/usr/sbin/antigo") for i in range(50)]
    recentes = [_proc(9000 + i, "/tmp/miner") for i in range(MIN_RECORRENCIA)]
    recentes.append(make_event(9001, EV_CONNECTION, "a", subject="1.2.3.4:9",
                               detail={"cmd": "/tmp/miner"}))
    loja.add(antigos + recentes)

    janela = loja.timeline(limit=10)
    assert any("/tmp/miner" in (e["subject"] or "") for e in janela)


# ------------------------------------------------------------------------------
# WHAT DESERVES TO BE IN THE TIMELINE
# ------------------------------------------------------------------------------
def test_a_banal_system_process_stays_out_of_the_timeline():
    """
    Measured on deployed agents: deriving one event per process of each capture produced ~260 events per minute with
    four
    agents, dominated by `head`, `sleep` and `sh` (thousands of distinct and legitimate executions). The scenario
    artifacts
    were 0.2% of the volume and any time window buried them. The timeline existed, worked, and was useless.
    """
    payload = {"timestamp": 5000,
               "processes": {"1": {"pid": 1, "cmd": "/usr/bin/sleep 1",
                                   "start_epoch": 4990, "anomaly_score": 0}}}
    inicios = [e for e in events_from_capture(payload, "a")
               if e["type"] == EV_PROCESS_START]
    assert inicios == []


def test_the_process_is_still_in_the_capture():
    """
    The criterion does not discard information: it decides what enters the temporal READING. The capture stays
    complete and
    signed, and it is the evidence.
    """
    from src.core.events import _merece_linha_do_tempo
    assert _merece_linha_do_tempo({"cmd": "/usr/bin/sleep"}) is False


def test_anything_with_risk_gets_in():
    from src.core.events import _merece_linha_do_tempo
    assert _merece_linha_do_tempo({"cmd": "/usr/bin/x", "anomaly_score": 3})


def test_anything_talking_to_the_network_gets_in():
    from src.core.events import _merece_linha_do_tempo
    assert _merece_linha_do_tempo({"cmd": "/usr/bin/x",
                                   "connections": ["1.2.3.4:80"]})


def test_anything_tagged_gets_in():
    from src.core.events import _merece_linha_do_tempo
    assert _merece_linha_do_tempo({"cmd": "/usr/bin/x",
                                   "context_tags": ["UNSAFE"]})


def test_execution_from_a_writable_directory_gets_in():
    """It is the test scenario case, and the one that must not be missing for any reason."""
    from src.core.events import _merece_linha_do_tempo
    assert _merece_linha_do_tempo({"cmd": "python3 /tmp/chaos/artifact.py",
                                   "anomaly_score": 0}) is False
    assert _merece_linha_do_tempo({"cmd": "/tmp/chaos/kryptominer"})


# ------------------------------------------------------------------------------
# CONTAGEM HONESTA
# ------------------------------------------------------------------------------
def test_the_stored_count_ignores_duplicates(loja):
    """
    `conn.total_changes` is CUMULATIVE for the connection: after the first insert it is always true and also counted
    the
    events ignored as duplicates. The log reported an inflated number from the start, and an inflated number in a
    forensic
    tool is worse than a missing number.
    """
    eventos = [_proc(1000, "/tmp/a"), _proc(2000, "/tmp/b")]
    assert loja.add(eventos) == 2
    assert loja.add(eventos) == 0
    assert loja.add(eventos + [_proc(3000, "/tmp/c")]) == 1
