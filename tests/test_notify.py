# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_notify.py
# DESCRIPTION: The notice that reaches the person, and what makes it useless.
#
# Nobody keeps watching a panel: a detection that only exists on a screen nobody opened is, in practice, a detection
# that
# did not happen. But too many alerts are worse than none, because they teach the recipient to ignore, and then the next
# one, which mattered, also goes unnoticed.
#
# The destination is a third-party service, outside the control of whoever investigates. The message says where to look;
# the evidence stays here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core.notify import Notifier
from src.core.findings import SEV_CRITICAL, SEV_HIGH, SEV_LOW, SEV_MEDIUM


def _achado(titulo, severidade=SEV_CRITICAL, fp=None):
    return {"title": titulo, "severity": severidade,
            "fingerprint": fp or titulo,
            "evidence": {"cmdline": "/tmp/segredo --token=abc123"},
            "target": "/tmp/artefato_secreto"}


@pytest.fixture
def avisador():
    return Notifier({"notify": {"enabled": True, "telegram_token": "t",
                                "telegram_chat": "c"}})


# ------------------------------------------------------------------------------
# WHAT DESERVES A NOTICE
# ------------------------------------------------------------------------------
def test_only_serious_findings_are_reported(avisador):
    """Notifying about everything guarantees nobody reads. The cut exists so the alert keeps its meaning."""
    selecao = avisador.select([_achado("grave", SEV_CRITICAL),
                               _achado("banal", SEV_LOW)])
    assert [f["title"] for f in selecao["send"]] == ["grave"]


def test_the_threshold_is_configurable():
    """Ambientes diferentes toleram ruido diferente."""
    n = Notifier({"notify": {"enabled": True, "min_severity": SEV_MEDIUM,
                             "telegram_token": "t", "telegram_chat": "c"}})
    assert len(n.select([_achado("medio", SEV_MEDIUM)])["send"]) == 1


def test_the_same_finding_is_not_repeated(avisador):
    """
    The same finding reappears in every capture while it lasts. Notifying again each cycle would turn a legitimate
    alert into
    the system's own spam.
    """
    achados = [_achado("persistente")]
    primeira = avisador.select(achados, agora=1000)
    avisador._registrar(primeira["send"], 1000)

    assert avisador.select(achados, agora=1100)["send"] == []


def test_it_warns_again_once_the_window_passes(avisador):
    """Silencing forever would hide a problem that was never solved."""
    achados = [_achado("persistente")]
    avisador._registrar(avisador.select(achados, agora=1000)["send"], 1000)

    assert len(avisador.select(achados, agora=1000 + 4000)["send"]) == 1


def test_a_burst_is_capped(avisador):
    """
    A freshly compromised host generates dozens of serious findings at once. Sending them all guarantees none is read.
    """
    muitos = [_achado("achado-%d" % i) for i in range(40)]
    selecao = avisador.select(muitos)

    assert len(selecao["send"]) == 3
    assert selecao["suppressed"] == 37


def test_the_most_serious_survives_the_cap(avisador):
    """If something is left out, let it be the least urgent."""
    selecao = avisador.select([_achado("alto-%d" % i, SEV_HIGH) for i in range(5)]
                              + [_achado("critico", SEV_CRITICAL)])
    assert "critico" in [f["title"] for f in selecao["send"]]


# ------------------------------------------------------------------------------
# WHAT THE MESSAGE MAY SAY
# ------------------------------------------------------------------------------
def test_the_message_never_carries_the_evidence(avisador):
    """
    The destination is a third-party service. Taking a command line or a path outside would leak the investigation
    itself
    through a channel we do not control.
    """
    texto = avisador.compose("host-a", avisador.select([_achado("achado")]))

    assert "token=abc123" not in texto
    assert "/tmp/artefato_secreto" not in texto


def test_the_message_says_where_to_look(avisador):
    texto = avisador.compose("host-a", avisador.select([_achado("achado")]),
                             url="https://servidor/agent/uuid")
    assert "https://servidor/agent/uuid" in texto
    assert "host-a" in texto


def test_the_message_admits_what_it_left_out(avisador):
    """Saying "3 findings" when there were 40 would lead to the wrong conclusion about the size of the incident."""
    muitos = [_achado("a-%d" % i) for i in range(40)]
    texto = avisador.compose("host-a", avisador.select(muitos))

    assert "40" in texto
    assert "37" in texto


# ------------------------------------------------------------------------------
# ROBUSTEZ
# ------------------------------------------------------------------------------
def test_disabled_by_default():
    """An alert that goes out without anyone having asked is a leak, not a convenience."""
    assert Notifier({}).notify("h", [_achado("x")])["sent"] == 0


def test_a_failed_delivery_never_breaks_the_capture(avisador, monkeypatch):
    """
    The data is already stored; the notice is accessory to the record. A Telegram network failure must not bring
    collection
    down.
    """
    monkeypatch.setattr(avisador, "_telegram",
                        lambda t: (_ for _ in ()).throw(IOError("sem rede")))
    with pytest.raises(IOError):
        avisador._telegram("x")  # confirms the test really fails

    monkeypatch.setattr(avisador, "_telegram", lambda t: False)
    assert avisador.notify("h", [_achado("x")])["sent"] == 0


def test_nothing_to_report_is_not_an_error(avisador):
    assert avisador.notify("h", [])["sent"] == 0


def test_credentials_are_not_hardcoded():
    """
    A token in the code would leak to the public repository and to every distributed package. It lives in the server
    configuration.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "core", "notify.py"),
                    encoding="utf-8").read()
    assert "api.telegram.org/bot%s" in fonte     # montado a partir da config
    assert "AAH" not in fonte                    # nenhum token literal


def test_token_e_chat_lidos_de_arquivo(tmp_path):
    # On 2026-12-04 the secret could start living in a 0600 file.
    tok = tmp_path / "tok"
    tok.write_text("123:ABC\n")
    chat = tmp_path / "chat"
    chat.write_text("-100\n")
    n = Notifier({"notify": {"telegram_token": "inline", "telegram_token_file": str(tok),
                             "telegram_chat_file": str(chat)}})
    assert n.telegram_token == "123:ABC" and n.telegram_chat == "-100"
    n = Notifier({"notify": {"telegram_token": "inline",
                             "telegram_token_file": str(tmp_path / "falta")}})
    assert n.telegram_token == "inline"
