# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_host_names.py
# DESCRIPTION: Collection and display of the host names.
#
# A host rarely has a single name: there is the short name, the FQDN, the /etc/hosts aliases and the names reverse DNS
# returns for each interface. In forensics this matters because the same host appears with different names in the logs
# of
# different systems, and correlating those records requires knowing all of them.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import socket


from src.collectors.system_inventory import collect_host_names
from src.exporters.html_report import render_os_block


def test_returns_a_primary_and_a_list():
    """There is a main name and the full list."""
    principal, todos = collect_host_names()
    assert isinstance(principal, str)
    assert isinstance(todos, list)


def test_short_hostname_is_always_included():
    """The short host name is never left out."""
    _, todos = collect_host_names()
    assert socket.gethostname() in todos


def test_primary_is_among_the_names():
    """The main name is one of the listed names, not a separate value."""
    principal, todos = collect_host_names()
    assert principal in todos


def test_names_are_unique_and_sorted():
    """The list does not repeat names and has a stable order between runs."""
    _, todos = collect_host_names()
    assert len(todos) == len(set(todos))
    assert todos == sorted(todos)


def test_localhost_is_not_reported_as_a_host_name():
    """"localhost" identifies any machine, so it identifies none."""
    _, todos = collect_host_names()
    assert "localhost" not in todos


def test_collection_never_raises():
    """Unavailable DNS or unreadable /etc/hosts must not bring collection down."""
    for _ in range(2):
        collect_host_names()


# ------------------------------------------------------------------------------
# Display in the report
# ------------------------------------------------------------------------------
def test_report_shows_the_fqdn():
    """The FQDN appears in the SYSTEM block."""
    html = render_os_block({"hostname": "web01", "fqdn": "web01.lab.local",
                            "hostnames": ["web01", "web01.lab.local"]}, {})
    assert "FQDN" in html
    assert "web01.lab.local" in html


def test_report_lists_the_other_names():
    """Additional aliases are shown too."""
    html = render_os_block({"hostname": "web01", "fqdn": "web01.lab.local",
                            "hostnames": ["web01", "web01.lab.local",
                                          "www.lab.local", "intranet.lab.local"]}, {})
    assert "Outros nomes" in html
    assert "www.lab.local" in html
    assert "intranet.lab.local" in html


def test_redundant_names_still_show_their_line():
    """
    The previous rule omitted the FQDN line when it repeated the short name, so as not to repeat information. D-020
    inverted
    that criterion: a field that disappears forces the reader to deduce whether the host did not have it or the tool
    did not
    look, and repeating a name costs one line, while deducing wrong invalidates the conclusion drawn from the absence.

    The ADDITIONAL names still do not repeat what was already shown: there is no ambiguity there, because the "Other
    names"
    line stays on screen declaring there were no others.
    """
    html = render_os_block({"hostname": "web01", "fqdn": "web01",
                            "hostnames": ["web01"]}, {})
    assert "FQDN" in html
    assert "Outros nomes" in html
    # No alias besides the name itself: the field says it looked and there was none.
    assert "n\xe3o havia valor" in html


def test_report_survives_missing_name_data():
    """An old capture, without the new fields, still renders."""
    html = render_os_block({"hostname": "web01"}, {})
    assert "web01" in html


def test_names_are_escaped():
    """A name coming from the analyzed host must not inject markup."""
    html = render_os_block({"hostname": "a", "fqdn": "<script>x</script>",
                            "hostnames": ["a", "<script>x</script>"]}, {})
    assert "<script>" not in html
