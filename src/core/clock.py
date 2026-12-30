# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/clock.py
# DESCRIPTION: Measures the host clock offset against the reference time.
#
# WHY:         The timeline ACROSS HOSTS is the artifact that answers the central
#              question of a distributed examination: what happened first? If
#              the clocks are not comparable, ordering produces a sequence that is
#              plausible and WRONG, which is worse than having no timeline, because
#              it looks like an answer (D-019). Twelve seconds of skew are enough to
#              invert the relation between a reverse shell opening on one host and a
#              persistence being planted on another.
#
#              The event already carries a `clock_offset` and `corrected_ts` already uses it
#              (corrected = ts - offset). What was missing was MEASURING: the agent
#              wrote a fixed 0.0, and an ASSUMED 0.0 is a guess, not a fact. Even with NTP,
#              the measured offset has to travel along so the ordering is
#              verifiable, and not trusted.
#
# MEASURED:    The measurement tells three states apart, in the spirit of D-020: measured with a
#              value, measured and zero, and NOT measured (chrony missing). A measured 0.0
#              states "the clocks agree"; an unmeasured 0.0 states nothing, and the
#              timeline needs to know the difference so it does not treat as comparable what
#              was never checked.
#
# SIGN:        offset > 0  => host clock AHEAD (fast) of the
#              reference; the timestamp is high, and corrected_ts subtracts the offset.
#              offset < 0  => clock BEHIND (slow).
#
# NOTES:       Compatible with Python 3.6. No external dependency; reads the output of
#              chronyc, which is the time service of the lab hosts.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re
import shutil
import logging
import subprocess

LOG = logging.getLogger("Clock")

# "System time     : 0.000049565 seconds fast of NTP time"
# "System time     : 0.012 seconds slow of NTP time"
_RE_SYSTIME = re.compile(
    r"System time\s*:\s*([0-9]+\.?[0-9]*)\s+seconds\s+(fast|slow)", re.I)


def _from_chrony():
    """
    Reads the offset chrony already computes against the time source.

    Returns (offset_seconds, source) or None if chrony is not present or
    the output does not carry the expected line. 'fast' is a positive offset (ahead),
    'slow' is negative (behind).
    """
    if not shutil.which("chronyc"):
        return None
    proc = None
    try:
        proc = subprocess.Popen(["chronyc", "tracking"],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                universal_newlines=True, errors="replace")
        out, _ = proc.communicate(timeout=3)
    except Exception:
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=1)    # without wait, chronyc became a zombie
            except Exception: pass
        return None

    m = _RE_SYSTIME.search(out or "")
    if not m:
        return None
    valor = float(m.group(1))
    if m.group(2).lower() == "slow":
        valor = -valor
    return (valor, "chrony")


def measure_offset():
    """
    Known clock offset of this host, to travel along with the capture.

    Returns a dict:
      offset:   seconds (float); positive = ahead.
      measured: True if it was actually measured; False if assumed for lack of a
                source (chrony missing). A measured 0.0 states sync; an
                UNmeasured 0.0 states nothing.
      source:   where it came from ("chrony" or "unavailable").

    Never raises: a measurement failure becomes 'not measured', and the capture goes on.
    """
    try:
        via_chrony = _from_chrony()
    except Exception as exc:  # extra defense; _from_chrony already swallows the expected cases
        LOG.debug("Clock offset via chrony failed: %s", exc)
        via_chrony = None

    if via_chrony is not None:
        offset, source = via_chrony
        return {"offset": float(offset), "measured": True, "source": source}

    return {"offset": 0.0, "measured": False, "source": "unavailable"}
