# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/certify_chaos.py
# DESCRIPTION: Reads the decrypted capture of an agent in a time window and
#              prints, as JSON, the DETECTED SIGNALS: process labels, ATT&CK
#              techniques, finding sources, the highest anomaly score and the
#              process total.
#
# WHY:         Chaos certification has to cross two things: what the scenario
#              RAN (read from chaos.log on the agent) and what the capture
#              DETECTED. This script produces the second side, auditably: it
#              runs on the server, where the private key decrypts the bundle,
#              and invents nothing; it only reports what the capture contains.
#
# USAGE:       python3 certify_chaos.py <agent_uuid_prefix> <since_epoch>
#              Prints one JSON line with the signals detected in the most
#              recent capture of that agent within the window.
#
# NOTES:       Compatible with Python 3.6. No dependency beyond what the server
#              already has installed (the src package).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import sys
import json
import sqlite3

sys.path.insert(0, "/usr/lib/python3.6/site-packages")

from src.core.crypto import load_private_key, decrypt_data  # noqa: E402

DB = "/var/lib/sys-inspector/sys_inspector.db"
KEY = "/etc/sys-inspector/private_key.pem"


def _snapshots_in_window(conn, uuid_prefix, since):
    """All captures of an agent within the window, oldest first."""
    return conn.execute(
        "SELECT id, agent_uuid, timestamp, json_blob FROM snapshots "
        "WHERE agent_uuid LIKE ? AND timestamp >= ? "
        "ORDER BY timestamp ASC",
        (uuid_prefix + "%", float(since))).fetchall()


def detected_signals(uuid_prefix, since):
    """
    Merge the signals detected in ALL captures of the window.

    The certification question is "was this capability detected at some
    point of the run?", not "is it in the last capture?". A single capture
    inherits the timing fragility: the artifact may have been planted after
    it or cleaned before. Merging the window answers the right question and
    does not depend on which capture came last.

    Everything is read from the decrypted data, with no assumption.
    """
    key = load_private_key(KEY)
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row

    rows = _snapshots_in_window(conn, uuid_prefix, since)
    if not rows:
        return {"found": False, "reason": "sem captura na janela"}

    tags = set()
    tecnicas = set()
    fontes = set()
    titulos = set()
    max_score = 0
    unsafe_cmds = 0
    lidas = 0
    max_procs = 0

    for row in rows:
        blob = json.loads(row["json_blob"]) if row["json_blob"] else None
        data = decrypt_data(blob, key) if blob else None
        if not data:
            continue
        lidas += 1
        procs = data.get("processes") or {}
        max_procs = max(max_procs, len(procs))
        for p in procs.values():
            if not isinstance(p, dict):
                continue
            for t in (p.get("context_tags") or []):
                tags.add(t)
            try:
                max_score = max(max_score, int(p.get("anomaly_score") or 0))
            except (TypeError, ValueError):
                pass
            cmd = (p.get("cmd") or "")
            if any(d in cmd for d in ("/tmp/", "/dev/shm/", "/var/tmp/")):
                unsafe_cmds += 1
        for f in (data.get("findings") or []):
            if f.get("technique"):
                tecnicas.add(f.get("technique"))
            if f.get("source"):
                fontes.add(f.get("source"))
            titulos.add((f.get("title") or "")[:60])

    return {
        "found": lidas > 0,
        "snapshots_in_window": len(rows),
        "snapshots_read": lidas,
        "processes_max": max_procs,
        "tags": sorted(tags),
        "max_score": max_score,
        "unsafe_cmdlines": unsafe_cmds,
        "techniques": sorted(tecnicas),
        "finding_sources": sorted(fontes),
        "finding_titles": sorted(t for t in titulos if t),
    }


def main():
    if len(sys.argv) < 3:
        print(json.dumps({"error": "uso: certify_chaos.py <uuid> <since>"}))
        return
    uuid_prefix = sys.argv[1]
    since = float(sys.argv[2])
    try:
        print(json.dumps(detected_signals(uuid_prefix, since)))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"found": False, "error": str(exc)}))


if __name__ == "__main__":
    main()
