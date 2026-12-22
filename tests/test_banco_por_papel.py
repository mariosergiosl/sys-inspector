# -*- coding: utf-8 -*-
"""
Server and agent on the same machine: one configuration file and one database per role.

On 2026-12-08, with the package's single config.yaml, server and agent on the same machine opened the same SQLite. The
agent marked as delivered, resent and released by id captures the server had received from other hosts: 254 captures
of other agents were left without content in the lab.
"""

import io
import os
import re

from src.core.database import DatabaseManager, TOMBSTONE

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _ler(rel):
    """Read a repository file."""
    return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()


def _banco(tmp_path):
    """Single database, as on the machine with both roles, with agent 'local-a'."""
    db = DatabaseManager(db_path=str(tmp_path / "unico.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    proprio = db.agent_id
    ids_proprios = [db.insert_snapshot("cifrado-a-%d" % i, agent_uuid=proprio,
                                       custody={"digest": "a%d" % i}) for i in range(2)]
    ids_alheios = [db.insert_snapshot("cifrado-b-%d" % i, agent_uuid="outro-host",
                                      custody={"digest": "b%d" % i}) for i in range(3)]
    return db, ids_proprios, ids_alheios


def _blob(db, snap_id):
    """Stored content of a capture."""
    import sqlite3
    con = sqlite3.connect(db.db_path)
    try:
        return con.execute("SELECT json_blob, synced FROM snapshots WHERE id=?", (snap_id,)).fetchone()
    finally:
        con.close()


def test_pendentes_so_do_proprio_agente(tmp_path):
    """The agent does not resend captures the server received from another host."""
    db, proprios, alheios = _banco(tmp_path)
    assert sorted(p["id"] for p in db.get_pending_snapshots()) == sorted(proprios)


def test_marcar_entregue_nao_toca_captura_alheia(tmp_path):
    """mark_as_synced with ids of another host changes nothing."""
    db, proprios, alheios = _banco(tmp_path)
    db.mark_as_synced(proprios + alheios)
    assert all(_blob(db, i)[1] == 1 for i in proprios)
    assert all(_blob(db, i)[1] == 0 for i in alheios)


def test_liberar_nao_apaga_captura_alheia(tmp_path):
    """purge_confirmed with ids of another host does not remove their content."""
    db, proprios, alheios = _banco(tmp_path)
    db.mark_as_synced(proprios)
    assert sorted(c["id"] for c in db.get_confirmed_candidates()) == sorted(proprios)
    db.purge_confirmed(proprios + alheios)
    assert all(_blob(db, i)[0] == TOMBSTONE for i in proprios)
    assert all(_blob(db, i)[0] != TOMBSTONE for i in alheios)


def test_rpm_gera_um_arquivo_por_papel_com_bancos_distintos():
    """The spec generates config-agent.yaml (agent.db) and config-server.yaml (server.db) from the same template."""
    spec = _ler("sys-inspector.spec")
    instala = spec.split("%install")[1].split("%pre")[0]
    assert re.search(r'sqlite_path: "/var/lib/sys-inspector/agent\.db".*config-agent\.yaml', instala, re.S)
    assert re.search(r'mode: "server".*server\.db.*config-server\.yaml', instala, re.S)
    # Since 2.1.0 the python package does not bring config.yaml, so nothing has to be removed.
    assert "/etc/sys-inspector/config.yaml" not in instala
    assert not re.search(r"^\s*data_files\s*=", _ler("setup.py"), re.M)
    agente = spec.split("%files agent")[1].split("%files server")[0]
    servidor = spec.split("%files server")[1].split("%files scenarios")[0]
    assert "%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-agent.yaml" in agente
    assert "%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-server.yaml" in servidor
    assert "/etc/sys-inspector/config.yaml" not in spec.split("%files\n")[1].split("%changelog")[0]


def test_modelo_tem_as_linhas_que_o_pacote_troca():
    """The spec expressions depend on one exact line of each in the template."""
    modelo = _ler("conf/config.yaml")
    assert len(re.findall(r'^  mode: "daemon"$', modelo, re.M)) == 1
    assert len(re.findall(r'^  sqlite_path: ', modelo, re.M)) == 1


def test_debian_traz_o_arquivo_do_agente():
    """Debian: the agent only, with its own database."""
    regras = _ler("packaging/obs/debian.rules")
    assert 'sqlite_path: \\"/var/lib/sys-inspector/agent.db\\"' in regras or \
        'sqlite_path: "/var/lib/sys-inspector/agent.db"' in regras
    assert "config-agent.yaml" in _ler("packaging/obs/debian.sys-inspector-agent.install")
    assert "config.yaml" not in _ler("packaging/obs/debian.sys-inspector.install")


def test_cada_unit_aponta_o_seu_arquivo():
    """As units passam --config explicitamente."""
    agente = _ler("systemd/sys-inspector.service")
    servidor = _ler("systemd/sys-inspector-server.service")
    assert "--mode daemon --config /etc/sys-inspector/config-agent.yaml" in agente
    assert "--mode server --config /etc/sys-inspector/config-server.yaml" in servidor


def test_sem_config_explicito_o_main_procura_o_arquivo_do_papel():
    """Without --config, main.py picks the role file and falls back to the pip config.yaml."""
    main = _ler("main.py")
    assert 'papel = "config-server.yaml" if args.mode == "server" else "config-agent.yaml"' in main
    assert '("/etc/sys-inspector/" + papel, "/etc/sys-inspector/config.yaml")' in main
