# -*- coding: utf-8 -*-
"""Servidor e agente na mesma maquina: um arquivo de configuracao e um banco por papel.

Em 2026-12-08, com o config.yaml unico do pacote, servidor e agente da mesma
maquina abriam o mesmo SQLite. O agente marcava como entregues, reenviava e
liberava pelo id capturas que o servidor tinha recebido de outros hosts: 254
capturas de outros agentes ficaram sem conteudo no laboratorio.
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
    """Banco unico, como na maquina com os dois papeis, com o agente 'local-a'."""
    db = DatabaseManager(db_path=str(tmp_path / "unico.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    proprio = db.agent_id
    ids_proprios = [db.insert_snapshot("cifrado-a-%d" % i, agent_uuid=proprio,
                                       custody={"digest": "a%d" % i}) for i in range(2)]
    ids_alheios = [db.insert_snapshot("cifrado-b-%d" % i, agent_uuid="outro-host",
                                      custody={"digest": "b%d" % i}) for i in range(3)]
    return db, ids_proprios, ids_alheios


def _blob(db, snap_id):
    """Conteudo guardado de uma captura."""
    import sqlite3
    con = sqlite3.connect(db.db_path)
    try:
        return con.execute("SELECT json_blob, synced FROM snapshots WHERE id=?", (snap_id,)).fetchone()
    finally:
        con.close()


def test_pendentes_so_do_proprio_agente(tmp_path):
    """O agente nao reenvia capturas que o servidor recebeu de outro host."""
    db, proprios, alheios = _banco(tmp_path)
    assert sorted(p["id"] for p in db.get_pending_snapshots()) == sorted(proprios)


def test_marcar_entregue_nao_toca_captura_alheia(tmp_path):
    """mark_as_synced com ids de outro host nao muda nada."""
    db, proprios, alheios = _banco(tmp_path)
    db.mark_as_synced(proprios + alheios)
    assert all(_blob(db, i)[1] == 1 for i in proprios)
    assert all(_blob(db, i)[1] == 0 for i in alheios)


def test_liberar_nao_apaga_captura_alheia(tmp_path):
    """purge_confirmed com ids de outro host nao apaga o conteudo deles."""
    db, proprios, alheios = _banco(tmp_path)
    db.mark_as_synced(proprios)
    assert sorted(c["id"] for c in db.get_confirmed_candidates()) == sorted(proprios)
    db.purge_confirmed(proprios + alheios)
    assert all(_blob(db, i)[0] == TOMBSTONE for i in proprios)
    assert all(_blob(db, i)[0] != TOMBSTONE for i in alheios)


def test_rpm_gera_um_arquivo_por_papel_com_bancos_distintos():
    """O spec gera config-agent.yaml (agent.db) e config-server.yaml (server.db) do mesmo modelo."""
    spec = _ler("sys-inspector.spec")
    instala = spec.split("%install")[1].split("%pre")[0]
    assert re.search(r'sqlite_path: "/var/lib/sys-inspector/agent\.db".*config-agent\.yaml', instala, re.S)
    assert re.search(r'mode: "server".*server\.db.*config-server\.yaml', instala, re.S)
    assert "rm -f %{buildroot}/etc/sys-inspector/config.yaml" in instala
    agente = spec.split("%files agent")[1].split("%files server")[0]
    servidor = spec.split("%files server")[1].split("%files scenarios")[0]
    assert "%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-agent.yaml" in agente
    assert "%config(noreplace) %attr(0640,root,root) /etc/sys-inspector/config-server.yaml" in servidor
    assert "/etc/sys-inspector/config.yaml" not in spec.split("%files\n")[1].split("%changelog")[0]


def test_modelo_tem_as_linhas_que_o_pacote_troca():
    """As expressoes do spec dependem de uma linha exata de cada no modelo."""
    modelo = _ler("conf/config.yaml")
    assert len(re.findall(r'^  mode: "daemon"$', modelo, re.M)) == 1
    assert len(re.findall(r'^  sqlite_path: ', modelo, re.M)) == 1


def test_debian_traz_o_arquivo_do_agente():
    """Debian: so o agente, com o banco proprio."""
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
    """Sem --config, o main.py escolhe o arquivo do papel e cai no config.yaml do pip."""
    main = _ler("main.py")
    assert 'papel = "config-server.yaml" if args.mode == "server" else "config-agent.yaml"' in main
    assert '("/etc/sys-inspector/" + papel, "/etc/sys-inspector/config.yaml")' in main
