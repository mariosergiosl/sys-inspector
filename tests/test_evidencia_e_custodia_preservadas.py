# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_evidencia_e_custodia_preservadas.py
# DESCRIPTION: The tool does not lose evidence nor break its own chain.
#
# WHY: Checked on 2026-11-20, from an external review and measured in the lab database:
# - insert_snapshot deleted the ROW above max_snapshots: each agent on .161 had exactly 200 captures and the old ids
#   were
# gone, with the digest-linked chain broken;
# - the correct retention (tombstone) wrote NULL into a NOT NULL column and failed with IntegrityError on each run;
# - the queue took the capture as stored when insert_snapshot returned None, and discarded the payload: loss at both
#   ends;
# - rpm -V with a type marker (c = %config) was read as intact, and a host without verification (dpkg) became "matches
#   the
# package";
# - the notice (Telegram/webhook) read a key the agent never sends and never fired;
# - the systemd unit called a mode removed in 1.1.0.
# Each test below fails on the code before this fix.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import sqlite3


from src.core.database import DatabaseManager, TOMBSTONE, HAS_PAYLOAD
from src.core.retention import RetentionPolicy

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _banco(tmp_path, teto=0):
    return DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=teto)


def _inserir(db, n, agente=None):
    # Without an explicit agent, the captures belong to the database's own agent: the local queue only handles its own.
    agente = agente or db.agent_id
    ids = []
    for i in range(n):
        ids.append(db.insert_snapshot(
            {"i": i}, agent_uuid=agente,
            custody={"digest": "d%d" % i,
                     "previous_digest": "d%d" % (i - 1) if i else "GENESIS"}))
    return ids


def _linhas(db, sql, params=()):
    conn = sqlite3.connect(db.db_path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# THE COUNT CAP DOES NOT DELETE THE ROW
# ------------------------------------------------------------------------------
def test_o_teto_por_contagem_vira_lapide_e_preserva_a_cadeia(tmp_path):
    """FAILS on the DELETE: with cap 2 and 5 captures, the 5 rows and the 5 links stay."""
    db = _banco(tmp_path, teto=2)
    ids = _inserir(db, 5)
    todas = _linhas(db, "SELECT id, digest, previous_digest, json_blob "
                        "FROM snapshots ORDER BY id")
    assert [r[0] for r in todas] == ids
    assert [r[1] for r in todas] == ["d0", "d1", "d2", "d3", "d4"]
    assert [r[2] for r in todas] == ["GENESIS", "d0", "d1", "d2", "d3"]
    assert [r[3] == TOMBSTONE for r in todas] == [True, True, True, False, False]


def test_teto_zero_nao_tira_conteudo(tmp_path):
    """The server passes 0: what limits its holdings is the RetentionPolicy."""
    db = _banco(tmp_path, teto=0)
    _inserir(db, 5)
    assert _linhas(db, "SELECT COUNT(*) FROM snapshots WHERE "
                   + HAS_PAYLOAD)[0][0] == 5


def test_o_servidor_nao_usa_o_teto_por_contagem():
    """main.py zeroes the cap in server mode (its quota belongs to the RetentionPolicy)."""
    fonte = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    assert "if config['general'].get('mode') == 'server':" in fonte
    assert "max_snapshots=teto" in fonte


# ------------------------------------------------------------------------------
# RETENTION WORKS ON THE ACTUAL SCHEMA
# ------------------------------------------------------------------------------
def test_a_retencao_aplica_lapide_no_esquema_com_not_null(tmp_path):
    """FAILS on the NULL: apply() returned an error (IntegrityError) and purged 0."""
    db = _banco(tmp_path)
    _inserir(db, 6)
    r = RetentionPolicy(db.db_path, {"retention": {"max_per_agent": 2,
                                                   "max_age_days": 0,
                                                   "max_total_mb": 0}}).apply()
    assert "error" not in r
    assert r["purged"] == 4
    assert _linhas(db, "SELECT COUNT(*) FROM snapshots")[0][0] == 6
    uso = RetentionPolicy(db.db_path).usage()
    assert uso["tombstones"] == 4


def test_a_retencao_nao_conta_a_lapide_como_conteudo(tmp_path):
    """Applying twice does not "delete again" what is already a tombstone."""
    db = _banco(tmp_path)
    _inserir(db, 4)
    pol = RetentionPolicy(db.db_path, {"retention": {"max_per_agent": 1,
                                                     "max_age_days": 0,
                                                     "max_total_mb": 0}})
    assert pol.apply()["purged"] == 3
    assert pol.apply()["purged"] == 0


# ------------------------------------------------------------------------------
# THE TOMBSTONE DOES NOT PASS FOR CONTENT
# ------------------------------------------------------------------------------
def test_lapide_nao_volta_como_candidata_a_limpeza(tmp_path):
    """REPROVA o IS NOT NULL: as purgadas voltavam e a limpeza parava."""
    db = _banco(tmp_path)
    ids = _inserir(db, 3)
    db.mark_as_synced(ids)
    db.purge_confirmed(ids[:2])
    assert [c["id"] for c in db.get_confirmed_candidates()] == ids[2:]


def test_lapide_nao_sobe_como_captura_pendente(tmp_path):
    """An undelivered capture that became a tombstone must not be uploaded as content."""
    db = _banco(tmp_path, teto=1)
    ids = _inserir(db, 3)
    assert [p["id"] for p in db.get_pending_snapshots()] == ids[2:]


def test_lapide_nao_e_entregue_para_decifrar(tmp_path):
    db = _banco(tmp_path, teto=1)
    ids = _inserir(db, 2)
    assert db.get_snapshot_details(ids[0]) is None
    assert db.get_snapshot_details(ids[1]) == {"i": 1}


def test_lapide_conta_como_recebida_e_digest_desconhecido_nao(tmp_path):
    """
    Revised on 2026-11-23: the tombstone is a received capture whose content the server retention removed. Without
    confirming it, the agent never released the local copy of the capture the server had already cleaned. A digest the
    server never received still has no confirmation.
    """
    db = _banco(tmp_path, teto=1)
    _inserir(db, 2)
    assert sorted(db.digests_present(["d0", "d1", "nunca"], db.agent_id)) == ["d0", "d1"]


def test_purga_do_agente_registra_quando(tmp_path):
    db = _banco(tmp_path)
    ids = _inserir(db, 1)
    db.mark_as_synced(ids)
    db.purge_confirmed(ids)
    assert _linhas(db, "SELECT purged_at FROM snapshots")[0][0]


# ------------------------------------------------------------------------------
# THE QUEUE DOES NOT DISCARD WHAT WAS NOT STORED
# ------------------------------------------------------------------------------
class _BancoQueFalha(object):
    """insert_snapshot the way it actually fails: logs and returns None."""

    def captura_guardada(self, *a):
        return None

    def insert_snapshot(self, *a, **k):
        return None

    def update_agent_status(self, *a, **k):
        pass


def test_gravacao_que_falha_deixa_a_entrada_como_falha_com_o_payload(tmp_path):
    """FAILS on the old path: the entry stayed DONE and the payload was discarded."""
    from src.core.ingest import IngestQueue, process_batch, ST_FAILED
    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente", {"bundle": {"x": 1}, "custody": {"digest": "dx"}})

    assert process_batch(fila, _BancoQueFalha()) == 0
    conn = sqlite3.connect(str(tmp_path / "q.db"))
    status, payload = conn.execute(
        "SELECT status, payload FROM ingest_queue").fetchone()
    conn.close()
    assert status == ST_FAILED
    assert '"bundle"' in payload


def test_servidor_parado_entre_gravar_e_concluir_nao_repete_a_captura(tmp_path):
    """FAILS on 2.0.3: the entry came back and the same capture was stored twice, a break in the chain."""
    from src.core.ingest import IngestQueue, process_batch
    db = _banco(tmp_path)
    fila = IngestQueue(str(tmp_path / "q.db"))
    concluir = fila.mark_done
    ganchos = []

    def rodada(gancho=None):
        fila.enqueue("agente", {"bundle": {"x": 1}, "custody": {"digest": "dz", "previous_digest": "0"}})
        fila.mark_done = lambda _id: None      # the process ends before this point
        process_batch(fila, db, on_stored=gancho)
        fila.mark_done = concluir
        sqlite3.connect(str(tmp_path / "q.db")).close()
        process_batch(fila, db, on_stored=lambda i, a, p: ganchos.append(i))

    def linhas():
        return [r for r in db.get_custody_rows("agente") if r["custody"]["digest"] == "dz"]

    rodada()
    assert len(linhas()) == 1
    assert ganchos == [linhas()[0]["id"]]      # the work after the write is completed
    assert fila.stats()["pending"] == 0
    # Already checked: nothing runs again. Another agent with the same digest is another capture.
    db.set_custody_check(linhas()[0]["id"], {"conteudo": "ok", "elo": "ok"})
    rodada()
    assert len(linhas()) == 1 and len(ganchos) == 1
    fila.enqueue("outro", {"bundle": {"x": 1}, "custody": {"digest": "dz"}})
    assert process_batch(fila, db) == 1
    assert len(db.get_custody_rows("outro")) == 1


def test_gravacao_que_funciona_continua_concluindo(tmp_path):
    from src.core.ingest import IngestQueue, process_batch
    db = _banco(tmp_path)
    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente", {"bundle": {"x": 1}, "custody": {"digest": "dy"}})
    assert process_batch(fila, db) == 1
    assert db.digests_present(["dy"], "agente") == ["dy"]


# ------------------------------------------------------------------------------
# PACKAGE INTEGRITY
# ------------------------------------------------------------------------------
def test_linha_do_rpm_com_marcador_de_config_e_lida_inteira():
    from src.collectors.integrity import parse_verify_line
    assert parse_verify_line("S.5....T.  c /etc/pam.d/sshd") == \
        ("S.5....T.", "/etc/pam.d/sshd")
    for tipo in "cdglr":
        assert parse_verify_line("..5......  %s /x/y" % tipo)[1] == "/x/y"
    assert parse_verify_line("S.5....T.    /usr/bin/ls") == \
        ("S.5....T.", "/usr/bin/ls")
    assert parse_verify_line("missing   c /etc/foo") == ("missing", "/etc/foo")
    assert parse_verify_line("lixo") is None


def _verifica(monkeypatch, saida, caminho):
    from src.collectors import integrity
    integrity.clear_cache()
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: True)
    monkeypatch.setattr(integrity, "_run", lambda cmd: (1, saida))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        return integrity.verify_file(caminho)
    finally:
        integrity.clear_cache()


def test_config_adulterado_nao_sai_como_integro(monkeypatch):
    """FAILS on the old split: the path became "c /etc/pam.d/sshd" and came out []."""
    issues = _verifica(monkeypatch, "S.5....T.  c /etc/pam.d/sshd\n",
                       "/etc/pam.d/sshd")
    assert "content digest differs" in issues
    assert "size differs" in issues


def test_arquivo_apagado_do_disco_nao_sai_como_integro(monkeypatch):
    issues = _verifica(monkeypatch, "missing   c /etc/pam.d/sshd\n",
                       "/etc/pam.d/sshd")
    assert issues == ["file is missing from disk"]


def test_outro_arquivo_do_pacote_nao_contamina_o_nosso(monkeypatch):
    issues = _verifica(monkeypatch, "S.5....T.  c /etc/outro\n",
                       "/etc/pam.d/sshd")
    assert issues == []


def test_pacote_sem_verificacao_nao_vira_corresponde_ao_pacote(monkeypatch):
    """FAILS on the old branch: verified None fell together with True and became Low."""
    from src.collectors import persistence
    from src.core.findings import Finding, SEV_CRITICAL, SRC_PERSISTENCE
    monkeypatch.setattr(persistence, "describe_provenance", lambda p: {
        "package": "pam-1.0", "packaged": True, "verified": None, "issues": []})
    f = Finding(title="t", severity=SEV_CRITICAL, source=SRC_PERSISTENCE,
                description="d.", target="/etc/pam.d/sshd")
    f = persistence._apply_provenance(f, "/etc/pam.d/sshd")
    assert f.severity == SEV_CRITICAL
    assert "could not be verified" in f.description
    assert "matches what the package shipped" not in f.description


def test_cada_captura_comeca_com_a_verificacao_limpa(monkeypatch):
    """FAILS on the endless memory: clear_cache existed and nobody called it."""
    from src.collectors import persistence
    chamadas = []
    monkeypatch.setattr(persistence, "clear_cache",
                        lambda: chamadas.append(1))
    for nome in ("_collect_ld_preload", "_collect_immutable_files",
                 "_collect_systemd_units", "_collect_cron",
                 "_collect_startup_scripts", "_collect_kernel_modules",
                 "_collect_udev_rules", "_collect_pam_modules",
                 "_collect_authorized_keys", "_collect_sudoers",
                 "_collect_user_shell_init"):
        monkeypatch.setattr(persistence, nome, lambda: [])
    persistence.collect_persistence()
    persistence.collect_persistence()
    assert len(chamadas) == 2


# ------------------------------------------------------------------------------
# THE NOTICE GOES OUT
# ------------------------------------------------------------------------------
def test_o_aviso_le_os_achados_da_captura_decifrada():
    from src.controllers.server_controller import itens_para_alerta
    achados = [{"severity": "Critical", "title": "x", "fingerprint": "f1"}]
    assert itens_para_alerta({"findings": achados}) == achados
    assert itens_para_alerta({"findings_summary": {"Critical": 1}}) == []
    assert itens_para_alerta(None) == []


def test_o_aviso_nao_depende_mais_da_chave_que_o_agente_nao_manda():
    """REPROVA a origem do defeito: findings_summary["items"] nunca existiu."""
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "server_controller.py"),
                    encoding="utf-8").read()
    assert '.get("items")' not in fonte
    assert "itens_para_alerta(dados)" in fonte


def test_o_notificador_escolhe_os_achados_que_a_captura_traz():
    """End to end of the format: what itens_para_alerta returns, the Notifier reads."""
    from src.controllers.server_controller import itens_para_alerta
    from src.core.notify import Notifier
    n = Notifier({"notify": {"enabled": True, "min_severity": "High"}})
    itens = itens_para_alerta({"findings": [
        {"severity": "Critical", "title": "rootkit", "fingerprint": "f1"},
        {"severity": "Low", "title": "rotina", "fingerprint": "f2"}]})
    assert [f["title"] for f in n.select(itens)["send"]] == ["rootkit"]


# ------------------------------------------------------------------------------
# THE PROCESS AND THE SERVICE
# ------------------------------------------------------------------------------
def test_a_unit_do_systemd_chama_um_modo_que_existe():
    """REPROVA a unit antiga: --mode local-live saiu na 1.1.0."""
    unit = io.open(os.path.join(RAIZ, "systemd", "sys-inspector.service"),
                   encoding="utf-8").read()
    main = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    modo = re.search(r"^ExecStart=\S+\s+--mode\s+(\S+)", unit, re.M).group(1)
    escolhas = re.search(r"--mode\", choices=\[([^\]]*)\]", main).group(1)
    assert "'%s'" % modo in escolhas


def test_limite_de_arquivos_abertos_do_agente():
    """
    FAILS on 30e8df0: the default of 1,024 stayed. In BCC each channel has a file per processor, over about 300
    of the engine, and Linux goes up to 8,192 processors.
    """
    def le(*partes):
        with io.open(os.path.join(RAIZ, *partes), encoding="utf-8") as arq:
            return arq.read()
    canais = len(re.findall(r"^BPF_PERF_OUTPUT\(", le("src", "probes", "base_trace.c"), re.M))
    precisa = 512 + canais * 8192
    assert canais >= 7
    assert int(re.search(r"^LimitNOFILE=(\d+)$", le("systemd", "sys-inspector.service"), re.M).group(1)) >= precisa
    pedido = re.search(r"--ulimit nofile=(\d+):(\d+)", le("containers", "agent", "run-agent.sh"))
    assert min(int(x) for x in pedido.groups()) >= precisa


def test_quem_liga_o_motor_no_teste_o_solta():
    """stop() keeps the engine, because the agent has only one; tests that load several ran out of open files."""
    pasta = os.path.join(RAIZ, "tests")
    faltam = []
    for nome in sorted(os.listdir(pasta)):
        if nome.startswith("test_") and nome.endswith(".py"):
            with io.open(os.path.join(pasta, nome), encoding="utf-8") as arq:
                texto = arq.read()
            ligados = len(re.findall(r'SysInspectorEngine\(.*"probe_engine": nome', texto))
            if ligados and texto.count("m.stop()") != texto.count("m.cleanup()"):
                faltam.append(nome)
    assert not faltam


def test_o_processo_trata_sigterm_e_nao_mascara_a_saida():
    fonte = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    assert "signal.signal(signal.SIGTERM, signal_handler)" in fonte
    assert "os._exit(0)" not in fonte
    assert "os._exit(codigo_saida)" in fonte
    assert "except SystemExit as e:" in fonte
