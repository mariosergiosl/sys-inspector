# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_evidencia_e_custodia_preservadas.py
# DESCRIPTION: A ferramenta nao perde evidencia nem rompe a propria cadeia.
#
# WHY:         Conferido em 2026-11-20, a partir de uma revisao externa colada
#              pelo Mario e medido no banco do laboratorio:
#              - insert_snapshot apagava a LINHA acima de max_snapshots: cada
#                agente da .161 tinha exatamente 200 capturas e os ids antigos
#                tinham sumido, com a cadeia encadeada por digest rompida;
#              - a retencao correta (lapide) gravava NULL numa coluna NOT NULL e
#                falhava com IntegrityError a cada aplicacao;
#              - a fila dava a captura por gravada quando insert_snapshot
#                devolvia None, e descartava o payload: perda nas duas pontas;
#              - rpm -V com marcador de tipo (c = %config) era lido como
#                integro, e host sem verificacao (dpkg) virava "corresponde ao
#                pacote";
#              - o aviso (Telegram/webhook) lia uma chave que o agente nunca
#                manda e nunca disparou;
#              - a unit do systemd chamava um modo removido na 1.1.0.
#              Cada teste abaixo reprova o codigo anterior a esta correcao.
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
    # Sem agente explicito, as capturas sao do proprio agente do banco: a fila
    # local so trata as dele.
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
# O TETO POR CONTAGEM NAO APAGA A LINHA
# ------------------------------------------------------------------------------
def test_o_teto_por_contagem_vira_lapide_e_preserva_a_cadeia(tmp_path):
    """REPROVA o DELETE: com teto 2 e 5 capturas, as 5 linhas e os 5 elos ficam."""
    db = _banco(tmp_path, teto=2)
    ids = _inserir(db, 5)
    todas = _linhas(db, "SELECT id, digest, previous_digest, json_blob "
                        "FROM snapshots ORDER BY id")
    assert [r[0] for r in todas] == ids
    assert [r[1] for r in todas] == ["d0", "d1", "d2", "d3", "d4"]
    assert [r[2] for r in todas] == ["GENESIS", "d0", "d1", "d2", "d3"]
    assert [r[3] == TOMBSTONE for r in todas] == [True, True, True, False, False]


def test_teto_zero_nao_tira_conteudo(tmp_path):
    """O servidor passa 0: quem limita o acervo dele e a RetentionPolicy."""
    db = _banco(tmp_path, teto=0)
    _inserir(db, 5)
    assert _linhas(db, "SELECT COUNT(*) FROM snapshots WHERE "
                   + HAS_PAYLOAD)[0][0] == 5


def test_o_servidor_nao_usa_o_teto_por_contagem():
    """main.py zera o teto no modo servidor (a cota dele e da RetentionPolicy)."""
    fonte = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    assert "if config['general'].get('mode') == 'server':" in fonte
    assert "max_snapshots=teto" in fonte


# ------------------------------------------------------------------------------
# A RETENCAO FUNCIONA NO ESQUEMA DE VERDADE
# ------------------------------------------------------------------------------
def test_a_retencao_aplica_lapide_no_esquema_com_not_null(tmp_path):
    """REPROVA o NULL: apply() devolvia erro (IntegrityError) e purged 0."""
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
    """Aplicar duas vezes nao "apaga de novo" o que ja e lapide."""
    db = _banco(tmp_path)
    _inserir(db, 4)
    pol = RetentionPolicy(db.db_path, {"retention": {"max_per_agent": 1,
                                                     "max_age_days": 0,
                                                     "max_total_mb": 0}})
    assert pol.apply()["purged"] == 3
    assert pol.apply()["purged"] == 0


# ------------------------------------------------------------------------------
# A LAPIDE NAO PASSA POR CONTEUDO
# ------------------------------------------------------------------------------
def test_lapide_nao_volta_como_candidata_a_limpeza(tmp_path):
    """REPROVA o IS NOT NULL: as purgadas voltavam e a limpeza parava."""
    db = _banco(tmp_path)
    ids = _inserir(db, 3)
    db.mark_as_synced(ids)
    db.purge_confirmed(ids[:2])
    assert [c["id"] for c in db.get_confirmed_candidates()] == ids[2:]


def test_lapide_nao_sobe_como_captura_pendente(tmp_path):
    """Captura nao entregue que virou lapide nao pode subir como conteudo."""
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
    Revisto em 2026-11-23: a lapide e captura recebida cujo conteudo a retencao
    do servidor removeu. Sem confirma-la, o agente nunca liberava a copia local
    da captura que o servidor ja tinha limpado. Digest que o servidor nunca
    recebeu continua sem confirmacao.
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
# A FILA NAO DESCARTA O QUE NAO FOI GRAVADO
# ------------------------------------------------------------------------------
class _BancoQueFalha(object):
    """insert_snapshot do jeito que falha de verdade: registra e devolve None."""

    def insert_snapshot(self, *a, **k):
        return None

    def update_agent_status(self, *a, **k):
        pass


def test_gravacao_que_falha_deixa_a_entrada_como_falha_com_o_payload(tmp_path):
    """REPROVA o caminho antigo: a entrada ficava DONE e o payload, descartado."""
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


def test_gravacao_que_funciona_continua_concluindo(tmp_path):
    from src.core.ingest import IngestQueue, process_batch
    db = _banco(tmp_path)
    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente", {"bundle": {"x": 1}, "custody": {"digest": "dy"}})
    assert process_batch(fila, db) == 1
    assert db.digests_present(["dy"], "agente") == ["dy"]


# ------------------------------------------------------------------------------
# INTEGRIDADE DE PACOTE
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
    """REPROVA o split antigo: o caminho virava "c /etc/pam.d/sshd" e saia []."""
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
    """REPROVA o ramo antigo: verified None caia junto com True e virava Low."""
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
    """REPROVA a memoria eterna: clear_cache existia e ninguem o chamava."""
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
# O AVISO SAI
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
    """Ponta a ponta do formato: o que itens_para_alerta devolve o Notifier le."""
    from src.controllers.server_controller import itens_para_alerta
    from src.core.notify import Notifier
    n = Notifier({"notify": {"enabled": True, "min_severity": "High"}})
    itens = itens_para_alerta({"findings": [
        {"severity": "Critical", "title": "rootkit", "fingerprint": "f1"},
        {"severity": "Low", "title": "rotina", "fingerprint": "f2"}]})
    assert [f["title"] for f in n.select(itens)["send"]] == ["rootkit"]


# ------------------------------------------------------------------------------
# O PROCESSO E O SERVICO
# ------------------------------------------------------------------------------
def test_a_unit_do_systemd_chama_um_modo_que_existe():
    """REPROVA a unit antiga: --mode local-live saiu na 1.1.0."""
    unit = io.open(os.path.join(RAIZ, "systemd", "sys-inspector.service"),
                   encoding="utf-8").read()
    main = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    modo = re.search(r"^ExecStart=\S+\s+--mode\s+(\S+)", unit, re.M).group(1)
    escolhas = re.search(r"--mode\", choices=\[([^\]]*)\]", main).group(1)
    assert "'%s'" % modo in escolhas


def test_o_processo_trata_sigterm_e_nao_mascara_a_saida():
    fonte = io.open(os.path.join(RAIZ, "main.py"), encoding="utf-8").read()
    assert "signal.signal(signal.SIGTERM, signal_handler)" in fonte
    assert "os._exit(0)" not in fonte
    assert "os._exit(codigo_saida)" in fonte
    assert "except SystemExit as e:" in fonte
