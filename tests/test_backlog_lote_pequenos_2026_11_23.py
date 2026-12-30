# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_backlog_lote_pequenos_2026_11_23.py
# DESCRIPTION: Small backlog items closed on 2026-11-23: reason for a delivery failure, an address that is not loopback,
# SUDO by argv[0], capture custody in the report, /upload route removed and access to a credential file.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import logging
import os

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(*partes):
    return io.open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


# ------------------------------------------------------------------------------
# C-165: THE DELIVERY FAILURE SAYS WHY
# ------------------------------------------------------------------------------
def test_primeira_falha_registra_classe_e_mensagem(caplog):
    from src.core.outbox import Outbox
    o = Outbox.__new__(Outbox)
    o._failures = 0
    o._next_attempt = 0.0
    with caplog.at_level(logging.WARNING, logger="Outbox"):
        o._register_failure(ConnectionRefusedError("porta 8443 fechada"))
        o._register_failure(ConnectionRefusedError("de novo"))
    textos = [r.getMessage() for r in caplog.records
              if "First delivery failure" in r.getMessage()]
    assert textos == ["[OUTBOX] First delivery failure: "
                      "ConnectionRefusedError: porta 8443 fechada"]


# ------------------------------------------------------------------------------
# C-147: THE SAME MACHINE DOES NOT SHOW AS 127.0.0.1
# ------------------------------------------------------------------------------
def test_endereco_para_a_frota():
    from src.core.outbox import endereco_para_a_frota
    assert endereco_para_a_frota("192.168.56.161", ["10.0.0.1"]) == \
        "192.168.56.161"
    assert endereco_para_a_frota("127.0.0.1",
                                 ["127.0.0.1", "fe80::1", "192.168.56.161"]) \
        == "192.168.56.161"
    assert endereco_para_a_frota("127.0.0.1", ["127.0.0.1"]) == "127.0.0.1"
    assert endereco_para_a_frota("", ["N/A", "10.1.1.1"]) == "10.1.1.1"


# ------------------------------------------------------------------------------
# F-256: SUDO BY ARGV[0]
# ------------------------------------------------------------------------------
def test_sudo_pelo_executavel_e_nao_por_substring():
    fonte = _fonte("src", "collectors", "process_tree.py")
    ini = fonte.index("def _eh_sudo(cmd):")
    escopo = {"os": os}
    exec(compile(fonte[ini:fonte.index("\n\n\n", ini)], "x", "exec"), escopo)
    eh = escopo["_eh_sudo"]
    assert eh("sudo -i") and eh("/usr/bin/sudo systemctl restart x")
    assert eh("sudoedit /etc/hosts")
    assert not eh("vim /etc/sudoers") and not eh("pseudo-tool --x")
    assert not eh("grep sudo /var/log/messages") and not eh("")
    assert '"sudo" in cmd_lower' not in fonte


# ------------------------------------------------------------------------------
# C-160: CAPTURE CUSTODY IN THE REPORT
# ------------------------------------------------------------------------------
def test_custodia_da_captura_no_relatorio():
    from src.exporters.html_report import render_custodia_da_captura
    ok = render_custodia_da_captura({
        "record": {"digest": "a" * 64, "previous_digest": "b" * 64,
                   "agent_key_fingerprint": "fp1", "agent_key_event": "existing"},
        "check": {"conteudo": "ok", "elo": "ok", "chave": "ok",
                  "assinatura": "nao conferida", "problemas": []}})
    assert "sem problema na conferencia" in ok and "fp1" in ok
    ruim = render_custodia_da_captura({
        "record": {"digest": "c", "previous_digest": "d"},
        "check": {"problemas": ["o elo nao aponta para a captura anterior"]}})
    assert "com problema" in ruim and " open" in ruim
    nova = render_custodia_da_captura({
        "record": {"digest": "e", "agent_key_event": "created"}, "check": None})
    assert "CRIADA" in nova and "nao conferida" in nova
    assert "sem registro" in render_custodia_da_captura({"record": None})
    assert render_custodia_da_captura(None) == ""


def test_custodia_de_uma_captura_lida_do_banco(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    sid = db.insert_snapshot({"x": 1}, agent_uuid="a",
                             custody={"digest": "d1", "previous_digest": "GENESIS"})
    db.set_custody_check(sid, {"elo": "primeira captura", "problemas": []})
    reg, chk = db.get_custody_of(sid)
    assert reg["digest"] == "d1" and chk["elo"] == "primeira captura"
    assert db.get_custody_of(99999) == (None, None)


# ------------------------------------------------------------------------------
# C-143: ROTA /upload REMOVIDA
# ------------------------------------------------------------------------------
def test_rota_upload_removida():
    fonte = _fonte("src", "controllers", "server_controller.py")
    assert "self.path == '/upload'" not in fonte


# ------------------------------------------------------------------------------
# C-040: CREDENTIAL FILE OPENED BY AN UNEXPECTED PROGRAM
# ------------------------------------------------------------------------------
def test_shadow_aberto_por_programa_inesperado():
    from src.collectors.process_security import collect_process_security
    procs = {
        "1": {"cmd": "python3 /tmp/dump.py", "open_files": ["/etc/shadow"]},
        "2": {"cmd": "sshd: root@pts/0", "exe_path": "/usr/sbin/sshd", "open_files": ["/etc/shadow"]},
        "3": {"cmd": "/usr/bin/passwd ana", "exe_path": "/usr/bin/passwd", "open_files": ["/etc/shadow"]},
        # Without the executable read, the command line alone exempts nobody.
        "7": {"cmd": "sshd: root@pts/0", "open_files": ["/etc/shadow"]},
        # Revised on 2026-11-23 (AUD-058): only the agent's own PID is ignored; "main.py --mode" in another process
        # command line
        # is not enough.
        "4": {"cmd": "python3 main.py --mode daemon --config x",
              "open_files": ["/etc/shadow"]},
        str(os.getpid()): {"cmd": "python3 main.py --mode daemon",
                           "open_files": ["/etc/shadow"]},
        # Forged argv[0]: the actual executable decides (AUD-058).
        "6": {"cmd": "sshd: root@pts/0", "exe_path": "/tmp/.x/dump",
              "open_files": ["/etc/shadow"]},
        "5": {"cmd": "cat /etc/hosts", "open_files": ["/etc/hosts"]},
    }
    achados = [a for a in collect_process_security(procs)
               if a.category == "credentials"]
    assert sorted(a.target for a in achados) == ["pid:1", "pid:4", "pid:6", "pid:7"]
    assert achados[0].technique == "T1003.008"


def test_capabilities_de_leitura_e_de_troca_de_uid_sao_altas():
    """AUD-058: CAP_DAC_READ_SEARCH (bit 2) and CAP_SETUID (bit 7)."""
    from src.collectors.process_security import ler_status_seguranca
    seg = ler_status_seguranca("CapEff:\t0000000000000084\n")
    assert seg["caps_altas"] == ["CAP_DAC_READ_SEARCH", "CAP_SETUID"]
