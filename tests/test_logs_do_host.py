# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_logs_do_host.py
# DESCRIPTION: Registros do journald e do auditd na linha do tempo (rodada H,
#              2026-12-04): leitura do journald (janela, mensagem em bytes,
#              teto que guarda os mais recentes, comando ausente ou com erro),
#              leitura do auditd (registros da mesma serie juntos, campos de
#              quem fez, fora da janela ignorado, arquivo ausente), coleta
#              desligada e teto de janela, eventos log.journald e log.auditd com
#              o instante proprio e a severidade, e os pontos de ligacao no
#              agente e na tela.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import subprocess

from src.collectors import logs_do_host as logs
from src.core.events import EV_LOG_AUDITD, EV_LOG_JOURNALD, TIPOS, events_from_capture


class _Saida(object):
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def _linha(ts, msg, prioridade="6", **extra):
    d = {"__REALTIME_TIMESTAMP": str(int(ts * 1e6)), "PRIORITY": prioridade,
         "MESSAGE": msg, "_PID": "42", "_SYSTEMD_UNIT": "sshd.service"}
    d.update(extra)
    return json.dumps(d)


def test_journald_janela_bytes_e_comando():
    chamadas = []

    def executar(comando, **kw):
        chamadas.append(comando)
        return _Saida("\n".join([_linha(99, "antes"), _linha(100.5, "ok"),
                                 _linha(101, [104, 105], prioridade="3"),
                                 "lixo", _linha(300, "depois")]))
    entradas, estado = logs.ler_journald(100, 200, 10, executar=executar)
    assert [e["mensagem"] for e in entradas] == ["ok", "hi"]
    assert entradas[1]["prioridade"] == 3 and entradas[0]["unidade"] == "sshd.service"
    assert estado == {"estado": "ok", "lidas": 2, "cortado": False}
    assert "--since=@100" in chamadas[0] and "--until=@201" in chamadas[0]
    assert "-p" in chamadas[0] and "6" in chamadas[0]


def test_journald_teto_guarda_os_mais_recentes_e_falhas():
    texto = "\n".join(_linha(100 + i, "m%d" % i) for i in range(5))
    entradas, estado = logs.ler_journald(100, 200, 2, executar=lambda c, **k: _Saida(texto))
    assert [e["mensagem"] for e in entradas] == ["m3", "m4"] and estado["cortado"]
    _e, estado = logs.ler_journald(100, 200, 2,
                                   executar=lambda c, **k: _Saida("", 1, "Failed to open"))
    assert estado == {"estado": "erro", "motivo": "Failed to open"}

    def estoura(c, **k):
        raise subprocess.TimeoutExpired(c, 20)
    assert logs.ler_journald(100, 200, 2, executar=estoura)[1]["estado"] == "erro"


AUDIT = """type=SYSCALL msg=audit(150.100:7): arch=c000003e syscall=59 success=yes ppid=1 pid=900 auid=1000 uid=0 comm="nc" exe="/usr/bin/nc" key="exec"
type=EXECVE msg=audit(150.100:7): argc=3 a0="nc" a1="-e" a2="/bin/sh"
type=USER_AUTH msg=audit(160.000:8): pid=901 uid=0 auid=1000 msg='op=PAM:authentication acct="root" exe="/usr/bin/su" res=failed'
type=SYSCALL msg=audit(50.000:2): syscall=2 comm="velho" exe="/x"
garbage line
"""


def test_auditd_agrupa_pela_serie(tmp_path):
    arquivo = tmp_path / "audit.log"
    arquivo.write_text(AUDIT)
    entradas, estado = logs.ler_auditd(100, 200, 10, caminho=str(arquivo))
    assert estado["estado"] == "ok" and estado["lidas"] == 2
    assert entradas[0]["tipos"] == ["SYSCALL", "EXECVE"] and entradas[0]["serie"] == 7
    assert entradas[0]["campos"]["comm"] == "nc" and entradas[0]["campos"]["key"] == "exec"
    assert entradas[0]["mensagem"].startswith("SYSCALL ")
    assert entradas[1]["campos"]["res"] == "failed" and entradas[1]["campos"]["acct"] == "root"
    assert logs.ler_auditd(100, 200, 10, caminho=str(tmp_path / "nao"))[1]["estado"] == "ausente"


def test_coleta_desligada_e_teto_da_janela(tmp_path):
    assert logs.coletar({"forensics": {"host_logs": {"enabled": False}}}, 0, 10) is None
    arquivo = tmp_path / "audit.log"
    arquivo.write_text(AUDIT)
    bloco = logs.coletar({"forensics": {"host_logs": {"max_lookback": 60}}}, 0, 200,
                         executar=lambda c, **k: _Saida(_linha(170, "j")),
                         caminho_audit=str(arquivo))
    assert bloco["desde"] == 140.0
    assert [e["fonte"] for e in bloco["entradas"]] == ["auditd", "auditd", "journald"]
    assert set(bloco["fontes"]) == {"journald", "auditd"}


def test_eventos_na_linha_do_tempo(tmp_path):
    assert EV_LOG_JOURNALD in TIPOS and EV_LOG_AUDITD in TIPOS
    arquivo = tmp_path / "audit.log"
    arquivo.write_text(AUDIT)
    au, _e = logs.ler_auditd(100, 200, 10, caminho=str(arquivo))
    jd = [{"ts": 120.0, "fonte": "journald", "prioridade": 3, "unidade": "sshd.service",
           "pid": "42", "mensagem": "erro"},
          {"ts": 121.0, "fonte": "journald", "prioridade": 6, "ident": "cron",
           "mensagem": "ok"}]
    payload = {"timestamp": 300.0, "logs_do_host": {"entradas": jd + au + [{"x": 1}]}}
    evs = [e for e in events_from_capture(payload, "ag", capture_id=9)
           if e["type"].startswith("log.")]
    assert [(e["type"], e["ts"], e["severity"]) for e in evs] == [
        (EV_LOG_JOURNALD, 120.0, "Medium"), (EV_LOG_JOURNALD, 121.0, ""),
        (EV_LOG_AUDITD, 150.1, ""), (EV_LOG_AUDITD, 160.0, "Medium")]
    assert evs[0]["subject"] == "sshd.service[42]: erro"
    assert "comm=nc" in evs[2]["subject"] and evs[2]["detail"]["campos"]["key"] == "exec"
    assert all(e["observed_at"] == 300.0 and e["capture_id"] == 9 for e in evs)


def test_ligacao_no_agente_e_na_tela():
    from src.controllers import daemon_controller, server_controller
    codigo = open(daemon_controller.__file__, encoding="utf-8").read()
    assert "full_data['logs_do_host'] = bloco_logs" in codigo
    assert "log.journald" in server_controller.ServerHTTPHandler.ICONE_EVENTO
    assert "log.auditd" in server_controller.ServerHTTPHandler.ICONE_EVENTO
