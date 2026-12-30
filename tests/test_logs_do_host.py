# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_logs_do_host.py
# DESCRIPTION: journald and auditd records in the timeline (round H, 2026-12-04): journald reading (window, message in
# bytes, cap that keeps the most recent, missing or failing command), auditd reading (records of the same series
# together,
# fields of who did it, outside the window ignored, missing file), collection off and window cap, log.journald and
# log.auditd events with their own instant and severity, and the wiring points in the agent and on the screen.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import subprocess
import sys

import pytest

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


def _journal(linhas):
    """A journalctl over these (ts, uid, message): answers -n, -r and the filter of root."""
    def executar(comando, **_k):
        quantos = int(comando[comando.index("-n") + 1])
        escolhidas = [l for l in linhas if "_UID=0" not in comando or l[1] == "0"]
        escolhidas = sorted(escolhidas, reverse="-r" in comando)[:quantos] if "-r" in comando \
            else sorted(escolhidas)[-quantos:]
        return _Saida("\n".join(_linha(ts, m, _UID=u, _COMM="logger", __CURSOR="%s-%s" % (ts, m))
                                for ts, u, m in escolhidas))
    return executar


def test_mensagens_de_um_usuario_nao_tiram_as_dos_outros():
    """[F-638] FAILS on 6a05f87: only the last 500 of anyone, and nothing said that others were left out."""
    linhas = [(100 + i * 0.001, "1000", "enche %d" % i) for i in range(9000)]
    linhas += [(99.5 + i * 0.001, "0", "root %d" % i) for i in range(30)] + [(104.0, "1001", "outro")]
    entradas, estado = logs.ler_journald(90, 200, 100, executar=_journal(linhas))
    uids = [e["uid"] for e in entradas]
    assert estado["cortado"] and len(entradas) == 100 and uids.count("0") == 30
    assert entradas == sorted(entradas, key=lambda e: e["ts"]) and entradas[-1]["mensagem"] == "enche 8999"
    # With many of root, the others keep half.
    linhas += [(150 + i * 0.001, "0", "r %d" % i) for i in range(500)]
    uids = [e["uid"] for e in logs.ler_journald(90, 200, 100, executar=_journal(linhas))[0]]
    assert uids.count("0") == 50 and uids.count("1000") == 50


def test_exatamente_o_limite_nao_e_corte():
    linhas = [(100 + i, "0", "m%d" % i) for i in range(10)]
    entradas, estado = logs.ler_journald(90, 200, 10, executar=_journal(linhas))
    assert len(entradas) == 10 and not estado["cortado"]


def test_auditd_dividido_pela_conta_do_login(tmp_path):
    """[F-638] FAILS on 6a05f87: the records of one account pushed out those of the others."""
    molde = "type=USER_CMD msg=audit(%.3f:%d): pid=9 uid=0 auid=%s msg='op=x acct=\"a\" res=success'\n"
    arquivo = tmp_path / "audit.log"
    arquivo.write_text(molde % (110, 1, "4294967295") + molde % (111, 2, 1001)
                       + "".join(molde % (120 + i * 0.01, 10 + i, 1000) for i in range(300)))
    entradas, estado = logs.ler_auditd(100, 200, 50, caminho=str(arquivo))
    assert estado["cortado"] and len(entradas) == 50 and [e["serie"] for e in entradas[:2]] == [1, 2]


def test_corte_vai_ao_desfecho():
    """[F-638] FAILS on 6a05f87: no screen read the mark."""
    from src.core.findings import desfecho_da_leitura
    bloco = {"fontes": {"journald": {"cortado": True, "lidas": 500}, "auditd": {"incompleto_desde": 5}}}
    desfecho = desfecho_da_leitura([], logs.limites_do_bloco(bloco))
    assert desfecho["situacao"] == "incompleto" and "500" in desfecho["motivo"] and "auditd" in desfecho["motivo"]
    assert logs.limites_do_bloco({"fontes": {"journald": {"cortado": False}}}) == logs.limites_do_bloco(None) == []


def test_quem_escreveu_a_mensagem_aparece():
    """[F-661] FAILS on 6a05f87: "logger -t sshd" of a common user appeared as sshd."""
    base = {"ts": 120.0, "fonte": "journald", "prioridade": 6, "ident": "sshd", "pid": "7", "mensagem": "aceito"}
    entradas = [dict(base, uid="1000", programa="logger"), dict(base, uid="1000"), dict(base, uid="0", programa="sshd")]
    evs = events_from_capture({"timestamp": 300.0, "logs_do_host": {"entradas": entradas}}, "ag")
    assert sorted(e["subject"] for e in evs if e["type"] == EV_LOG_JOURNALD) == [
        "sshd (uid 1000)[7]: aceito", "sshd (uid 1000, logger)[7]: aceito", "sshd[7]: aceito"]


@pytest.mark.skipif(sys.platform.startswith("win"), reason="needs a POSIX shell")
def test_saida_do_journalctl_tem_teto_e_prazo(monkeypatch):
    monkeypatch.setattr(logs, "SAIDA_MAXIMA_JOURNALD", 1000)
    canos = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    r = logs._rodar(["sh", "-c", "while :; do echo 0123456789; done"], timeout=20, **canos)
    assert len(r.stdout) == 1000 and r.returncode == 0
    r = logs._rodar(["sh", "-c", "echo mau >&2; exit 3"], timeout=20, **canos)
    assert (r.returncode, r.stdout, r.stderr) == (3, b"", b"mau\n")
    with pytest.raises(subprocess.TimeoutExpired):
        logs._rodar(["sleep", "30"], timeout=0.3, **canos)


def test_ligacao_no_agente_e_na_tela():
    from src.controllers import daemon_controller, server_controller
    codigo = open(daemon_controller.__file__, encoding="utf-8").read()
    assert "full_data['logs_do_host'] = bloco_logs" in codigo
    assert "log.journald" in server_controller.ServerHTTPHandler.ICONE_EVENTO
    assert "log.auditd" in server_controller.ServerHTTPHandler.ICONE_EVENTO
