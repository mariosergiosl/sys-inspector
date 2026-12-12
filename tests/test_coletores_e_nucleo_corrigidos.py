# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_coletores_e_nucleo_corrigidos.py
# DESCRIPTION: Small collector and core defects, checked on 2026-11-20.
#
# WHY: From the external review and the screen review on the same day:
# - the process duration reset the days every 31 (datetime);
# - death by signal (SIGKILL, SIGSEGV) showed as exit 0;
# - verify_chain accepted two consecutive records without a digest;
# - hidden.py with an unreadable /proc reported every PID as hidden, and the range stopped at 65536 even with a larger
# pid_max;
# - "0 events in total" when the count failed;
# - the Timeline wrote "no capture" on a day without events.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import io
import os

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ------------------------------------------------------------------------------
# DURACAO
# ------------------------------------------------------------------------------
def test_duracao_acima_de_um_mes_nao_zera_os_dias():
    """FAILS on datetime(1,1,1): 40 days showed as 9."""
    from src.collectors.process_tree import _format_duration
    assert _format_duration(40 * 86400 + 3600) == "40D 1h"
    assert _format_duration(400 * 86400) == "400D"
    assert _format_duration(45) == "45s"
    assert _format_duration(-5) == "0s"  # clock set backwards
    assert _format_duration(None) == "0s"


# ------------------------------------------------------------------------------
# EXIT CODE
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("bruto, esperado", [
    (0, 0), (3 << 8, 3), (255 << 8, 255),
    (9, -9), (11, -11), (9 | 0x80, -9),  # signal, with or without a core dump
    (None, 0),
])
def test_morte_por_sinal_nao_vira_saida_zero(bruto, esperado):
    """FAILS on >> 8: SIGKILL (9) gave 0."""
    from src.core.eventfmt import decodifica_saida
    assert decodifica_saida(bruto) == esperado


# ------------------------------------------------------------------------------
# CADEIA
# ------------------------------------------------------------------------------
def test_cadeia_sem_digest_nao_passa_como_integra():
    """FAILS on None == None."""
    from src.core.custody import verify_chain, GENESIS
    ok, problemas = verify_chain([
        {"digest": None, "previous_digest": GENESIS},
        {"digest": None, "previous_digest": None}])
    assert ok is False
    assert any("no digest" in p for p in problemas)


def test_cadeia_integra_continua_integra():
    from src.core.custody import verify_chain, GENESIS
    ok, problemas = verify_chain([
        {"digest": "a", "previous_digest": GENESIS},
        {"digest": "b", "previous_digest": "a"}])
    assert ok is True and problemas == []


# ------------------------------------------------------------------------------
# PROCESSO OCULTO
# ------------------------------------------------------------------------------
def test_proc_ilegivel_nao_acusa_todo_pid(monkeypatch):
    """FAILS on the empty set: every live PID became hidden."""
    from src.collectors import hidden

    def falha(caminho):
        raise OSError("sem acesso")
    monkeypatch.setattr(hidden.os, "listdir", falha)
    monkeypatch.setattr(hidden, "_pid_existe", lambda pid: True)
    assert hidden.find_hidden_pids(pid_max=50) == []
    assert hidden.find_hidden_threads() == []


@pytest.mark.parametrize("pid_max, ultimo, esperado", [
    (32768, 100, 32768),          # pid_max pequeno manda
    (4194304, 100, 65536),  # floor of 65536
    (4194304, 300000, 304096),  # follows the last allocated PID
    (None, None, 65536),  # without /proc/sys: the old default
])
def test_faixa_acompanha_o_kernel(monkeypatch, pid_max, ultimo, esperado):
    """FAILS on the fixed cap: a PID above 65536 was never tested."""
    from src.collectors import hidden
    valores = {"pid_max": pid_max, "ns_last_pid": ultimo}
    monkeypatch.setattr(hidden, "_le_inteiro",
                        lambda c: valores[c.rsplit("/", 1)[-1]])
    assert hidden.limite_da_faixa() == esperado


# ------------------------------------------------------------------------------
# EVENT TOTAL AND CALENDAR
# ------------------------------------------------------------------------------
def test_contagem_que_falha_nao_vira_zero(tmp_path):
    """FAILS on total 0: an unreadable database showed as "0 events in total"."""
    from src.core.events import EventStore
    loja = EventStore(str(tmp_path / "e.db"))
    loja.db_path = str(tmp_path)        # um diretorio: a consulta falha
    assert loja.stats()["total"] is None


def test_tela_diz_que_o_total_nao_pode_ser_lido():
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "server_controller.py"),
                    encoding="utf-8").read()
    assert "%d eventos no total; " not in fonte
    assert "total de eventos nao pode ser lido" in fonte


def test_linha_do_tempo_diz_sem_evento_e_capturas_diz_sem_captura():
    """FAILS on the single text: a day without events may have had a capture."""
    from src.core import calendario
    hoje = datetime.date.today()
    achados = calendario.render_mes_achados(
        hoje.year, hoje.month, {}, lambda d: "#", lambda a, m: "#", True)
    capturas = calendario.render_mes(
        hoje.year, hoje.month, {}, lambda d: "#", lambda a, m: "#", True)
    assert "sem evento" in achados and "sem captura</div>" not in achados
    assert "sem captura" in capturas
