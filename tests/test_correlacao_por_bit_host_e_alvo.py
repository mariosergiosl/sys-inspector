# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correlacao_por_bit_host_e_alvo.py
# DESCRIPTION: As regras de correlacao leem o campo de bits, o host e o alvo.
#
# WHY:         Conferido em 2026-11-20 a partir da revisao externa:
#              - "score >= 70" lia o campo de bits como magnitude;
#              - interpretador por prefixo: "sh" casava shred e shutdown (a
#                revisao citava sshd, que nao casa);
#              - persistencia num host casava com atividade de outro;
#              - canal ativo somava inicios de hosts diferentes e nunca casava
#                comando longo (inicio cortado em 300, conexao em 200);
#              - a campanha entre hosts lia o TITULO do achado como caminho;
#              - o agrupamento das conclusoes juntava hosts e alvos diferentes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core import correlation as C
from src.core.events import (make_event, EV_PROCESS_START, EV_CONNECTION,
                             EV_PERSISTENCE, EV_FINDING)


@pytest.mark.parametrize("executavel, esperado", [
    ("/usr/sbin/sshd", False), ("shred", False), ("/sbin/shutdown", False),
    ("node_exporter", False), ("bashful", False),
    ("/bin/bash", True), ("sh", True), ("python3.6", True), ("perl5.30", True),
    ("/usr/bin/node", True), ("awk", True),
])
def test_interpretador_pelo_nome_exato(executavel, esperado):
    assert C.e_interpretador(executavel) is esperado


def test_shred_com_argumento_em_tmp_nao_vira_execucao_em_gravavel():
    """
    REPROVA o prefixo: shred e shutdown comecam com "sh" e o /tmp do argumento
    contava como codigo executado. (A revisao externa citava sshd, que nao
    comeca com "sh": conferido em 2026-11-20, esse exemplo nunca casou.)
    """
    assert C._e_caminho_gravavel("/usr/bin/shred -u /tmp/segredo") is False
    assert C._e_caminho_gravavel("/sbin/shutdown -r /tmp/x") is False
    assert C._e_caminho_gravavel("/usr/sbin/sshd -D -f /tmp/cfg") is False
    assert C._e_caminho_gravavel("/bin/bash /dev/shm/miner.sh") is True


def test_sinal_grave_pelo_bit_e_nao_pelo_numero():
    """REPROVA score >= 70: 128 (zombie) e 512 (cred_change) nao sao graves."""
    assert C._sinal_grave(128) is False
    assert C._sinal_grave(512) is False
    assert C._sinal_grave(8) is True        # deleted_exe, High
    assert C._sinal_grave(0) is False
    assert C._sinal_grave(None) is False


def _proc(ts, host, cmd, score=0):
    return make_event(ts, EV_PROCESS_START, host, subject=cmd,
                      detail={"cmd": cmd, "score": score})


def test_persistencia_so_casa_com_atividade_do_mesmo_host():
    """REPROVA a regra antiga: atividade em A + persistencia em B virava achado."""
    eventos = [_proc(1000, "A", "/tmp/x.sh"),
               make_event(1010, EV_PERSISTENCE, "B", subject="/etc/cron.d/y")]
    assert C.rule_persistence_after_activity(eventos) == []
    eventos.append(make_event(1020, EV_PERSISTENCE, "A",
                              subject="/etc/cron.d/z"))
    achados = C.rule_persistence_after_activity(eventos)
    assert [a.target for a in achados] == ["/etc/cron.d/z"]


def test_processo_com_bit_baixo_nao_e_gatilho_de_persistencia():
    eventos = [_proc(1000, "A", "/usr/bin/zumbi", score=128),
               make_event(1010, EV_PERSISTENCE, "A", subject="/etc/cron.d/y")]
    assert C.rule_persistence_after_activity(eventos) == []
    eventos[0] = _proc(1000, "A", "/usr/bin/apagado", score=8)
    assert len(C.rule_persistence_after_activity(eventos)) == 1


def _conexao(ts, host, cmd):
    return make_event(ts, EV_CONNECTION, host, subject="1.2.3.4:443",
                      detail={"cmd": cmd[:200]})


def test_canal_ativo_nao_soma_inicios_de_hosts_diferentes():
    """REPROVA a soma: tres hosts com um inicio cada nao sao tres execucoes."""
    cmd = "/tmp/beacon"
    eventos = [_proc(1000 + i, h, cmd) for i, h in enumerate("ABC")]
    eventos.append(_conexao(1100, "A", cmd))
    assert C.rule_active_c2(eventos) == []
    eventos = [_proc(1000 + i, "A", cmd) for i in range(3)]
    eventos.append(_conexao(1100, "A", cmd))
    assert len(C.rule_active_c2(eventos)) == 1


def test_canal_ativo_casa_comando_longo_com_a_propria_conexao():
    """REPROVA o corte: inicio com 300 caracteres e conexao com 200 nao casavam."""
    cmd = "/tmp/beacon " + "a" * 280
    eventos = [_proc(1000 + i, "A", cmd[:300]) for i in range(3)]
    eventos.append(_conexao(1100, "A", cmd))
    assert len(C.rule_active_c2(eventos)) == 1


def _achado(ts, host, alvo):
    return make_event(ts, EV_FINDING, host, subject="Titulo do achado",
                      detail={"target": alvo, "technique": "T1053"})


def test_campanha_le_o_alvo_do_achado_e_nao_o_titulo():
    """REPROVA o subject: o titulo nunca e caminho gravavel, o ramo nao casava."""
    eventos = [_achado(1000, "A", "/tmp/payload"),
               _achado(1001, "B", "/tmp/payload")]
    achados = C.rule_fleet_campaign(eventos)
    assert [a.target for a in achados] == ["/tmp/payload"]


def test_agrupamento_nao_junta_hosts_diferentes():
    """REPROVA a chave sem host: dois hosts viravam um cartao com contagem 2."""
    a = [_proc(1000, "A", "/tmp/x"),
         make_event(1010, EV_PERSISTENCE, "A", subject="/etc/cron.d/y"),
         _proc(1000, "B", "/tmp/x"),
         make_event(1010, EV_PERSISTENCE, "B", subject="/etc/cron.d/y")]
    grupos = C.agrupar_conclusoes(C.rule_persistence_after_activity(a))
    assert len(grupos) == 2
    assert all(n == 1 for _c, n in grupos)


def test_agrupamento_continua_juntando_o_mesmo_fato_repetido():
    """O que o F-260 resolvia continua: mesmo host e alvo repetido vira um."""
    eventos = []
    for k in range(3):
        eventos += [_proc(1000 + k * 1000, "A", "/tmp/x"),
                    make_event(1010 + k * 1000, EV_PERSISTENCE, "A",
                               subject="/etc/cron.d/y")]
    grupos = C.agrupar_conclusoes(C.rule_persistence_after_activity(eventos))
    assert [n for _c, n in grupos] == [3]
