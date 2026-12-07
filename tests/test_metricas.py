# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_metricas.py
# DESCRIPTION: Metricas de saude (rodada H, 2026-12-04): formato de texto do
#              Prometheus (HELP e TYPE uma vez, escape de rotulo, numeros),
#              coleta com a regra de ativo da tela Hosts, soma dos achados,
#              filas, contadores do SIEM, leitura que falha sem derrubar as
#              outras, rota /metrics so com token (sessao recusada) e tela Saude.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import re

from src.core.metricas import TIPO_CONTEUDO, Metrica, coletar, texto_prometheus
from tests.test_api_publica import _Banco, _get, _token
from tests.test_api_publica import api  # noqa: F401  (fixture)
from tests.test_login_perfis_e_certificados import _login, _pedido
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)


def test_formato_de_texto():
    texto = texto_prometheus([
        Metrica("agents", "gauge", "Agentes.", 2, {"state": "online"}),
        Metrica("agents", "gauge", "Agentes.", 1, {"state": "offline"}),
        Metrica("x", "counter", "X.", 1.5, {"path": 'a"b\\c\nd'}),
        Metrica("build_info", "gauge", "Versao.", True)])
    linhas = texto.splitlines()
    assert linhas[:4] == ["# HELP sysinspector_agents Agentes.",
                          "# TYPE sysinspector_agents gauge",
                          'sysinspector_agents{state="online"} 2',
                          'sysinspector_agents{state="offline"} 1']
    assert 'sysinspector_x{path="a\\"b\\\\c\\nd"} 1.5' in linhas
    assert "sysinspector_build_info 1" in linhas
    assert texto.count("# TYPE sysinspector_agents") == 1 and texto.endswith("\n")


class _Fila(object):
    def stats(self):
        return {"pending": 3, "done": 10, "failed": 1, "by_agent": {}}


class _Comandos(object):
    def pending_count(self, uuid):
        return 2 if uuid == "a" else 0


class _Siem(object):
    enabled = True
    enviados_total = 11
    erros_total = 1


class _BancoMetricas(object):
    db_path = ""
    motor = "sqlite"

    def get_fleet_status(self):
        return [{"uuid": "a", "hostname": "web", "last_seen": 990, "cycle_seconds": 60,
                 "findings": {"High": 2, "Low": 1}},
                {"uuid": "b", "hostname": "db", "last_seen": 500, "cycle_seconds": 0,
                 "findings": {"High": 1}}]

    def get_agents(self):
        return [{"uuid": "a"}, {"uuid": "b"}]

    def count_snapshots(self):
        raise RuntimeError("banco fora")


class _BancoTexto(_BancoMetricas):
    """last_seen como o banco grava (texto UTC), para as rotas."""

    def get_fleet_status(self):
        return [{"uuid": "a", "hostname": "web", "last_seen": "2026-12-04 12:00:00",
                 "findings": {"High": 2}}]


class _Ctl(object):
    def __init__(self):
        self.db = _BancoMetricas()
        self.queue = _Fila()
        self.commands = _Comandos()
        self.siem = _Siem()
        self.inicio = 900.0
        self.logger = logging.getLogger("t")


def _valor(metricas, nome, **rotulos):
    for m in metricas:
        casa = all(m.rotulos.get(k) == v for k, v in rotulos.items())
        if m.nome == "sysinspector_" + nome and casa:
            return m.valor
    return None


def test_coleta():
    ms = coletar(_Ctl(), "2.0.0", agora=1000.0, epoch_do_last_seen=float)
    assert _valor(ms, "build_info", version="2.0.0") == 1
    assert _valor(ms, "start_time_seconds") == 900.0
    # 'a' falou ha 10 s com ciclo de 60 s; 'b' ha 500 s, sem ciclo (limite 90 s).
    assert _valor(ms, "agents", state="online") == 1
    assert _valor(ms, "agents", state="offline") == 1
    assert _valor(ms, "agent_last_seen_age_seconds", hostname="db") == 500.0
    assert _valor(ms, "findings", severity="High") == 3
    assert _valor(ms, "findings", severity="Critical") == 0
    assert _valor(ms, "ingest_queue", state="pending") == 3
    assert _valor(ms, "commands_pending") == 2
    assert _valor(ms, "siem_events_sent_total") == 11
    assert _valor(ms, "siem_send_errors_total") == 1
    # A contagem de capturas falhou: some so ela.
    assert _valor(ms, "captures") is None


def test_rota_metrics_so_com_token(api):  # noqa: F811
    api.controller.db = _BancoTexto()
    r, _c = _pedido(api, "GET", "/metrics")
    assert r.status == 401 and "Bearer" in (r.getheader("WWW-Authenticate") or "")
    token, cookie = _token(api)
    r, _c = _pedido(api, "GET", "/metrics", cab={"Cookie": cookie})
    assert r.status == 401
    r, corpo = _get(api, "/metrics", token)
    assert r.status == 200 and r.getheader("Content-Type") == TIPO_CONTEUDO
    assert re.search(r"^sysinspector_agents\{state=\"offline\"\} \d+$", corpo, re.M)
    assert "# TYPE sysinspector_findings gauge" in corpo


def test_tela_saude(painel):  # noqa: F811
    painel.controller.db = _BancoTexto()
    cookie = _login(painel, "chefe")
    r, corpo = _pedido(painel, "GET", "/saude", cab={"Cookie": cookie})
    assert r.status == 200 and "sysinspector_agents" in corpo and "/metrics" in corpo
    assert "href='/saude'" in corpo


def test_banco_conta_capturas_e_siem_conta_envios(tmp_path):
    from src.core.database import DatabaseManager
    from src.core.saida_cef import SaidaCEF
    db = DatabaseManager(str(tmp_path / "s.db"), estado_dir=str(tmp_path))
    assert db.count_snapshots() == 0
    s = SaidaCEF({"siem": {"enabled": True, "host": "127.0.0.1", "port": 1,
                           "protocol": "tcp"}})
    s.enviar("h", "a", 1, [{"fingerprint": "f", "severity": "High"}])
    assert (s.enviados_total, s.erros_total) == (0, 1)
    assert _BancoMetricas  # usado acima
    assert _Banco
