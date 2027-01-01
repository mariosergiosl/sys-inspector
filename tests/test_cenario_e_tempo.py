# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cenario_e_tempo.py
# DESCRIPTION: Scenario window and cadence (C-152, C-153), two times per fact (C-157), the closed-loop proof with the
# expected technique (F-069), ATT&CK coverage matrix (F-070) and the Atomic catalogue techniques in the scenario (F-071,
# F-279).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import logging
import os
import re
import time

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _daemon(config=None):
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon importa o motor (Linux)")
    d = D.DaemonController.__new__(D.DaemonController)
    d.config = {"daemon": dict(config or {})}
    d.logger = logging.getLogger("teste")
    d.capture_duration = 15
    d.capture_every = 3600
    d.idle_mode = False
    d._ultima_captura = None
    return d


def test_janela_do_cenario_entre_capturas():
    d = _daemon()
    assert d._janela_do_cenario(False, agora=1000) is None
    j = d._janela_do_cenario(True, agora=1000)
    assert j == {"visto_de": 1000, "visto_ate": 1000, "ativo_agora": True, "encerrado_ha": None}
    d._janela_do_cenario(True, agora=1060)
    j = d._janela_do_cenario(False, agora=1100)
    assert (j["visto_de"], j["visto_ate"], j["ativo_agora"], j["encerrado_ha"]) == \
        (1000, 1060, False, 40)
    assert d._janela_do_cenario(False, agora=1060 + 3601) is None


def test_cadencia_depois_do_cenario_e_janela_minima():
    d = _daemon({"chaos_next_capture_after": 120, "chaos_capture_min": 25})
    assert d._duracao_da_captura_do_cenario() == 25
    d._cenario_ate = time.time() - 1  # scenario just ended
    assert d._motivo_para_capturar() is None  # waits the 120 s
    assert "proxima captura espera" in d._porque_nao_capturou()
    d._nao_antes = time.time() - 1
    assert d._motivo_para_capturar() == "mode-off"
    assert _daemon({"chaos_next_capture_after": 5})._intervalo_depois_do_cenario() == 60


def test_relatorio_avisa_cenario_encerrado():
    from src.exporters.html_report import aviso_cenario_encerrado
    assert aviso_cenario_encerrado(None) == ""
    assert aviso_cenario_encerrado({"ativo_agora": True, "visto_ate": 1}) == ""
    html = aviso_cenario_encerrado({"visto_de": 1796000000, "visto_ate": 1796000060,
                                    "ativo_agora": False, "encerrado_ha": 34,
                                    "origem": "observado no host"})
    assert "terminou h\u00e1 34 s" in html and "observado no host" in html


def test_dois_tempos_por_fato(tmp_path):
    from src.core.events import EventStore, events_from_capture, events_from_heartbeat
    payload = {"timestamp": 2000.0, "processes": {},
               "eventos_entre_capturas": {"registros": [
                   {"ts": 1500.0, "tipo": "E", "descricao": "programa executado", "pid": 1,
                    "ppid": 0, "uid": 0, "comm": "x"}]}}
    eventos = events_from_capture(payload, "ag", capture_id=1)
    kernel = [e for e in eventos if e["type"] == "kernel.observed"][0]
    assert (kernel["ts"], kernel["observed_at"]) == (1500.0, 2000.0)
    store = EventStore(str(tmp_path / "e.db"))
    store.add(eventos)
    linhas = store.timeline(inicio=0, fim=3000, agent_uuid="ag")
    assert any(l["ts"] == 1500.0 and l["observed_at"] == 2000.0 for l in linhas)
    from src.core.heartbeat import sanear_heartbeat
    hb = sanear_heartbeat({"momento": 3000.0, "alarmes": [
        {"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 2900.0}]})
    ev = events_from_heartbeat(hb, "ag")[0]
    assert (ev["ts"], ev["observed_at"]) == (2900.0, 3000.0)


def test_prova_dos_nove_exige_o_achado_da_tecnica():
    from src.core.detection_check import check_detection, OK, SEM_ROTULO
    ps = "123 python3 /tmp/chaos_artifacts/atomic_t1552_004_chave.py\n"
    arvore = {"123": {"cmd": "python3 /tmp/chaos_artifacts/atomic_t1552_004_chave.py"}}

    def linha(r):
        return [x for x in r["results"]
                if x["artifact"] == "atomic_t1552_004_chave"][0]
    sem = check_detection(ps, arvore, achados=[])
    assert linha(sem)["state"] == SEM_ROTULO
    com = check_detection(ps, arvore, achados=[{"technique": "T1552.004",
                                                "evidence": {"pid": 123}}])
    assert linha(com)["state"] == OK
    # Without the findings list (old call), only the mark counts.
    assert linha(check_detection(ps, arvore))["state"] == OK


def test_matriz_de_cobertura():
    from src.core import cobertura
    linhas = dict((l["tecnica"], l) for l in cobertura.matriz())
    assert linhas["T1059.004"]["situacao"] == cobertura.EXERCITADA_E_DETECTADA
    # UX-043 (2026-12-08): T1036.003 and T1548.001 stopped being gaps with the utilitario_renomeado and bit_setid
    # modules.
    assert linhas["T1036.003"]["situacao"] == cobertura.EXERCITADA_E_DETECTADA
    assert linhas["T1548.001"]["situacao"] == cobertura.EXERCITADA_E_DETECTADA
    assert linhas["T1611"]["situacao"] == cobertura.EXERCITADA_E_DETECTADA
    assert linhas["T1136.001"]["situacao"] == cobertura.PROVA_AUTOMATICA and linhas["T1136.001"]["motivo"]
    assert "detections/shell_reverso.py" in linhas["T1059.004"]["detectada_por"]
    lacuna = dict(linhas["T1036.003"], situacao=cobertura.LACUNA, detectada_por=[])
    html = cobertura.corpo_da_tela(cobertura.matriz() + [lacuna], lambda x: str(x))
    assert ">-<" not in html and "lacuna medida" in html


def test_cenario_atomic_completo_e_desfeito():
    chaos = io.open(os.path.join(RAIZ, "tools", "chaos_maker.sh"), encoding="utf-8").read()
    for nome in ("atomic_t1059_004_shell_reverso", "atomic_t1548_001_setuid",
                 "atomic_t1070_003_historico", "atomic_t1070_006_data",
                 "atomic_t1140_decodifica", "atomic_t1552_004_chave"):
        assert chaos.count(nome) >= 2, nome
    # [AUD-138] Revised on 2026-12-02: pkill only matches the scenario scripts.
    assert 'pkill -f "${TEMP_DIR}/atomic_t"' in chaos and 'pkill -f "si_chaos_renomeado"' in chaos
    assert "ENABLE_ATOMIC=true" in chaos and "--atomic) ENABLE_ATOMIC=true" in chaos
    assert re.search(r'socket\.socket\(\)\nouvinte\.bind\(\("127\.0\.0\.1", 0\)\)', chaos)
    from src.core.detection_check import ARTEFATOS, _artefato
    nomes = [_artefato(a)[0] for a in ARTEFATOS]
    assert "si_chaos_renomeado" in nomes and "atomic_t1059_004_shell_reverso" in nomes
