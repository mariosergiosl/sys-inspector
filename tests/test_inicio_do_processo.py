# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_inicio_do_processo.py
# DESCRIPTION: [F-578] Which process this is, and when it started.
#
#              Until 2.1.0 the start came from the date of the folder /proc/<pid>, which
#              the kernel sets again whenever it drops its cache: half a second of
#              difference was enough for a live process to be reported as one that
#              vanished and another that appeared. Now the ticks the kernel recorded, the
#              PID and the boot decide.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
from datetime import timedelta

import pytest

from src.collectors import process_tree as PT
from src.controllers import tela_comparacao as TC
from src.core import events as E
from src.core import i18n
from src.core.snapshot_diff import diff_snapshots, texto_do_criterio

LINUX = pytest.mark.skipif(not os.path.exists("/proc/self/stat"), reason="needs /proc")


def _proc(pid, ticks=None, exe="/usr/sbin/sshd", **extra):
    p = {"pid": pid, "ppid": 1, "cmd": exe + " -D", "exe_path": exe, "uid": 0, "username": "root",
         "anomaly_score": 0, "context_tags": ["NET"]}
    if ticks is not None:
        p.update(start_ticks=ticks, start_epoch=1000.0 + ticks / 100.0)
    p.update(extra)
    return p


def _cap(procs, ts=5000.0, boot="b1"):
    return {"timestamp": ts, "custody": {"boot_id": boot}, "findings": [],
            "processes": dict((str(p["pid"]), p) for p in procs)}


def _conta(d):
    return d["summary"]["appeared"], d["summary"]["disappeared"], d["summary"]["changed"]


def _inicios(payload):
    return [e for e in E.events_from_capture(payload, "ag") if e["type"] == E.EV_PROCESS_START]


# --- identity ------------------------------------------------------------------
def test_cache_liberado_nao_troca_o_processo():
    """The date of /proc/<pid> moved by half a second; the ticks did not."""
    d = diff_snapshots(_cap([_proc(7, 500, start_time=100.0)]), _cap([_proc(7, 500, start_time=100.5)]))
    assert _conta(d) == (0, 0, 0) and d["identity"] == {"boot": False, "pelo_programa": 0}
    assert "registrado pelo kernel" in texto_do_criterio(d["identity"])


def test_relogio_ajustado_nao_troca_o_processo_nem_repete_o_evento():
    a, b = _cap([_proc(7, 500)]), _cap([_proc(7, 500, start_epoch=4605.0)], ts=8600.0)
    assert _conta(diff_snapshots(a, b)) == (0, 0, 0)
    assert E.event_fingerprint(_inicios(a)[0]) == E.event_fingerprint(_inicios(b)[0])


def test_pid_reutilizado_pelo_mesmo_programa_aparece():
    a, b = _cap([_proc(7, 500)]), _cap([_proc(7, 90500)])
    assert _conta(diff_snapshots(a, b)) == (1, 1, 0)
    assert E.event_fingerprint(_inicios(a)[0]) != E.event_fingerprint(_inicios(b)[0])


def test_reboot_com_os_mesmos_ticks_nao_e_o_mesmo_processo():
    a, b = _cap([_proc(1, 0, "/usr/lib/systemd/systemd")]), _cap([_proc(1, 0, "/usr/lib/systemd/systemd")], boot="b2")
    d = diff_snapshots(a, b)
    assert _conta(d) == (1, 1, 0) and d["identity"]["boot"] and "reiniciou" in texto_do_criterio(d["identity"])
    assert E.event_fingerprint(_inicios(a)[0]) != E.event_fingerprint(_inicios(b)[0])


@pytest.mark.parametrize("inverte", [False, True])
def test_captura_antiga_contra_nova_nao_gera_onda(inverte):
    velha = _cap([_proc(p, start_time=900.0 + p) for p in range(2, 200)])
    nova = _cap([_proc(p, 10 * p, start_time=1000.0) for p in range(2, 200)])
    d = diff_snapshots(*((nova, velha) if inverte else (velha, nova)))
    assert _conta(d) == (0, 0, 0) and d["identity"]["pelo_programa"] == 198
    assert "198 processo(s)" in texto_do_criterio(d["identity"]) and "2.1.0" in texto_do_criterio(d["identity"])


def test_captura_antiga_com_outro_programa_no_pid():
    d = diff_snapshots(_cap([_proc(7)]), _cap([_proc(7, 500, "/tmp/nc")]))
    assert _conta(d) == (1, 1, 0)


def test_captura_antiga_binario_apagado_continua_o_mesmo():
    d = diff_snapshots(_cap([_proc(7)]), _cap([_proc(7, 500, exe_path="/usr/sbin/sshd (deleted)")]))
    assert _conta(d) == (0, 0, 1)


def test_a_serie_guarda_o_que_a_identidade_le():
    a, b = _cap([_proc(7, 500)], 5000.0), _cap([_proc(7, 90500)], 5030.0)
    a, b = E.compactar_para_serie(a), E.compactar_para_serie(b)
    assert [e["detail"]["o_que"] for e in E.events_inferred_from_series(a, b, "ag")] == ["processo encerrado"]
    assert a["boot_id"] == "b1"
    c = E.compactar_para_serie(_cap([_proc(8), _proc(9, 5)], 5060.0))
    ev = E.events_inferred_from_series(E.compactar_para_serie(_cap([_proc(8, 4)], 5030.0)), c, "ag")
    assert ev == []
    ev = E.events_inferred_from_series(E.compactar_para_serie(_cap([_proc(8, 4), _proc(10, 4)], 5030.0)), c, "ag")
    assert len(ev) == 1 and "so pelo PID" in ev[0]["detail"]["criterio"]


# --- timeline ------------------------------------------------------------------
def test_linha_do_tempo_usa_o_inicio_do_kernel():
    e = _inicios(_cap([_proc(7, 500, start_time=9.0)]))[0]
    assert e["ts"] == 1005.0 and "start_unknown" not in e["detail"]


def test_sem_inicio_do_kernel_a_linha_do_tempo_diz():
    """A capture of 2.0.3 dated the event by the folder /proc/<pid>."""
    e = _inicios(_cap([_proc(7, start_time=9.0)]))[0]
    assert e["ts"] == 5000.0 and e["detail"]["start_unknown"] is True
    e = _inicios(_cap([_proc(7, first_seen=4990.5)]))[0]
    assert e["ts"] == 4990.5 and e["detail"]["start_unknown"] is True


def test_agente_antigo_nao_repete_o_evento_a_cada_captura():
    texto = "Tue, 29 Dec 2026 at 10:17"
    a = _inicios(_cap([_proc(7, start_ts_abs=texto)], 5000.0))[0]
    b = _inicios(_cap([_proc(7, start_ts_abs=texto)], 5030.0))[0]
    c = _inicios(_cap([_proc(7, start_ts_abs="Tue, 29 Dec 2026 at 11:40")], 5030.0))[0]
    assert E.event_fingerprint(a) == E.event_fingerprint(b) != E.event_fingerprint(c)


# --- agent ---------------------------------------------------------------------
def test_ticks_lidos_com_parenteses_no_nome(tmp_path):
    (tmp_path / "7").mkdir()
    campos = ["S"] + [str(n) for n in range(4, 22)] + ["987654"] + ["0"] * 10
    (tmp_path / "7" / "stat").write_text("7 (a b) c) d) " + " ".join(campos))
    assert PT.ticks_de_inicio(7, str(tmp_path)) == 987654
    assert PT.ticks_de_inicio(8, str(tmp_path)) is None


@LINUX
def test_no_criado_por_evento_e_por_varredura_tem_os_mesmos_ticks():
    arvore, pid = PT.ProcessTree(), os.getppid()
    no = arvore.add_or_update(pid, 1, "x", 0, 120)
    esperado = PT.ticks_de_inicio(pid)
    assert no.start_ticks == esperado and no.start_epoch == no.start_time and no.first_seen
    arvore._ler_processo("/proc/%d" % pid, 1000.0, os.getpid())
    assert arvore.nodes[pid].start_ticks == esperado
    # The clock moved between two starts of the agent: only the instant changes.
    outra = PT.ProcessTree()
    outra.boot_time = arvore.boot_time + timedelta(hours=1)
    outro = outra.add_or_update(pid, 1, "x", 0, 120)
    assert outro.start_ticks == esperado and abs(outro.start_epoch - no.start_epoch - 3600) < 0.01


@LINUX
def test_processo_que_ja_terminou_fica_sem_inicio():
    no = PT.ProcessTree().add_or_update(2 ** 22 + 5, 1, "sumiu", 0, 120)
    assert no.start_ticks is None and no.start_epoch is None and no.start_time == 0 and no.first_seen


# --- screen --------------------------------------------------------------------
@pytest.mark.parametrize("idioma,trecho", [("en", "compared only by PID and program"), ("pt", "comparado(s) s")])
def test_a_tela_diz_o_criterio(idioma, trecho):
    d = diff_snapshots(_cap([_proc(7)]), _cap([_proc(7, 500)]))
    anterior = i18n.atual()
    i18n.definir(idioma)
    try:
        tela = TC.renderizar("u", {"id": 1, "ts": 1.0, "pais": {}}, {"id": 2, "ts": 2.0, "pais": {}}, d, "",
                             str, lambda s: "")
    finally:
        i18n.definir(anterior)
    assert trecho in tela
