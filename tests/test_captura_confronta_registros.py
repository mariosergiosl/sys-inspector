# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_captura_confronta_registros.py
# DESCRIPTION: [C-155] The capture as a check of the kernel records: a process alive
#              in the capture that started between the previous capture and this
#              window must have an execution record kept outside the window. With
#              losses declared by the kernel, the check does not conclude.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import SEV_INFO, SEV_LOW
from src.core import reconciliacao as R

# Previous capture ended at 1000; this window ran from 1540 to 1600.
DESDE, ATE, DURACAO = 1000.0, 1600.0, 60


def _p(pid, exe, inicio, ppid=1, **extra):
    p = {"pid": pid, "ppid": ppid, "exe_path": exe, "cmd": exe, "start_epoch": inicio}
    p.update(extra)
    return p


def _payload(procs, registros=(), perdidos=0, descartados=0, modo="hibrido"):
    return {"capture_duration": DURACAO, "eventos_perdidos": perdidos,
            "eventos_entre_capturas": {"modo": modo, "desde": DESDE, "ate": ATE, "descartados": descartados,
                                       "registros": list(registros)},
            "processes": dict((str(p["pid"]), p) for p in procs)}


def _e(pid, arquivo):
    return {"tipo": "E", "pid": pid, "arquivo": arquivo, "ts": 1200.0}


BASE = [_p(1, "/usr/lib/systemd/systemd", 10.0)]


def test_processo_com_registro_fica_conferido():
    resumo, achados = R.reconciliar(_payload(BASE + [_p(50, "/usr/bin/sleep", 1200.0)], [_e(50, "/usr/bin/sleep")]))
    assert achados == [] and resumo["situacao"] == "conferido" and resumo["avaliados"] == 1


def test_processo_sem_registro_e_sem_perda_vira_achado_baixo():
    resumo, achados = R.reconciliar(_payload(BASE + [_p(50, "/tmp/x", 1200.0)]))
    assert [a.severity for a in achados] == [SEV_LOW]
    assert achados[0].evidence["processos"][0]["pid"] == "50" and resumo["total_sem_registro"] == 1


def test_com_eventos_perdidos_nao_conclui():
    for perdidos, descartados in ((3, 0), (0, 2)):
        resumo, achados = R.reconciliar(_payload(BASE + [_p(50, "/tmp/x", 1200.0)], perdidos=perdidos,
                                                 descartados=descartados))
        assert resumo["situacao"] == "com_perda" and [a.severity for a in achados] == [SEV_INFO]


def test_fora_do_intervalo_nao_e_avaliado():
    """Before the previous capture, inside this window, and on the margins."""
    procs = BASE + [_p(50, "/tmp/a", 900.0), _p(51, "/tmp/b", 1560.0), _p(52, "/tmp/c", 1003.0),
                    _p(53, "/tmp/d", 1537.0)]
    resumo, achados = R.reconciliar(_payload(procs))
    assert achados == [] and resumo["avaliados"] == 0


def test_filho_por_fork_e_programa_que_vira_daemon_ficam_explicados():
    procs = BASE + [_p(60, "/usr/sbin/sshd", 20.0), _p(61, "/usr/sbin/sshd", 1200.0, ppid=60),
                    _p(70, "/usr/bin/gpg-agent", 1300.0)]
    resumo, achados = R.reconciliar(_payload(procs, [_e(69, "/usr/bin/gpg-agent")]))
    assert achados == [] and resumo["avaliados"] == 2


def test_thread_do_kernel_encerrado_e_sem_inicio_ficam_fora():
    procs = BASE + [_p(80, "", 1200.0, ppid=2), _p(81, "/tmp/x", 1200.0, exited=True), _p(82, "/tmp/y", None)]
    resumo, achados = R.reconciliar(_payload(procs))
    assert achados == [] and resumo["avaliados"] == 0


def test_sem_registros_ou_so_na_janela_nao_observado():
    assert R.reconciliar({"processes": {}})[0]["situacao"] == "nao_observado"
    assert R.reconciliar(_payload(BASE, modo="captura")) == ({"situacao": "nao_observado"}, [])
    assert R.reconciliar(None)[0]["situacao"] == "nao_observado"


def test_textos_nos_dois_idiomas():
    from src.core import i18n
    for texto in (R.DESCRICAO, R.DESCRICAO_COM_PERDA, R.RECOMENDACAO):
        assert texto in i18n.FRASES_EM_INGLES and i18n.traduzir_frase(texto, "pt-BR") != texto


def test_linha_no_relatorio():
    from src.exporters.html_report import render_reconciliacao
    resumo, _a = R.reconciliar(_payload(BASE + [_p(50, "/tmp/x", 1200.0)]))
    html = render_reconciliacao(resumo)
    assert "1 processo(s)" in html and "1 sem registro" in html
    assert render_reconciliacao({"situacao": "nao_observado"}) == "" and render_reconciliacao(None) == ""


def test_agente_grava_o_inicio_medido_e_chama_o_confronto():
    import io
    import os
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    arvore = io.open(os.path.join(raiz, "src", "collectors", "process_tree.py"), encoding="utf-8").read()
    daemon = io.open(os.path.join(raiz, "src", "controllers", "daemon_controller.py"), encoding="utf-8").read()
    assert "self.start_epoch = None" in arvore and "self._guarda_inicio(self.nodes[pid], starttime_jiffies)" in arvore
    assert "reconciliar(full_data)" in daemon
