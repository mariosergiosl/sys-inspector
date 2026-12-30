# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_perdas_do_agente_por_usuario.py
# DESCRIPTION: [F-595, F-596, F-598, F-599, F-601, F-605, F-606, F-608] What one user does no
#              longer erases, hides or suspends what the agent keeps about the others.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import collections
import logging
import os
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from src.core import heartbeat as hb
from src.core import i18n
from src.core import reconciliacao as R
from src.core import vigilancia as V
from src.core.database import DatabaseManager
from src.exporters import html_report as H
from src.exporters.tela_ocioso import bloco_sugestoes

SO_LINUX = pytest.mark.skipif(not os.path.exists("/proc/self/exe"), reason="needs /proc")


# ------------------------------------------------------------------------------
# F-595: program in an unsafe folder
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("caminho", ["//tmp/x", "/tmp//x", "/usr/../tmp/x", "/./tmp/x", "/var/./tmp/x"])
def test_caminho_escrito_de_outro_jeito_continua_sendo_a_pasta(caminho):
    """FAILS on 6a05f87: only the text starting with /tmp/ counted."""
    assert V.regra_disparada(V.registro_do_evento("E", 2 ** 22 + 9, 1, 1000, "x", caminho)) == "executavel_inseguro"
    assert V.regra_disparada(V.registro_do_evento("E", 2 ** 22 + 9, 1, 1000, "x", "/usr/bin/tmp/x")) is None


@SO_LINUX
@pytest.mark.parametrize("como", ["relativo", "atalho"])
def test_programa_vivo_chamado_por_caminho_relativo_ou_por_atalho(tmp_path, monkeypatch, como):
    """FAILS on 6a05f87: ./x started from /tmp, and a link outside it, asked for nothing."""
    monkeypatch.setattr(V, "DIRS_INSEGUROS", (str(tmp_path / "aberta") + "/",))
    (tmp_path / "aberta").mkdir()
    programa = str(tmp_path / "aberta" / "dorme")
    shutil.copy(shutil.which("sleep"), programa)
    os.symlink(programa, str(tmp_path / "atalho"))
    chamado = "./dorme" if como == "relativo" else str(tmp_path / "atalho")
    p = subprocess.Popen([chamado, "20"], executable=chamado, cwd=str(tmp_path / "aberta"))
    try:
        reg = V.registro_do_evento("E", p.pid, 1, 1000, "x", chamado)
        assert V.regra_disparada(reg) == "executavel_inseguro" and reg["executavel"] == programa
        assert programa in H.render_eventos_entre_capturas({"modo": "hibrido", "registros": [reg]})
    finally:
        p.kill()
        p.wait()


# ------------------------------------------------------------------------------
# F-596: the check of the kernel records
# ------------------------------------------------------------------------------
def _conferir(por, uids, descartados=None, perdidos=0, **extra):
    procs = dict((str(50 + i), dict({"pid": 50 + i, "ppid": 1, "exe_path": "/opt/x%d" % i, "cmd": "x",
                                     "start_epoch": 1200.0, "uid": uid})) for i, uid in enumerate(uids))
    bloco = dict({"modo": "hibrido", "desde": 1000.0, "ate": 1600.0, "registros": [], "descartados_por": por,
                  "descartados": sum(d["quantos"] for d in por) if descartados is None else descartados}, **extra)
    return R.reconciliar({"capture_duration": 60, "eventos_perdidos": perdidos, "processes": procs,
                          "eventos_entre_capturas": bloco})


def _por_severidade(achados):
    return dict((a.severity, [p["pid"] for p in a.evidence["processos"]]) for a in achados)


def test_registro_de_fora_de_um_usuario_nao_suspende_a_conferencia_dos_outros():
    """FAILS on 6a05f87: one record left out, of anybody, made the whole host inconclusive."""
    por = [{"regra": "executavel_inseguro", "tipo": "", "uid": 1000, "quantos": 900}]
    resumo, achados = _conferir(por, [0, 1000, 1001])
    assert _por_severidade(achados) == {"Low": ["50", "52"], "Info": ["51"]}
    assert resumo["situacao"] == "conferido" and resumo["usuarios_sem_conclusao"] == [1000]
    antes = i18n.atual()
    try:
        i18n.definir("en")
        assert "does not conclude for: UID 1000" in H.render_reconciliacao(resumo)
    finally:
        i18n.definir(antes)


def test_registro_de_outro_tipo_de_fora_nao_afeta_a_conferencia_das_execucoes():
    resumo, achados = _conferir([{"regra": "", "tipo": "U", "uid": 1000, "quantos": 9}], [1000])
    assert _por_severidade(achados) == {"Low": ["50"]} and "usuarios_sem_conclusao" not in resumo


@pytest.mark.parametrize("caso", [
    dict(por=[], descartados=5), dict(por=[{"tipo": "E", "uid": 1000, "quantos": 1}], descartados=5),
    dict(por=[], perdidos=1)])
def test_sem_saber_de_quem_eram_os_registros_nada_se_conclui(caso):
    resumo, achados = _conferir(uids=[0, 1001], **caso)
    assert resumo["situacao"] == "com_perda" and _por_severidade(achados) == {"Info": ["50", "51"]}


def test_programa_que_virou_root_segue_o_usuario_do_login():
    por = [{"regra": "", "tipo": "E", "uid": 1000, "quantos": 3}]
    assert R._sem_conclusao({"uid": 0, "loginuid": 1000}, R._quem_perdeu({"descartados": 3, "descartados_por": por}))
    assert not R._sem_conclusao({"uid": 0, "loginuid": R.SEM_LOGIN}, {1000})
    assert R._sem_conclusao({"uid": 100033}, {1000}) and R._sem_conclusao({"uid": 1500}, {R.OUTROS_USUARIOS})


# ------------------------------------------------------------------------------
# F-598: suggestions
# ------------------------------------------------------------------------------
def test_sugestao_de_uma_regra_repetida_nao_tira_a_das_outras(tmp_path):
    """FAILS on 6a05f87: only the last 20 stayed, in the agent and in the server."""
    relogio = [100.0]
    e = V.Escalada({"daemon": {"escalation": {"mode": "suggest"}}}, agora=lambda: relogio[0])
    e.pedir({"regra": "modulo_de_kernel", "descricao": "modulo"})
    for _i in range(500):
        relogio[0] += 1
        e.pedir({"regra": "executavel_inseguro", "descricao": "de /tmp"})
    enviadas = e.recolher_sugestoes()
    assert [(s["gatilho"]["regra"], s.get("quantos")) for s in enviadas] == [
        ("modulo_de_kernel", None), ("executavel_inseguro", 500)]
    e.pedir({"regra": "executavel_inseguro", "descricao": "de /tmp"})
    e.devolver_sugestoes(enviadas)
    assert e.sugestoes[1]["quantos"] == 501 and e.sugestoes[1]["quando"] == 101.0

    db = DatabaseManager(db_path=str(tmp_path / "s.db"))
    with db._get_conn() as conn:
        conn.execute("INSERT INTO agents (uuid, hostname) VALUES ('u1', 'h')")
    for _volta in range(25):
        assert db.record_heartbeat("u1", {"momento": 1.0, "sugestoes": enviadas})
    guardadas = db.get_idle_state("u1")["sugestoes"]
    assert [(s["regra"], s["quantos"]) for s in guardadas] == [("modulo_de_kernel", 25),
                                                               ("executavel_inseguro", 12500)]
    tela = bloco_sugestoes("u1", guardadas)
    assert "12500 vezes" in tela and "modulo_de_kernel" in tela


@pytest.mark.parametrize("mentira", ["x", None, [1], -5, float("nan"), {"a": 1}])
def test_contagem_de_sugestao_de_um_agente_que_mente(mentira):
    limpa = hb.sanear_sugestoes([{"regra": "a", "descricao": "b", "quantos": mentira, "ultima": mentira}])
    assert "quantos" not in limpa[0] and "a" in bloco_sugestoes("u1", limpa)


# ------------------------------------------------------------------------------
# F-599: temporary files of the server database
# ------------------------------------------------------------------------------
@SO_LINUX
def test_linha_de_comando_imitada_nao_esconde_a_remocao(tmp_path, monkeypatch):
    """FAILS on 6a05f87: a common user with "--mode server" in the command line was not recorded."""
    monkeypatch.setitem(V._banco_guardado, "caminho", None)
    (tmp_path / "dados").mkdir()
    (tmp_path / "dados" / "server.db").write_text("")
    config = tmp_path / "server.yaml"
    config.write_text("storage:\n  type: sqlite\n  sqlite_path: %s\n" % (tmp_path / "dados" / "server.db"))
    p = subprocess.Popen(["sleep", "20"])
    try:
        (tmp_path / str(p.pid)).mkdir()
        (tmp_path / str(p.pid) / "cmdline").write_bytes(b"x\0--mode\0server\0")

        def oculta(uid):
            banco = os.path.realpath(str(tmp_path / "dados")) + "/server.db-wal"
            return V.temporario_do_servidor(p.pid, banco, str(config), str(tmp_path), uid=uid)
        dono = os.geteuid()
        assert oculta(dono) and not oculta(dono + 4321)
    finally:
        p.kill()
        p.wait()


# ------------------------------------------------------------------------------
# F-601, F-606, F-608: lists of the agent
# ------------------------------------------------------------------------------
@pytest.fixture
def agente(tmp_path):
    D = pytest.importorskip("src.controllers.daemon_controller", reason="needs the probe library")
    d = object.__new__(D.DaemonController)
    d.logger, d.run_once = logging.getLogger("teste"), False
    d.db = SimpleNamespace(db_path=str(tmp_path / "agente.db"))
    d.escalada, d._acorda = V.Escalada({}), threading.Event()
    d.modulo = D
    return d


def test_com_o_servidor_fora_nenhuma_mudanca_de_arquivo_some_sem_conta(agente):
    """FAILS on 6a05f87: above 200 the oldest ones left without a word."""
    lista = []
    agente._juntar_ao_nao_entregue(lista, {"caminho": "/etc/ld.so.preload", "mudanca": "apareceu", "quando": 1},
                                   ("caminho", "mudanca"), "alarmes", 0)
    for i in range(1000):
        agente._juntar_ao_nao_entregue(lista, {"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 2 + i},
                                       ("caminho", "mudanca"), "alarmes", 0)
    assert [(m["caminho"], m.get("vezes")) for m in lista] == [("/etc/ld.so.preload", None), ("/etc/passwd", 1000)]
    agente._bloco = {"alarmes": list(lista)}         # on its way to the server
    agente._juntar_ao_nao_entregue(lista, {"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 9999},
                                   ("caminho", "mudanca"), "alarmes", 0)
    assert len(lista) == 3 and "vezes" not in lista[2]
    assert [a.get("vezes") for a in hb.sanear_alarmes(lista)] == [None, 1000, None]


def test_gatilhos_dos_vitais_de_uma_regra_nao_tiram_os_da_outra(agente):
    lista = []
    for regra in ["reboot"] + ["carga_alta"] * 300:
        agente._juntar_ao_nao_entregue(lista, {"regra": regra, "descricao": "d"}, ("regra",), "gatilhos",
                                       agente.modulo.MAX_GATILHOS_IGUAIS)
    assert lista[0]["regra"] == "reboot" and len(lista) == 7 and sum(g.get("vezes", 1) for g in lista) == 301


def test_achados_conhecidos_acima_do_teto_perdem_so_os_mais_antigos(agente, monkeypatch):
    """FAILS on 6a05f87: above the ceiling every finding became new again."""
    monkeypatch.setattr(agente.modulo, "MAX_ACHADOS_CONHECIDOS", 100)
    agente._achados_conhecidos = collections.OrderedDict()

    def achados(de, ate):
        return [{"title": "t%d" % i, "target": "", "severity": "High"} for i in range(de, ate)]
    agente._reescalar({}, achados(0, 60), None)
    agente._reescalar({}, achados(50, 110), None)
    assert len(agente._achados_conhecidos) == 100
    assert V.achados_novos(achados(50, 110), agente._achados_conhecidos) == []
    assert len(V.achados_novos(achados(0, 20), agente._achados_conhecidos)) == 10


def test_arquivo_de_outro_usuario_nao_apaga_o_log_do_agente(agente, tmp_path, monkeypatch):
    """FAILS on 6a05f87: ten newer files with the same prefix erased the logs of the agent."""
    agente.CHAOS_LOG_DIR = str(tmp_path)
    for i in range(3):
        (tmp_path / ("si_chaos_%d.log" % i)).write_text("x")
    eu, original = os.geteuid(), os.lstat
    for i in range(20):
        alheio = tmp_path / ("si_chaos_9%d.log" % i)
        alheio.write_text("y")
        os.utime(str(alheio), (time.time() + 9999,) * 2)

    def lstat(caminho, **kw):
        st = original(caminho, **kw)
        if "si_chaos_9" in str(caminho):
            return SimpleNamespace(st_mode=st.st_mode, st_mtime=st.st_mtime, st_uid=eu + 1)
        return st
    monkeypatch.setattr(agente.modulo.os, "lstat", lstat)
    agente._limpar_logs_de_chaos_antigos()
    assert len([n for n in os.listdir(str(tmp_path)) if n.startswith("si_chaos_")]) == 23


# ------------------------------------------------------------------------------
# F-605: records across a restart of the agent
# ------------------------------------------------------------------------------
def test_registros_depois_da_ultima_captura_sobrevivem_a_parada(agente, tmp_path):
    """FAILS on 6a05f87: what came between the last capture and the stop was lost."""
    relogio = [1000.0]

    def motor():
        return SimpleNamespace(lock=threading.RLock(), modo="hibrido", vigilancia=V.Vigilancia(agora=lambda: relogio[0]))
    um = motor()
    um.vigilancia.registrar(V.registro_do_evento("M", 7, 1, 0, "insmod", "", agora=1001.0))
    for i in range(V.MAX_REGISTROS + 50):
        um.vigilancia.registrar(V.registro_do_evento("E", 8, 1, 1000, "x", "/tmp/x", agora=1002.0))
    relogio[0] = 1100.0
    agente._guardar_registros(um)
    guardado = tmp_path / "registros-entre-capturas.json"
    assert os.stat(str(guardado)).st_mode & 0o077 == 0
    relogio[0] = 1200.0
    dois = motor()
    agente._retomar_registros(dois)
    dois.vigilancia.registrar(V.registro_do_evento("K", 9, 1, 0, "kexec", "", agora=1201.0))
    bloco = dois.vigilancia.recolher("hibrido")
    assert bloco["desde"] == 1000.0 and bloco["interrupcoes"] == [[1100.0, 1200.0]]
    assert [r["tipo"] for r in bloco["registros"] if r["uid"] == 0] == ["M", "K"]
    assert bloco["descartados"] == sum(d["quantos"] for d in bloco["descartados_por"]) == 52
    assert not guardado.exists() and "agente parado de" in H.render_eventos_entre_capturas(bloco)
    agente._guardar_registros(dois)
    assert not guardado.exists()                     # nothing new, nothing written


@pytest.mark.parametrize("texto", ["", "{", "[]", '{"registros": 5}', '{"registros": [], "desde": "x", "ate": 1}'])
def test_arquivo_de_registros_estragado_nao_impede_o_agente(agente, tmp_path, texto):
    (tmp_path / "registros-entre-capturas.json").write_text(texto)
    motor = SimpleNamespace(vigilancia=V.Vigilancia())
    agente._retomar_registros(motor)
    assert motor.vigilancia.recolher("hibrido")["registros"] == []


def test_processo_iniciado_com_o_agente_parado_nao_e_conferido():
    resumo, achados = _conferir([], [0], interrupcoes=[[1150.0, 1250.0]])
    assert achados == [] and resumo["avaliados"] == 0
