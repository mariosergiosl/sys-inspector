# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_visto_sem_o_sinal.py
# DESCRIPTION: UX-043: na captura 1764 do obsworker (2026-12-08) tres
#              artefatos Atomic sairam "visto sem o sinal esperado" com o texto
#              "(esperava )". O shell reverso tinha o achado T1059.004 no
#              /bin/sh filho do script; o bit setuid tinha a marca SETID_BIT sem
#              achado T1548.001; o utilitario renomeado nao tinha detector
#              (T1036.003). Os casos abaixo cobrem as quatro correcoes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil

from src.core import cenario
from src.core.detection_check import _descendentes, _tecnica_vista, o_que_faltou, SEM_ROTULO
from src.core.i18n import t
from src.detections import Contexto
from src.detections import bit_setid, utilitario_renomeado


def test_achado_no_filho_do_artefato_conta():
    arvore = {"100": {"ppid": 1}, "101": {"ppid": 100}, "102": {"ppid": 101}, "200": {"ppid": 1}}
    assert _descendentes("100", arvore) == ["101", "102"]
    achado = [{"technique": "T1059.004", "evidence": {"pid": 102}}]
    assert _tecnica_vista("T1059.004", "100", "atomic_x", achado, arvore)
    assert not _tecnica_vista("T1059.004", "100", "atomic_x", achado)
    assert not _tecnica_vista("T1059.004", "200", "atomic_x", achado, arvore)


def test_o_que_faltou_diz_marca_e_tecnica():
    r = {"expected_label": "SETID_BIT", "expected_technique": "T1548.001", "faltou": ["tecnica"]}
    assert o_que_faltou(r, "en") == "a T1548.001 finding linked to the process or to a child of it"
    r["faltou"] = ["marca", "tecnica"]
    assert o_que_faltou(r, "en") == ("the SETID_BIT mark on the process and a T1548.001 finding "
                                     "linked to the process or to a child of it")


def test_render_nao_mostra_esperava_vazio():
    linha = {"artifact": "atomic_t1059_004_shell", "description": "x", "state": SEM_ROTULO,
             "expected_label": "", "expected_technique": "T1059.004", "faltou": ["tecnica"]}
    html = cenario.render_aferimento({"linhas": [linha], "falhas": [], "pulados": {}, "erros": {},
                                      "modulos": None, "versao_script": None, "log_lido": False,
                                      "duracao": None})
    assert "(%s )" % t("esperava") not in html and "T1059.004" in html


def test_bit_setid_vira_achado_e_gerenciador_fica_fora():
    procs = {"11": {"name": "chmod", "cmd": "chmod u+s /tmp/x", "ppid": 1,
                    "setid_changes": ["/tmp/x (modo 4644)"]},
             "12": {"name": "rpm", "cmd": "rpm -i p.rpm", "ppid": 1,
                    "setid_changes": ["/usr/bin/su (modo 4755)"]},
             "13": {"name": "bash", "cmd": "bash", "ppid": 1}}
    achados = bit_setid.detectar(Contexto(processos=procs))
    assert len(achados) == 1 and achados[0].technique == "T1548.001"
    assert achados[0].evidence["arquivos"] == ["/tmp/x (modo 4644)"]


def test_utilitario_renomeado(tmp_path):
    raiz = str(tmp_path)
    os.makedirs(os.path.join(raiz, "usr/bin"))
    os.makedirs(os.path.join(raiz, "tmp/c"))
    with open(os.path.join(raiz, "usr/bin/sleep"), "wb") as arq:
        arq.write(b"\x7fELF-sleep" * 50)
    with open(os.path.join(raiz, "usr/bin/true"), "wb") as arq:
        arq.write(b"\x7fELF-outro" * 50)
    shutil.copy(os.path.join(raiz, "usr/bin/sleep"), os.path.join(raiz, "tmp/c/si_renomeado"))
    shutil.copy(os.path.join(raiz, "usr/bin/sleep"), os.path.join(raiz, "tmp/c/sleep"))
    procs = {"50": {"name": "si_renomeado", "exe_path": "/tmp/c/si_renomeado", "ppid": 1},
             "51": {"name": "sleep", "exe_path": "/tmp/c/sleep", "ppid": 1},
             "52": {"name": "sleep", "exe_path": "/usr/bin/sleep", "ppid": 1}}
    achados = utilitario_renomeado.detectar(Contexto(processos=procs, raiz=raiz))
    assert len(achados) == 1
    assert achados[0].technique == "T1036.003" and achados[0].evidence["original"] == "/usr/bin/sleep"
    assert achados[0].evidence["pid"] == "50"


def test_toda_sonda_f436_do_script_tem_linha_na_conferencia():
    """Na captura 1777 o probe_f436_kexec_file rodou e nao tinha linha na tabela."""
    import re
    from src.core.detection_check import ARTEFATOS
    raiz = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    chaos = open(os.path.join(raiz, "tools", "chaos_maker.sh"), encoding="utf-8").read()
    sondas = set(re.findall(r"(probe_f436_[a-z_]+)\.py", chaos))
    assert sondas and sondas <= set(a[0] for a in ARTEFATOS)
