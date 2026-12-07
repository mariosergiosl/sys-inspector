# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_host_sem_suporte.py
# DESCRIPTION: Recusa clara em host sem suporte (F-263, 2026-11-30): o agente
#              confere o host antes de gravar qualquer coisa e, sem kernel com
#              eBPF ligado a kprobe (4.1, segundo o INSTALL.md do BCC), sem
#              python3-bcc, sem os cabecalhos do kernel em uso ou sem root,
#              recusa subir dizendo cada requisito, sai com 78 e a unit do
#              systemd nao o reinicia em laco.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import subprocess
import sys
import tempfile

import pytest

from src.core import requisitos as rq

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _conferir(**k):
    base = dict(release="6.4.0-150600.23.103-default", euid=0, python=(3, 6),
                sistema="Linux", existe=lambda p: True, importar_bcc=lambda: None,
                existe_arquivo=lambda p: False,
                # D-051: host bom tem o CO-RE; os casos do BCC o tiram.
                core=lambda: (True, ""))
    base.update(k)
    return rq.conferir_host(**base)


def _requisitos(lista):
    return [r["requisito"] for r in lista]


def test_host_bom_nao_recusa_nem_avisa():
    assert _conferir() == ([], [])
    assert _conferir(release="5.3.18-150300.59.93-default") == ([], [])


def test_kernel_sem_ebpf_recusa_e_nao_tenta_o_bcc():
    chamado = []
    recusas, _a = _conferir(release="3.0.101-63-pae",
                            importar_bcc=lambda: chamado.append(1))
    assert _requisitos(recusas) == ["kernel Linux 4.1 ou mais novo (eBPF ligado a kprobe)"]
    assert chamado == []          # no kernel 3.0 o bcc nem e a pergunta


def test_kernel_anterior_ao_validado_so_avisa():
    recusas, avisos = _conferir(release="4.12.14-122.37-default")
    assert recusas == [] and _requisitos(avisos) == ["kernel validado"]


def test_sem_root_sem_bcc_sem_cabecalhos_cada_um_dito():
    recusas, _a = _conferir(euid=1000, importar_bcc=lambda: "ImportError: No module named bcc",
                            existe=lambda p: False, core=lambda: (False, "kernel sem BTF"))
    assert _requisitos(recusas) == ["execucao como root", "motor CO-RE", "modulo python3-bcc",
                                    "cabecalhos do kernel em uso"]
    texto = rq.texto_da_recusa(recusas)
    assert texto.startswith("[RECUSA] O agente nao sobe neste host: 4 requisito(s)")
    assert "uid efetivo 1000" in texto and "No module named bcc" in texto
    assert "/lib/modules/6.4.0-150600.23.103-default/build" in texto


def test_cabecalhos_embutidos_no_kernel_bastam():
    recusas, _a = _conferir(existe=lambda p: False, core=lambda: (False, "kernel sem BTF"),
                            existe_arquivo=lambda p: p == rq.KHEADERS)
    assert recusas == []


def test_python_antigo_e_sistema_que_nao_e_linux():
    assert _requisitos(_conferir(python=(3, 5))[0]) == ["Python 3.6 ou mais novo"]
    assert _requisitos(_conferir(sistema="Windows")[0]) == ["sistema Linux"]


def test_main_confere_antes_de_gravar_e_unit_nao_reinicia():
    with open(os.path.join(RAIZ, "main.py"), encoding="utf-8") as arq:
        fonte = arq.read()
    assert fonte.index("conferir_host(") < fonte.index("ensure_crypto_environment")
    assert "sys.exit(SAIDA_HOST_SEM_SUPORTE)" in fonte
    with open(os.path.join(RAIZ, "systemd", "sys-inspector.service"), encoding="utf-8") as arq:
        assert "RestartPreventExitStatus=%d" % rq.SAIDA_HOST_SEM_SUPORTE in arq.read()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0
                    or shutil.which("runuser") is None,
                    reason="precisa de root e runuser para rodar como nobody")
def test_agente_sem_root_recusa_de_fato_e_nao_grava_nada():
    pasta = tempfile.mkdtemp(prefix="si-recusa-", dir="/tmp")   # nobody nao entra na do pytest
    try:
        os.chmod(pasta, 0o755)
        cfg = os.path.join(pasta, "c.yaml")
        with open(cfg, "w") as arq:
            arq.write("general:\n  mode: daemon\nstorage:\n  sqlite_path: \"%s/db.sqlite\"\n"
                      "security:\n  public_key_path: \"%s/pub.pem\"\n" % (pasta, pasta))
        os.chmod(cfg, 0o644)
        r = subprocess.run(["runuser", "-u", "nobody", "--", sys.executable, "main.py",
                            "--mode", "daemon", "--config", cfg], cwd=RAIZ,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=120)
        assert r.returncode == rq.SAIDA_HOST_SEM_SUPORTE, r.stdout[-600:]
        assert "execucao como root: encontrado uid efetivo" in r.stdout
        assert os.listdir(pasta) == ["c.yaml"]       # nem chave, nem banco
    finally:
        shutil.rmtree(pasta)
