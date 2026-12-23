# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
What the agent and the server on the same machine leave in the records outside
the window, the event of the BCC probe out of the stack, and the packaging
without files under /etc in setup.py (F-399, F-400, F-411, F-482).
"""

import os
import re

import pytest

from src.core import vigilancia as vg

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ler(caminho):
    with open(os.path.join(RAIZ, caminho), encoding="utf-8") as fh:
        return fh.read()


# --- server database temporaries (F-400) --------------------------------------

@pytest.fixture
def maquina(tmp_path):
    """A /proc with the server (10), another process (20), and the server config."""
    config = tmp_path / "config-server.yaml"
    config.write_text(u"storage:\n  type: sqlite\n  sqlite_path: /var/lib/sys-inspector/server.db\n")
    for pid, args in ((10, ["/usr/bin/python3", "/usr/bin/sys-inspector", "--mode", "server"]),
                      (20, ["/usr/bin/rm", "server.db-journal"]),
                      (30, ["/usr/bin/sys-inspector", "--mode"])):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "cmdline").write_bytes(("\0".join(args) + "\0").encode("ascii"))

    def pergunta(pid, arquivo):
        return vg.temporario_do_servidor(pid, arquivo, config=str(config), proc=str(tmp_path))
    pergunta.config = config
    return pergunta


@pytest.mark.parametrize("sufixo", ["-journal", "-wal", "-shm"])
def test_temporario_do_banco_do_servidor(maquina, sufixo):
    assert maquina(10, "sys-inspector/server.db" + sufixo)


@pytest.mark.parametrize("pid,arquivo", [
    (10, "sys-inspector/server.db"),             # the database itself
    (10, "sys-inspector/agent.db-journal"),      # another database
    (10, "tmp/server.db-journal"),               # same name, another folder
    (10, "log/audit.log"),
    (20, "sys-inspector/server.db-journal"),     # another program removing it
    (30, "sys-inspector/server.db-journal"),     # --mode with no value
    (99, "sys-inspector/server.db-journal"),     # process already gone
    (10, ""), (10, None)])
def test_na_duvida_continua_registro(maquina, pid, arquivo):
    assert not maquina(pid, arquivo)


def test_sem_configuracao_do_servidor_ou_com_postgresql(maquina):
    maquina.config.write_text(u"storage:\n  type: postgresql\n"
                              u"  sqlite_path: /var/lib/sys-inspector/server.db\n")
    assert not maquina(10, "sys-inspector/server.db-journal")
    os.remove(str(maquina.config))
    assert not maquina(10, "sys-inspector/server.db-journal")


def test_contado_uma_vez_por_intervalo_e_dito_no_relatorio():
    from src.exporters.html_report import render_eventos_entre_capturas
    v = vg.Vigilancia()
    v.contar_temporario()
    v.contar_temporario()
    bloco = v.recolher("hibrido")
    assert bloco["temporarios_do_servidor"] == 2 and bloco["registros"] == []
    assert "temporarios_do_servidor" not in v.recolher("hibrido")
    assert "2 arquivo(s) tempor\u00e1rio(s) do banco do servidor" in render_eventos_entre_capturas(bloco)


# --- probes (F-399, F-411) ----------------------------------------------------

def test_evento_da_sonda_bcc_fora_da_pilha():
    fonte = _ler("src/probes/base_trace.c")
    assert not re.search(r"struct event_data_t\s+\w+\s*(=|;)", fonte)
    assert len(re.findall(r"= si_evento_zerado\(\);\n\s+if \(!data\) return 0;", fonte)) >= 35


@pytest.mark.parametrize("arquivo", ["src/probes/base_trace.c",
                                     "src/probes/core/base_trace.bpf.c"])
def test_cadeia_de_pais_ate_o_agente_nos_dois_motores(arquivo):
    fonte = _ler(arquivo)
    assert fonte.count("SI_SOBE_UM_NIVEL(pai)") == 5


# --- packaging (F-482) --------------------------------------------------------

def test_pip_nao_declara_arquivos_em_etc():
    assert not re.search(r"^\s*data_files\s*=", _ler("setup.py"), re.M)


def test_pacotes_instalam_configuracao_e_units_da_fonte():
    spec, deb = _ler("sys-inspector.spec"), _ler("packaging/obs/debian.rules")
    for trecho in ("conf/config.yaml > %{buildroot}/etc/sys-inspector/config-agent.yaml",
                   "conf/config.yaml > %{buildroot}/etc/sys-inspector/config-server.yaml",
                   "systemd/sys-inspector.service %{buildroot}%{_unitdir}/",
                   "systemd/sys-inspector-server.service %{buildroot}%{_unitdir}/"):
        assert trecho in spec
    assert "conf/config.yaml > debian/tmp/etc/sys-inspector/config-agent.yaml" in deb
    assert "systemd/sys-inspector.service debian/tmp/usr/lib/systemd/system/" in deb
    assert "buildroot}/etc/sys-inspector/config.yaml" not in spec
    assert "tmp/etc/sys-inspector/config.yaml" not in deb


def test_mensagem_de_configuracao_ausente_cita_o_config():
    assert "An installation by pip brings no configuration" in _ler("main.py")
