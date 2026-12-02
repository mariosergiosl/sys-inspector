# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_19.py
# DESCRIPTION: Correcoes da rodada 19 da auditoria (2026-12-01): dono legitimo
#              de credencial so pelo executavel instalado (AUD-131), tempo
#              limite do YARA (AUD-132), authorized_keys sem seguir link nem
#              travar em FIFO (AUD-133) e as tabelas novas na migracao para o
#              PostgreSQL (AUD-134). Cada caso reprova o codigo de ef86dc5.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import types

import pytest

from src import detections


def _ctx(tmp_path, processos=None, config=None, raiz=None):
    pasta = tmp_path / "estado"
    pasta.mkdir(exist_ok=True)
    return detections.Contexto(processos=processos or {}, config=config or {},
                               estado_dir=str(pasta), raiz=str(raiz) if raiz else "/")


@pytest.mark.parametrize("exe", ["/tmp/ssh", "/dev/shm/git", "/usr/bin/ssh (deleted)",
                                 "/memfd:ssh (deleted)"])
def test_aud_131_dono_copiado_ou_apagado_nao_passa(tmp_path, exe):
    from src.detections import credenciais
    procs = {"9": {"exe_path": exe, "cmd": "ssh x",
                   "open_files": ["/home/ana/.ssh/id_rsa"]}}
    achados = credenciais.detectar(_ctx(tmp_path, procs))
    assert [a.target for a in achados] == ["/home/ana/.ssh/id_rsa"]


def test_aud_131_dono_instalado_continua_sem_achado(tmp_path):
    from src.detections import credenciais
    procs = {"1": {"exe_path": "/usr/bin/ssh", "open_files": ["/home/ana/.ssh/id_rsa"]},
             "2": {"exe_path": "/opt/google/chrome/chrome",
                   "open_files": ["/home/ana/.config/google-chrome/Default/Login Data"]}}
    assert credenciais.detectar(_ctx(tmp_path, procs)) == []


def test_aud_132_yara_com_tempo_limite_e_erro_nao_para_a_captura(tmp_path):
    from src.detections import yara_arquivos
    regras = tmp_path / "regras"
    regras.mkdir()
    (regras / "a.yar").write_text("rule X { condition: true }")
    raiz = tmp_path / "raiz"
    (raiz / "tmp").mkdir(parents=True)
    (raiz / "tmp" / "x").write_bytes(b"MZ")
    (raiz / "tmp" / "y").write_bytes(b"MZ")
    recebidos = []

    class _Regras(object):
        def match(self, data=None, timeout=None):
            recebidos.append(timeout)
            if len(recebidos) == 1:
                raise RuntimeError("Timeout")
            return [types.SimpleNamespace(rule="X", tags=[])]
    falso = types.SimpleNamespace(compile=lambda filepaths=None: _Regras())
    procs = {"10": {"exe_path": "/tmp/x", "anomaly_score": 10},
             "11": {"exe_path": "/tmp/y", "anomaly_score": 9}}
    cfg = {"forensics": {"yara": {"enabled": True, "rules_dir": str(regras), "timeout_s": 7}}}
    achados = yara_arquivos.detectar(_ctx(tmp_path, procs, cfg, raiz=raiz), yara_mod=falso)
    assert recebidos == [7, 7] and len(achados) == 1


@pytest.mark.skipif(os.name == "nt", reason="FIFO e link simbolico do Linux")
def test_aud_133_authorized_keys_link_e_fifo_ignorados(tmp_path):
    from src.detections import contas_e_chaves
    raiz = tmp_path / "raiz"
    ssh = raiz / "home" / "ana" / ".ssh"
    ssh.mkdir(parents=True)
    segredo = tmp_path / "shadow"
    segredo.write_text("ssh-rsa SEGREDO root\n")
    os.symlink(str(segredo), str(ssh / "authorized_keys"))
    os.mkfifo(str(ssh / "authorized_keys2"))
    ctx = _ctx(tmp_path, raiz=raiz)
    assert contas_e_chaves.ler_chaves(ctx, "/home/ana") == {}


def test_aud_134_tabelas_novas_na_migracao():
    import importlib.util
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location(
        "copiar", os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tabelas = [t for t, _ in mod.TABELAS]
    for t in ("scap_runs", "painel_usuarios", "agent_certificates", "evidence_access_conferencia"):
        assert t in tabelas and t in mod.COM_SEQUENCIA
    codigo = open(os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py")).read()
    assert "ScapStore(destino)" in codigo
    assert "DISABLE TRIGGER " in codigo and "ENABLE TRIGGER " in codigo


# ------------------------------------------------------------------------------
# AUD-136 e UX-029: tela de conformidade e leitura do ARF
# ------------------------------------------------------------------------------
def _rodada(ident, falhas):
    return {"id": ident, "ts": 1796200000.0, "perfil": "stig",
            "resumo": {"datastream": "ssg-sle15-ds.xml", "cruzamentos": 0,
                       "contagem": {"fail": falhas, "pass": 3}, "regras": {}}}


def test_aud_136_data_sem_html_escapado_e_sem_script_vazio():
    from src.controllers import server_controller as srv
    from src.core import scap
    corpo = srv.corpo_da_conformidade("u-1", [_rodada(2, 0), _rodada(1, 4)], "stig", scap)
    assert "&lt;span" not in corpo
    assert corpo.count("Nenhuma regra violada (sem correcao necessaria)") == 1
    assert "rodada=1&amp;tipo=bash" in corpo and "rodada=2&amp;tipo=bash" not in corpo
    assert "<tr class='item'>" in corpo and "class='btn' href='/scap-correcao/" in corpo


def test_aud_136_estado_do_ultimo_pedido_aparece():
    from src.controllers import server_controller as srv
    from src.core import scap
    pedidos = [{"id": 3, "command": "collect", "status": "DONE"},
               {"id": 7, "command": "scap", "status": "FAILED", "result": "oscap ausente"},
               {"id": 5, "command": "scap", "status": "DONE"}]
    corpo = srv.corpo_da_conformidade("u-1", [], "stig", scap, pedidos)
    assert "Ultimo pedido de avaliacao: <b>FAILED</b>" in corpo and "oscap ausente" in corpo


def test_aud_136_tela_volta_para_o_relatorio_e_sessao_propria_do_oscap():
    from src.controllers import server_controller as srv
    from src.core import scap
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'voltar="/agent/%s" % agent_uuid).encode("utf-8"))' in codigo
    fonte = open(scap.__file__, encoding="utf-8").read()
    assert "start_new_session=True" in fonte and "os.killpg(proc.pid" in fonte


def test_aud_136_arf_solta_os_filhos_ja_lidos():
    import xml.etree.ElementTree as ET
    from src.core import scap
    raiz = ET.fromstring("<r><a/><b/></r>")
    filho = raiz[0]
    scap._soltar(filho, [raiz])
    assert len(raiz) == 1 and raiz[0].tag == "b"
