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


# ------------------------------------------------------------------------------
# F-081: integridade em Debian e Ubuntu pelo dpkg --verify
# ------------------------------------------------------------------------------
def _dpkg(monkeypatch, saida, caminho, dono="openssh-server"):
    from src.collectors import integrity
    integrity.clear_cache()
    chamados = []
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: False)
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda p: dono)
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/dpkg" if n == "dpkg" else None)
    monkeypatch.setattr(integrity, "_run", lambda cmd: chamados.append(cmd) or (1, saida))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        return integrity.verify_file(caminho), chamados
    finally:
        integrity.clear_cache()


def test_dpkg_verify_acusa_conteudo_alterado(monkeypatch):
    """REPROVA ef86dc5: sem rpm dono, o arquivo do Debian ficava sem conferencia (None)."""
    issues, chamados = _dpkg(monkeypatch, "??5??????   /usr/sbin/sshd\n", "/usr/sbin/sshd")
    assert issues == ["content digest differs"]
    assert chamados == [["dpkg", "--verify", "openssh-server"]]


def test_dpkg_verify_usrmerge_apagado_e_integro(monkeypatch):
    issues, _ = _dpkg(monkeypatch, "missing   c /etc/ssh/sshd_config\n", "/etc/ssh/sshd_config")
    assert issues == ["file is missing from disk"]
    issues, _ = _dpkg(monkeypatch, "??5??????   /bin/ls\n", "/usr/bin/ls", dono="coreutils")
    assert issues == ["content digest differs"]
    issues, _ = _dpkg(monkeypatch, "??5??????   /usr/bin/outro\n", "/usr/bin/ls", dono="coreutils")
    assert issues == []
    issues, _ = _dpkg(monkeypatch, "", "/tmp/x", dono=None)
    assert issues is None


# ------------------------------------------------------------------------------
# AUD-139: IPv6 na URL, endereco invalido e instante do heartbeat
# ------------------------------------------------------------------------------
def test_aud_139_ipv6_entre_colchetes():
    from src.core import provisionamento as prov
    assert prov.host_na_url("fd00::5") == "[fd00::5]"
    assert prov.host_na_url("10.0.0.1") == "10.0.0.1"
    assert prov.host_na_url("srv.lab") == "srv.lab"
    from src.core.outbox import Outbox

    class _Db(object):
        agent_id = "a"
    o = Outbox(_Db(), {"daemon": {"server_ip": "fd00::5", "server_port": 8444}})
    assert o._base_url() == "https://[fd00::5]:8444"


def test_aud_139_init_agent_recusa_servidor_invalido_sem_gravar(tmp_path):
    from src.core import provisionamento as prov
    (tmp_path / "config.yaml").write_text("daemon:\n  server_ip: x\n")
    token = tmp_path / "t"
    token.write_text("abc\n")
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    args = prov.parser().parse_args(["init-agent", "--server", "srv/../x", "--token-file",
                                     str(token), "--ca", str(ca), "--public-key", str(ca)])
    assert prov.init_agent(args, pasta=str(tmp_path), saida=lambda *a: None,
                           pedir=lambda *a: b"pem") == prov.SAIDA_RECUSA
    assert "srv/../x" not in (tmp_path / "config.yaml").read_text()


def test_aud_139_recebido_em_so_numero_finito():
    from src.core import database
    codigo = open(database.__file__, encoding="utf-8").read()
    assert 'hb["recebido_em"] = _num(bruto.get("recebido_em"))' in codigo
