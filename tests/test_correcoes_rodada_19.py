# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_19.py
# DESCRIPTION: Fixes of audit round 19 (2026-12-01): legitimate credential owner only through the installed executable
# (AUD-131), YARA time limit (AUD-132), authorized_keys without following links or blocking on a FIFO (AUD-133) and the
# new tables in the PostgreSQL migration (AUD-134). Each case fails on the code of ef86dc5.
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
# AUD-136 and UX-029: compliance screen and ARF reading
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
    # The pt-BR screen carries accents (AUD-221); the comparison is accent-free.
    from src.core.i18n import sem_acento
    corpo = sem_acento(corpo)
    assert "Ultimo pedido de avaliacao: <b>FALHOU</b>" in corpo and "oscap ausente" in corpo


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
# F-081: integrity on Debian and Ubuntu through dpkg --verify
# ------------------------------------------------------------------------------
def _dpkg(monkeypatch, saida, caminho, dono="openssh-server"):
    from src.collectors import integrity
    integrity.clear_cache()
    chamados = []
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: False)
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda p, **k: dono)
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/dpkg" if n == "dpkg" else None)
    monkeypatch.setattr(integrity, "_run", lambda cmd: chamados.append(cmd) or (1, saida))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        return integrity.verify_file(caminho), chamados
    finally:
        integrity.clear_cache()


def test_dpkg_verify_acusa_conteudo_alterado(monkeypatch):
    """FAILS on ef86dc5: without an rpm owner, the Debian file went unchecked (None)."""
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
# AUD-139: IPv6 in the URL, invalid address and heartbeat instant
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


# ------------------------------------------------------------------------------
# AUD-138: robustness and false positives of the detectors
# ------------------------------------------------------------------------------
def test_aud_138_meta_torto_vira_recusa():
    modulo = types.SimpleNamespace(META=["nao", "dict"], detectar=lambda c: [])
    achados, inventario = detections.executar(
        detections.Contexto(processos={}, config={}, estado_dir=None, raiz="/"),
        modulos=[("torto", modulo, [])], so_custo="captura")
    assert achados == [] and inventario[0]["situacao"] == "recusado"


@pytest.mark.skipif(os.name == "nt", reason="link simbolico do Linux")
def test_aud_138_shell_com_socket_unix_nao_e_reverso(tmp_path):
    from src.detections import shell_reverso
    raiz = tmp_path / "raiz"
    fd = raiz / "proc" / "50" / "fd"
    fd.mkdir(parents=True)
    for n in ("0", "1"):
        os.symlink("socket:[777]", str(fd / n))
    net = raiz / "proc" / "net"
    net.mkdir(parents=True)
    cab = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (net / "tcp").write_text(cab + "   0: 0100007F:0016 00000000:0000 0A 0:0 00:0 0 0 0 999 1 x\n")
    procs = {"50": {"exe_path": "/usr/bin/bash", "cmd": "bash"}}
    assert shell_reverso.detectar(_ctx(tmp_path, procs, raiz=raiz)) == []
    (net / "tcp").write_text(cab + "   0: 0100007F:0016 0200007F:1F90 01 0:0 00:0 0 0 0 777 1 x\n")
    assert len(shell_reverso.detectar(_ctx(tmp_path, procs, raiz=raiz))) == 1


def test_aud_138_fuga_traz_o_pid_e_prova_dos_nove_casa_o_valor():
    from src.detections import fuga_de_conteiner
    from src.core import detection_check
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        ctx = detections.Contexto(processos={"5": {"container_id": "c", "ns_changes": 1}},
                                  config={}, estado_dir=d, raiz="/")
        f = fuga_de_conteiner.detectar(ctx)[0]
    assert f.evidence["pid"] == 5
    achado = {"technique": "T1611", "target": "pid 1234 (x)", "evidence": {"porta": 12}}
    assert detection_check._tecnica_vista("T1611", 1234, "nada", [achado])
    assert not detection_check._tecnica_vista("T1611", 12, "nada", [achado])
    assert not detection_check._tecnica_vista("T1611", 123, "nada", [achado])


def test_aud_138_primeira_execucao_tira_o_mais_antigo(tmp_path, monkeypatch):
    from src.detections import primeira_execucao, _comum
    monkeypatch.setattr(primeira_execucao, "MAX_VISTOS", 3)
    ctx = _ctx(tmp_path)
    _comum.gravar_estado(ctx, "primeira_execucao",
                         {"capturas": 9, "vistos": ["/usr/bin/z", "/bin/a", "/usr/bin/m"]})
    ctx.processos = {"1": {"exe_path": "/bin/a"}, "2": {"exe_path": "/opt/novo"}}
    primeira_execucao.detectar(ctx)
    vistos = _comum.ler_estado(ctx, "primeira_execucao", {})["vistos"]
    assert "/bin/a" in vistos and "/usr/bin/z" not in vistos


def test_aud_138_cobertura_sem_caminho_duplicado_e_chaos_restrito():
    from src.core import cobertura
    for arquivos in cobertura.tecnicas_detectadas().values():
        assert len(arquivos) == len(set(arquivos)) and all("\\" not in a for a in arquivos)
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    texto = open(os.path.join(raiz, "tools", "chaos_maker.sh"), encoding="utf-8").read()
    assert 'pkill -f "${TEMP_DIR}/atomic_t"' in texto and 'pkill -f "atomic_t"' not in texto


@pytest.mark.skipif(os.name == "nt", reason="link simbolico do Linux")
def test_aud_138_tabela_de_rede_vazia_ainda_filtra(tmp_path):
    from src.detections import shell_reverso
    raiz = tmp_path / "raiz"
    fd = raiz / "proc" / "51" / "fd"
    fd.mkdir(parents=True)
    for n in ("0", "1"):
        os.symlink("socket:[888]", str(fd / n))
    (raiz / "proc" / "net").mkdir(parents=True)
    (raiz / "proc" / "net" / "tcp").write_text("  sl  local_address\n")
    procs = {"51": {"exe_path": "/usr/bin/bash", "cmd": "bash"}}
    assert shell_reverso.detectar(_ctx(tmp_path, procs, raiz=raiz)) == []


# ------------------------------------------------------------------------------
# AUD-140: OpenSCAP edges
# ------------------------------------------------------------------------------
def test_aud_140_scap_runs_com_retencao(tmp_path, monkeypatch):
    from src.core import scap
    monkeypatch.setattr(scap, "MAX_RODADAS", 3)
    loja = scap.ScapStore(str(tmp_path / "s.db"))
    bloco = {"situacao": scap.SITUACAO_CONCLUIDO, "perfil": {"id": "stig"}, "regras": [],
             "contagem": {"pass": 1}}
    for n in range(5):
        assert loja.add("ag", n, dict(bloco))
    assert len(loja.rodadas("ag")) == 3
    # The step of the ingestion may run again: one row per capture.
    assert loja.add("ag", 4, dict(bloco))
    assert [r["capture_id"] for r in loja.rodadas("ag")].count(4) == 1
    loja.add("outro", 2, dict(bloco))
    assert len(loja.rodadas("ag")) == 3 and len(loja.rodadas("outro")) == 1


@pytest.mark.skipif(os.name == "nt", reason="link simbolico do Linux")
def test_aud_140_arf_nao_segue_link_plantado(tmp_path, monkeypatch):
    from src.core import scap
    arf = tmp_path / "arf.xml"
    arf.write_text("<x/>")
    pasta = tmp_path / "dados"
    (pasta / "scap").mkdir(parents=True)
    alvo = tmp_path / "vitima"
    alvo.write_text("intacto")
    monkeypatch.setattr(scap.time, "strftime", lambda f: "20261202T000000")
    os.symlink(str(alvo), str(pasta / "scap" / "20261202T000000-stig.arf.xml.xz"))
    with pytest.raises(OSError):
        scap._guardar_arf(str(arf), str(pasta), "stig", 3)
    assert alvo.read_text() == "intacto"


def test_aud_140_rota_da_correcao_com_aridade_e_digitos_ascii():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert "if len(partes_sc) != 2 or not id_valido(alvo_sc):" in codigo
    assert 'rodada = inteiro_do_texto((args.get("rodada")' in codigo
    assert 'acao="baixou correcao do OpenSCAP")' in codigo


# ------------------------------------------------------------------------------
# UX-028: Hosts density and collapsible blocks in the results
# ------------------------------------------------------------------------------
def test_ux_028_hosts_compacto_e_blocos_recolhidos():
    from src.controllers import server_controller as srv
    from src.exporters import html_report
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'id="alterna-densidade"' in codigo and "si_hosts_compacto" in codigo
    # Revised on 2026-12-03: a single arrow, without a button or a click per host.
    assert "Compacto / Detalhado" not in codigo and "expandido');" not in codigo
    assert '<span id="alterna-densidade" role="button" tabindex="0" aria-expanded="true" aria-label="Recolher os detalhes de todos os hosts" title="Recolher os detalhes de todos os hosts">&#9662;</span> Hostname / UUID' in codigo
    assert "&#9656;" in codigo
    assert "td > div.cel { line-height:28px; height:28px; max-height:28px;" in codigo.replace("{{", "{")
    assert "overflow-y:clip" in codigo
    linha = srv.celulas_recortaveis("<tr><td a=1>x<div>y</div></td><td>z</td></tr>")
    assert linha == "<tr><td a=1><div class='cel'>x<div>y</div></div></td><td><div class='cel'>z</div></td></tr>"
    assert "Agente: presenca e ritmo" not in codigo
    assert "Conformidade (OpenSCAP)</a>" in codigo
    ok = html_report.render_desfecho_coletores([{"coletor": "pacotes", "situacao": "concluido"}])
    assert ok.startswith("<details") and "nenhuma falha" in ok
    ruim = html_report.render_desfecho_coletores([{"coletor": "x", "situacao": "falhou"}])
    assert not ruim.startswith("<details")
    bloco = {"situacao": "concluido", "perfil": {"id": "stig"}, "contagem": {"fail": 1},
             "regras": [{"id": "r", "resultado": "fail"}], "cruzamentos": []}
    html = html_report.render_conformidade(bloco)
    assert html.startswith("<details class='blk-conformidade'") and " open" not in html[:40]
    bloco["cruzamentos"] = [{"regra": "r", "observado": "x", "pids": [1]}]
    assert html_report.render_conformidade(bloco).startswith("<details class='blk-conformidade' open")
