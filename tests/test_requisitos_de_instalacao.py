# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_requisitos_de_instalacao.py
# DESCRIPTION: What a host needs installed for OpenSCAP and the test scenarios,
#              with the package and install command per distribution family;
#              the reason the agent returns names the right package for the
#              host, and the Compliance and Capabilities screens show what is
#              missing, where, and how to install it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.controllers import server_controller as srv
from src.core import pacotes_requisitos as requisitos
from src.core import scap


from src.core.i18n import sem_acento  # noqa: E402


def test_familia_por_id_do_os_release_e_por_nome():
    assert requisitos.familia("opensuse-leap suse") == requisitos.SUSE
    assert requisitos.familia("rocky rhel centos fedora") == requisitos.RPM
    assert requisitos.familia("Amazon Linux 2023") == requisitos.RPM
    assert requisitos.familia("ubuntu debian") == requisitos.UBUNTU
    assert requisitos.familia("Debian GNU/Linux 13") == requisitos.DEBIAN
    assert requisitos.familia("") is None


def test_instrucao_com_pacote_e_comando_da_distribuicao():
    assert "dnf install openscap-scanner" in requisitos.instrucao("oscap", "Rocky Linux 9.9")
    assert "zypper install openscap-utils" in requisitos.instrucao("oscap", "openSUSE Leap 15.6")
    assert "apt install ssg-base ssg-debderived" in requisitos.instrucao(
        "conteudo-scap", "Ubuntu 24.04")
    assert "dnf install iproute-tc" in requisitos.instrucao("tc", "AlmaLinux 10.3")
    assert "nao publica o podman" in sem_acento(requisitos.instrucao("podman", "Amazon Linux 2023"))
    # Unknown distribution: lists the names per family.
    assert "openscap-utils em suse" in requisitos.instrucao("oscap", "")


def test_motivo_do_agente_nomeia_o_pacote_da_distribuicao(monkeypatch):
    monkeypatch.setattr(scap.shutil, "which", lambda n: None)
    bloco = scap.avaliar({}, os_release={"id": "rocky", "id_like": "rhel centos fedora"})
    assert bloco["situacao"] == scap.SITUACAO_NAO_EXECUTADO
    assert "openscap-utils" not in bloco["motivo"]
    assert "dnf install openscap-scanner" in bloco["instrucao"]


def test_conteudo_ausente_traz_a_instrucao(monkeypatch, tmp_path):
    monkeypatch.setattr(scap.shutil, "which", lambda n: "/usr/bin/oscap")
    bloco = scap.avaliar({}, os_release={"id": "debian", "version_id": "13"},
                         dir_ssg=str(tmp_path))
    assert "conteudo SCAP ausente" in bloco["motivo"]
    assert "apt install ssg-base ssg-debian" in bloco["instrucao"]


def test_conformidade_mostra_requisitos_e_falha_destacada():
    pedidos = [{"id": 9, "command": "scap", "status": "FAILED",
                "result": "avaliacao nao_executado: oscap ausente no host. Como resolver: "
                          "oscap (x): instalar no host com 'dnf install openscap-scanner'."}]
    corpo = sem_acento(srv.corpo_da_conformidade("u-1", [], "stig", scap, pedidos, "Rocky Linux 9.9"))
    assert "class='scap-requisitos'" in corpo and "Rocky Linux 9.9" in corpo
    assert "dnf install scap-security-guide" in corpo
    assert "class='scap-falha'" in corpo and "Motivo exato: avaliacao nao executada" in corpo
    assert "Como resolver: <code>" in corpo
    sem_falha = sem_acento(srv.corpo_da_conformidade("u-1", [], "stig", scap, [], ""))
    assert "scap-falha" not in sem_falha and "distribuicao nao informada" in sem_falha


def test_resultado_longo_nao_e_cortado_em_300():
    longo = "x" * 900
    html = srv.estado_do_ultimo_pedido_scap([{"id": 1, "command": "scap",
                                              "status": "FAILED", "result": longo}])
    assert longo in html


def test_capabilities_mostra_como_instalar_o_que_falta():
    import inspect
    fonte = inspect.getsource(srv.corpo_das_capacidades)
    assert "class='como-instalar'" in fonte
    assert 'pacotes_requisitos.instrucao(f, a.get("os_info"))' in fonte


def test_daemon_leva_a_instrucao_no_resultado_do_pedido():
    from src.controllers import daemon_controller
    import inspect
    fonte = inspect.getsource(daemon_controller)
    assert '". Como resolver: %s" % bloco["instrucao"]' in fonte


def test_todo_item_de_cenario_tem_requisito():
    from src.core.capabilities import FERRAMENTAS_DE_CENARIO
    for item in FERRAMENTAS_DE_CENARIO:
        assert item in requisitos.REQUISITOS


def test_botao_de_avaliar_desligado_com_pedido_em_curso():
    for st in ("PENDING", "SENT"):
        corpo = srv.corpo_da_conformidade("u-1", [], "standard", scap,
                                          [{"id": 2, "command": "scap", "status": st}])
        assert "<a id='scap-avaliar'" not in corpo and "aria-disabled='true'" in corpo
    livre = srv.corpo_da_conformidade("u-1", [], "standard", scap,
                                      [{"id": 2, "command": "scap", "status": "FAILED"}])
    assert "href='/cmd/scap/u-1?perfil=standard'" in livre


def test_conteudo_scap_do_rocky_e_do_amazon_com_o_nome_publicado():
    assert scap.candidatos_de_datastream({"id": "rocky", "version_id": "9.9"})[0] == "ssg-rl9-ds.xml"
    assert scap.candidatos_de_datastream({"id": "amzn", "version_id": "2023"})[0] == \
        "ssg-al2023-ds.xml"


def test_capabilities_mostra_coletas_que_dependem_de_instalacao():
    from src.core import capabilities
    assert set(capabilities.describe_host()["coletas"]) == {"oscap", "conteudo-scap", "yara"}
    falta = srv.coletas_com_instalacao({"coletas": {"oscap": False, "conteudo-scap": True}},
                                       "Rocky Linux 9.9")
    assert "OpenSCAP: falta oscap" in falta and "dnf install openscap-scanner" in falta
    assert "conteudo SCAP instalado" in sem_acento(falta)
    assert "nao informado pelo agente" in sem_acento(srv.coletas_com_instalacao({}, ""))
    assert capabilities.missing_for_collections({"coletas": {"oscap": False}}) == ["oscap"]


def test_resultado_do_pedido_sem_sublinhado_na_situacao():
    import inspect
    from src.controllers import daemon_controller
    fonte = inspect.getsource(daemon_controller)
    assert '{"nao_executado": "nao executada"' in fonte


def test_nome_do_script_de_correcao_com_host_data_e_uuid():
    nome = srv.nome_do_script_scap("fedora45.lab", 1796406411.0,
                                   "528e7f27-7390-457d-9be7-9c7ab3874b69", "2", "bash")
    assert nome == ("openscap-correcao_fedora45.lab_20261204-174651Z_"
                    "528e7f27-7390-457d-9be7-9c7ab3874b69_rodada-2.sh")
    assert srv.nome_do_script_scap("a/b c", None, "x;y", "1", "ansible") == \
        "openscap-correcao_a-b-c_sem-data_xy_rodada-1.yml"


def test_yara_na_capabilities_com_instrucao_por_distribuicao():
    html = srv.coletas_com_instalacao({"coletas": {"yara": False}}, "Fedora Linux 45")
    assert "YARA: falta yara" in html and "dnf install python3-yara" in html
    assert "nao publica o python3-yara" in sem_acento(requisitos.instrucao("yara", "Amazon Linux 2023"))
    assert "repositorios padrao do Rocky" in sem_acento(requisitos.instrucao("yara", "Rocky Linux 9.9"))


def test_yara_sem_modulo_diz_como_resolver(monkeypatch):
    import builtins
    from src.detections import yara_arquivos
    real = builtins.__import__

    def falso(nome, *a, **k):
        if nome == "yara":
            raise ImportError(nome)
        return real(nome, *a, **k)
    monkeypatch.setattr(builtins, "__import__", falso)
    monkeypatch.setattr(yara_arquivos.os.path, "isdir", lambda p: True)
    import pytest
    with pytest.raises(Exception, match="Como resolver"):
        from types import SimpleNamespace
        yara_arquivos.detectar(SimpleNamespace(config={"forensics": {"yara": {
            "enabled": True, "rules_dir": "/x"}}}))


def test_pedido_de_openscap_pede_confirmacao():
    assert "'/cmd/scap/':'Avaliar a conformidade com o OpenSCAP" in srv.JS_ACOES_POST


def test_caixa_de_requisitos_usa_o_que_o_agente_reportou():
    html = srv.corpo_da_conformidade("u-1", [], "standard", scap, [], "Debian GNU/Linux 13",
                                     {"oscap": True, "conteudo-scap": False})
    assert "oscap: presente no host" in html
    assert "Falta no host: conteudo-scap" in html and "apt install ssg-base ssg-debian" in html


def test_pacote_instalado_sem_o_arquivo_da_versao_diz_que_reinstalar_nao_resolve():
    caps_scap = {"esperados": ["ssg-debian13-ds.xml", "ssg-debian-ds.xml"],
                 "presentes": ["ssg-debian11-ds.xml", "ssg-debian12-ds.xml"],
                 "pasta": "/usr/share/xml/scap/ssg/content"}
    html = srv.corpo_da_conformidade("u-1", [], "standard", scap, [], "Debian GNU/Linux 13",
                                     {"oscap": True, "conteudo-scap": False}, caps_scap)
    assert "Reinstalar o pacote nao resolve" in sem_acento(html) and "ssg-debian12-ds.xml" in html
    assert "apt install" not in html.split("Falta no host")[1]
    cap = srv.coletas_com_instalacao({"coletas": {"conteudo-scap": False},
                                      "scap_conteudo": caps_scap}, "Debian GNU/Linux 13")
    assert "Reinstalar o pacote nao resolve" in sem_acento(cap)


def test_agente_com_conteudo_de_outra_versao_nao_manda_reinstalar(monkeypatch, tmp_path):
    (tmp_path / "ssg-debian12-ds.xml").write_text("x")
    monkeypatch.setattr(scap.shutil, "which", lambda n: "/usr/bin/oscap")
    bloco = scap.avaliar({}, os_release={"id": "debian", "version_id": "13"},
                         dir_ssg=str(tmp_path))
    assert "Reinstalar o pacote nao resolve" in sem_acento(bloco["instrucao"])
    assert "daemon.scap.datastream" in bloco["instrucao"]


def test_conteudo_ausente_lista_os_arquivos_presentes(monkeypatch, tmp_path):
    (tmp_path / "ssg-debian12-ds.xml").write_text("x")
    monkeypatch.setattr(scap.shutil, "which", lambda n: "/usr/bin/oscap")
    bloco = scap.avaliar({}, os_release={"id": "debian", "version_id": "13"},
                         dir_ssg=str(tmp_path))
    assert "ssg-debian13-ds.xml" in bloco["motivo"] and "ssg-debian12-ds.xml" in bloco["motivo"]


def test_tela_de_um_host_identifica_o_host():
    u = "5279b3a7-c357-4b0f-b84a-4cfad57b9ab7"
    assert srv.uuid_do_caminho("/conformidade/%s" % u) == u
    assert srv.uuid_do_caminho("/scap-correcao/%s?rodada=1" % u) == u
    assert srv.uuid_do_caminho("/timeline") == ""
    faixa = srv.faixa_do_host({"uuid": u, "hostname": "debian138", "ip_address": "192.168.56.177",
                               "os_info": "Debian GNU/Linux 13"}, u)
    assert "debian138" in faixa and "Debian GNU/Linux 13" in faixa and "192.168.56.177" in faixa


def test_rotulo_de_prioridade_acima_dos_selos():
    from src.exporters import html_report
    html = html_report.render_findings_panel([{"severity": "High", "title": "x",
                                               "description": "", "recommendation": ""}])
    assert html.index("Prioridade (clique para filtrar)") < html.index("fnd-summary")


# ------------------------------------------------------------------------------
# Compliance screen: rules table, visual summary, collapsed requirements, profile selector, compact drift and host in
# the
# header.
# ------------------------------------------------------------------------------
def _rodada_com_detalhes(ident, regras, detalhes=None, vistas=None, perfil="standard"):
    contagem = {}
    for v in regras.values():
        contagem[v] = contagem.get(v, 0) + 1
    contagem["notselected"] = 1030
    return {"id": ident, "capture_id": ident, "ts": 1000.0 * ident, "perfil": perfil,
            "resumo": {"datastream": "ssg-fedora-ds.xml", "contagem": contagem,
                       "regras": regras, "cruzamentos": len(vistas or []),
                       "detalhes": detalhes or {}, "vistas": vistas or []}}


def test_resumo_guarda_titulo_e_severidade_so_das_violadas():
    bloco = {"perfil": {"id": "standard"}, "contagem": {}, "cruzamentos": [
        {"regra": "sshd_disable_root_login", "observado": "x", "pids": [1]}],
        "regras": [{"id": "sshd_disable_root_login", "resultado": "fail", "titulo": "Root",
                    "severidade": "medium"},
                   {"id": "aide_build_database", "resultado": "pass", "titulo": "AIDE",
                    "severidade": "low"}]}
    r = scap.resumo_para_guardar(bloco)
    assert r["detalhes"] == {"sshd_disable_root_login": {"t": "Root", "s": "medium"}}
    assert r["vistas"] == ["sshd_disable_root_login"]


def test_tabela_de_regras_violadas_com_filtros_e_dominio():
    rod = _rodada_com_detalhes(1, {"audit_rules_dac_modification_chmod": "fail",
                                   "sshd_disable_root_login": "fail", "x_ok": "pass"},
                               {"sshd_disable_root_login": {"t": "Disable root", "s": "high"}},
                               ["sshd_disable_root_login"])
    html = srv.tabela_de_regras_violadas(rod["resumo"], scap)
    assert "Regras violadas na ultima rodada (2)" in html
    assert "data-dom='audit_rules'" in html and "data-dom='sshd'" in html
    assert "Disable root" in html and "titulo nao guardado" in html
    assert "id='scap-busca'" in html and "id='scap-sev'" in html and "id='scap-dom'" in html
    # High comes before the one without severity.
    assert html.index("sshd_disable_root_login") < html.index("audit_rules_dac")
    assert srv.dominio_da_regra("audit_rules_time_stime") == "audit_rules"
    assert srv.dominio_da_regra("no_empty_passwords") == "no"


def test_resumo_visual_ignora_fora_do_perfil():
    html = srv.resumo_visual_da_rodada({"pass": 27, "fail": 46, "notapplicable": 2,
                                        "notselected": 1030})
    assert "<b>37%</b>" in html and "27 de 73" in html and "1030 fora do perfil" in html
    pil = srv._pilulas_da_contagem({"pass": 27, "fail": 46, "notselected": 1030})
    assert "27 pass" in pil and "46 fail" in pil and "37%" in pil and "1030" not in pil


def test_requisitos_recolhidos_quando_atendidos():
    rod = _rodada_com_detalhes(1, {"a_b": "fail"})
    html = srv.corpo_da_conformidade("u-1", [rod], "standard", scap, [], "Fedora",
                                     {"oscap": True, "conteudo-scap": True})
    assert "<details class='scap-requisitos-ok'" in html
    aberto = srv.corpo_da_conformidade("u-1", [], "standard", scap, [], "Fedora",
                                       {"oscap": False, "conteudo-scap": False})
    assert "scap-requisitos-ok" not in aberto and "class='scap-requisitos'" in aberto


def test_seletor_de_perfil_e_filtro_que_nao_dispara():
    r1 = _rodada_com_detalhes(1, {"a_b": "fail"}, perfil="stig")
    r2 = _rodada_com_detalhes(2, {"a_b": "fail"}, perfil="standard")
    html = srv.corpo_da_conformidade("u-1", [r2, r1], "standard", scap, [], "", None, None,
                                     "stig")
    assert "id='scap-perfil'" in html and "<option value='stig'>" in html
    assert "id='scap-avaliar'" in html
    assert "href='/conformidade/u-1?perfil=stig'" in html
    # The evaluated profiles filter; there is no request link with the stig profile.
    assert "/cmd/scap/u-1?perfil=stig" not in html
    rodadas = html.split("<h3>Rodadas</h3>")[1]
    assert rodadas.count("<tr class='item'>") == 1


def test_deriva_compacta_sem_mudanca():
    r1 = _rodada_com_detalhes(1, {"a_b": "fail", "c_d": "pass"})
    r2 = _rodada_com_detalhes(2, {"a_b": "fail", "c_d": "pass"})
    html = srv.corpo_da_conformidade("u-1", [r2, r1], "standard", scap)
    assert "Sem deriva desde a rodada" in html and "1 regra violada" in html
    assert "Passaram a falhar" not in html


def test_tela_de_um_host_sem_titulo_repetido_e_com_link():
    import inspect
    fonte = inspect.getsource(srv.ServerHTTPHandler._pagina)
    # On 2026-12-07 the repeated title left every screen, not only the per-host ones.
    assert "cabeca = botao_exportar(self.path)" in fonte and "<h2 style='margin-top:16px'>%s</h2>" not in fonte
    faixa = srv.faixa_do_host({"uuid": "u", "hostname": "h"}, "u")
    assert "href='/agent/u'" in faixa


# ------------------------------------------------------------------------------
# Audit of 0869455: Manager arrows, pointed datastream, 'ol' as a word, braces in the hostname, profile limit, run in
# the
# name, SENT state.
# ------------------------------------------------------------------------------
def test_setas_de_ordenacao_da_manager_sao_escape_css():
    import inspect
    barra = chr(92)
    fonte = inspect.getsource(srv.ServerHTTPHandler)
    # In the source, two backslashes: Python hands one to the CSS.
    assert 'content:" ' + barra * 2 + '25B2"' in fonte
    assert 'content:" ' + barra * 2 + '25BC"' in fonte


def test_datastream_apontado_no_config_conta_como_conteudo(tmp_path):
    from src.core import capabilities
    ds = tmp_path / "ssg-debian12-ds.xml"
    ds.write_text("x")
    cfg = {"daemon": {"scap": {"datastream": str(ds)}}}
    assert capabilities.collection_requirements(cfg)["conteudo-scap"] is True
    cfg_ruim = {"daemon": {"scap": {"datastream": str(tmp_path / "nao-existe.xml")}}}
    assert capabilities.collection_requirements(cfg_ruim)["conteudo-scap"] is False


def test_ol_so_como_palavra_inteira():
    assert requisitos.familia("ol 9.5") == requisitos.RPM
    assert requisitos.familia("Oracle Linux Server 9.5") == requisitos.RPM
    assert requisitos.familia("Solus Rolling") is None


def test_hostname_com_chaves_nao_dispara_substituicao():
    import inspect
    fonte = inspect.getsource(srv.ServerHTTPHandler._pagina)
    assert 're.sub(r"[{}]", "", info["hostname"])' in fonte


def test_filtro_de_perfil_usa_o_mesmo_limite_do_pedido():
    import inspect
    fonte = inspect.getsource(srv.ServerHTTPHandler._serve_conformidade)
    assert "_PERFIL_SCAP.match(filtro)" in fonte and "{0,80}" not in fonte


def test_nome_do_script_sanitiza_a_rodada():
    nome = srv.nome_do_script_scap("h", None, "u", "1;rm -rf", "bash")
    assert nome.endswith("_rodada-1.sh")


def test_estado_sent_tem_cor_propria():
    html = srv.estado_do_ultimo_pedido_scap([{"id": 1, "command": "scap", "status": "SENT"}])
    assert "color:#4ec9b0" in html
