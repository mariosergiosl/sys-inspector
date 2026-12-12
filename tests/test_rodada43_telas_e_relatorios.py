# -*- coding: utf-8 -*-
"""
AUD-220 (pacotes legiveis), AUD-221 (Capabilities e pedido OpenSCAP em
ingles), AUD-222 (botao Abrir e rolagem), matriz de controles com contagem e
nome, e a tela /conformidade consolidada.
"""
import copy

import pytest

from src.core import i18n
from src.reports import catalogo, saidas
from src.controllers import server_controller as sc
from src.controllers import tela_relatorios
from tests import test_relatorios as tr
from tests.test_i18n_en_sem_vazamento import vazamentos

PACOTE = {"nome": "openssh", "arch": "x86_64", "instalado": "9.6p1-1.1", "corrigido_em": "9.6p1-3.1"}


@pytest.fixture
def em_ingles():
    anterior = i18n.atual()
    i18n.definir(i18n.EN)
    try:
        yield
    finally:
        i18n.definir(anterior)


def _fontes_com_pacote_dict():
    cruz = copy.deepcopy(tr.CRUZAMENTO)
    for linha in cruz["linhas"]:
        linha["pacotes"] = [dict(PACOTE)]
    f = tr.Fontes()
    f.vulnerabilidades = lambda capture_id, dados: cruz
    return f


@pytest.mark.parametrize("chave", ["vulnerabilidades", "integridade"])
@pytest.mark.parametrize("formato", ["html", "csv"])
def test_pacote_da_vulnerabilidade_sai_legivel(chave, formato):
    """AUD-220: a coluna Pacotes imprimia o dict cru ({'nome': ...})."""
    if chave not in catalogo.chaves():
        pytest.skip("relatorio %s ausente" % chave)
    rel = catalogo.gerar_relatorio(chave, _fontes_com_pacote_dict(), {}, agora=tr.AGORA)
    texto = saidas.gerar(rel, formato, versao="x")[0].decode("utf-8")
    assert "{'nome':" not in texto and "'corrigido_em'" not in texto
    if chave == "vulnerabilidades":
        assert "openssh 9.6p1-1.1 (fix: 9.6p1-3.1)" in texto


def test_pacote_legivel_texto_e_dict_parcial():
    assert catalogo._pacote_legivel("openssh") == "openssh"
    assert catalogo._pacote_legivel({"nome": "glibc"}) == "glibc"
    assert catalogo._pacote_legivel({}) == "?"


def test_matriz_de_controles_conta_e_nomeia_os_controles():
    f = tr.Fontes()
    f.controles = lambda tecnicas: {
        "situacao": "avaliado",
        "subcategorias": {"DE.CM-01": {"texto": "Networks are monitored"}},
        "tecnicas": [{"tecnica": t, "nist": [["SI-4", "System Monitoring"], ["SI-4", "System Monitoring"]],
                      "cis": [], "csf": ["DE.CM-01"], "d3fend": None} for t in tecnicas]}
    rel = catalogo.matriz_de_controles(f, {}, agora=tr.AGORA)
    pagina = saidas.gerar(rel, "html", versao="x")[0].decode("utf-8")
    assert "Controles tocados: NIST SP 800-53" in pagina
    assert "System Monitoring" in pagina and "Networks are monitored" in pagina
    resumo = dict((r[0], r[1]) for r in rel.resumo) if rel.resumo and isinstance(rel.resumo[0], (list, tuple)) \
        else None
    if resumo is not None:
        assert resumo.get("Controles tocados: NIST SP 800-53") == 1
        assert resumo.get("Controles tocados: D3FEND") == 0


AGENTE = {"uuid": "u1", "hostname": "alma10", "ip": "192.168.56.183", "os_info": "AlmaLinux 10.0"}
CAPS = {"u1": {"detect": {"ebpf": True, "btf": True, "root": True, "cgroup_v2": True,
                          "kernel": "6.12.0"},
               "generate": {"podman": False, "gcc": True},
               "coletas": {"oscap": True, "yara": False}}}


def test_tela_capabilities_em_ingles(em_ingles):
    """AUD-221: cabecalhos, selos, estados e coletas no idioma do pedido."""
    pagina = sc.corpo_das_capacidades([AGENTE, {"uuid": "u2", "hostname": "velho"}], CAPS)
    assert vazamentos(pagina) == []
    for ingles in ("Detection", "limited: missing podman", "YARA: missing yara",
                   "OpenSCAP: oscap installed"):
        assert ingles in pagina, ingles


def test_tela_capabilities_em_portugues():
    anterior = i18n.atual()
    i18n.definir(i18n.PT)
    try:
        pagina = sc.corpo_das_capacidades([AGENTE], CAPS)
    finally:
        i18n.definir(anterior)
    assert "limitado: falta podman" in pagina and "YARA: falta yara" in pagina


FALHA = ("avaliacao falhou: oscap ausente no host (comando nao encontrado no PATH). Como resolver: "
         "dnf install openscap-scanner")


def test_pedido_scap_falhado_em_ingles(em_ingles):
    """AUD-221: a linha de resumo imprimia o resultado cru, em portugues."""
    linha = sc.estado_do_ultimo_pedido_scap([{"id": 3, "command": "scap", "status": "FAILED", "result": FALHA}])
    assert vazamentos(linha) == [], vazamentos(linha)
    assert "Last evaluation request:" in linha and "Exact reason:" in linha


def test_teto_dos_moldes_cobre_o_maior_molde():
    """AUD-221: molde maior que o teto era pulado sem aviso."""
    from src.core import scap
    maior = max(len(k) for k in i18n.INGLES if "%s" in k or "%d" in k)
    assert i18n._MOLDE_TETO >= maior + 400
    assert len(scap.INSTRUCAO_SEM_CONTEUDO_DA_VERSAO) < i18n._MOLDE_TETO


def test_botao_abrir_desligado_sem_host():
    """AUD-222: sem host escolhido o Abrir dava HTTP 400."""
    pagina = tela_relatorios.corpo_da_tela(tr.Fontes(), "admin") \
        if hasattr(tela_relatorios, "corpo_da_tela") else None
    if pagina is None:
        h = tr._atender("/relatorios", "admin")
        pagina = h.wfile.getvalue().decode("utf-8")
    formularios = pagina.count("/abrir' target='_blank'")
    assert formularios >= 4
    assert pagina.count("<select name='host' required") == formularios
    assert pagina.count("<button class='btn btn-primario' disabled>") == formularios


def test_rolagem_restaurada_sem_esconder_o_retorno_do_comando():
    """
    AUD-222: a tela voltava ao topo depois de cada comando. Revisto em
    2026-12-09: com a rolagem restaurada, o aviso de confirmacao e a faixa do
    que esta rodando (no topo) saiam da vista; uma copia vai a caixa fixa.
    """
    js = sc.JS_ACOES_POST
    assert js.index("sessionStorage.setItem('si-rolagem'") < js.index("f.submit()")
    assert "window.scrollTo(0,rl.y)" in js and "rl.p===location.pathname" in js
    assert "'.aviso-acao','#faixas-topo'" in js and "position:fixed" in js
    # Revisto de novo em 2026-12-09: a caixa sumia em 15 s e nao acompanhava a
    # atualizacao da tela; agora fica enquanto o topo esta fora da vista, com
    # botao para recolher, e e refeita a cada atualizacao.
    assert "setTimeout(fecha" not in js
    assert "addEventListener('scroll',siTopoVer" in js and "si-topo-recolhido" in js
    assert "'Recolher avisos'" in js and "'Mostrar avisos'" in js
    assert "if(window.siTopo)window.siTopo();" in sc.JS_MANAGER_VIVO


def test_manager_usa_o_script_de_acoes_traduzido():
    """Na Manager, a confirmacao do comando saia em portugues no modo ingles."""
    fonte = open(sc.__file__, encoding="utf-8").read()
    assert "{JS_ACOES_POST}" not in fonte and "{js_acoes_post()}" in fonte


def test_tela_conformidade_consolidada(em_ingles):
    agentes = [dict(AGENTE), {"uuid": "u2", "hostname": "rocky", "ip": "10.0.0.2"},
               {"uuid": "u3", "hostname": "debian", "ip": "10.0.0.3"}]
    rodadas = [{"id": 1, "agent_uuid": "u1", "ts": tr.AGORA - 100, "perfil": "cis",
                "resumo": {"contagem": {"fail": 7, "error": 1, "pass": 90}}},
               {"id": 2, "agent_uuid": "u1", "ts": tr.AGORA - 900, "perfil": "cis", "resumo": {}}]
    pedidos = [{"id": 5, "agent_uuid": "u2", "command": "scap", "status": "FAILED", "result": FALHA}]
    pagina = sc.corpo_da_conformidade_geral(agentes, rodadas, pedidos)
    assert vazamentos(pagina) == [], vazamentos(pagina)
    assert "1 host(s) with an evaluation, 2 without an evaluation, 1 with the last request failed." in pagina
    # Since REV-038 the failed-rules cell also shows how many rules were evaluated
    # (fail 7 + error 1 + pass 90 = 98), so "0" no longer looks like a clean host.
    assert ">8 of 98 evaluated<" in pagina and "href='/conformidade/u3'" in pagina
    assert "oscap" in pagina and "failed" in pagina


def test_rota_conformidade_e_menu():
    assert ("&#9989;", "/conformidade", "Conformidade") in sc._NAVEGACAO


# ------------------------------------------------------------------------------
# Rodada 44: perfil padrao ausente no conteudo do host (Alma 10.3 e Rocky 9.9)
# ------------------------------------------------------------------------------
from tests.test_conformidade_scap import oscap_falso  # noqa: E402,F401
from src.core import scap  # noqa: E402

# Lista medida em 2026-12-09 no pedido falhado do alma103 (recorte).
PERFIS_ALMA = "".join("%s%s: perfil %s\n" % (scap.PREFIXO_PERFIL, p, p) for p in (
    "anssi_bp28_high", "cis", "cis_server_l1", "e8", "pci-dss", "stig"))


def _sem_standard(tmp_path):
    (tmp_path / "bin" / "oscap.perfis").write_text(PERFIS_ALMA)


def test_perfil_padrao_ausente_usa_o_de_reserva(oscap_falso, tmp_path):  # noqa: F811
    _sem_standard(tmp_path)
    rel = {"id": "sles", "version_id": "15.6"}
    b = scap.avaliar({}, {"profile": "standard", "profile_default": True}, oscap_falso["dados"], rel,
                     oscap_falso["ssg"])
    assert b["situacao"] == "concluido", b.get("motivo")
    assert b["perfil"]["id"] == "cis_server_l1" and b["perfil"]["pedido"] == "standard"
    assert scap.resumo_para_guardar(b)["perfil_pedido"] == "standard"


def test_perfil_escolhido_na_tela_nao_e_trocado(oscap_falso, tmp_path):  # noqa: F811
    _sem_standard(tmp_path)
    rel = {"id": "sles", "version_id": "15.6"}
    b = scap.avaliar({}, {"profile": "standard", "profile_default": False}, oscap_falso["dados"], rel,
                     oscap_falso["ssg"])
    assert b["situacao"] == "falhou" and "cis_server_l1" in b["motivo"]


def test_perfil_de_reserva_segue_a_ordem():
    def ids(*nomes):
        return [(scap.PREFIXO_PERFIL + n, n) for n in nomes]
    assert scap.perfil_de_reserva(ids("stig", "cis", "cis_server_l1")) == scap.PREFIXO_PERFIL + "cis_server_l1"
    assert scap.perfil_de_reserva(ids("stig", "standard")) == scap.PREFIXO_PERFIL + "standard"
    assert scap.perfil_de_reserva(ids("stig", "e8")) is None


def test_servidor_marca_o_pedido_do_perfil_padrao():
    fonte = open(sc.__file__, encoding="utf-8").read()
    assert '"profile_default": perfil == perfil_scap_pedido("", controller.config)' in fonte


def test_tela_mostra_a_troca_de_perfil(em_ingles):
    rodadas = [{"id": 1, "agent_uuid": "u1", "ts": tr.AGORA, "perfil": "cis_server_l1",
                "resumo": {"perfil_pedido": "standard", "contagem": {"fail": 3}}}]
    pagina = sc.corpo_da_conformidade_geral([dict(AGENTE)], rodadas, [])
    assert "instead of standard, missing from the host content" in pagina


def test_molde_longo_que_quase_casa_e_linear():
    """
    AUD-223: separadores repetidos no texto e falha so no fim. Medido em
    2026-12-09 com o regex antigo: 1172 caracteres em 4,9 s; linear, < 1 ms.
    """
    import time
    chave = "%sUltimo cenario%s: %s a %s (%s), encerrado"
    assert chave in i18n.INGLES
    texto = "Ultimo cenario" + ": a (" * 229 + "), encerrado" + "z"
    assert len(texto) <= i18n._MOLDE_TETO
    inicio = time.perf_counter()
    for _ in range(20):
        assert i18n._pelo_molde(texto, i18n.EN) is None
    assert (time.perf_counter() - inicio) / 20 < 0.05


def test_molde_linear_casa_e_recusa_como_o_regex():
    molde, _f = i18n._molde_de("(%d atencao, %d atendido)")
    assert i18n._casar_molde(molde, "(3 atencao, 12 atendido)") == ("3", "12")
    assert i18n._casar_molde(molde, "(x atencao, 12 atendido)") is None
    molde, _f = i18n._molde_de("Motivo exato: %s")
    assert i18n._casar_molde(molde, "Motivo exato: a: b") == ("a: b",)
    assert i18n._casar_molde(molde, "Motivo exato: a\nb") is None
    assert i18n._casar_molde(molde, "Motivo: a") is None


def test_chaves_da_rodada_com_acento_em_pt_br():
    """AUD-224: tres chaves novas saiam sem acento em pt-BR."""
    for chave in ("Avaliacoes", "Coletas que dependem de instalacao",
                  "Muda como conteiner e limite de recurso sao identificados"):
        assert i18n.PORTUGUES[chave] != chave


def test_perfil_de_reserva_no_conteudo_do_sles16():
    """
    Lista medida em 2026-12-09 no pedido falhado do sle16tpm e do sles161:
    sem standard e sem cis; o unico perfil com regras de avaliacao util e o
    pci-dss-4.
    """
    perfis = [(scap.PREFIXO_PERFIL + p, p) for p in (
        "anssi_bp28_enhanced", "anssi_bp28_high", "anssi_bp28_intermediary",
        "anssi_bp28_minimal", "base", "hipaa", "pci-dss-4")]
    assert scap.perfil_de_reserva(perfis) == scap.PREFIXO_PERFIL + "pci-dss-4"
