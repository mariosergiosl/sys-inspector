# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_clareza_das_abas.py
# DESCRIPTION: UX-043: clareza das abas do relatorio do host. Motivo do
#              "nao gerado" na linha do cenario, PID fora da janela como link
#              ou "encerrado", tooltip do contador de Findings, rotulos e acoes
#              da aba Vulnerabilidades, estado "atencao" na Coleta e Custodia e
#              o bloco operacional da aba Controles e Resposta. Os textos novos
#              passam pelo catalogo (en e pt-BR) e as cores novas tem contraste
#              minimo de 4,5:1.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core import cenario, i18n, standards
from src.core.i18n import t
from src.exporters import html_report as hr


def _luminancia(cor):
    cor = cor.lstrip("#")
    if len(cor) == 3:
        cor = "".join(c * 2 for c in cor)
    canais = []
    for i in (0, 2, 4):
        c = int(cor[i:i + 2], 16) / 255.0
        canais.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * canais[0] + 0.7152 * canais[1] + 0.0722 * canais[2]


def _contraste(a, b):
    la, lb = sorted((_luminancia(a), _luminancia(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


# --- 1. Cenario: motivo do "nao gerado" na propria linha ----------------------

def _afericao(linhas, pulados=None, erros=None):
    return {"linhas": linhas, "pulados": pulados or {}, "erros": erros or {},
            "falhas": [], "contagem": {}, "duracao": None}


def _linha(artefato, **extra):
    base = {"artifact": artefato, "description": "x", "state": cenario.NAO_GERADO,
            "requires": "", "tool_missing": False}
    base.update(extra)
    return base


def test_motivo_nao_gerado_por_causa():
    af = _afericao([], pulados={"NET": "sem iproute2", "FW": "pulado"}, erros={"DISK": "EIO"})
    assert cenario.motivo_nao_gerado(_linha("x", requires="nft", tool_missing=True), af, "en") == "no nft on the host"
    assert cenario.motivo_nao_gerado(_linha("artifact_io.py"), af) == t("erro no modulo: %s") % "EIO"
    assert cenario.motivo_nao_gerado(_linha("artifact_net.py"), af, "en") == "module skipped: sem iproute2"
    assert cenario.motivo_nao_gerado(_linha("artifact_fw.py"), af) == t("modulo pulado nesta rodada")
    assert (cenario.motivo_nao_gerado(_linha("desconhecido"), af)
            == t("nao estava em execucao na janela da captura"))
    assert cenario.motivo_nao_gerado(_linha("artifact_io.py"), af, "en") == "module error: EIO"


def test_linha_nao_gerado_mostra_o_motivo():
    html = cenario.render_aferimento(_afericao([_linha("artifact_io.py")], erros={"DISK": "EIO"}))
    assert "nao gerado (%s)" % (t("erro no modulo: %s") % "EIO") in html


def test_modulo_do_artefato():
    assert cenario.modulo_do_artefato("atomic_T1053") == "ATOMIC"
    assert cenario.modulo_do_artefato(None) == ""


# --- 2. PID fora da janela -----------------------------------------------------

def test_pid_na_arvore_vira_link():
    celula = hr._celula_pid_fora_da_janela(42, {"42"})
    assert "pivotToProcess(" in celula and "data-pids='42'" in celula


def test_pid_fora_da_arvore_fica_encerrado_em_cinza():
    celula = hr._celula_pid_fora_da_janela(7, {"42"})
    assert t("PID %s (encerrado)") % 7 in celula and "color:#a0a0a0" in celula
    assert "pivotToProcess" not in celula


def test_pid_sem_arvore_informada_fica_numero():
    assert hr._celula_pid_fora_da_janela(7, None) == "7"
    assert hr._celula_pid_fora_da_janela(None, {"1"}) == ""


def test_tabela_fora_da_janela_usa_a_arvore():
    bloco = {"modo": "continuo", "registros": [{"ts": 1, "tipo": "exec", "pid": 42},
                                               {"ts": 2, "tipo": "exec", "pid": 9}]}
    html = hr.render_eventos_entre_capturas(bloco, pids_da_arvore={"42"})
    assert "data-pids='42'" in html and t("PID %s (encerrado)") % 9 in html


# --- 3. Contador da aba Findings -----------------------------------------------

def test_contador_de_findings_explica_o_info():
    html = hr._contador_de_findings(3, 5)
    assert ">3</span>" in html
    assert t("%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem") % (3, 5) in html
    assert hr._contador_de_findings(0, 5) == ""


# --- 4. Vulnerabilidades: rotulos e acoes --------------------------------------

def test_rotulos_e_acoes_da_prioridade():
    assert "Planejar patch" in hr._pilula_prioridade("planejar")
    assert "Conferir origem" in hr._pilula_prioridade("conferir")
    assert t("Agendar na proxima manutencao") in hr._pilula_prioridade("planejar")
    resumo = hr._resumo_das_acoes()
    assert resumo.count("<div><span class='pilula'") == 4
    for acao in ("Corrigir agora", "Priorizar o patch", "Agendar na proxima manutencao",
                 "Verificar se o mantenedor ou o repositorio aplicou o patch"):
        assert t(acao) in resumo


# --- 5. Coleta e Custodia: atendido, atencao, com problema ---------------------

def test_atencao_e_problema_separados():
    e = {l["id"]: l["estado"] for l in standards.avaliar_coleta({
        "processes": [{"pid": 1}], "eventos_perdidos": 3, "capture_type": "chaos",
        "collector_outcome": [{"coletor": "yara_arquivos", "situacao": "nao executado"}]})}
    assert e["volatilidade"] == e["alteracao"] == e["coletores"] == standards.ATENCAO
    falhou = standards.avaliar_coleta({"collector_outcome": [
        {"coletor": "rootkit", "situacao": "falhou"}]})
    assert [l["estado"] for l in falhou if l["id"] == "coletores"] == [standards.PROBLEMA]


def test_render_coleta_conta_problemas_e_avisos():
    html, problemas, avisos = hr.render_coleta_e_custodia(
        {"processes": [{"pid": 1}], "eventos_perdidos": 3,
         "collector_outcome": [{"coletor": "rootkit", "situacao": "falhou"}]})
    assert problemas == 1 and avisos == 1
    assert "background:#ffd166" in html and "background:#ff4d4d" in html


def test_rotulo_da_aba_separa_problema_e_aviso():
    assert hr._rotulo_aba_coleta(2, 1) == "(%s, %s)" % (t("%d com problema") % 2, t("%d aviso(s)") % 1)
    assert hr._rotulo_aba_coleta(0, 2) == "(%s)" % (t("%d aviso(s)") % 2)
    assert hr._rotulo_aba_coleta(0, 0) == ""


# --- 6. Controles e Resposta -----------------------------------------------------

_LINHA_CTL = {"tecnica": "T1059", "d3fend": [
    ("D3-PSA", "Process Spawn Analysis", "Detect", "Process", ""),
    ("D3-EAL", "Executable Allowlisting", "Isolate", "Executable", ""),
    ("D3-PH", "Platform Hardening", "Harden", "", "Platform"),
    ("D3-PT", "Process Termination", "Evict", "Process", ""),
    ("D3-DE", "Decoy Environment", "Deceive", "", "Env")],
    "nist": [("SI-4", "System Monitoring")], "cis": None, "cis_estado": "fora da base",
    "csf": None}


def test_bloco_operacional_agrupado_e_aberto():
    bloco = hr._bloco_da_tecnica(_LINHA_CTL, {})
    op = bloco.split("<div class='ctl-op'>", 1)[1].split("<details", 1)[0]
    for grupo, nome in (("Detectar", "Process Spawn Analysis"), ("Isolar", "Executable Allowlisting"),
                        ("Endurecer", "Platform Hardening"), ("Remover", "Process Termination")):
        assert re.search(r"<b>%s \(\w+\)</b>: [^<]*%s" % (grupo, nome), op), grupo
    assert "Outras</b>: Decoy Environment (Deceive)" in op
    assert "filterFindingsByTechnique(" in op and "Ver achados" in op
    # O bloco operacional vem antes das normas, que ficam recolhidas.
    assert bloco.index("<div class='ctl-op'>") < bloco.index("<details class='det-recolhido ctl-normas'>")
    assert "<details class='det-recolhido ctl-normas' open" not in bloco
    assert "LGPD" in bloco.split("ctl-normas", 1)[1]


def test_bloco_operacional_em_ingles_so_o_nome_oficial():
    from src.core.i18n import definir
    definir("en")
    try:
        op = hr._bloco_da_tecnica(_LINHA_CTL, {}).split("<div class='ctl-op'>", 1)[1]
    finally:
        definir("pt-BR")
    for oficial in ("Detect", "Isolate", "Harden", "Evict"):
        assert "<b>%s</b>:" % oficial in op and "%s (%s)" % (oficial, oficial) not in op


def test_bloco_operacional_sem_d3fend():
    linha = {"tecnica": "T1014", "d3fend": None, "d3fend_estado": "fora da base", "csf": None}
    assert hr._esc(t("Sem acao do D3FEND ligada a esta tecnica")) in hr._bloco_da_tecnica(linha, {})


def test_como_usar_e_atalho_do_painel():
    html, _ = hr.render_controles({"situacao": "avaliado", "tecnicas": [_LINHA_CTL]}, "ab c/1")
    assert html.index("ctl-como-usar") < html.index("ctl-card")
    assert "Como usar esta aba:" in html
    assert "href='/relatorios/controles?agente=ab%20c%2F1'" in html
    assert "location.protocol" in html
    sem_uuid, _ = hr.render_controles({"situacao": "avaliado", "tecnicas": [_LINHA_CTL]})
    assert "ctl-como-usar" in sem_uuid and "/relatorios/controles" not in sem_uuid


# --- i18n e contraste dos textos e cores novos ---------------------------------

_TEXTOS_NOVOS = (
    "%d aviso(s)", "%d com problema", "atencao", "atendido", "com problema",
    "Detectar", "Isolar", "Endurecer", "Remover", "Outras", "Como usar esta aba:",
    "O que fazer (MITRE D3FEND)", "Ver achados", "PID %s (encerrado)",
    "Planejar patch", "Conferir origem", "Agendar na proxima manutencao",
    "sem %s no host", "erro no modulo: %s", "modulo pulado: %s",
    "nao estava em execucao na janela da captura",
    "%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem")


def test_textos_novos_no_catalogo_dos_dois_idiomas():
    for chave in _TEXTOS_NOVOS:
        assert chave in i18n.INGLES, chave
        assert i18n.INGLES[chave].count("%") == chave.count("%"), chave
    assert t("Como usar esta aba:", "pt-BR") == "Como usar esta aba:"
    assert t("atencao", "pt-BR") == "atenção"
    assert t("Agendar na proxima manutencao", "pt-BR") == "Agendar na próxima manutenção"
    assert t("%d aviso(s)", "en") % 2 == "2 warning(s)"


def test_cores_novas_com_contraste_minimo():
    # Pilula: texto preto (.pilula, color:#000) sobre o fundo do estado.
    assert _contraste("#000000", hr._COR_ESTADO_COLETA["atencao"]) >= 4.5
    # Cinza do "encerrado" e do "nao gerado" sobre o fundo escuro do relatorio.
    for cor in ("#a0a0a0", "#ababab", "#949494"):
        assert _contraste(cor, "#121212") >= 4.5, cor
