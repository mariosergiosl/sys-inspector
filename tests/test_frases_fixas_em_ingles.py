# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_frases_fixas_em_ingles.py
# DESCRIPTION: Fixed lists of texts the agent stores in Portuguese, and the lines
#              of the report built from pieces, in English.
#
# WHY: On 2026-12-23 the English report of a host in use showed in Portuguese the
#      events seen between captures, the note of the ended test scenario, the
#      answer of the timestamp check and the hint of the network badge. The check
#      of the screens used data without those blocks.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core import eventfmt, i18n, vigilancia
from src.exporters import html_report as hr


@pytest.fixture
def em_ingles():
    antes = i18n.atual()
    i18n.definir(i18n.EN)
    yield
    i18n.definir(antes)


def test_todo_evento_entre_capturas_tem_ingles():
    for tipo, nome in sorted(vigilancia.NOME_DO_TIPO.items()):
        assert nome == "kexec_load" or i18n.traduzir_frase(nome, i18n.EN) != nome, tipo


def test_escalada_em_ingles_com_cada_gatilho(em_ingles):
    for regra, nome in sorted(vigilancia.REGRAS.items()):
        assert i18n.traduzir_frase(nome) != nome, regra
        html = hr.render_escalada({"cadeia": 1, "max_cadeia": 3, "duracao": 30, "achados_novos": 2, "teto_atingido": 1,
                                   "gatilho": {"descricao": nome, "registro": {"pid": 7, "comm": "x"}}})
        assert "Escalation capture 1 of 3" in html and "30 s, triggered by: " + i18n.traduzir_frase(nome) in html
        assert "(PID 7, x )" in html and "Chain limit reached" in html, html


def test_gatilho_dos_vitais_e_de_achado_novo_em_ingles(em_ingles):
    casos = (("achado novo na captura de escalada: Regra de sudo/doas sem senha e sem restricao de comando",
              "new finding in the escalation capture: "),
             ("o host reiniciou sem parada limpa do agente", "the host restarted"),
             ("carga de 5 min 4.25 por CPU (limiar 2.00)", "5-minute load 4.25 per CPU"),
             ("/var com 93% ocupado (limiar 90%)", "/var 93% full (threshold 90%)"),
             ("/etc/ld.so.preload apareceu", "/etc/ld.so.preload appeared"))
    for texto, esperado in casos:
        html = hr.render_escalada({"gatilho": {"descricao": texto}})
        assert esperado in html and "Regra de" not in html, html


def test_registro_entre_capturas_em_ingles(em_ingles):
    regs = [{"ts": 1.0 + i, "tipo": "U", "descricao": vigilancia.NOME_DO_TIPO["U"], "pid": 7, "comm": "x"}
            for i in range(hr.MAX_REGISTROS_NA_TELA + 3)]
    bloco = {"modo": "hibrido", "registros": regs, "desde": 1, "ate": 9, "descartados": 2,
             "temporarios_do_servidor": 4, "somados_por_processo": {"7": {}}}
    html = hr.render_eventos_entre_capturas(bloco)
    assert "file deleted or renamed" in html and "arquivo apagado" not in html
    for frase in ("3 record(s) beyond", "2 record(s) above the limit", "4 temporary file(s)", "1 process(es)"):
        assert frase in html, frase


def test_conexao_aceita_e_carimbo_em_ingles():
    assert i18n.traduzir_frase(eventfmt.formata_aceita(4, 0, None, 443), i18n.EN) == "accepted from 0.0.0.0 on port 443"
    for fim in ("assinatura da TSA conferida contra o ca_cert", "assinatura da TSA nao conferida (sem ca_cert)",
                "assinatura da TSA nao conferida (sem openssl)", "openssl falhou: x"):
        frase = "token cobre o digest 0123456789abcdef, genTime 2026-12-23T17:00:00Z; " + fim
        assert "token covers the digest 0123456789abcdef" in i18n.traduzir_frase(frase, i18n.EN), fim


def test_resultado_do_plano_em_ingles():
    for frase in ("5 de 8 capturas", "5 de 8 capturas; cada captura levou 33 s",
                  "5 de 8 capturas; 2 puladas pela carga do host"):
        assert "5 of 8 captures" in i18n.traduzir_frase(frase, i18n.EN), frase


def test_aviso_do_cenario_encerrado_em_ingles(em_ingles):
    html = hr.aviso_cenario_encerrado({"visto_de": 1796000000, "visto_ate": 1796000060, "encerrado_ha": 12,
                                       "origem": "observado no host"})
    assert "ended 12 s ago" in html and "observed on the host" in html and "terminou" not in html
