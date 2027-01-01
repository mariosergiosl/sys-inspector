# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_cortes_ditos_nas_telas.py
# DESCRIPTION: What a screen or the report leaves out is said, and no text states more than the
#              data proves (findings of the 2026-12-29 audit, F-710 to F-758).
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re
from html import unescape
from urllib import request

import pytest

from src.collectors.process_tree import ProcessNode
from src.controllers import server_controller as srv
from src.exporters import estilo_comum, html_report, pagina_pacotes, visao_tres_camadas
from tests.test_telas_em_ingles_com_dados import UUID, servidor_com_dados  # noqa: F401 (fixture)


def _ler(httpd, rota):
    with request.urlopen("http://127.0.0.1:%d%s" % (httpd.server_address[1], rota), timeout=20) as r:
        return r.read().decode("utf-8")


def test_texto_e_lista_dizem_o_que_cortaram():
    assert estilo_comum.texto_cortado("a<b", 9) == "a&lt;b"
    curto = estilo_comum.texto_cortado("x" * 9 + "'fim", 5)
    assert curto == "<span title='xxxxxxxxx&#x27;fim'>xxxxx...</span>"
    assert estilo_comum.primeiros([1, 2, 3], 2) == "1, 2 (+1)" and estilo_comum.primeiros([1], 2) == "1"
    assert "10" in estilo_comum.aviso_de_corte(5, 10) and estilo_comum.aviso_de_corte(5, 5) == ""


class _Arvore(object):
    def __init__(self, *nos):
        self.nodes = dict((n.pid, n) for n in nos)

    def get(self, pid, padrao=None):
        return self.nodes.get(pid, padrao)


def _no(pid, ppid, cmd="/usr/bin/x"):
    return ProcessNode(pid, ppid, cmd, 0)


def test_processos_em_circulo_aparecem_na_arvore():
    """[F-744] FAILS on 6a05f87: they were in no root and vanished from the table."""
    linhas = html_report.render_process_rows(_Arvore(_no(1, 0), _no(10, 20), _no(20, 10), _no(30, 30), _no(31, 30)), {})
    assert sorted(int(p) for p in re.findall(r'<tr class="row proc-row[^>]* data-pid="(\d+)"', linhas)) == [1, 10, 20, 30, 31]
    so = html_report.render_process_rows(_Arvore(_no(10, 20), _no(20, 10)), {})
    assert so.count("data-ppid=") == 2 and "No process data" not in so


def test_cadeia_de_ancestrais_diz_o_corte():
    """[F-751] FAILS on 6a05f87."""
    nos = [_no(i, i - 1, "/usr/bin/" + "y" * 80) for i in range(1, 41)]
    html = html_report._render_ancestry(nos[-1], _Arvore(*nos))
    assert "acima deste na cadeia" in html and "y" * 51 + "..." in html and "y" * 80 in html
    assert "acima deste" not in html_report._render_ancestry(nos[9], _Arvore(*nos))


def test_regioes_enderecos_gatilhos_e_pids_dizem_quantos_faltam():
    """[F-752, F-754, F-755, F-723] FAILS on 6a05f87."""
    regioes = [{"start": "a%d" % i, "end": "b"} for i in range(7)]
    html = html_report.render_apontamento_aquisicao(
        [{"severity": "High", "category": "memory", "title": "t", "target": "pid:5", "evidence": {"regions": regioes}}])
    assert "a2-b (+4)" in unescape(html)
    esc = {"gatilho": {"regra": "r"}, "outros_gatilhos": [{"regra": "g%d" % i, "descricao": "d%d" % i} for i in range(15)]}
    assert html_report._gatilhos_da_escalada(esc).endswith("d9 (+5)")
    assert "g9 (+5)" in srv.origem_da_escalada({"escalation": esc})
    nos = [_no(i, 1, "bash chaos_maker.sh") for i in range(2, 11)]
    assert "2, 3, 4, 5, 6 (+4)" in html_report.aviso_cenario_em_execucao(_Arvore(*nos))


def test_tamanho_pequeno_nao_vira_zero():
    """[F-757] FAILS on 6a05f87."""
    assert html_report.format_bytes(700) == "700B" and html_report.format_bytes(0) == "0"
    assert html_report.format_bytes(2048) == "2.0K"


@pytest.mark.parametrize("desfecho,prova", [
    (None, False), ([], False), ([{"coletor": "a", "situacao": "erro"}], False),
    ([{"coletor": "a", "situacao": "concluido"}], True)])
def test_sem_achado_so_prova_com_os_coletores_concluidos(desfecho, prova):
    """[F-758] FAILS on 6a05f87."""
    assert ("coletores rodaram" in html_report.render_findings_panel([], desfecho)) is prova


def test_duas_versoes_do_kernel_sao_dois_pacotes():
    """[F-742] FAILS on 6a05f87: the second one vanished from the page and from the CVE."""
    campos = ["name", "epoch", "version", "release", "arch"]
    bloco = {"fields": campos, "items": [["kernel-default", "0", "6.12", r, "x86_64"] for r in ("1", "2", "2")]}
    vulns = {"linhas": [{"cve": "CVE-2026-0001", "pacotes": [{"nome": "kernel-default", "instalado": "6.12-1"}]},
                        {"cve": "CVE-2026-0002", "pacotes": [{"nome": "kernel-default", "instalado": "9:6.10-7"}]}]}
    linhas = pagina_pacotes.linhas_do_inventario(bloco, vulns)
    assert [(l["versao"], [c[0] for c in l["cves"]]) for l in linhas] == [
        ("6.12-1", ["CVE-2026-0001", "CVE-2026-0002"]), ("6.12-2", ["CVE-2026-0002"])]


def test_camada_de_resposta_diz_as_vulnerabilidades_que_faltam():
    """[F-743] FAILS on 6a05f87."""
    prio = visao_tres_camadas.PRIORIDADES_DE_ACAO[0]
    vulns = {"linhas": [{"cve": "CVE-2026-%04d" % i, "prioridade": prio, "pacotes": []} for i in range(45)]}
    assert "e mais 5 na aba" in visao_tres_camadas._camada_resposta([], vulns, {})


def test_historico_sabe_a_captura_anterior_a_centesima(servidor_com_dados):  # noqa: F811
    """[F-716] FAILS on 6a05f87: the 100th row said it was the oldest capture kept."""
    db = servidor_com_dados.controller.db
    ids = [db.insert_snapshot("{}", agent_uuid="u-2") for _ in range(103)]
    html = _ler(servidor_com_dados, "/history/u-2")
    assert "a=%d&b=%d" % (ids[2], ids[3]) in html and "nenhuma anterior" not in html
    assert "100" in re.search(r"aviso-limite[^>]*>([^<]+)", html).group(1) and "103" in html


def test_log_diz_que_ha_pedidos_fora_e_o_resultado_inteiro(servidor_com_dados):  # noqa: F811
    """[F-721] FAILS on 6a05f87: 200 requests shown as all of them."""
    fila = servidor_com_dados.controller.commands
    assert "aviso-limite" not in _ler(servidor_com_dados, "/log")
    with fila._conn() as conn:
        for i in range(205):
            conn.execute("INSERT INTO agent_commands (agent_uuid, command, status, created_at, result) "
                         "VALUES ('u', 'collect', 'DONE', 1, ?)", ("r" * 130 + "fim",))
        conn.commit()
    html = _ler(servidor_com_dados, "/log")
    assert "aviso-limite" in html and "r" * 130 + "fim" in html
    # [F-715] The old scenario request is still on its own screen.
    assert "Nenhuma rodada" not in _ler(servidor_com_dados, "/cenarios")


def test_cadencia_recusa_corpo_grande(servidor_com_dados):  # noqa: F811
    """[F-710] FAILS on 6a05f87: up to 256 MiB were read."""
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", servidor_com_dados.server_address[1], timeout=10)
    base = "http://127.0.0.1:%d" % servidor_com_dados.server_address[1]
    for corpo, aviso in (("capture_every=300&idle_mode=1", "aviso=cadencia"),
                         ("capture_every=300&idle_mode=1&x=" + "a" * 70000, "aviso=cadencia_invalida")):
        c.request("POST", "/cmdcadencia/" + UUID, corpo.encode(), {
            "Content-Type": "application/x-www-form-urlencoded", "Origin": base, "Referer": base + "/"})
        r = c.getresponse()
        r.read()
        assert (r.getheader("Location") or "").endswith(aviso), (r.status, r.getheader("Location"))
        c.close()
