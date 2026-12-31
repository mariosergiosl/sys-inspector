# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_relatorios_dizem_o_que_falta.py
# DESCRIPTION: Reports, comparison with the reference and outputs say what was cut or not measured.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import ast
import datetime
import io

import pytest

from src.controllers import (painel_acesso, tela_comparacao, tela_configuracoes, tela_custodia, tela_plano,
                             tela_relatorios)
from src.core import (arquivo_frio, calendario, config_painel, custody, destinos, detection_check as dc, i18n,
                      referencia, standards, taxii)
from src.core.database import DatabaseManager
from src.core.scap import ScapStore
from src.reports import catalogo, indice, modelo
from tests.test_relatorios import AGORA, BancoFalso, Fontes


def _avisos(rel):
    return " | ".join(rel.transparencia)


def test_panorama_diz_que_a_tabela_mostra_quinze(monkeypatch):
    """[F-760, F-761] FAILS on 6a05f87: the 16th host disappeared without a word."""
    hosts = [{"uuid": "h%d" % n, "hostname": "h%d" % n, "findings": {"Critical": 1, "High": 0}} for n in range(18)]
    monkeypatch.setattr(catalogo, "_agentes", lambda f, x: (hosts, {}))
    monkeypatch.setattr(catalogo, "_contagem_findings", lambda a: {
        "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0})
    monkeypatch.setattr(catalogo, "TETO_RODADAS_SCAP", 2)
    rel = catalogo.panorama_executivo(Fontes(), {}, agora=AGORA)
    assert "a tabela mostra 15 de 18" in _avisos(rel) and "2 rodadas mais recentes" in _avisos(rel)


def test_incidente_nao_diz_que_o_periodo_nao_vale():
    """[F-772] FAILS on 6a05f87: the events of the same report followed the period."""
    rel = catalogo.insumos_de_incidente(Fontes(), {"desde": AGORA - 500}, agora=AGORA)
    assert "vale para os eventos" in _avisos(rel) and "nao se aplica" not in _avisos(rel)


@pytest.mark.parametrize("texto", ["nan", "inf", "-inf", "1e999"])
def test_filtro_de_data_recusa_o_que_nao_e_data(texto):
    """[F-766] FAILS on 6a05f87."""
    assert modelo.data_do_filtro(texto) is None and modelo.data_do_filtro("5") == 5.0


@pytest.mark.parametrize("registro,estado", [
    ({"collector_version": "2.1.0"}, standards.ATENCAO),
    ({"collector_version": "2.1.0", "case_id": "c1"}, standards.ATENCAO),
    ({"collector_version": "2.1.0", "case_id": "c1", "operator": "op"}, standards.ATENDIDO),
    ({}, standards.NAO_MEDIDO)])
def test_metodo_so_e_atendido_com_caso_e_operador(monkeypatch, registro, estado):
    """[F-767] FAILS on 6a05f87: the version alone was enough."""
    monkeypatch.setattr(standards, "_custodia", lambda d: (registro, None))
    obtido, texto = standards._medir_metodo({})
    assert obtido == estado
    assert not set("versao operador registrado caso".split()) & set(i18n.traduzir_texto(texto, i18n.EN).replace(";", " ").split())


def _com_pacotes(n, fora=()):
    return {"packages": {"enabled": True, "items": [["p%04d" % i, None, "1", "1", "x86_64"] for i in range(n)
                                                    if i not in fora]}}


def test_comparacao_com_a_referencia_diz_quantos_faltam():
    """[F-787] FAILS on 6a05f87: 200 of 300 packages listed as if they were all."""
    from src.controllers.server_controller import render_comparacao_referencia
    saida = referencia.comparar(_com_pacotes(301, range(1, 301)), _com_pacotes(301))
    assert saida["pacotes"]["total"]["acrescentados"] == 300
    assert "Exibindo 200 de 300." in render_comparacao_referencia(saida, 1)


def test_lista_cortada_na_origem_nao_some(monkeypatch):
    """[F-788] FAILS on 6a05f87: with a cut on the other side the list was just missing."""
    from src.controllers.server_controller import render_comparacao_referencia

    def lado(nomes, cortado):
        return {"estado_do_host": {"fontes_de_tarefa": [], "cortes": ["servicos_habilitados"] if cortado else [],
                                   "servicos_habilitados": nomes}}
    saida = referencia.comparar(lado(["a", "b"], True), lado(["a", "z"], False))["servicos_habilitados"]
    assert saida["sem_conferir"] == ["acrescentados"] and saida["retirados"] == ["b"]
    assert "a lista do outro lado foi cortada" in render_comparacao_referencia({"servicos_habilitados": saida}, 1)


@pytest.mark.parametrize("teto", [False, True, 0, -3, "x", None])
def test_teto_de_portas_do_agente_so_vale_positivo(teto):
    """[F-789] FAILS on 6a05f87: False or a negative one marked every program as cut."""
    captura = {"packages": {"listening": {"1": ["tcp 0.0.0.0:22"]}, "listening_max": teto},
               "processes": {"1": {"exe_path": "/usr/sbin/sshd"}}}
    assert referencia._programas_cortados(captura) == set()


def test_todos_os_descendentes_e_uma_vez_cada():
    """[F-792] FAILS on 6a05f87: 256 at most. A circle of parents ends as well."""
    arvore = dict((str(n), {"ppid": n - 1}) for n in range(2, 1000))
    arvore["1"] = {"ppid": 999}
    assert len(dc._descendentes(1, arvore)) == 998


def _linha(estado, falta):
    return {"artifact": "a", "state": estado, "expected_label": "x", "labels": "", "description": "d",
            "requires": "nc", "tool_missing": falta, "technique": ""}


def test_conferencia_separa_ferramenta_ausente_de_fora_da_janela():
    """[F-793] FAILS on 6a05f87: nothing detected, and the text said it was gauged."""
    linhas = [_linha(dc.NAO_GERADO, True), _linha(dc.NAO_GERADO, False), _linha(dc.NAO_GERADO, False)]
    texto = dc.format_report({"results": linhas, "failures": [], "summary": {
        "ok": 0, "skipped": 3, "missed": 0, "unlabelled": 0, "total": 3}})
    assert "1 pulados por falta de ferramenta, 2 fora da janela" in texto and "Termometro aferido" not in texto


def test_calendario_aceita_instante_impossivel():
    """[F-775] FAILS on 6a05f87: OverflowError or ValueError took the screen down."""
    for ts in (1e18, -1e18, float("nan"), float("inf")):
        assert calendario._local(ts) == datetime.datetime.fromtimestamp(0)


def test_filtro_do_taxii_recusa_mais_de_cem():
    """[F-784] FAILS on 6a05f87: it answered for the first 100."""
    assert len(taxii._parametros({"match[id]": [",".join("a%d" % n for n in range(100))]})[0]["id"]) == 100
    with pytest.raises(taxii._Erro):
        taxii._parametros({"match[id]": [",".join("a%d" % n for n in range(101))]})


def test_texto_das_saidas_mostra_o_corte():
    """[F-785] FAILS on 6a05f87."""
    assert destinos._uma_linha("a" * 300, 200) == "a" * 197 + "..." and destinos._uma_linha("a" * 200, 200) == "a" * 200


def test_catalogo_de_textos_sem_chave_repetida():
    """[F-778] FAILS on 6a05f87: six keys written twice; the second one would win in silence."""
    with io.open(i18n.__file__.replace(".pyc", ".py"), encoding="ascii") as f:
        arvore = ast.parse(f.read())
    for no in ast.walk(arvore):
        if isinstance(no, ast.Dict) and len(no.keys) > 50:
            chaves = [ast.literal_eval(k) for k in no.keys if k is not None]
            assert sorted(k for k in set(chaves) if chaves.count(k) > 1) == [] if len(chaves) < 500 else (
                len(chaves) == len(set(chaves)))


def test_texto_sem_traducao_e_procurado_uma_vez(monkeypatch):
    """[F-769, F-777] FAILS on 6a05f87: twice for each text, and with no ceiling of size."""
    vezes = []
    monkeypatch.setattr(i18n, "_pelo_molde", lambda *a: vezes.append(a) and None)
    assert i18n._no_catalogo("zzz sem traducao", i18n.PT) is None and len(vezes) == 1
    monkeypatch.setattr(i18n, "_casar_molde", lambda *a: pytest.fail("over the ceiling"))
    assert i18n._frase_em_ingles("PID " * i18n._MOLDE_TETO, i18n.PT) is None


def test_pacotes_por_cve_dizem_quantos_faltam(monkeypatch):
    """[F-762] FAILS on 6a05f87: the 6th package disappeared."""
    linha = {"cve": "CVE-2026-0001", "prioridade": "imediata", "categoria": "outra chave", "escuta": [],
             "pacotes": ["pacote%d" % n for n in range(8)]}
    monkeypatch.setattr(catalogo, "_cruzamentos", lambda *a: [
        ({"uuid": "u1", "hostname": "h"}, 1, AGORA, {}, {"linhas": [linha]})])
    for funcao, vezes in ((catalogo.priorizacao_de_vulnerabilidades, 2), (catalogo.integridade_de_pacotes, 1)):
        rel = funcao(Fontes(), {}, agora=AGORA)
        assert str([sec.linhas for sec in rel.secoes]).count("(+3)") == vezes


class _BancoDeCustodia(BancoFalso):
    def get_fleet_status(self):
        return [{"uuid": "u%d" % n, "hostname": "h%d" % n} for n in range(4)]

    def _custodia(self, agent_uuid):
        return [{"id": n, "collected_at": AGORA - n, "has_payload": True,
                 "custody": {"digest": "a" * 64, "previous_digest": None}} for n in range(3)]


def test_certidao_diz_problemas_e_hosts_fora(monkeypatch):
    """[F-763, F-765] FAILS on 6a05f87: 50 problems as if they were all, and no ceiling over the hosts."""
    monkeypatch.setattr(custody, "conferir_serie", lambda *a: (False, ["p%d" % n for n in range(60)]))
    monkeypatch.setattr(catalogo, "TETO_SERIE_CUSTODIA", 6)
    rel = catalogo.certidao_de_custodia(Fontes(db=_BancoDeCustodia()), {}, agora=AGORA)
    assert "h0: a tabela de problemas mostra 50 de 60." in _avisos(rel)
    assert "2 host(s) ficaram de fora" in _avisos(rel)


def test_case_uco_parcial_se_declara_e_para(monkeypatch):
    """[F-770, F-771] FAILS on 6a05f87: the file said nothing, and the other hosts went on being read."""
    monkeypatch.setattr(catalogo, "TETO_CUSTODIA", 4)
    rel = catalogo.case_uco(Fontes(db=_BancoDeCustodia()), {}, agora=AGORA)
    aviso = [n for n in rel.anexo["@graph"] if n["@id"] == "kb:export-notice"]
    assert len(aviso) == 1 and "ceiling of 4" in aviso[0]["uco-core:description"]
    assert sum(1 for n in rel.anexo["@graph"] if n["@id"].startswith("kb:device-")) == 2


def test_pendentes_conta_o_que_o_preenchimento_le(tmp_path):
    """[F-774] FAILS on 6a05f87: a type the index does not read stayed as waiting for good."""
    caminho = str(tmp_path / "i.db")
    db = DatabaseManager(caminho)
    for tipo in ("full", "idle", "outro"):
        db.insert_snapshot("{}", agent_uuid="u", capture_type=tipo)
    assert indice.IndiceDeVulnerabilidades(caminho).pendentes(db) == 1


def test_calendario_delimita_o_novo_ao_mes():
    """[F-776] FAILS on 6a05f87: "for the first time" with only one month read."""
    html = calendario.render_mes_achados(2026, 12, {}, lambda d: "/", lambda a, m: "/", True)
    assert "no mes exibido" in html and "vistos pela primeira vez" not in html


def test_restauracao_diz_quantos_problemas(monkeypatch):
    """[F-786] FAILS on 6a05f87."""
    monkeypatch.setattr(arquivo_frio, "conferir", lambda *a: {"problemas_do_arquivo": ["p%d" % n for n in range(9)]})
    with pytest.raises(arquivo_frio.ErroDeArquivo) as erro:
        arquivo_frio.restaurar("x", "y")
    assert "(+4)" in str(erro.value)


class _C(object):
    """Controller with only what each screen reads."""


class _H(object):
    path = "/admin/certificados"
    _pagina = staticmethod(lambda titulo, corpo, voltar="": corpo)


def test_certificados_dizem_o_corte_e_a_serie_inteira(monkeypatch):
    """[F-733] FAILS on 6a05f87."""
    c, saida = _C(), []
    c.modo_dos_agentes, c.porta_dos_agentes, c.certificados = "mtls", 8444, _C()
    c.certificados.do_agente = lambda: [{"agent_uuid": "u", "serial": "ab" * 20, "situacao": "ativo", "ate": 1}]
    c.certificados.tokens = lambda: [{"rotulo": "r", "so_uuid": "", "usos": 0, "usos_max": 1, "vence": 1,
                                      "revogado": 0, "id": n} for n in range(53)]
    monkeypatch.setattr(painel_acesso, "_html", lambda h, status, corpo, **k: saida.append(corpo))
    painel_acesso.tela_certificados(_H(), c, {})
    assert "Exibindo 50 de 53." in saida[0] and "title='%s'" % ("ab" * 20) in saida[0]


def test_comparacao_mostra_o_pai_inteiro():
    """[F-734] FAILS on 6a05f87: 110 characters and no sign of the cut."""
    html = tela_comparacao._linha_de_processo({"pid": 5, "ppid": 4, "cmd": "x"}, "u", 1, {4: "/a" * 80}, lambda s: "")
    assert "/a" * 80 in html


def test_custodia_diz_problema_de_quem_espera_a_troca():
    """[F-736] FAILS on 6a05f87: the host counted only as waiting."""
    host = {"uuid": "u", "info": {}, "chave": {"impressao": "a", "pendente_impressao": "b"}, "total": 3,
            "com_problema": 2, "sem_conferencia": 0, "ultimo_problema": 1, "situacao": tela_custodia.ESPERANDO}
    html = tela_custodia.corpo([host], {"perfil": "auditor"}, lambda i, u: "", lambda q: "")
    assert "esperando, 1 com problema tamb" in html


def test_planos_dizem_o_corte(monkeypatch):
    """[F-737] FAILS on 6a05f87."""
    c = _C()
    c.planos, c.db = _C(), BancoFalso()
    c.planos.listar = lambda limite=50: [{"id": n} for n in range(60)][:limite]
    monkeypatch.setattr(tela_plano, "_um_plano", lambda *a: "[plano]")
    monkeypatch.setattr(tela_plano, "_hosts", lambda c: {})
    html = tela_plano.corpo(c, False, agora=AGORA)
    assert html.count("[plano]") == 50 and "50 planos mais recentes" in html


def test_filtro_de_perfil_tem_todos(tmp_path):
    """[F-738] FAILS on 6a05f87: a profile older than 2,000 runs left the filter."""
    c = _C()
    c.db, c.scap = BancoFalso(), ScapStore(str(tmp_path / "s.db"))
    with c.scap._sqldb.conectar(c.scap.db_path) as conn:
        conn.executemany("INSERT INTO scap_runs (agent_uuid, ts, perfil, resumo) VALUES ('u', ?, ?, '{}')",
                         [(1, "antigo")] + [(2 + n, "novo") for n in range(2001)])
        conn.commit()
    assert tela_relatorios.opcoes_dos_filtros(c)[4] == ["antigo", "novo"]


def test_historico_das_configuracoes_diz_o_corte(tmp_path, monkeypatch):
    """[F-739, F-740] FAILS on 6a05f87: 30 rows with no word, and every section read to find one row."""
    p = config_painel.ConfigDoPainel(str(tmp_path / "c.db"), {})
    with p._conn() as conn:
        conn.executemany("INSERT INTO panel_settings (section, value, action, created_at, created_by, effective_at) "
                         "VALUES (?, '{}', 'editar', 1, 'a', 1)", [(config_painel.RETENCAO,)] * 33)
        conn.commit()
    monkeypatch.setattr(tela_configuracoes, "_botao", lambda *a: "")
    assert "Exibindo as 30 altera" in tela_configuracoes._historico(p, AGORA)
    monkeypatch.setattr(p, "linhas", lambda limite=0: pytest.fail("read everything"))
    assert p._uso_dos_segredos() == {} and p._restaurar(config_painel.RETENCAO, {"id": "1"}) == {}
