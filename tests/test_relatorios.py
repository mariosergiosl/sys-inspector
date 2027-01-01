# -*- coding: utf-8 -*-
"""Reports module (F-464 to F-467): model, filters, outputs, catalogue and screen."""
import io
import json

import pytest

from src.reports import catalogo, saidas
from src.reports.indice import contagens, preencher
from src.reports.modelo import (Relatorio, agente_passa, data_do_filtro, instante_passa,
                                ler_filtros)

AGORA = 1_800_000_000.0


class BancoFalso(object):
    """Two hosts with different labels, history and custody."""

    def get_fleet_status(self):
        return [
            {"uuid": "u1", "hostname": "web01", "ip_address": "10.0.0.1",
             "status": "ONLINE", "last_seen": "2027-01-15 07:59:30", "cycle_seconds": 60,
             "last_capture": AGORA - 60, "is_alert": 1, "clock_offset": 0.5,
             "findings": {"Critical": 2, "High": 1}, "alarmes": {"x": 1}, "alert_score": 90},
            {"uuid": "u2", "hostname": "db01", "ip_address": "10.0.0.2",
             "status": "OFFLINE", "last_seen": "2027-01-15 06:00:00", "cycle_seconds": 60,
             "last_capture": None, "is_alert": 0, "findings": "ilegivel"},
        ]

    def get_agent_labels(self):
        return {"u1": {"ambiente": "homologacao", "dono": "ana"},
                "u2": {"ambiente": "teste"}}

    def get_history(self, inicio, fim, agent_filter=None, limit=None):
        linhas = [{"id": 10, "timestamp": AGORA - 100, "agent_uuid": "u1", "cpu_avg": 10.0,
                   "mem_used_mb": 500, "is_alert": 1, "capture_type": "full"},
                  {"id": 9, "timestamp": AGORA - 90000, "agent_uuid": "u1", "cpu_avg": 30.0,
                   "mem_used_mb": 700, "is_alert": 0, "capture_type": "full"},
                  {"id": 8, "timestamp": AGORA - 95000, "agent_uuid": "u1", "cpu_avg": 0.0,
                   "mem_used_mb": 0, "is_alert": 0, "capture_type": "idle"}]
        return [l for l in linhas if inicio <= l["timestamp"] <= fim
                and (agent_filter is None or l["agent_uuid"] == agent_filter)]

    def get_snapshot_details(self, snap_id):
        return "bundle-%s" % snap_id

    def get_custody_rows(self, agent_uuid, desde=None, ate=None, limite=None):
        """Same period filter and limit as the DatabaseManager."""
        linhas = [r for r in self._custodia(agent_uuid)
                  if (desde is None or (r["collected_at"] is not None and r["collected_at"] >= desde))
                  and (ate is None or (r["collected_at"] is not None and r["collected_at"] <= ate))]
        return linhas[:limite] if limite is not None else linhas

    def _custodia(self, agent_uuid):
        if agent_uuid != "u1":
            return []
        return [{"id": 9, "collected_at": AGORA - 90000, "has_payload": True,
                 "custody": {"digest": "a" * 64, "previous_digest": None}},
                {"id": 10, "collected_at": AGORA - 100, "has_payload": False,
                 "custody": {"digest": "b" * 64, "previous_digest": "a" * 64}}]


class ScapFalso(object):
    RODADAS = [
        {"id": 2, "agent_uuid": "u1", "ts": AGORA - 10, "perfil": "cis", "resumo": {
            "contagem": {"pass": 8, "fail": 2}, "pontuacao": 80.0,
            "regras": {"r1": "fail", "r2": "fail", "r3": "pass"}}},
        {"id": 1, "agent_uuid": "u1", "ts": AGORA - 1000, "perfil": "cis", "resumo": {
            "contagem": {"pass": 9, "fail": 1},
            "regras": {"r1": "pass", "r2": "fail", "r3": "fail"}}},
    ]

    def __init__(self):
        self.consultas = 0

    def perfis_avaliados(self):
        return ["cis"]

    def rodadas_de_todos_os_hosts(self, desde=None, ate=None, limite=5000):
        self.consultas += 1
        return [r for r in self.RODADAS if (desde is None or r["ts"] >= desde)
                and (ate is None or r["ts"] <= ate)]


class AcessosFalso(object):
    def __init__(self, ponto=None):
        padrao = {"ate_id": 1, "total": 1, "instante": AGORA - 3600, "ultimo_id": 2}
        self.ponto = ponto if ponto is not None else padrao
        self.conferiu = False

    def conferir_cadeia(self, completa=True):
        self.conferiu = True
        return True, 2

    def ultimo_ponto(self):
        return self.ponto

    def recentes(self, limite=200):
        return [{"id": 2, "instante": AGORA - 5, "usuario": "=cmd|calc", "tipo": "evidencia",
                 "acao": "abrir", "resultado": "ok", "agent_uuid": "u1", "capture_id": 9},
                {"id": 1, "instante": AGORA - 50, "usuario": "ana", "tipo": "autenticacao",
                 "acao": "login", "resultado": "ok", "agent_uuid": None}]


class ComandosFalso(object):
    def list_for(self, agent_uuid=None, limit=50, status_in=None):
        return [{"id": 3, "agent_uuid": "u1", "command": "scap", "status": "DONE",
                 "created_at": AGORA - 20, "finished_at": AGORA - 10, "requested_by": "ana"},
                {"id": 2, "agent_uuid": "u2", "command": "scap", "status": "FAILED",
                 "created_at": AGORA - 30, "finished_at": AGORA - 25, "requested_by": "ana"}]


class EventosFalso(object):
    def __init__(self):
        self.pedidos = []

    def timeline(self, inicio=None, fim=None, agent_uuid=None, limit=500, capture_id=None,
                 agentes=None, tipos=None):
        # Since REV-033 the hosts filter goes as agentes; recorded as one value.
        self.pedidos.append((inicio, fim, agent_uuid if agentes is None
                             else ",".join(sorted(agentes))))
        ev = [{"id": 1, "fingerprint": "f1", "ts": AGORA - 200, "corrected_ts": AGORA - 199,
               "type": "finding.raised", "agent_uuid": "u1", "subject": "cron oculto",
               "detail": {"technique": "T1053.003"}, "severity": "High", "clock_offset": 1.0,
               "capture_id": 10},
              {"id": 2, "fingerprint": "f2", "ts": AGORA - 150, "corrected_ts": AGORA - 150,
               "type": "finding.raised", "agent_uuid": "u2", "subject": "rootkit",
               "detail": {"technique": "T1014"}, "severity": "Critical", "clock_offset": 0.0,
               "capture_id": 11},
              {"id": 3, "fingerprint": "f3", "ts": AGORA - 100, "corrected_ts": AGORA - 100,
               "type": "log.journald", "agent_uuid": "u1", "subject": "Started x",
               "detail": {}, "severity": "", "clock_offset": 0.0, "capture_id": None}]
        return [e for e in ev if (inicio is None or e["corrected_ts"] >= inicio)
                and (fim is None or e["corrected_ts"] <= fim)
                and (agent_uuid is None or e["agent_uuid"] == agent_uuid)
                and (agentes is None or e["agent_uuid"] in agentes)
                and (tipos is None or e["type"] in tipos)]


CAPTURA = {
    "findings": [
        {"title": "Kernel hardening posture", "severity": "Info", "category": "kernel",
         "target": "/proc/sys, /sys",
         "evidence": {"kernel.yama.ptrace_scope": "0", "kernel.kptr_restrict": "1",
                      "kernel.dmesg_restrict": None, "lockdown": "none", "lsm": ["selinux"]}},
        {"title": "Additional account with UID 0", "severity": "High", "category": "accounts",
         "target": "/etc/passwd", "technique": "T1078",
         "evidence": {"accounts": [{"name": "toor"}]}},
        {"title": "Local accounts inventoried", "severity": "Info", "category": "accounts",
         "target": "/etc/passwd", "evidence": {"count": 30}},
        {"title": "cron oculto", "severity": "High", "category": "persistence",
         "target": "/etc/cron.d/.x", "technique": "T1053.003"}],
    "packages": {"manager": "rpm", "fields": ["name", "version", "sigkey", "vendor"],
                 "items": [["bash", "5.2", "abc", "SUSE"], ["tool", "1.0", "", "local"]],
                 "in_use": {"bash": {"pids": [1]},
                            "glibc": {"pids": [10, 11], "n": 2, "apagado": True}}},
    "processes": {"10": {"cmd": "/usr/sbin/sshd -D"}, "11": {"cmd": "python3 x.py"}},
}

CRUZAMENTO = {"situacao": "avaliado",
              "copias_apagadas": [{"pacote": "glibc", "n": 2, "pids": [10, 11]}],
              "linhas": [{"cve": "CVE-2026-1", "prioridade": "imediata", "cvss3": 9.8,
                          "epss": 0.5, "kev": {"x": 1}, "em_uso": [{"p": 1}],
                          "escuta": ["0.0.0.0:22"], "pacotes": ["openssh"],
                          "categoria": "vulneravel"},
                         {"cve": "CVE-2026-2", "prioridade": "conferir", "cvss3": 5.0,
                          "categoria": "assinatura diferente", "pacotes": ["tool"]}]}


class Fontes(object):
    """Same attributes and methods as src/reports/fontes.FontesDoServidor."""

    def __init__(self, **kw):
        self.db = BancoFalso()
        self.scap = ScapFalso()
        self.acessos = AcessosFalso()
        self.commands = ComandosFalso()
        self.events = EventosFalso()
        self.indice = None
        self.versao = "9.9.9"
        self.config = {"retention": {"max_age_days": 30}, "storage": {"dsn": "segredo"}}
        self.abertas = []
        for k, v in kw.items():
            setattr(self, k, v)

    def pode_decifrar(self):
        return True

    def ultima_captura(self, agent_uuid, chave):
        if agent_uuid != "u1":
            return None
        self.abertas.append((agent_uuid, chave))
        return 10, AGORA - 100, CAPTURA

    def vulnerabilidades(self, capture_id, dados):
        return CRUZAMENTO

    def controles(self, tecnicas):
        return {"situacao": "avaliado", "nao_avaliado": ["olir"],
                "lgpd": {"itens": [{"local": "art. 46", "trecho": "seguranca"}]},
                "tecnicas": [{"tecnica": t, "nist": [("SI-4", "x")], "cis": [],
                              "csf": None, "d3fend": [("D3-PM", "y")]} for t in tecnicas]}

    def metricas(self):
        class M(object):
            def __init__(self, nome, valor):
                self.nome, self.valor, self.rotulos, self.ajuda = nome, valor, {}, "ajuda"
        return [M("si_db_bytes", 1048576), M("si_start_time_seconds", AGORA)]


# ------------------------------------------------------------------------------
# Model and outputs
# ------------------------------------------------------------------------------
def test_ler_filtros_datas_iso_epoch_e_invalidas():
    f = ler_filtros({"agente": ["u1"], "dono": "", "desde": "abc", "ate": "2027-01-15",
                     "perfil": "cis"})
    assert f == {"agente": "u1", "ate": data_do_filtro("2027-01-15", True), "perfil": "cis"}
    assert data_do_filtro("2027-01-15") == 1799971200.0
    assert data_do_filtro("2027-01-15", True) == 1799971200.0 + 86399
    assert data_do_filtro("10") == 10.0 and data_do_filtro("x") is None


def test_filtro_de_etiqueta_e_instante_zero():
    a = {"uuid": "u1", "hostname": "web01"}
    assert agente_passa(a, {"u1": {"ambiente": "h"}}, {"ambiente": "h"})
    assert not agente_passa(a, {"u1": {"ambiente": "t"}}, {"ambiente": "h"})
    assert agente_passa(a, {}, {"agente": "web01"})
    assert not instante_passa(5, {"desde": 10})
    assert instante_passa(None, {})
    assert not instante_passa(None, {"desde": 0.0})
    assert not instante_passa(None, {"ate": 0.0})


def test_data_legivel_em_utc_e_epoch_zero():
    assert saidas.data_legivel(0) == "1970-01-01 00:00:00 UTC"
    assert saidas.data_legivel(None) == ""


def test_csv_tem_bom_e_neutraliza_formula_inclusive_apos_espaco():
    rel = Relatorio("x", "T", gerado_em=AGORA)
    rel.secao("S", ["a", "b"], [["=1+1", "@SUM(A1)"], ["-2", " =1+1"], ["ok", "1"]])
    rel.avisar("fonte ausente")
    dados = saidas.para_csv(rel)
    assert dados.startswith(b"\xef\xbb\xbf")
    texto = dados.decode("utf-8")
    for celula in ("'=1+1", "'@SUM(A1)", "'-2", "' =1+1", "fonte ausente"):
        assert celula in texto
    assert "\r\nok," in texto


def test_html_escapa_tem_versao_utc_sha_cartoes_pilulas_e_transparencia():
    rel = Relatorio("x", "<b>T</b>", gerado_em=AGORA)
    rel.acrescentar_resumo("Hosts", 3)
    rel.secao("S", ["Estado", "N"], [["DONE", 1], ["<script>alert(1)</script>", 2]],
              pilulas=("Estado",), numericas=("N",))
    rel.avisar("teto atingido")
    pagina = saidas.para_html(rel, versao="1.2.3").decode("utf-8")
    assert "<script>alert" not in pagina and "&lt;script&gt;" in pagina
    assert "&lt;b&gt;T" in pagina and "v1.2.3" in pagina
    assert "UTC" in pagina and saidas.resumo_criptografico(rel) in pagina
    assert "si-card" in pagina and "si-pill ok" in pagina and "class='num'" in pagina
    assert "teto atingido" in pagina and "@media print" in pagina
    assert "window.print()" in pagina


def test_resumo_criptografico_nao_depende_do_instante():
    a, b = Relatorio("x", "T", gerado_em=1), Relatorio("x", "T", gerado_em=2)
    assert saidas.resumo_criptografico(a) == saidas.resumo_criptografico(b)
    b.secao("S", ["c"], [[1]])
    assert saidas.resumo_criptografico(a) != saidas.resumo_criptografico(b)


def test_json_anexos_e_formato_desconhecido():
    rel = Relatorio("x", "T", {"agente": "u1"}, AGORA)
    dados, tipo = saidas.gerar(rel, "json")
    assert json.loads(dados.decode("utf-8"))["filtros"] == {"agente": "u1"}
    rel.anexo_linhas = [{"a": 1}, {"b": 2}]
    dados, tipo = saidas.gerar(rel, "ocsf")
    assert dados.decode("utf-8").count("\n") == 2 and "ndjson" in tipo
    with pytest.raises(ValueError):
        saidas.gerar(rel, "xml")


def test_saidas_sem_bom_literal_no_fonte():
    with open(saidas.__file__, "rb") as arquivo:
        assert b"\xef\xbb\xbf" not in arquivo.read()


# ------------------------------------------------------------------------------
# Catalogo
# ------------------------------------------------------------------------------
def test_catalogo_tem_os_26_relatorios_e_as_duas_exportacoes():
    assert len(catalogo.CATALOGO) == 28
    assert len(set(i.chave for i in catalogo.CATALOGO)) == 28
    assert sum(1 for i in catalogo.CATALOGO if i.rota_do_host) == 4
    assert set(i.grupo for i in catalogo.CATALOGO) == set(g for g, _ in catalogo.GRUPOS)


def test_todos_geram_todos_os_formatos_com_e_sem_fontes():
    vazias = Fontes(db=None, scap=None, acessos=None, commands=None, events=None)
    vazias.pode_decifrar = lambda: False
    for fontes in (Fontes(), vazias):
        for chave in catalogo.chaves():
            rel = catalogo.gerar_relatorio(chave, fontes, {}, agora=AGORA)
            formatos = saidas.FORMATOS + ((catalogo.item(chave).anexo,)
                                          if catalogo.item(chave).anexo else ())
            for formato in formatos:
                dados = saidas.gerar(rel, formato, versao="x")[0]
                assert isinstance(dados, bytes)
                assert dados or formato == "ocsf"


def test_saude_situacao_e_filtro_por_etiqueta():
    rel = catalogo.gerar_relatorio("saude", Fontes(), {}, agora=AGORA)
    assert dict(rel.resumo) == {"Agentes": 2, "Sem contato": 1, "Sem captura recebida": 1}
    situacao = dict((l[0], l[2]) for l in rel.secoes[0].linhas)
    assert situacao == {"web01": "ativo", "db01": "sem contato"}
    rel = catalogo.gerar_relatorio("saude", Fontes(), {"ambiente": "teste"}, agora=AGORA)
    assert [l[0] for l in rel.secoes[0].linhas] == ["db01"]
    assert any("periodo" in a for a in rel.transparencia)


def test_epoch_le_texto_utc_numero_e_ilegivel():
    assert catalogo.epoch("2027-01-15 07:59:30") == AGORA - 30
    assert catalogo.epoch(5) == 5.0 and catalogo.epoch("7") == 7.0
    assert catalogo.epoch("ontem") is None and catalogo.epoch(None) is None


def test_placar_soma_findings_com_chave_maiuscula():
    rel = catalogo.gerar_relatorio("placar", Fontes(), {}, agora=AGORA)
    amb = dict((l[0], l) for l in rel.secoes[0].linhas)
    assert amb["homologacao"][1:5] == [1, 1, 2, 1]
    assert amb["teste"][1:] == [1, 0, 0, 0, 0, 0]


def test_conformidade_uma_consulta_deriva_e_filtro_de_perfil():
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("conformidade", fontes, {}, agora=AGORA)
    assert fontes.scap.consultas == 1
    ultima, regras, deriva = rel.secoes
    assert ultima.linhas[0][0:2] == ["web01", "cis"] and ultima.linhas[0][3:] == [8, 2, 0, 80.0]
    assert sorted(l[0] for l in regras.linhas) == ["r1", "r2"]
    assert deriva.linhas[0][4:7] == [1, 1, "r1"]
    rel = catalogo.gerar_relatorio("conformidade", Fontes(), {"perfil": "stig"}, agora=AGORA)
    assert not rel.secoes[0].linhas


def test_acessos_nao_reconfere_a_cadeia_e_filtra_por_hostname():
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("acessos", fontes, {"agente": "web01"}, agora=AGORA)
    assert not fontes.acessos.conferiu
    assert [l[0] for l in rel.secoes[1].linhas] == [2]
    assert any("2 a 2 ainda nao conferidas" in a for a in rel.transparencia)
    assert b"'=cmd|calc" in saidas.para_csv(rel)
    rel = catalogo.gerar_relatorio("acessos", Fontes(acessos=AcessosFalso({"ate_id": None})),
                                   {}, agora=AGORA)
    assert any("ainda nao foi conferida" in a for a in rel.transparencia)


def test_comandos_filtram_por_hostname_e_etiqueta():
    rel = catalogo.gerar_relatorio("comandos", Fontes(), {"agente": "web01"}, agora=AGORA)
    assert [l[1] for l in rel.secoes[1].linhas] == ["web01"]
    rel = catalogo.gerar_relatorio("comandos", Fontes(), {"ambiente": "teste"}, agora=AGORA)
    assert [l[3] for l in rel.secoes[1].linhas] == ["FAILED"]


def test_filtro_sem_efeito_e_declarado():
    rel = catalogo.gerar_relatorio("operacao", Fontes(), {"dono": "ana"}, agora=AGORA)
    assert any("sem efeito" in a for a in rel.transparencia)
    assert not any("segredo" in str(l) for l in rel.secoes[1].linhas)


def test_relatorios_que_decifram_registram_e_declaram():
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("endurecimento", fontes, {}, agora=AGORA)
    assert fontes.abertas == [("u1", "endurecimento")]
    # Concrete parameters outside the recommended value, with the value and the recommended one (UX-040), and not the
    # generic
    # "Kernel hardening posture" line.
    kernel = dict((l[1], l) for l in rel.secoes[1].linhas)
    assert sorted(kernel) == ["kernel.yama.ptrace_scope", "lockdown"]
    assert kernel["kernel.yama.ptrace_scope"][2:4] == ["0", "1 ou mais"]
    assert [l[2] for l in rel.secoes[2].linhas] == ["Additional account with UID 0"]
    assert rel.secoes[2].linhas[0][3] == "toor" and rel.secoes[2].linhas[0][4]
    assert any("kernel.dmesg_restrict" in a for a in rel.transparencia)
    assert any("db01" in a for a in rel.transparencia)
    sem = Fontes()
    sem.pode_decifrar = lambda: False
    rel = catalogo.gerar_relatorio("endurecimento", sem, {}, agora=AGORA)
    assert not rel.secoes[1].linhas and any("nenhuma captura" in a for a in rel.transparencia)


def test_vulnerabilidades_ssvc_reiniciar_e_integridade():
    rel = catalogo.gerar_relatorio("vulnerabilidades", Fontes(), {}, agora=AGORA)
    # Per CVE (AUD-182): worst priority, SSVC and how many hosts.
    por_cve = dict((l[0], l) for l in rel.secoes[1].linhas)
    assert por_cve["CVE-2026-1"][1:3] == ["imediata", "Act"] and por_cve["CVE-2026-1"][6] == 1
    assert [l[1] for l in rel.secoes[2].linhas] == ["CVE-2026-1"]
    rel = catalogo.gerar_relatorio("reiniciar", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][2:4] == ["glibc", 2]
    assert rel.secoes[0].linhas[0][4] == "sshd (10), python3 (11)"
    rel = catalogo.gerar_relatorio("integridade", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][2:4] == [2, 1]
    assert rel.secoes[1].linhas == [["web01", "tool", "local"]]
    assert rel.secoes[2].linhas[0][1] == "CVE-2026-2"


def test_eventos_periodo_e_host_vao_para_a_consulta():
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("linha_do_tempo", fontes, {"agente": "db01", "desde": 1.0},
                                   agora=AGORA)
    assert fontes.events.pedidos[-1] == (1.0, None, "u2")
    assert [l[3] for l in rel.secoes[0].linhas] == ["db01"]


def test_attck_controles_persistencia_e_incidente():
    rel = catalogo.gerar_relatorio("attck", Fontes(), {}, agora=AGORA)
    tecnicas = dict((l[0], l) for l in rel.secoes[1].linhas)
    assert set(tecnicas) == {"T1053.003", "T1014"} and tecnicas["T1014"][5] == "D3-PM"
    rel = catalogo.gerar_relatorio("controles", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][4] == "SI-4" and rel.secoes[0].linhas[0][6] == "nao avaliado"
    rel = catalogo.gerar_relatorio("persistencia", Fontes(), {}, agora=AGORA)
    assert dict(rel.resumo)["Persistencia"] == 1 and dict(rel.resumo)["Rootkit"] == 1
    rel = catalogo.gerar_relatorio("incidente", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][0] == "web01" and rel.secoes[0].linhas[0][4] == 2


def test_custodia_confere_a_serie_sem_decifrar():
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("custodia", fontes, {}, agora=AGORA)
    assert fontes.abertas == []
    web = [l for l in rel.secoes[0].linhas if l[0] == "web01"][0]
    assert web[1:4] == [2, 2, 1] and web[6] in ("confere", "rompida")


def test_recursos_e_ocsf_case_stix():
    rel = catalogo.gerar_relatorio("recursos", Fontes(), {}, agora=AGORA)
    assert [l[1:3] for l in rel.secoes[0].linhas] == [["2027-01-14", 2], ["2027-01-15", 1]]
    rel = catalogo.gerar_relatorio("ocsf", Fontes(), {}, agora=AGORA)
    classes = [l["class_uid"] for l in rel.anexo_linhas]
    assert classes.count(2004) == 2 and classes.count(0) == 1
    assert rel.anexo_linhas[0]["finding_info"]["attacks"][0]["technique"]["uid"] == "T1053.003"
    rel = catalogo.gerar_relatorio("case_uco", Fontes(), {}, agora=AGORA)
    hashes = [f["uco-observable:hash"][0]["uco-types:hashValue"]
              for n in rel.anexo["@graph"] for f in n.get("uco-core:hasFacet", [])
              if f.get("uco-observable:hash")]
    assert hashes == ["a" * 64, "b" * 64]
    rel = catalogo.gerar_relatorio("stix", Fontes(), {}, agora=AGORA)
    assert rel.anexo["type"] == "bundle"


# ------------------------------------------------------------------------------
# Vulnerability index (F-465)
# ------------------------------------------------------------------------------
class IndiceFalso(object):
    def __init__(self):
        self.linhas = {}

    def indexadas(self):
        return set(self.linhas)

    def gravar(self, agent_uuid, capture_id, ts, resultado, detalhe_cifrado=None):
        self.linhas[capture_id] = (agent_uuid, ts, contagens(resultado), detalhe_cifrado)

    def serie(self, desde=None, ate=None):
        return [dict(agent_uuid=a, capture_id=c, ts=ts, **cont)
                for c, (a, ts, cont, _) in sorted(self.linhas.items())]

    def pendentes(self, db=None):
        return 0


def test_indice_preenche_so_capturas_completas_e_cifra_o_detalhe():
    indice, registros = IndiceFalso(), []
    ok, ruins = preencher(BancoFalso(), indice, lambda b: {"packages": {}} if b else None,
                          lambda cid, d: CRUZAMENTO, lambda d: "cifrado:%d" % len(d["linhas"]),
                          lambda u, c: registros.append(c))
    assert (ok, ruins) == (2, 0) and sorted(indice.linhas) == [9, 10]
    assert registros == [9, 10] and indice.linhas[10][3] == "cifrado:2"
    assert indice.linhas[10][2]["imediata"] == 1 and indice.linhas[10][2]["kev"] == 1
    assert preencher(BancoFalso(), indice, lambda b: {}, None, None, None) == (0, 0)
    rel = catalogo.gerar_relatorio("evolucao", Fontes(indice=indice), {}, agora=AGORA)
    assert [l[2] for l in rel.secoes[0].linhas] == [1, 1]


def test_evolucao_sem_indice_avisa():
    rel = catalogo.gerar_relatorio("evolucao", Fontes(), {}, agora=AGORA)
    assert any("--report-index" in a for a in rel.transparencia)


# ------------------------------------------------------------------------------
# /relatorios screen (stubbed handler: only the HTTP write is fake)
# ------------------------------------------------------------------------------
from src.controllers import tela_relatorios  # noqa: E402


class HandlerFalso(object):
    def __init__(self, caminho, fontes):
        self.path = caminho
        self.wfile = io.BytesIO()
        self.status = None
        self.cabecalhos = {}
        self.erro = None
        self.fontes_de_teste = fontes

    def _pagina(self, titulo, corpo):
        return "<title>%s</title>%s" % (titulo, corpo)

    def _set_headers(self, tipo="text/html", status=200):
        self.status = status
        self.cabecalhos["Content-Type"] = tipo

    def _responde_erro(self, status, texto):
        self.status, self.erro = status, texto

    def send_response(self, status):
        self.status = status

    def send_header(self, nome, valor):
        self.cabecalhos[nome] = valor

    def end_headers(self):
        pass


def _atender(caminho, perfil="analista"):
    fontes = Fontes()
    h = HandlerFalso(caminho, fontes)
    tela_relatorios.atender(h, fontes, {"perfil": perfil})
    return h


def test_tela_catalogo_em_cartoes_com_filtros_populados():
    analista = _atender("/relatorios", "analista").wfile.getvalue().decode("utf-8")
    admin = _atender("/relatorios", "admin").wfile.getvalue().decode("utf-8")
    assert "/relatorios/saude" in analista and "/relatorios/acessos" not in analista
    assert "/relatorios/acessos" in admin and "si-card" in admin and "si-filtros" in admin
    assert "<option value='u1'>web01</option>" in admin
    assert "<option value='homologacao'>" in admin and "<option value='cis'>" in admin
    assert "type='date' name='desde'" in admin and "name='r' value='saude'" not in admin
    assert admin.count("class='si-card'") == 28


def test_tela_gera_csv_com_anexo_e_recusa_sem_permissao():
    h = _atender("/relatorios/saude?formato=csv&ambiente=teste")
    assert h.status == 200 and h.cabecalhos["Content-Type"].startswith("text/csv")
    assert "attachment" in h.cabecalhos["Content-Disposition"]
    assert "Cache-Control" not in h.cabecalhos
    assert b"db01" in h.wfile.getvalue() and b"web01" not in h.wfile.getvalue()
    assert _atender("/relatorios/acessos", "analista").status == 403
    assert _atender("/relatorios/acessos", "auditor").status == 200
    h = _atender("/relatorios/ocsf?formato=ocsf")
    assert h.status == 200 and h.cabecalhos["Content-Disposition"].endswith(".jsonl\"")


def test_tela_chave_formato_e_abrir():
    assert _atender("/relatorios/../saude").status == 404
    assert _atender("/relatorios/nada").status == 404
    assert _atender("/relatorios/executivo").status == 404
    assert _atender("/relatorios/saude?formato=xml").status == 400
    assert _atender("/relatorios/saude?formato=ocsf").status == 400
    h = _atender("/relatorios/abrir?r=executivo&host=u1")
    assert h.status == 302 and h.cabecalhos["Location"] == "/executivo/u1"
    assert _atender("/relatorios/abrir?r=executivo&host=../x").status == 400
    assert _atender("/relatorios/abrir?r=saude&host=u1").status == 400


# ------------------------------------------------------------------------------
# Round of AUD-178 to AUD-185 and UX-040
# ------------------------------------------------------------------------------
def test_reiniciar_e_integridade_sem_fontes_de_vulnerabilidade():
    """AUD-180: without vulndb the host stays; signature and copies come from the inventory."""
    fontes = Fontes()
    fontes.vulnerabilidades = lambda cid, dados: None
    rel = catalogo.gerar_relatorio("reiniciar", fontes, {}, agora=AGORA)
    assert [l[2] for l in rel.secoes[0].linhas] == ["glibc"]
    rel = catalogo.gerar_relatorio("integridade", fontes, {}, agora=AGORA)
    assert rel.secoes[1].linhas == [["web01", "tool", "local"]]
    assert any("CVEs nao avaliados" in a for a in rel.transparencia)


def test_custodia_com_periodo_confere_a_serie_inteira(monkeypatch):
    """AUD-179: the period that cuts the first link does not break the chain."""
    from src.core import custody
    # A check that, like the actual one, requires the initial record at position 0.
    monkeypatch.setattr(custody, "conferir_serie",
                        lambda serie, chave=None: (serie[0].get("previous_digest") is None, []))
    rel = catalogo.gerar_relatorio("custodia", Fontes(), {"desde": AGORA - 1000}, agora=AGORA)
    linha = rel.secoes[0].linhas[0]
    assert linha[0] == "web01" and linha[1] == 1 and linha[6] == "confere"


def test_janela_padrao_na_linha_do_tempo_acessos_e_persistencia():
    """AUD-182: without a period, a declared default window."""
    fontes = Fontes()
    rel = catalogo.gerar_relatorio("linha_do_tempo", fontes, {}, agora=AGORA)
    assert fontes.events.pedidos[-1][0] == AGORA - catalogo.UM_DIA
    assert any("ultimas 24 horas" in a for a in rel.transparencia)
    rel = catalogo.gerar_relatorio("persistencia", fontes, {}, agora=AGORA)
    assert fontes.events.pedidos[-1][0] == AGORA - catalogo.UMA_SEMANA
    rel = catalogo.gerar_relatorio("acessos", Fontes(), {}, agora=AGORA)
    assert any("ultimos 7 dias" in a for a in rel.transparencia)


def test_html_corta_tabela_longa_e_oferece_csv():
    """AUD-182: row cap in the HTML, with a notice and the links."""
    rel = Relatorio("x", "T", gerado_em=AGORA)
    rel.secao("S", ["n"], [[i] for i in range(saidas.TETO_LINHAS_HTML + 5)])
    pagina = saidas.para_html(rel, versao="1", links=[("CSV", "/relatorios/x?formato=csv")])
    texto = pagina.decode("utf-8")
    assert texto.count("<tr>") == saidas.TETO_LINHAS_HTML + 1
    assert "Mostrando %d de %d" % (saidas.TETO_LINHAS_HTML, saidas.TETO_LINHAS_HTML + 5) in texto
    assert "formato=csv" in texto
    assert len(saidas.para_csv(rel).decode("utf-8").splitlines()) > saidas.TETO_LINHAS_HTML + 5


def test_pilulas_de_prioridade_e_ssvc_tem_cor():
    """AUD-183: vulnerability priorities with the right class."""
    rel = Relatorio("x", "T", gerado_em=AGORA)
    rel.secao("S", ["P"], [["imediata"], ["alta"], ["Act"]], pilulas=("P",))
    texto = saidas.para_html(rel, versao="1").decode("utf-8")
    assert "si-pill erro'>imediata" in texto and "si-pill alerta'>alta" in texto
    assert "si-pill erro'>Act" in texto


def test_panorama_mostra_nivel_e_nao_a_mascara():
    """AUD-183: alert_score is a bit field; the named level comes out."""
    rel = catalogo.gerar_relatorio("panorama", Fontes(), {}, agora=AGORA)
    valor = rel.secoes[0].linhas[0][3]
    assert valor != 90 and isinstance(valor, str)


def test_attck_soma_por_tatica_individual_e_d3fend_sem_repeticao():
    """AUD-183: a compound tactic added in each tactic; D3FEND without repetition."""
    assert catalogo._sem_repeticao([("D3-PM, D3-PM", ""), "D3-PM", "D3-X"]) == ["D3-PM", "D3-X"]
    rel = catalogo.gerar_relatorio("attck", Fontes(), {}, agora=AGORA)
    taticas = [l[0] for l in rel.secoes[0].linhas]
    assert all(", " not in t for t in taticas)


def test_correlacao_troca_uuid_do_alvo_pelo_nome(monkeypatch):
    """AUD-183: a target with a UUID becomes the host name."""
    from src.core import correlation

    class C(object):
        severity, title, technique, target, evidence = "High", "x", "T1014", "u1", {"hosts": ["u1"]}
    monkeypatch.setattr(correlation, "correlate", lambda ev: [C()])
    monkeypatch.setattr(correlation, "agrupar_conclusoes", lambda cs: [(c, 1) for c in cs])
    rel = catalogo.gerar_relatorio("correlacao", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][4] == "web01"


def test_incidente_periodo_coerente_com_as_capturas():
    """AUD-183: the period card includes the captures with a serious finding."""
    rel = catalogo.gerar_relatorio("incidente", Fontes(), {}, agora=AGORA)
    resumo = dict(rel.resumo)
    assert resumo["Primeiro registro grave"] == saidas.data_legivel(AGORA - 199)
    assert resumo["Ultimo registro grave"] == saidas.data_legivel(AGORA - 100)


def test_software_compara_so_dentro_da_distribuicao_e_tolera_tupla_curta():
    """AUD-184: a short tuple does not break; divergence only within the same distribution."""
    assert catalogo._distribuicao({"os": {"id": "sles", "version_id": "16.0"}}) == "sles 16.0"
    fontes = Fontes()
    cap = dict(CAPTURA, packages=dict(CAPTURA["packages"], items=[["bash"], ["tool", "1.0", ""]]))
    fontes.ultima_captura = lambda u, c: (10, AGORA, cap) if u == "u1" else None
    rel = catalogo.gerar_relatorio("software", fontes, {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][5] == 2
    rel = catalogo.gerar_relatorio("integridade", fontes, {}, agora=AGORA)
    assert rel.secoes[0].linhas[0][3] == 1


def test_operacao_valores_legiveis():
    """UX-040: bytes and seconds with a unit."""
    assert catalogo.tamanho_legivel(20971520) == "20 MB"
    assert catalogo.duracao_legivel(261000.9) == "3.0 d"
    assert catalogo.duracao_legivel(45) == "45 s"
    assert catalogo._valor_de_config("max_bytes", 1024) == "1 KB"


def test_evolucao_sem_codigo_interno_e_agente_nulo():
    """AUD-184 and AUD-185: agent_uuid None does not break; no decision code in the text."""
    class Indice(object):
        def serie(self, desde, ate):
            return [{"agent_uuid": None, "capture_id": 1, "ts": AGORA, "imediata": 1, "alta": 0,
                     "planejar": 0, "conferir": 0, "kev": 0, "em_uso": 0, "total": 1},
                    {"agent_uuid": "u1", "capture_id": 2, "ts": AGORA, "imediata": 0, "alta": 1,
                     "planejar": 0, "conferir": 0, "kev": 0, "em_uso": 0, "total": 1}]

        def pendentes(self, db):
            return 0
    rel = catalogo.gerar_relatorio("evolucao", Fontes(indice=Indice()), {}, agora=AGORA)
    assert len(rel.secoes[1].linhas) == 2
    assert not any("D-0" in a for a in rel.transparencia)


def test_case_uco_tem_tabela_de_resumo():
    """AUD-184: CASE/UCO with a per-host table on the page."""
    rel = catalogo.gerar_relatorio("case_uco", Fontes(), {}, agora=AGORA)
    assert rel.secoes[0].colunas[0] == "Host"
    assert dict((l[0], l[1]) for l in rel.secoes[0].linhas)["web01"] == 2


def test_catalogo_tem_normas_para_que_e_sem_vocabulario_proibido():
    """UX-040 and AUD-185: standards and purpose in every item; texts without 'frota' or 'laudo'."""
    for it in catalogo.CATALOGO:
        assert it.para_que, it.chave
        texto = " ".join([it.titulo, it.descricao, it.para_que]).lower()
        assert "frota" not in texto and "laudo" not in texto, it.chave
    rel = catalogo.gerar_relatorio("panorama", Fontes(), {}, agora=AGORA)
    pagina = saidas.para_html(rel, versao="1").decode("utf-8")
    assert "NIST CSF 2.0" in pagina and "Para que serve" in pagina


def test_ultima_captura_ignora_ocioso_e_aceita_cenario():
    """AUD-181: the scenario capture counts; the idle one does not hide the complete one."""
    from src.reports.fontes import FontesDoServidor

    class Banco(object):
        def ultimas_capturas_com_conteudo(self, uuid, limite):
            return [(7, AGORA, "chaos"), (6, AGORA - 10, "full")]

        def get_snapshot_details(self, cid):
            return cid

    class Ctl(object):
        db, priv_key, indice_vuln = Banco(), "k", object()

        def decrypt(self, b):
            return {"id": b}
    abertas = []
    f = FontesDoServidor(Ctl(), registrar=lambda *a: abertas.append(a))
    assert f.ultima_captura("u1", "x")[0] == 7 and abertas == [("u1", 7, "relatorio x")]


def test_comparacao_abre_com_as_duas_ultimas_capturas():
    """AUD-178: the comparison leads to /diff already with a and b."""
    from src.controllers import tela_relatorios

    class Banco(object):
        def ultimas_capturas_com_conteudo(self, uuid, limite):
            return [(9, AGORA, "full"), (5, AGORA - 99, "full")]

    class Ctl(object):
        db = Banco()
    assert tela_relatorios.duas_ultimas_completas(Ctl(), "u1") == (5, 9)
    h = HandlerFalso("/relatorios/abrir?r=comparacao&host=u1", Fontes())
    tela_relatorios.atender(h, Ctl(), {"perfil": "admin"})
    assert h.cabecalhos.get("Location") == "/diff/u1?a=5&b=9"


def test_custodia_conta_registros_so_do_periodo(monkeypatch):
    """Custody records column cut by the same period as the captures."""
    from src.core import custody
    monkeypatch.setattr(custody, "conferir_serie", lambda serie, chave=None: (True, []))
    rel = catalogo.gerar_relatorio("custodia", Fontes(), {"desde": AGORA - 1000}, agora=AGORA)
    linha = rel.secoes[0].linhas[0]
    assert linha[1] == 1 and linha[2] == 1


def test_vulnerabilidades_aviso_descreve_o_que_sai_no_csv():
    """The notice does not promise a complete per-host list the CSV does not carry."""
    rel = catalogo.gerar_relatorio("vulnerabilidades", Fontes(), {}, agora=AGORA)
    assert not any("lista completa" in a for a in rel.transparencia)
    assert any("so as prioridades imediata e alta" in a for a in rel.transparencia)
    assert [l[1] for l in rel.secoes[2].linhas] == ["CVE-2026-1"]


def test_endurecimento_parametro_do_kernel_uma_vez_por_host(monkeypatch):
    """ASLR off comes in the isolated finding and in the posture: it enters only once."""
    import copy
    cap = copy.deepcopy(CAPTURA)
    cap["findings"][0]["evidence"]["kernel.randomize_va_space"] = "0"
    cap["findings"].insert(0, {"title": "Address space layout randomization disabled",
                               "severity": "High", "category": "kernel",
                               "target": "/proc/sys/kernel/randomize_va_space",
                               "evidence": {"value": "0"}})
    fontes = Fontes()
    fontes.ultima_captura = lambda uuid, chave: (10, AGORA - 100, cap) if uuid == "u1" else None
    rel = catalogo.gerar_relatorio("endurecimento", fontes, {}, agora=AGORA)
    nomes = [l[1] for l in rel.secoes[1].linhas if l[0] == "web01"]
    assert sum(1 for n in nomes if "randomize_va_space" in str(n)) == 1


def test_reiniciar_nao_cruza_vulnerabilidades():
    """Services to restart come only from the inventory, without running the cross-check."""
    fontes = Fontes()

    def nao_chamar(cid, dados):
        raise AssertionError("cruzamento chamado")
    fontes.vulnerabilidades = nao_chamar
    rel = catalogo.gerar_relatorio("reiniciar", fontes, {}, agora=AGORA)
    assert [l[2] for l in rel.secoes[0].linhas] == ["glibc"]
    assert not any("CVEs nao avaliados" in a for a in rel.transparencia)


def test_case_uco_instante_nulo_nao_vira_1970():
    """A record without collected_at does not enter the interval of the per-host table."""
    fontes = Fontes()
    original = fontes.db._custodia
    fontes.db._custodia = lambda uuid: (
        original(uuid) + [{"id": 7, "collected_at": None, "custody": {"digest": "c" * 64}}]
        if uuid == "u1" else [])
    rel = catalogo.gerar_relatorio("case_uco", fontes, {}, agora=AGORA)
    linha = dict((l[0], l) for l in rel.secoes[0].linhas)["web01"]
    assert "1970" not in str(linha[2]) and "1970" not in str(linha[3])
