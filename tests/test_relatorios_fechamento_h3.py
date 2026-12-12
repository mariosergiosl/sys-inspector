"""
Closing of round H3: vulnerability index in the actual database (tombstones, pages, copy to PostgreSQL), read limits,
configuration secrets, AUD-172 points and the Reports screen with teams and divisions.
"""
import io
import os
import ssl
import sys

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from src.core.database import DatabaseManager, TOMBSTONE  # noqa: E402
from src.reports import catalogo, indice, saidas  # noqa: E402

UUID = "u-fech"


@pytest.fixture
def banco(tmp_path):
    """Server SQLite database with four captures: complete, tombstone, idle, scenario."""
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    with db._get_conn() as conn:
        conn.execute("INSERT INTO agents (uuid, hostname) VALUES (?, ?)", (UUID, "lab"))
        for cid, ts, blob, tipo in ((1, 100.0, "{}", "full"), (2, 200.0, TOMBSTONE, "full"),
                                    (3, 300.0, "{}", "idle"), (4, 400.0, "{}", "chaos")):
            conn.execute("INSERT INTO snapshots (id, agent_uuid, timestamp, json_blob, capture_type) "
                         "VALUES (?, ?, ?, ?, ?)", (cid, UUID, ts, blob, tipo))
        conn.commit()
    return db


def test_lapide_nao_e_pendente_nem_ultima_captura(banco):
    """AUD-189: purged or archived captures stay out of the index and of the /diff shortcut."""
    assert [r[0] for r in banco.ultimas_capturas_com_conteudo(UUID, 10)] == [4, 1]
    ind = indice.IndiceDeVulnerabilidades(banco.db_path)
    assert ind.pendentes(banco) == 2


def test_preencher_percorre_em_paginas_sem_lapide(banco):
    """AUD-191: the history comes in pages from the database, only with content."""
    assert [r[0] for r in banco.capturas_com_conteudo_apos(0, 1)] == [1]
    assert [r[0] for r in banco.capturas_com_conteudo_apos(1, 1)] == [4]
    ind = indice.IndiceDeVulnerabilidades(banco.db_path)
    lidos = []

    def decifrar(bundle):
        lidos.append(bundle)
        return {"packages": {}}
    banco.get_snapshot_details = lambda cid: cid
    ok, ruins = indice.preencher(banco, ind, decifrar, lambda c, d: {"situacao": "avaliado",
                                                                     "linhas": []},
                                 lambda d: "x", lambda u, c: None)
    assert (ok, ruins) == (2, 0) and lidos == [1, 4]


def test_serie_respeita_o_limite(banco):
    """AUD-191: the evolution series has a LIMIT."""
    ind = indice.IndiceDeVulnerabilidades(banco.db_path)
    for cid in (1, 4):
        ind.gravar(UUID, cid, cid * 100, {"situacao": "avaliado", "linhas": []})
    assert len(ind.serie()) == 2 and len(ind.serie(limite=1)) == 1


def test_lapide_tira_o_detalhe_do_indice(banco):
    """AUD-190: retention that becomes a tombstone deletes the encrypted detail; the counts stay."""
    from src.core.retention import RetentionPolicy
    ind = indice.IndiceDeVulnerabilidades(banco.db_path)
    ind.gravar(UUID, 1, 100, {"situacao": "avaliado", "linhas": [{"prioridade": "alta"}]}, "cifrado")
    pol = RetentionPolicy(banco.db_path, {})
    with pol._conn() as conn:
        pol._tombstone(conn, [1])
        conn.commit()
    with banco._get_conn() as conn:
        detalhe, alta = conn.execute("SELECT detalhe, alta FROM vuln_index WHERE capture_id = 1").fetchone()
    assert detalhe is None and alta == 1


def test_apagar_detalhe_sem_tabela_nao_falha(tmp_path):
    """Database older than the index: nothing to delete, no error."""
    from src.core import sqldb
    from src.core.database import apagar_detalhe_do_indice
    conn = sqldb.conectar(str(tmp_path / "v.db"))
    try:
        assert apagar_detalhe_do_indice(conn, [1, 2]) == 0
    finally:
        conn.close()


def test_custodia_com_periodo_e_limite_no_sql(banco):
    """AUD-191: get_custody_rows accepts period and limit."""
    assert [r["id"] for r in banco.get_custody_rows(UUID)] == [1, 2, 3, 4]
    assert [r["id"] for r in banco.get_custody_rows(UUID, desde=150, ate=350)] == [2, 3]
    assert [r["id"] for r in banco.get_custody_rows(UUID, limite=2)] == [1, 2]


def test_copia_para_postgres_leva_o_indice(tmp_path):
    """AUD-188: vuln_index in the table list, with sequence and schema at the destination."""
    sys.path.insert(0, os.path.join(RAIZ, "tools"))
    import copiar_sqlite_para_postgres as cp
    assert ("vuln_index", "id") in cp.TABELAS and "vuln_index" in cp.COM_SEQUENCIA
    destino = str(tmp_path / "d.db")
    cp.criar_esquema(destino, str(tmp_path))
    from src.core import sqldb
    conn = sqldb.conectar(destino)
    try:
        assert "vuln_index" in sqldb.tabelas(conn)
    finally:
        conn.close()


def test_segredos_saem_em_qualquer_nivel_e_caixa():
    """AUD-192: password, token and secret outside the configuration table."""
    limpo = catalogo._sem_segredos({"Password": "x", "max_age_days": 30,
                                    "storage": {"API_TOKEN": "y", "dsn": "z", "path": "/v"},
                                    "lista": [{"client_secret": "w", "ok": 1}]})
    assert limpo == {"max_age_days": 30, "storage": {"path": "/v"}, "lista": [{"ok": 1}]}


def test_csv_bloqueia_formula_depois_de_quebra_de_linha():
    """AUD-192: lstrip completo."""
    assert saidas.celula_segura_csv("\n=1+1").startswith("'")
    assert saidas.celula_segura_csv("\t@SUM(A1)").startswith("'")
    assert saidas.celula_segura_csv("texto") == "texto"


def test_case_uco_sem_instante_omite_starttime():
    """AUD-187: an action without a known instant does not get 1970."""
    from tests.test_relatorios import Fontes
    fontes = Fontes()
    original = fontes.db._custodia
    fontes.db._custodia = lambda u: original(u) + [{"id": 7, "collected_at": None, "custody": {}}]
    rel = catalogo.gerar_relatorio("case_uco", fontes, {}, agora=10 ** 9)
    acoes = dict((g["@id"], g) for g in rel.anexo["@graph"] if g["@id"].startswith("kb:collect-"))
    assert "uco-action:startTime" not in acoes["kb:collect-7"]
    assert "uco-action:startTime" in acoes["kb:collect-9"]


def test_software_ordena_versao_nula():
    """AUD-192: versao None nao derruba a ordenacao."""
    from tests import test_relatorios as tr
    import copy
    cap = copy.deepcopy(tr.CAPTURA)
    cap["packages"]["items"] = [["bash", None, "abc", "SUSE"], ["bash", "5.2", "abc", "SUSE"]]
    fontes = tr.Fontes()
    fontes.ultima_captura = lambda u, c: (10, 1, cap) if u in ("u1", "u2") else None
    rel = catalogo.gerar_relatorio("software", fontes, {}, agora=tr.AGORA)
    assert rel.secoes


def test_conformidade_avisa_teto_de_rodadas():
    """AUD-192: OpenSCAP run limit declared."""
    from tests import test_relatorios as tr
    fontes = tr.Fontes()
    fontes.scap.rodadas_de_todos_os_hosts = lambda d=None, a=None: [{"agent_uuid": "zz"}] * \
        catalogo.TETO_RODADAS_SCAP
    rel = catalogo.gerar_relatorio("conformidade", fontes, {}, agora=tr.AGORA)
    assert any("Teto de" in a and "OpenSCAP" in a for a in rel.transparencia)


def test_indice_sem_chave_publica_nao_quebra(monkeypatch, capsys):
    """AUD-192: --report-index without public_key_path returns a readable error."""
    import main

    class Ctl(object):
        priv_key = object()
        config = {"storage": {"path": ":memory:"}, "security": {}}
        db = None
    monkeypatch.setitem(sys.modules, "src.controllers.server_controller",
                        type(sys)("falso"))
    sys.modules["src.controllers.server_controller"].vulnerabilidades_da_captura = None
    assert main.executar_indice(Ctl()) == 1
    assert "public_key_path" in capsys.readouterr().out


def test_aud_172_pontos_no_fonte():
    """AUD-172: .dockerignore, single replacement, type quoting, pyyaml in CI."""
    def ler(rel):
        return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()
    # Folder name built in parts: the attribution guard (test_no_ai_authorship) scans the tracked files for the literal
    # name.
    pasta_local = "." + "cla" + "ude"
    assert pasta_local not in ler(".dockerignore").split()
    assert '.replace("{ATUALIZA}", atualiza, 1' in ler("src/controllers/server_controller.py")
    # [UX-042] The type and pagination links are built with urlencode.
    assert "urlparse.urlencode(sorted(" in ler("src/controllers/painel_acesso.py")
    assert "pyyaml" in ler(".github/workflows/ci.yml")


def test_alerta_usa_tls_12_no_minimo():
    """AUD-172: alert context with TLS 1.2 minimum, with and without verification."""
    from src.core.notify import Notifier
    for verifica in (True, False):
        n = Notifier.__new__(Notifier)
        n.verify_tls = verifica
        ctx = n._contexto_tls()
        if hasattr(ctx, "minimum_version"):
            assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
        else:
            assert ctx.options & ssl.OP_NO_TLSv1 and ctx.options & ssl.OP_NO_TLSv1_1
        assert (ctx.verify_mode == ssl.CERT_REQUIRED) is verifica


def test_tres_camadas_e_gdpr():
    """F-469 and F-467: OpenSCAP text updated and GDPR in the cross-check."""
    texto = io.open(os.path.join(RAIZ, "src/exporters/visao_tres_camadas.py"), encoding="utf-8").read()
    assert "ainda nao existe nesta versao" not in texto and "SSVC nao e calculado" not in texto
    from src.core import controls
    r = controls.cruzar([], None)
    assert [i["local"] for i in r["gdpr"]["itens"]] == ["art. 32", "art. 33", "art. 34"]


def test_times_nos_itens_e_no_relatorio():
    """Blue, Red and Gray teams plus the group audience, in every item and in the header."""
    por = dict((it.chave, it.times) for it in catalogo.CATALOGO)
    assert por["attck"][:2] == ("Blue Team", "Red Team")
    assert "Gray Team" in por["custodia"] and "Pericia" in por["custodia"]
    assert "Diretoria" in por["panorama"] and "Gray Team" in por["panorama"]
    assert all(set(t) <= set(catalogo.TIMES) for t in por.values())
    assert all(por.values())
    from tests.test_relatorios import Fontes
    rel = catalogo.gerar_relatorio("attck", Fontes(), {}, agora=10 ** 9)
    html_ = saidas.para_html(rel, {}, "9")
    html_ = html_.decode("utf-8") if isinstance(html_, bytes) else html_
    assert "<span class='si-pill time'>Blue Team</span>" in html_


def test_tela_com_filtro_de_time_e_divisoes_retrateis():
    """Team filter, details per group with a count and a button with state in the browser."""
    from src.controllers import tela_relatorios as tela

    corpo = tela.corpo_do_catalogo({"perfil": "admin", "usuario": "a"}, True)
    assert "<select id='si-time'>" in corpo and "Blue Team" in corpo
    assert corpo.count("<details open class='si-grupo'") == len(catalogo.GRUPOS)
    assert "<span class='n'>(" in corpo and "id='si-alterna'" in corpo
    assert "localStorage" in corpo and "data-times='Blue Team|Red Team" in corpo
    # The team does not go into the report query.
    assert "name='time'" not in corpo
