# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_i18n_en_sem_vazamento.py
# DESCRIPTION: AUD-215. With the interface in English, no screen or route may
#              show Portuguese interface text. The screens are rendered in EN
#              (report, process detail, packages, three-layer view, executive
#              report and the server screens over HTTP) and every visible text
#              node and interface attribute (title, placeholder, aria-label) is
#              checked against a list of Portuguese words. Collected data
#              (code, pre, paths, flags) is left out of the check. Static
#              guards: menu items, page titles and moldes of the catalog.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import html as _html
import http.client
import io
import json
import logging
import os
import re
import threading
import time
from http.server import HTTPServer

import pytest

from src.core import i18n

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"

# Words that only exist in Portuguese: one of them showing in interface text with the screen in EN is a leak.
PORTUGUES = {
    "nao", "cenario", "captura", "capturas", "relatorio", "achados", "achado", "custodia",
    "tecnica", "tecnicas", "controles", "inventario", "relogio", "discos", "janela", "conta",
    "pacotes", "conformidade", "agente", "agentes", "processos", "processo", "nenhum", "nenhuma",
    "pelo", "pela", "das", "ultima", "ultimo", "voltar", "baixar", "abrir", "todos",
    "todas", "desde", "ainda", "aqui", "pedido", "pedidos", "historico", "coleta", "memoria",
    "aviso", "avisos", "estado", "severidade", "situacao", "versao", "sessao", "senha", "usuario",
    "usuarios", "acao", "acoes", "atencao", "recolher", "expandir", "mostrar", "ocultar", "quando",
    "porque", "entre", "sobre", "depois", "antes", "mais", "menos", "cada", "este", "esta", "isto",
    "esse", "essa", "uma", "ou", "em", "nas", "nos", "sem", "com", "para", "servidor", "tela",
    "telas", "rodada", "banco", "seguranca", "deteccao", "ausente", "nada", "registro", "registrado",
    "registrada", "gerado", "gerada", "lido", "lida", "lidas", "padrao", "clique", "filtrar",
    "prioridade", "resultado", "tamanho", "nomes", "dominio", "fontes", "assinatura", "chave",
    "evidencia", "bruta", "recomendacao", "avaliado", "avaliada", "avaliados", "avaliadas",
    "integral", "resumo", "norma", "paga", "secoes", "mecanismos", "motor", "sondas", "rotulo",
    "abaixo", "costuma", "significar", "pericia", "instante", "desvio", "medido", "tabela",
    "desfecho", "coletor", "propriedade", "projeto", "medicao", "descendentes", "falhou",
    "passou", "encerrado", "retorno", "leva", "onde", "diario", "fora", "vigilancia", "observado",
    "preservado", "retido", "referenciada", "geracao", "disponivel", "cruzou", "guarda",
}


def _sem_dado(texto):
    """Removes from the text what is data or syntax: flags, paths, URLs, UUIDs."""
    texto = re.sub(r"--[\w-]+", " ", texto)
    texto = re.sub(r"[A-Za-z]:\\[^\s<>]*", " ", texto)
    texto = re.sub(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b", " ", texto)
    texto = re.sub(r"(?:https?://|/)[^\s'\"<>()]+", " ", texto)
    texto = re.sub(r"\b[\w.-]+\.(?:yaml|py|db|so|json|xml|log)\b", " ", texto)
    return texto


def vazamentos(pagina):
    """(origin, text) of each interface text with a Portuguese word."""
    sem = re.sub(r"(?is)<(script|style|code|pre|textarea)\b.*?</\1\s*>", " ", pagina)
    sem = re.sub(r"(?s)<!--.*?-->", " ", sem)
    achados = []
    textos = [(m.group(2), "attr") for m in re.finditer(
        r"""\s(?:title|placeholder|aria-label)=(['"])(.*?)\1""", sem, re.S)]
    textos += [(p, "texto") for p in re.split(r"<[^>]*>", sem) if p.strip()]
    for texto, origem in textos:
        limpo = _sem_dado(_html.unescape(texto))
        palavras = set(re.findall(r"[a-z]+", i18n.sem_acento(limpo).lower()))
        if palavras & PORTUGUES:
            achados.append((origem, " ".join(limpo.split())))
    return achados


def vazamentos_no_js(pagina):
    """JS literal in single quotes, with a space, that has a Portuguese word."""
    achados = []
    for bloco in re.findall(r"(?is)<script\b(?![^>]*application/json)[^>]*>(.*?)</script\s*>", pagina):
        for literal in re.findall(r"'((?:[^'\\\n]|\\.)*)'", bloco):
            if " " not in literal.strip():
                continue
            # A CSS selector ("table.tab-manager tr.linha-agente") is code, not text.
            if re.search(r"\w\.\w", literal) and not re.search(r"\.(\s|$)", literal):
                continue
            limpo = _sem_dado(re.sub(r"<[^>]*>", " ", literal.replace("\\n", " ")))
            palavras = set(re.findall(r"[a-z]+", i18n.sem_acento(limpo).lower()))
            if palavras & PORTUGUES:
                achados.append(literal[:120])
    return achados


@pytest.fixture
def em_ingles():
    anterior = i18n.atual()
    i18n.definir(i18n.EN)
    try:
        yield
    finally:
        i18n.definir(anterior)


# ------------------------------------------------------------------------------
# Report and capture pages, rendered with synthetic data
# ------------------------------------------------------------------------------
def _arvore():
    """systemd > sshd (SSH, sudo, several signals) > bash; 300 runs from /tmp."""
    from src.collectors.process_tree import ProcessTree, ProcessNode
    from src.core import risk
    arvore = ProcessTree()
    n1 = ProcessNode(1, 0, "/usr/lib/systemd/systemd", 0)
    n100 = ProcessNode(100, 1, "/usr/sbin/sshd -D", 0)
    n100.context_tags = ["SSH", "SUDO"]
    bits = dict((c, b) for b, c, _r, _s, _e in risk.SINAIS)
    n100.anomaly_score = sum(bits[c] for c in list(bits)[:6])
    n200 = ProcessNode(200, 100, "-bash", 0)
    n300 = ProcessNode(300, 1, "/tmp/x/run.sh", 0)
    n100.tree_max_score = n100.anomaly_score
    n300.anomaly_score = n300.tree_max_score = bits[list(bits)[0]]
    for n in (n1, n100, n200, n300):
        arvore.nodes[n.pid] = n
    return arvore


def _inventario():
    return {
        "os": {"hostname": "lab", "fqdn": "lab.test", "distro": "SUSE Linux Enterprise Server 16.0",
               "kernel": "6.12.0"},
        "hw": {}, "net": {}, "storage": {"mounts": {}}, "generated": "2026-12-09 10:00",
        "agent_uuid": UUID,
        "findings": [
            {"title": "Library preloaded: /usr/local/lib/libx.so", "severity": "Critical",
             "source": "persistence", "mitre": ["T1574.006"], "object": "/etc/ld.so.preload",
             "evidence": {"path": "/etc/ld.so.preload"}, "confidence": "provavel"},
            {"title": "Writable path execution: /tmp/x/run.sh", "severity": "High",
             "source": "heuristic", "mitre": ["T1059.004"], "pid": 300,
             "evidence": {"cmdline": "/tmp/x/run.sh"}},
            {"title": "Kernel module loaded after boot: dummy", "severity": "Low",
             "source": "ebpf", "evidence": {"module": "dummy"}},
            {"title": "Inventory item", "severity": "Info", "source": "persistence"},
        ],
        "packages": {"manager": "rpm", "items": [{"name": "bash", "version": "5.2", "release": "1",
                                                  "arch": "x86_64"}]},
    }


def test_relatorio_da_captura_sem_portugues(em_ingles):
    from src.exporters.html_report import generate_report
    import tempfile
    fd, arq = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        assert generate_report(_inventario(), _arvore(), arq, "teste")
        pagina = io.open(arq, encoding="utf-8").read()
    finally:
        os.unlink(arq)
    assert "<html lang=\"en\">" in pagina
    assert vazamentos(pagina) == []


def test_detalhe_do_processo_sem_portugues(em_ingles):
    """The /detalhe route delivers the fragment alone: before, it came out without going through the catalogue."""
    from src.exporters.html_report import detalhe_de_um_processo
    pedaco = detalhe_de_um_processo(_inventario(), _arvore(), 100)
    assert pedaco and vazamentos(pedaco) == []


def test_tooltip_do_selo_de_risco_traduz_os_sinais(em_ingles):
    """The badge built 'Severidade ... Sinais presentes' with the names in Portuguese."""
    from src.exporters.html_report import _render_badges
    from src.core import risk
    no = _arvore().nodes[100]
    html = _render_badges(no) if _render_badges.__code__.co_argcount == 1 else _render_badges(no, {})
    assert "Severity" in html and "Severidade" not in html
    rotulo = risk.SINAIS[0][2]
    assert i18n.t(rotulo, "en") in html and rotulo not in html


def test_paginas_da_captura_sem_portugues(em_ingles):
    from src.exporters.html_report import gerar_relatorio_executivo
    from src.exporters.pagina_pacotes import gerar_pagina_pacotes
    from src.exporters.visao_tres_camadas import gerar_visao_tres_camadas
    paginas = {
        "executivo": i18n.traduzir_html(gerar_relatorio_executivo(_inventario(), _arvore(), "teste")),
        "pacotes": gerar_pagina_pacotes(_inventario(), "teste", UUID, 1),
        "tres camadas": gerar_visao_tres_camadas(_inventario(), "teste"),
    }
    for nome, pagina in paginas.items():
        if pagina is None:
            continue
        assert "lang='en'" in pagina or 'lang="en"' in pagina, nome
        assert vazamentos(pagina) == [], nome


# ------------------------------------------------------------------------------
# Server screens over HTTP, with an empty database
# ------------------------------------------------------------------------------
class _Ctl(object):
    """Controller with an empty SQLite database, like the server's."""

    def __init__(self, pasta):
        from src.core.database import DatabaseManager
        from src.core.commands import CommandQueue
        from src.core.events import EventStore
        from src.core.scap import ScapStore
        from src.core.ingest import IngestQueue
        from src.core.acessos import RegistroDeAcessos
        from src.core.chaves_agentes import ChavesDosAgentes
        from src.core.carimbo_tempo import config_tsa
        dest = os.path.join(pasta, "server.db")
        self.config = {"storage": {"sqlite_path": dest}, "server": {}}
        self.db = DatabaseManager(db_path=dest, max_snapshots=0, estado_dir=pasta)
        self.commands = CommandQueue(dest)
        self.events = EventStore(dest)
        self.scap = ScapStore(dest)
        self.queue = IngestQueue(dest)
        self.acessos = RegistroDeAcessos(dest)
        self.chaves = ChavesDosAgentes(dest)
        self.tsa = config_tsa(self.config)
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste-i18n-en")
        self.heartbeats_desde_limpeza = 0
        self.trava_da_limpeza = threading.Lock()
        self.inicio = time.time()
        self.public_url = ""

    def decrypt(self, bundle):
        return None


@pytest.fixture
def servidor(tmp_path):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl(str(tmp_path))
    th = threading.Thread(target=httpd.serve_forever)
    th.daemon = True
    th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get_en(httpd, caminho):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=60)
    c.request("GET", caminho, headers={"Cookie": "si_lang=en"})
    r = c.getresponse()
    corpo = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, corpo


ROTAS = ["/", "/timeline", "/calendario", "/capabilities", "/queue", "/log", "/cenarios",
         "/relatorios", "/fontes", "/saude", "/retencao", "/nao-existe"]


@pytest.mark.parametrize("rota", ROTAS)
def test_tela_do_servidor_sem_portugues(servidor, rota):
    status, corpo = _get_en(servidor, rota)
    assert status in (200, 404), (rota, status)
    assert re.search(r"<html lang=['\"]en['\"]", corpo), rota
    assert vazamentos(corpo) == [], rota


# ------------------------------------------------------------------------------
# Guardas estaticas
# ------------------------------------------------------------------------------
def test_todo_item_do_menu_tem_ingles():
    """'Conta' was left out of the catalogue and the menu showed it in Portuguese."""
    from src.controllers import server_controller as srv
    rotulos = [item[2] for item in srv._NAVEGACAO]
    assert rotulos and [r for r in rotulos if r not in i18n.INGLES] == []


def test_todo_rotulo_e_significado_de_badge_tem_ingles():
    """The badge legend and tooltip came out with 'Abriu porta de escuta (bind)'."""
    from src.core import badges
    faltando = []
    for tag, (_icone, _classe, rotulo, significado) in badges.TAG_MAP.items():
        for texto in (rotulo, significado):
            if texto not in i18n.INGLES and i18n.sem_acento(texto) not in i18n.INGLES:
                palavras = set(re.findall(r"[a-z]+", i18n.sem_acento(_sem_dado(texto)).lower()))
                # A label already born in English in the code needs no entry.
                if palavras & PORTUGUES and i18n.traduzir_frase(texto, "en") == texto:
                    faltando.append("%s: %s" % (tag, texto[:60]))
    assert faltando == []


def test_todo_titulo_de_pagina_tem_ingles():
    """The title passed to _pagina() goes to <title> and <h1>; without an entry, it stayed in Portuguese."""
    fonte = io.open(os.path.join(RAIZ, "src", "controllers", "server_controller.py"),
                    encoding="utf-8").read()
    titulos = set()
    for no in ast.walk(ast.parse(fonte)):
        # Python 3.6 keeps the text in ast.Str.s; 3.8 onwards, in ast.Constant.value.
        texto = getattr(no.args[0], "value", getattr(no.args[0], "s", None)) if (
            isinstance(no, ast.Call) and no.args) else None
        if getattr(getattr(no, "func", None), "attr", "") == "_pagina" and isinstance(texto, str):
            titulos.add(texto)
    assert titulos and sorted(x for x in titulos if x not in i18n.INGLES) == []


def test_sem_entidade_acentuada_no_html_das_telas():
    """'Cust&oacute;dia' and 't&eacute;cnica' matched no key of the catalogue."""
    padrao = re.compile(r"&[aeiouc](?:acute|grave|circ|tilde|cedil);")
    achados = []
    for pasta in ("exporters", "controllers"):
        for raiz, _d, arquivos in os.walk(os.path.join(RAIZ, "src", pasta)):
            for nome in arquivos:
                if nome.endswith(".py"):
                    texto = io.open(os.path.join(raiz, nome), encoding="utf-8").read()
                    achados += ["%s: %s" % (nome, m.group(0)) for m in padrao.finditer(texto)]
    assert achados == []


def test_nenhum_molde_do_catalogo_descartado_em_silencio():
    """The old cut (8 letters) discarded '%d aviso(s)' without notice."""
    descartados = sorted(k for k in i18n.INGLES if i18n._VALOR.search(k)
                         and not i18n.molde_aceito(k) and k not in i18n.SO_POR_T)
    assert descartados == []


def test_molde_curto_nao_troca_palavra_de_outra_frase():
    """'%s em %s' as a template swapped the 'em' of any sentence for 'on'."""
    frase = "Processo em execucao em outro host"
    assert i18n.traduzir_frase(frase, "en") == frase


def test_molde_mais_especifico_ganha_do_generico():
    texto = "Coleta e custodia desta captura (2 atencao, 3 atendido, 1 nao medido)"
    assert i18n.traduzir_frase(texto, "en") == (
        "Collection and custody of this capture (2 attention, 3 met, 1 not measured)")


def test_icone_e_pontuacao_em_volta_do_rotulo(em_ingles):
    assert i18n.traduzir_html("<a>&#128100; Conta</a>") == "<a>\U0001f464 Account</a>"
    assert i18n.traduzir_html("<b>Custodia:</b>") == "<b>Custody:</b>"


def test_texto_de_interface_no_javascript(em_ingles):
    pagina = "<script>var a='Linha do tempo';var b='kernel-default';</script>"
    saida = i18n.traduzir_html(pagina)
    assert "'Timeline'" in saida and "'kernel-default'" in saida


def test_lang_da_pagina_segue_o_idioma():
    assert i18n.lang_html("en") == "en" and i18n.lang_html("pt-BR") == "pt-BR"


# ------------------------------------------------------------------------------
# Interface text inside the JavaScript
# ------------------------------------------------------------------------------
def test_javascript_do_relatorio_sem_portugues(em_ingles):
    """Notices of the filter and of the tab navigation came out in Portuguese."""
    from src.exporters.html_report import generate_report
    import tempfile
    fd, arq = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        assert generate_report(_inventario(), _arvore(), arq, "teste")
        pagina = io.open(arq, encoding="utf-8").read()
    finally:
        os.unlink(arq)
    assert vazamentos_no_js(pagina) == []


def test_javascript_do_painel_sem_portugues(em_ingles):
    """Confirmations of the actions (scenario, SCAP, restart, cancellation) and manager notices."""
    from src.controllers import server_controller as srv
    assert vazamentos_no_js("<script>%s</script>" % srv.js_acoes_post()) == []
    assert vazamentos_no_js(i18n.traduzir_html("<script>%s</script>" % srv.JS_MANAGER_VIVO)) == []


def test_literal_js_com_html_e_pontuacao(em_ingles):
    pagina = ("<script>a='<span class=\"x\">Nenhum item selecionado.</span>';"
              "b='falha ao atualizar ('+n+'), tentando de novo';</script>")
    saida = i18n.traduzir_html(pagina)
    assert "<span class=\"x\">No item selected.</span>" in saida
    assert "'update failed ('" in saida and "'), trying again'" in saida


def test_seletor_do_javascript_nunca_e_traduzido(em_ingles):
    """'.ocultar' and 'tr.linha-agente' are selectors: translating would break the panel."""
    pagina = "<script>q('.ocultar');q('table.tab-manager tr.linha-agente');q('Ocultar');</script>"
    saida = i18n.traduzir_html(pagina)
    assert "q('.ocultar')" in saida and "q('table.tab-manager tr.linha-agente')" in saida


# ------------------------------------------------------------------------------
# Texts built by the server from data (request, custody)
# ------------------------------------------------------------------------------
def test_trilha_do_pedido_em_ingles(em_ingles):
    """'concluido', 'as 08:47:08' and the chaos result cut at 70 came out in Portuguese."""
    from src.controllers import server_controller as srv
    agora = time.time()
    # The screen passes the whole HTML through the catalogue, like the manager and the log.
    html = i18n.traduzir_html(srv._selo_comando({
        "command": "chaos", "status": "DONE", "created_at": agora - 100, "finished_at": agora,
        "result": "chaos rodando por 90s; pronto para captura (log /tmp/si_chaos_1796816712345678.log)"}))
    assert vazamentos(html) == []
    assert "chaos running for 90s" in html and ">done<" in html and ">at " in html


def test_linhas_da_custodia_em_ingles(em_ingles):
    from src.core import standards
    from src.core import custody
    dados = {"agent_uuid": UUID, "os": {"hostname": "lab"}, "clock_measured": True, "clock_offset": 3.0,
             "custody_capture": {
                 "record": {"digest": "ab" * 32, "agent_key_fingerprint": "sha256:x",
                            "captured_at_utc": "2026-12-09T10:00:00Z"},
                 "check": {"conteudo": "ok", "elo": "primeira captura",
                           "assinatura": custody.TEXTO_DA_ASSINATURA[custody.SIG_VERIFICADA],
                           "signature_status": custody.SIG_VERIFICADA, "problemas": []}}}
    # [AUD-216] A first valid capture is still served in English.
    assert standards._medir_integridade(dados)[0] == standards.ATENDIDO
    textos = []
    for medir in (standards._medir_identificacao, standards._medir_relogio, standards._medir_volatilidade,
                  standards._medir_integridade, standards._medir_assinatura, standards._medir_acesso):
        textos.append(medir(dados)[1])
    pagina = i18n.traduzir_html("".join("<p>%s</p>" % x for x in textos))
    assert vazamentos(pagina) == [], textos


def test_registro_de_acessos_em_ingles(em_ingles):
    """User and action are stored in Portuguese; the displayed line comes out in English."""
    from src.core import standards
    dados = {"acessos_registrados": {"cadeia": (True, 3), "linhas": [
        {"instante": 1796816712.0, "usuario": "painel sem autenticacao", "origem": "127.0.0.1",
         "acao": "abriu a visao em 3 camadas"},
        {"instante": 1796816713.0, "usuario": "analista", "origem": None, "acao": "baixou o relatorio"}]}}
    estado, texto = standards._medir_acesso(dados)
    assert vazamentos(i18n.traduzir_html("<p>%s</p>" % texto)) == [], texto
    assert "dashboard without authentication" in texto and "downloaded the report" in texto


# ------------------------------------------------------------------------------
# AUD-217: catalogue reports (/relatorios/<chave>)
# ------------------------------------------------------------------------------
def _fontes_dos_relatorios():
    """The synthetic sources of the report test, full and empty."""
    import test_relatorios as tr
    vazias = tr.Fontes(db=None, scap=None, acessos=None, commands=None, events=None)
    vazias.pode_decifrar = lambda: False
    return tr, (tr.Fontes(), vazias)


def test_todo_relatorio_do_catalogo_em_ingles(em_ingles):
    """Transparency notices, notes, summary labels and cell states came out in Portuguese."""
    from src.reports import catalogo, saidas
    tr, fontes = _fontes_dos_relatorios()
    achados = []
    for f in fontes:
        for chave in catalogo.chaves():
            rel = catalogo.gerar_relatorio(chave, f, {}, agora=tr.AGORA)
            pagina = saidas.gerar(rel, "html", versao="x")[0].decode("utf-8")
            achados += ["%s: %s" % (chave, v[1][:120]) for v in vazamentos(pagina)]
    assert achados == []


def test_rota_dos_relatorios_em_ingles(em_ingles):
    """The /relatorios/<chave> route returns the page in English (the HTML does not go through traduzir_html)."""
    tr, _ = _fontes_dos_relatorios()
    for chave in ("panorama", "placar", "saude", "operacao", "persistencia", "linha_do_tempo",
                  "custodia", "endurecimento"):
        h = tr._atender("/relatorios/" + chave, "admin")
        assert h.status == 200, chave
        assert vazamentos(h.wfile.getvalue().decode("utf-8")) == [], chave


def test_texto_fixo_do_catalogo_tem_ingles():
    """Every text the catalogue writes in the report (notice, title, column, note, summary) has English."""
    from src.reports import catalogo
    fonte = io.open(catalogo.__file__, encoding="utf-8").read()

    def textos(no):
        if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Mod):
            return textos(no.left)
        if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Add):
            a, b = textos(no.left), textos(no.right)
            return [a[0] + b[0]] if len(a) == 1 and len(b) == 1 else a + b
        if isinstance(no, (ast.List, ast.Tuple)):
            return [x for e in no.elts for x in textos(e)]
        valor = getattr(no, "value", getattr(no, "s", None))
        return [valor] if isinstance(valor, str) else []

    faltando = set()
    for no in ast.walk(ast.parse(fonte)):
        if not isinstance(no, ast.Call):
            continue
        nome = getattr(no.func, "attr", getattr(no.func, "id", ""))
        args = {"avisar": no.args[:1], "secao": no.args[:2], "acrescentar_resumo": no.args[:1]}.get(nome, [])
        args = list(args) + [k.value for k in no.keywords if k.arg in ("nota", "para_que")]
        for a in args:
            for x in textos(a):
                pagina = "<p>%s</p>" % i18n.traduzir_frase(x, i18n.EN).replace("%s", "x").replace("%d", "1")
                if vazamentos(pagina):
                    faltando.add(x)
    assert sorted(faltando) == []


def test_relatorio_em_ingles_mantem_csv_json_e_classe_da_pilula(em_ingles):
    """Exported data (CSV, JSON) stays as stored; the pill color comes from the original value."""
    from src.reports import catalogo, saidas
    tr, fontes = _fontes_dos_relatorios()
    rel = catalogo.gerar_relatorio("saude", fontes[0], {}, agora=tr.AGORA)
    assert "Este relatorio mostra o estado atual: o filtro de periodo nao se aplica." in rel.transparencia
    assert b"Este relatorio mostra o estado atual" in saidas.gerar(rel, "csv", versao="x")[0]
    pagina = saidas.gerar(rel, "html", versao="x")[0].decode("utf-8")
    assert "This report shows the current state" in pagina
    rel = catalogo.gerar_relatorio("custodia", fontes[0], {}, agora=tr.AGORA)
    assert "sem registro" in json.dumps(rel.para_dict())
    pagina = saidas.gerar(rel, "html", versao="x")[0].decode("utf-8")
    assert "no record</span>" in pagina


def test_aviso_de_molde_traduz_o_texto_e_preserva_o_dado(em_ingles):
    from src.reports.modelo import Relatorio, TextoDoServidor
    from src.reports import saidas
    rel = Relatorio("x", "Saude dos agentes")
    rel.avisar("Sem periodo informado: %s (de %s ate agora). Informe Desde e Ate para outro intervalo.",
               "ultimos 7 dias", "2027-01-08 08:00:00 UTC", dado=(1,))
    rel.avisar("Sem captura completa legivel: %s.", "ultimos 7 dias", dado=(0,))
    rel.secao("Por host", ["Host", "Assinaturas conferidas"],
              [["sem contato", TextoDoServidor.de_molde("%d de %d", 3, 5)]],
              traduzidas=("Assinaturas conferidas",))
    assert rel.transparencia[1] == "Sem captura completa legivel: ultimos 7 dias."
    pagina = saidas.gerar(rel, "html", versao="x")[0].decode("utf-8")
    assert "No period given: last 7 days (from 2027-01-08 08:00:00 UTC until now)." in pagina
    # Host data (a name equal to a catalogue key) is never translated.
    assert "No readable full capture: ultimos 7 dias." in pagina
    assert "<td>sem contato</td>" in pagina and "<td>3 of 5</td>" in pagina


@pytest.mark.parametrize("carga, arquivo, confere, digest, dono, signer", [
    (100.0, "/lib/modules/x/misc/vboxguest.ko", True, "0d2e6c", False, ""),
    (9100.0, "/lib/modules/x/extra/m.ko", False, None, None, None),
    (100.0, "/lib/modules/x/kernel/m.ko", None, "ab12", "kernel-default-6.4", "SUSE Secure Boot CA"),
    (0, None, None, None, None, None),
])
def test_descricao_do_modulo_de_kernel_em_ingles(monkeypatch, carga, arquivo, confere, digest, dono, signer):
    """FAILS on 636929d: the module description of the agent stayed in Portuguese on the English screen."""
    from src.collectors import rootkit
    monkeypatch.setattr(rootkit, "modulos_em_sysfs", lambda _r="": {"m": {"data_da_pasta": carga}})
    monkeypatch.setattr(rootkit, "_boot_time", lambda _r="": 99.0)
    monkeypatch.setattr(rootkit, "arquivo_do_modulo", lambda _n: (arquivo, confere))
    monkeypatch.setattr(rootkit, "_sha256", lambda _c: digest)
    monkeypatch.setattr(rootkit, "_pacote_dono", lambda _c: dono)
    monkeypatch.setattr(rootkit, "_modinfo", lambda _k, _c: signer)
    texto = rootkit._descreve_modulo("m", ["O", "E"])
    ingles = i18n._valor_no_idioma(texto, "en", 0)
    assert ingles.startswith("m [O, E]; ")
    palavras = set(re.findall(r"[a-z]+", ingles.lower()))
    assert not palavras & {"carregado", "arquivo", "confere", "modulo", "memoria", "pacote", "assinatura",
                           "nenhum", "nao", "sem", "indisponivel", "instante", "apos", "difere", "carga",
                           "data", "compativel", "hora", "conhecida"}, ingles
    for valor in (arquivo, digest, dono, signer):
        assert not valor or valor in ingles


def test_moldura_sem_tempo_quadratico_e_com_os_mesmos_grupos():
    """AUD-218: with a space in the first class and in the following optional space, 8000 spaces took 1 s."""
    inicio = time.perf_counter()
    assert i18n._separa_moldura(" " * 20000 + "(") is None
    assert time.perf_counter() - inicio < 0.5
    assert i18n._separa_moldura(": descricao") == (": ", "descricao", "")
    assert i18n._separa_moldura("Custodia:") == ("", "Custodia", ":")
    assert i18n._separa_moldura("- Conta") == ("- ", "Conta", "")
