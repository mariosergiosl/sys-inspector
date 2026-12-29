# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
Map of the system: what the code has, compared with every place that has to know it.

The lists are read from the code, never written here: a table, a configuration key, a
screen, an option, a detection or a probe that is added and forgotten somewhere fails.
An exception needs its reason beside it, and an exception that no longer exists fails too.
"""
import ast
import glob
import io
import os
import re

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDIOMAS = ("en", "pt-BR")
REFERENCIA = {"en": "docs/en/configuration-and-cli-reference.md", "pt-BR": "docs/pt-BR/referencia-configuracao-e-cli.md"}
MANUAL = {"en": "docs/en/operator-manual.md", "pt-BR": "docs/pt-BR/manual-do-operador.md"}


def _ler(rel):
    with io.open(os.path.join(RAIZ, rel), encoding="utf-8") as arq:
        return arq.read()


def _arquivos(padrao):
    achados = glob.glob(os.path.join(RAIZ, padrao), recursive=True)
    return sorted(os.path.relpath(p, RAIZ).replace("\\", "/") for p in achados)


def _fontes():
    return {rel: _ler(rel) for rel in _arquivos("src/**/*.py") + ["main.py"]}


def _docs(idioma):
    return "\n".join(_ler(rel) for rel in _arquivos("docs/%s/*.md" % idioma))


def _sem_citacao(nomes, texto):
    """Names that do not appear in the text as a whole word."""
    return sorted(n for n in nomes if not re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(n), texto))


# ------------------------------------------------------------------------------
# CONFIGURATION KEYS, followed from the configuration object
# ------------------------------------------------------------------------------
_CONFIG = re.compile(r"^(self\.)?_?(config|cfg|conf|configuracao)$|^(self|controller|servidor)\.(config|arquivo)$")
SECOES = {"daemon", "security", "storage", "network", "server", "custody", "retention", "general", "packages",
          "forensics", "vulnerability", "siem", "notify", "exports", "detections", "collection_plan",
          "settings_screen"}
# Files whose cfg is already one section. A key read in a file that is not here fails.
SECAO_DO_ARQUIVO = {
    "acquisition.py": "forensics.acquisition", "carimbo_tempo.py": "custody.tsa", "destinos.py": "exports.destinations",
    "fila_de_saida.py": "exports", "logs_do_host.py": "forensics.host_logs", "notify.py": "notify",
    "outbox.py": "daemon", "plano_coleta.py": "collection_plan", "retention.py": "retention",
    "saida_cef.py": "siem", "scap.py": "daemon.scap", "server_controller.py": "daemon",
    "setid_fora_de_pacote.py": "detections", "taxii.py": "exports.destinations", "vigilancia.py": "daemon.escalation",
    "vulndb.py": "vulnerability.priority", "yara_arquivos.py": "forensics.yara"}
FORA_DA_REFERENCIA = {
    "network.auth.enabled": "ignored on purpose, with a warning in the log: the panel always asks for the login",
}


def _texto(no):
    """Dotted name of a Name or Attribute, or None (ast.unparse does not exist on Python 3.6)."""
    if isinstance(no, ast.Name):
        return no.id
    if isinstance(no, ast.Attribute):
        base = _texto(no.value)
        return base and base + "." + no.attr
    return None


def _constante(no):
    no = getattr(no, "value", no) if type(no).__name__ == "Index" else no
    valor = getattr(no, "s", None) if type(no).__name__ == "Str" else getattr(no, "value", None)
    return valor if isinstance(valor, str) else None


def _leitura(no):
    """(base, key) of base.get("key") or base["key"], or None."""
    if isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute) and no.func.attr == "get" and no.args:
        chave = _constante(no.args[0])
        return (no.func.value, chave) if chave else None
    if isinstance(no, ast.Subscript):
        chave = _constante(no.slice)
        return (no.value, chave) if chave else None
    return None


def _origem(no, nomes):
    """Path of the configuration an expression comes from ("" is the whole of it), or None."""
    if isinstance(no, ast.BoolOp):
        return next((o for o in (_origem(v, nomes) for v in no.values) if o is not None), None)
    if isinstance(no, ast.IfExp):
        return _origem(no.body, nomes)
    if isinstance(no, ast.Call) and _texto(no.func) == "dict" and no.args:
        return _origem(no.args[0], nomes)
    texto = _texto(no)
    if texto:
        return nomes[texto] if texto in nomes else ("" if _CONFIG.match(texto) else None)
    lida = _leitura(no)
    base = _origem(lida[0], nomes) if lida else None
    return None if base is None else (base + "." + lida[1]).lstrip(".")


def chaves_lidas(fontes):
    """({full key: where}, {key of unknown section: where}) of the configuration."""
    completas, soltas = {}, {}
    for rel, texto in fontes.items():
        arquivo = rel.split("/")[-1]
        for funcao in ast.walk(ast.parse(texto)):
            if not isinstance(funcao, ast.FunctionDef):
                continue
            nomes = {}
            for a in sorted((n for n in ast.walk(funcao) if isinstance(n, ast.Assign)), key=lambda n: n.lineno):
                origem = _origem(a.value, nomes)
                for alvo in a.targets if origem is not None else ():
                    if _texto(alvo):
                        nomes[_texto(alvo)] = origem
            for no in ast.walk(funcao):
                origem = _origem(no, nomes) if _leitura(no) else None
                if not origem or origem.startswith("_"):
                    continue
                onde = "%s:%d" % (rel, no.lineno)
                if origem.split(".")[0] in SECOES:
                    completas.setdefault(origem, onde)
                elif arquivo in SECAO_DO_ARQUIVO:
                    completas.setdefault(SECAO_DO_ARQUIVO[arquivo] + "." + origem, onde)
                else:
                    soltas.setdefault(origem, onde)
    return completas, soltas


def _chaves_da_referencia(idioma):
    """Keys of the tables; "a.b" / "c" in the same cell are a.b and a.c."""
    chaves = set()
    for linha in _ler(REFERENCIA[idioma]).splitlines():
        if linha.startswith("| `"):
            nomes = re.findall(r"`([a-z_.*]+)`", linha.split("|")[1])
            base = nomes[0].rsplit(".", 1)[0] + "." if nomes else ""
            chaves |= {n if "." in n else base + n for n in nomes}
    return chaves


def _coberta(chave, referencia):
    partes = chave.split(".")
    if any(".".join(partes[:i]) + ".*" in referencia for i in range(1, len(partes) + 1)):
        return True
    return chave in referencia or any(r.startswith(chave + ".") for r in referencia)


@pytest.fixture(scope="module")
def fontes():
    return _fontes()


@pytest.fixture(scope="module")
def chaves(fontes):
    completas, soltas = chaves_lidas(fontes)
    assert len(completas) > 120
    assert soltas == {}, "say in SECAO_DO_ARQUIVO which section the file reads"
    return completas


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_every_key_the_code_reads_is_in_the_reference(chaves, idioma):
    referencia, docs = _chaves_da_referencia(idioma), _docs(idioma)
    faltam = {}
    for chave, onde in chaves.items():
        if "." not in chave or chave in FORA_DA_REFERENCIA:
            continue
        if chave.startswith("exports.destinations."):
            # Table by type of destination, in the integrations document.
            if "`%s`" % chave.split(".")[-1] not in docs:
                faltam[chave] = onde
        elif not _coberta(chave, referencia):
            faltam[chave] = onde
    assert faltam == {}


def test_every_key_of_the_example_file_and_of_the_reference_is_read(fontes):
    """An option that nothing reads tells the operator that something was turned off."""
    codigo = "\n".join(fontes.values())
    das_tabelas = {c.split(".")[-1] for i in IDIOMAS for c in _chaves_da_referencia(i)
                   if c.split(".")[0] in SECOES | {"features"}}
    assert len(das_tabelas) > 100
    sem_leitura = {c for c in das_tabelas if c != "*" and not re.search(r"[\"']%s[\"']" % c, codigo)}
    # Only the active lines: in a comment, prose before a colon looks like a key.
    ativas = set(re.findall(r"^ *([a-z][a-z_]+):", _ler("conf/config.yaml"), re.M))
    sem_leitura |= {c for c in ativas if not re.search(r"[\"']%s[\"']" % c, codigo)}
    assert sem_leitura == set()


def test_every_key_of_the_reference_is_shown_in_the_example_file(chaves):
    """The example file is what the operator edits: each option appears there, active or commented."""
    exemplo = _ler("conf/config.yaml")
    fora = {
        "secret_header", "sourcetype", "title",         # one type of destination each; table in the integrations document
        "telegram_token", "telegram_chat",              # the file variants are the ones to use
        "max_age_days", "max_total_mb", "max_per_agent"}
    faltam = {c for c in chaves if "." in c and c not in FORA_DA_REFERENCIA
              and c.split(".")[-1] not in fora and not re.search(r"\b%s\b" % re.escape(c.split(".")[-1]), exemplo)}
    assert faltam == set()


# ------------------------------------------------------------------------------
# COMMAND LINE
# ------------------------------------------------------------------------------
def test_every_option_is_documented_and_tested(fontes):
    opcoes = set(re.findall(r"add_argument\(\s*[\"'](--[a-z-]+)", fontes["main.py"]))
    assert len(opcoes) > 30
    for idioma in IDIOMAS:
        assert _sem_citacao(opcoes, _ler(REFERENCIA[idioma])) == []
    este = os.path.basename(__file__)
    testes = "\n".join(_ler(r) for r in _arquivos("tests/*.py") if not r.endswith(este))
    sem_teste = [o for o in sorted(opcoes) if o not in testes and o[2:].replace("-", "_") not in testes]
    assert sem_teste == []


# ------------------------------------------------------------------------------
# SCREENS
# ------------------------------------------------------------------------------
# Addresses that are not a screen the operator opens.
NAO_E_TELA = {
    "/detalhe": "data that the report asks for when a process is opened",
    "/copia": "part of an address of the Settings screen",
    "/planos/confirmar": "second step of the collection plan form",
    "/logout": "button of the top bar", "/login": "shown to whoever has no session",
    "/scap-correcao": "download of the Compliance screen", "/sbom": "download of the Packages screen",
    "/stix": "download of the report", "/admin/chaves-agentes": "action of the Custody screen",
    "/auth/oidc/login": "step of the corporate login", "/auth/oidc/callback": "step of the corporate login",
    "/api": "documented with the integrations", "/api/pub": "documented with the integrations",
    "/captures": "part of an API address", "/findings": "part of an API address", "/hosts": "part of an API address",
    "/taxii2": "documented with the integrations", "/favicon.ico": "icon", "/priority": "action of the Queue screen",
    "/abrir": "part of an address of the Reports screen", "/cobertura": "opened by the Scenarios screen",
}


def rotas(texto):
    """Addresses compared in the code of the server."""
    achadas = set()
    for no in ast.walk(ast.parse(texto)):
        eh_prefixo = isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute) and no.func.attr == "startswith"
        if (isinstance(no, ast.Compare) and "rota" in (_texto(no.left) or "")) or (
                eh_prefixo and "rota" in (_texto(no.func.value) or "")):
            for c in ast.walk(no):
                valor = _constante(c)
                if valor and re.match(r"^/[a-z][a-z0-9/_.-]*$", valor):
                    achadas.add(valor.rstrip("/"))
    return achadas


def test_every_screen_is_in_the_operator_manual(fontes):
    from src.controllers import server_controller as srv
    telas = set()
    for rel, texto in fontes.items():
        if rel.startswith("src/controllers/"):
            telas |= rotas(texto)
    menu = {destino for _i, destino, _r in srv._NAVEGACAO + srv._NAVEGACAO_DO_ADMINISTRADOR}
    telas |= menu
    telas = {r for r in telas if not r.startswith("/cmd")} - set(NAO_E_TELA) - {"/", "/capacidades"}
    assert len(telas) > 25
    for idioma in IDIOMAS:
        texto = _ler(MANUAL[idioma])
        assert sorted(r for r in telas if not re.search(re.escape(r) + r"(?![a-z-])", texto)) == []


def test_every_action_asks_for_more_than_view():
    """A new button that nobody added to the permissions would work for the auditor profile."""
    from src.controllers import server_controller as srv
    from src.core import autenticacao as aut
    acoes = set(srv.ACOES_DO_PAINEL) | {r + "/" for r in rotas(_ler("src/controllers/server_controller.py"))
                                        if r.startswith("/cmd") and r != "/cmdretencao"}
    assert len(acoes) > 9
    for acao in acoes:
        assert aut.permissao_da_rota(acao + "x") not in (None, aut.VER), acao
        assert not aut.pode(aut.AUDITOR, aut.permissao_da_rota(acao + "x")), acao


# ------------------------------------------------------------------------------
# DATABASE
# ------------------------------------------------------------------------------
# Why a table without a DELETE does not need one. The copy to PostgreSQL has its own test.
SEM_LIMPEZA = {
    "agents": "one row per agent", "agent_priority": "one row per agent", "agent_signing_keys": "one row per agent",
    "agent_signing_keys_replaced": "history of the custody", "agent_signing_keys_refused": "history of the custody",
    "agent_certificates": "history of the access of the agents",
    "agent_enrollment_tokens": "history of the access of the agents",
    "agent_commands": "record of who asked for what", "archive_files": "one row per archive written",
    "snapshots": "the content leaves by tombstone; the row holds the chain",
    "capture_instants": "one row per capture, a few bytes", "ingest_queue": "the content leaves when it is processed",
    "evidence_access": "append-only by decision", "evidence_access_conferencia": "history of the check",
    "collection_plans": "record of who asked for what", "collection_bursts": "record of who asked for what",
    "painel_usuarios": "one row per user", "painel_tokens_api": "one row per token, with who created it",
    "panel_settings": "history of the changes of the Settings screen",
}


def test_every_table_says_how_it_stops_growing(fontes):
    codigo = "\n".join(fontes.values())
    tabelas = set(re.findall(r"CREATE TABLE IF NOT EXISTS ([a-z_]+)", codigo))
    assert len(tabelas) > 30
    sem = {t for t in tabelas if not re.search(r"DELETE FROM %s\b" % t, codigo)}
    assert sem - set(SEM_LIMPEZA) == set()
    assert set(SEM_LIMPEZA) - sem == set(), "exception without use"


# ------------------------------------------------------------------------------
# COLLECTION: detections, probes and orders
# ------------------------------------------------------------------------------
def test_every_detection_is_documented_and_tested():
    nomes = {os.path.basename(p)[:-3] for p in _arquivos("src/detections/*.py")
             if not os.path.basename(p).startswith("_")}
    assert len(nomes) > 15
    for idioma in IDIOMAS:
        assert _sem_citacao(nomes, _docs(idioma)) == []
    assert _sem_citacao(nomes, "\n".join(_ler(r) for r in _arquivos("tests/*.py"))) == []


def test_every_probe_is_attached_and_documented():
    sondas = re.findall(r'SEC\("([^"]+)"\)\s*\n\s*int\s+(?:BPF_\w+\()?(\w+)', _ler("src/probes/core/base_trace.bpf.c"))
    assert len(sondas) > 60
    ligacao = _ler("src/probes/backend_core.py") + _ler("src/probes/selecao.py")
    de_32 = {nome[6:] for _s, nome in sondas if nome.startswith("si_32_")}
    sondas = [(s, nome) for s, nome in sondas if not nome.startswith("si_32_")]
    from src.probes.backend import ENTRADAS_DE_32_BITS
    assert de_32 == {programa for programa, _n in ENTRADAS_DE_32_BITS}
    assert de_32 == set(re.findall(r"^int si_32_(\w+)\(", _ler("src/probes/base_trace.c"), re.M))
    assert _sem_citacao({nome for _s, nome in sondas}, ligacao) == []
    for idioma in IDIOMAS:
        # The documents name some of them by the program (si_kp_vfs_read) and not by the function.
        docs = _docs(idioma)
        assert sorted({s.split("/")[-1] for s, _n in sondas if s.split("/")[-1] not in docs}) == []


def test_every_order_is_executed_by_the_agent(fontes):
    ordens = set(re.findall(r"^(CMD_[A-Z_]+)\s*=", fontes["src/core/commands.py"], re.M))
    assert len(ordens) > 5
    agente = fontes["src/controllers/daemon_controller.py"]
    assert sorted(o for o in ordens if not re.search(r"nome == %s\b" % o, agente)) == []


# ------------------------------------------------------------------------------
# OUTPUTS
# ------------------------------------------------------------------------------
def test_every_output_is_documented(fontes):
    from src.core import config_painel, destinos
    tipos = set(destinos.TIPOS) | {"taxii"}
    relatorios = set(re.findall(r"Item\(\"([a-z_-]+)\"", fontes["src/reports/catalogo.py"]))
    api = set(re.findall(r"PREFIXO \+ \"(/[a-z]+)", fontes["src/controllers/api_publica.py"]))
    assert len(relatorios) > 25 and len(api) > 2
    assert tipos - set(config_painel.CAMPOS_DO_DESTINO) == set()
    for idioma in IDIOMAS:
        docs = _docs(idioma)
        assert sorted(n for n in tipos | relatorios if "`%s`" % n not in docs) == []
        assert sorted(a for a in api if "/api/pub/v1" + a not in docs) == []


def test_the_map_sees_a_key_that_is_not_in_the_reference():
    fonte = {"src/core/novo.py": "def f(config):\n    d = (config.get('daemon') or {})\n    return d.get('chave_nova')\n"}
    completas, soltas = chaves_lidas(fonte)
    assert "daemon.chave_nova" in completas and soltas == {}
    assert not _coberta("daemon.chave_nova", _chaves_da_referencia("en"))
