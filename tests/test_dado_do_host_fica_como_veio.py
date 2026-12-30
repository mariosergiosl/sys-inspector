# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_dado_do_host_fica_como_veio.py
# DESCRIPTION: [F-845] What comes from the host shows on the screen as it came, in both languages,
#              even when it is a word of the catalogue.
#
# WHY: traduzir_html translates every text that is a whole key. Until 2026-12-30 the account
#      "administrador" showed as "administrator" in the English report and "seguranca" as
#      "seguran\xe7a" in the Portuguese one: the analyst read the name of an account that the host
#      does not have. The value now goes through i18n.esc(), which marks it, and only the text of
#      the product goes through esc_rotulo().
#
#      Each field is filled with a catalogue word and then with the same word with the last
#      letter changed, which no catalogue has. The two pages must differ only in that letter.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import copy
import glob
import html
import io
import json
import os
import re
import threading
import time
from http.server import HTTPServer

import pytest

from src.core import i18n
from tests.test_i18n_en_sem_vazamento import UUID, _Ctl

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDIOMAS = (i18n.EN, i18n.PT)
# Words of the catalogue that change on the screen of each language.
TITULO = "Scheduled task runs from an unsafe path: %s"
PALAVRA = {i18n.EN: "administrador", i18n.PT: "seguranca"}


@pytest.fixture(autouse=True)
def _volta_ao_portugues():
    yield
    i18n.definir(i18n.PT)


def _neutra(palavra):
    return palavra[:-1] + "q"


# ------------------------------------------------------------------------------
# The mark
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("idioma", IDIOMAS)
@pytest.mark.parametrize("valor", [
    "administrador", "analista", "conteiner", "mineracao", "regiao", "seguranca", "usuario", "achados",
    "Linha do tempo", "nao informado", "conta de seguranca"])
def test_value_equal_to_a_key_stays_as_it_came(idioma, valor):
    i18n.definir(idioma)
    pagina = "<td title='%s'>%s</td><td>PID 7: %s</td>" % ((i18n.esc(valor),) * 3)
    for _vez in range(2):               # a fragment is translated on its own and again inside the page
        pagina = i18n.traduzir_html(pagina)
        assert html.unescape(pagina) == "<td title='%s'>%s</td><td>PID 7: %s</td>" % ((valor,) * 3)


def test_the_label_around_the_value_is_still_translated():
    i18n.definir(i18n.EN)
    nos = html.unescape(i18n.traduzir_html(
        "<p>%s</p><b>seguranca</b>" % (i18n.t("Aprovada ou cadastrada por: %s", i18n.PT).replace(
            "\xe7", "c") % i18n.esc("administrador"))))
    assert "administrador" in nos and "Aprovada" not in nos and "<b>security</b>" in nos


def test_host_data_cannot_forge_the_mark():
    i18n.definir(i18n.EN)
    falso = "&#0115;eguranc&#0097;"
    assert html.unescape(i18n.traduzir_html("<td>%s</td>" % i18n.esc(falso))) == "<td>%s</td>" % falso
    assert "\ue0000\ue001" in html.unescape(i18n.traduzir_html(
        "<td>\ue0000\ue001 %s</td>" % i18n.esc("seguranca")))


def test_sign_of_the_placeholder_in_the_data_does_not_break_the_page():
    i18n.definir(i18n.EN)
    pagina = "<td>Aprovada ou cadastrada por: \ue0009\ue001 %s</td>" % i18n.esc("seguranca")
    assert html.unescape(i18n.traduzir_html(pagina)).endswith("\ue0009\ue001 seguranca</td>")


def test_spaces_and_control_characters_at_the_ends_stay():
    i18n.definir(i18n.EN)
    for valor in (" seguranca\n", "\x85seguranca", "\tseguranca "):
        seguro = i18n.esc(valor)
        assert seguro == valor.replace("seguranca", "&#0115;eguranc&#0097;")
        assert i18n.traduzir_html("<td>%s</td>" % seguro) == "<td>%s</td>" % seguro


@pytest.mark.parametrize("valor", ["<script>x</script>", "a'b\"c&d", "seguranca'<b>", "", None, 7])
def test_escape_is_the_same_as_before(valor):
    texto = "" if valor is None else str(valor)
    seguro = i18n.esc(valor)
    assert html.unescape(seguro) == texto
    assert not re.search(r"[<>'\"]", seguro)
    assert not re.search(r"[<>'\"]", i18n.esc_rotulo(valor))


def test_label_is_translated_and_missing_value_becomes_the_label():
    i18n.definir(i18n.EN)
    assert i18n.esc_rotulo("seguranca") == "security"
    assert html.unescape(i18n.esc_ou("administrador", "nao informado")) == "administrador"
    assert i18n.esc_ou("", "nao informado") == i18n.esc_ou(None, "nao informado") == "not informed"


# ------------------------------------------------------------------------------
# Pages of a capture
# ------------------------------------------------------------------------------
def _captura(v):
    """A capture with every text that the host controls equal to `v`."""
    no = {"ppid": 1, "cmd": v, "uid": 1000, "username": v, "exe_path": v, "md5": v, "login_user": v, "is_new": True,
          "container_id": v, "cgroups": [v], "context_tags": ["SSH"], "libs": [v], "open_files": [v],
          "connections": [v], "accepted": [v], "file_metadata": {v: v}, "ns_lidos": ["pid"],
          "network_drops_details": {v: 3}, "cpu_usage_pct": 1.0, "anomaly_score": 8, "exec_args": v}
    achado = {"title": TITULO % v, "severity": "High", "source": "ebpf",
              "description": "", "target": v, "object": v, "pid": 300, "mitre": ["T1059.004"],
              "confidence": "provavel",
              "evidence": {"path": v, "user": v, "cmdline": v, "files": [v, v], "meta": {"path": v},
                           "regions": [{"path": v, "perms": v}], "container": v, "unit": v, "package": v},
              "custody": {"level": "metadata", "sha256": "ab" * 32, "copy_path": v}}
    return {
        "os": {"hostname": v, "fqdn": v, "hostnames": [v], "os_pretty_name": v, "kernel": v, "distro": v},
        "hw": {"cpu": v}, "net": {"interfaces": [{"name": v, "ip": "192.0.2.7", "mac": v}], "gateway": v, "dns": [v],
                                  "arp": [{"ip": "192.0.2.8", "mac": v, "iface": v}],
                                  "routes": [{"dest": v, "gateway": v, "iface": v}], "promiscuous": [v]},
        "storage": {"mounts": {v: {"name": v, "mountpoint": v, "fstype": v, "model": v}},
                    "roots": [{"name": v, "model": v, "type": "disk", "size": 1, "serial": v,
                               "children": [{"name": v, "type": "part", "fstype": v, "mountpoint": v, "uuid": v}]}]},
        "generated": "2026-12-30 10:00", "agent_uuid": UUID, "findings": [achado],
        "packages": {"manager": "rpm", "fields": ["name", "version", "release", "arch", "vendor", "license"],
                     "items": [[v, v, "1", v, v, v]]},
        "logs_do_host": {"entradas": [{"ts": 1000.0, "fonte": "journald", "programa": v, "unidade": v, "ident": v,
                                       "mensagem": v, "pid": 300}], "fontes": {"journald": {"estado": "lido"}}},
        "eventos_entre_capturas": {"modo": "leve", "desde": 900.0, "ate": 1000.0, "registros": [
            {"ts": 950.0, "tipo": "exec", "pid": 77, "comm": v, "arquivo": v, "args": v, "executavel": v}]},
        "processes": {"1": dict(no, ppid=0, cmd="/sbin/init", uid=0), "300": no,
                      "301": dict(no, ppid=300, deleted_binary=True)},
    }


def _paginas(captura):
    from src.collectors.process_tree import ProcessNode, ProcessTree
    from src.core.entrada_do_agente import reconstruir_arvore
    from src.exporters import html_report as R
    from src.exporters.pagina_pacotes import gerar_pagina_pacotes
    from src.exporters.visao_tres_camadas import gerar_visao_tres_camadas
    import tempfile
    arvore = reconstruir_arvore(captura, ProcessTree, ProcessNode)
    for no in arvore.nodes.values():
        no.username = captura["processes"][str(no.pid)]["username"]
    pasta = tempfile.mkdtemp()
    arquivo = os.path.join(pasta, "r.html")
    try:
        assert R.generate_report(captura, arvore, arquivo, "teste")
        with io.open(arquivo, encoding="utf-8") as f:
            relatorio = f.read()
    finally:
        os.path.exists(arquivo) and os.unlink(arquivo)
        os.rmdir(pasta)
    return {"relatorio": relatorio,
            "detalhe": R.detalhe_de_um_processo(captura, arvore, 300),
            "executivo": R.gerar_relatorio_executivo(captura, arvore, "teste"),
            "pacotes": gerar_pagina_pacotes(captura, "teste", UUID, 1),
            "tres camadas": gerar_visao_tres_camadas(captura, "teste")}


def _diferenca(com_palavra, com_neutra, palavra):
    """First piece where the two pages differ in more than the last letter of the word, or None."""
    neutra = _neutra(palavra)
    a = html.unescape(i18n.traduzir_html(com_palavra or ""))
    b = html.unescape(i18n.traduzir_html(com_neutra or ""))
    # Clock and counters change between the two requests.
    a, b = re.sub(r"\d+", "0", a), re.sub(r"\d+", "0", b)
    assert neutra in b, "the value does not show on the page"
    for x, y in ((neutra, palavra), (neutra.upper(), palavra.upper()), (neutra.capitalize(), palavra.capitalize())):
        b = b.replace(x, y)
    return next(((x[:200], y[:200]) for x, y in zip(a.split("<"), b.split("<")) if x != y), None)


@pytest.mark.parametrize("idioma", IDIOMAS)
@pytest.mark.parametrize("pagina", ["relatorio", "detalhe", "executivo", "pacotes", "tres camadas"])
def test_page_of_a_capture_keeps_what_the_host_wrote(idioma, pagina):
    """FAILS on 8b4ce92."""
    i18n.definir(idioma)
    palavra = PALAVRA[idioma]
    com, sem = _paginas(_captura(palavra)), _paginas(_captura(_neutra(palavra)))
    assert _diferenca(com[pagina], sem[pagina], palavra) is None


# ------------------------------------------------------------------------------
# Screens of the server
# ------------------------------------------------------------------------------
class _CtlComDados(_Ctl):
    def decrypt(self, bundle):
        try:
            return json.loads(bundle)
        except (TypeError, ValueError):
            return None


OUTRO = "7daf4613-bb13-46b2-b208-69b651fc1070"
AGORA = time.time()


def _servidor(pasta, v):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    ctl = httpd.controller = _CtlComDados(str(pasta))
    ids = []
    for uuid in (UUID, OUTRO):
        for n in (0, 1):
            captura = _captura(v)
            captura["timestamp"] = AGORA - 7200 + 3600 * n
            captura["agent_uuid"] = uuid
            if n:
                captura["processes"]["302"] = copy.deepcopy(captura["processes"]["300"])
            ids.append(ctl.db.insert_snapshot(json.dumps(captura), agent_uuid=uuid,
                                              custody={"digest": "%064x" % (n + 1), "previous_digest": None},
                                              findings_summary={"High": 1}))
        ctl.db.set_agent_labels(uuid, {"ambiente": v, "dono": v, "criticidade": "alta"})
        # After the captures: the first one creates the agent, still without a name.
        ctl.db.update_agent_status(uuid, "online", hostname=v, ip="192.0.2.10", os_info=v, fqdn=v)
    ctl.events.add([
        {"ts": AGORA - 500 + n, "type": tipo, "agent_uuid": UUID, "severity": "High",
         # The subject of a finding is its title, a sentence of the tool with the value inside.
         "subject": v if tipo in ("process.start", "file.change") else TITULO % v,
         "detail": {"pid": 300, "ppid": 1, "user": v, "target": v}, "capture_id": ids[0]}
        for n, tipo in enumerate(("process.start", "file.change", "persistence.created", "finding.raised"))])
    ctl.commands.enqueue(UUID, "collect", {"duration": 15}, requested_by=v)
    httpd.ids = ids
    th = threading.Thread(target=httpd.serve_forever)
    th.daemon = True
    th.start()
    return httpd


@pytest.fixture(scope="module", params=IDIOMAS)
def par_de_servidores(request, tmp_path_factory):
    palavra = PALAVRA[request.param]
    par = [_servidor(tmp_path_factory.mktemp("si"), v) for v in (palavra, _neutra(palavra))]
    try:
        yield request.param, palavra, par
    finally:
        for httpd in par:
            httpd.shutdown()
            httpd.server_close()


def _pega(httpd, caminho, idioma):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=60)
    c.request("GET", caminho, headers={"Cookie": "si_lang=%s" % idioma})
    r = c.getresponse()
    corpo = r.read().decode("utf-8", "replace")
    c.close()
    assert r.status == 200, (caminho, r.status, corpo[:300])
    return corpo


ROTAS = ["/", "/timeline?min=1440", "/calendario", "/queue", "/log", "/custodia", "/custodia/{u}", "/conformidade",
         "/agent/{u}", "/executivo/{u}", "/pacotes/{u}", "/history/{u}", "/diff/{u}?a={a}&b={b}", "/relatorios",
         "/calendario?agent={u}", "/timeline?agent={u}&min=1440"]


@pytest.mark.parametrize("rota", ROTAS)
def test_screen_of_the_server_keeps_what_the_host_wrote(par_de_servidores, rota):
    """FAILS on 8b4ce92."""
    idioma, palavra, par = par_de_servidores
    i18n.definir(idioma)
    com, sem = [_pega(s, rota.format(u=UUID, a=s.ids[0], b=s.ids[1]), idioma) for s in par]
    assert _diferenca(com, sem, palavra) is None


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_audit_screen_keeps_the_names_someone_typed(idioma, tmp_path, monkeypatch):
    """The detail is a name in some actions and a sentence of the server in the others. FAILS on 8b4ce92."""
    from src.controllers import painel_acesso
    from src.core.acessos import RegistroDeAcessos
    palavra, corpos = PALAVRA[idioma], []

    class Ctl(object):
        acessos = RegistroDeAcessos(str(tmp_path / "a.db"))

    class H(object):
        path = "/admin/acessos"

        def _pagina(self, titulo, corpo, voltar="/"):
            return corpo
    for acao, detalhe in (("usuario desativado", palavra), ("token de registro criado", palavra),
                          ("login", "limite de tentativas do endereco")):
        Ctl.acessos.registrar(palavra, "192.0.2.1", "", acao, None, None, tipo="administracao", resultado="ok",
                              detalhe=detalhe, perfil="admin")
    monkeypatch.setattr(painel_acesso, "_html", lambda h, cod, corpo: corpos.append(corpo))
    i18n.definir(idioma)
    painel_acesso.tela_acessos(H(), Ctl(), {"perfil": "admin", "usuario": "a"})
    pagina = html.unescape(i18n.traduzir_html(corpos[0]))
    assert pagina.count("<td>%s</td>" % palavra) == 5       # three accounts and two details
    assert ("limit of attempts of the address" in pagina.lower()) == (idioma == i18n.EN)


# ------------------------------------------------------------------------------
# Guards of the source
# ------------------------------------------------------------------------------
def test_every_screen_uses_the_one_escape():
    """An escape of its own in a screen would leave the data without the mark."""
    proprios = []
    for pasta in ("controllers", "exporters"):
        for caminho in glob.glob(os.path.join(RAIZ, "src", pasta, "*.py")):
            with io.open(caminho, encoding="utf-8") as f:
                fonte = f.read()
            for m in re.finditer(r"def _esc\(|\bhtml(?:_lib)?\.escape\(", fonte):
                proprios.append("%s:%d" % (os.path.basename(caminho), fonte.count("\n", 0, m.start()) + 1))
    # The two of web_assets.py write constants of src/core/badges.py when the module loads.
    assert [p for p in proprios if not p.startswith("web_assets.py")] == []


_ABERTO = re.compile(r"""\s([\w-]+)=(['"])(?:(?!\2)[^<>])*$""")


def _modelo(no):
    """(text with \\x01 in the place of each value, values) of a % format or of an f-string."""
    if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Mod):
        texto = getattr(no.left, "value", getattr(no.left, "s", None))
        if isinstance(texto, str):
            args = list(no.right.elts) if isinstance(no.right, ast.Tuple) else [no.right]
            return re.sub(r"%(?:%|[-0-9.]*[a-zA-Z])", lambda m: "%" if m.group(0) == "%%" else "\x01", texto), args
    if isinstance(no, ast.JoinedStr):
        partes = [(getattr(v, "value", getattr(v, "s", None)), isinstance(v, ast.FormattedValue)) for v in no.values]
        return "".join("\x01" if dado else str(v) for v, dado in partes), [v for v, dado in partes if dado]
    return "", []


def test_translated_label_never_goes_in_an_attribute_that_a_script_reads():
    """The filters compare data-sev="Critical"; translated, it would match nothing."""
    achados = []
    for caminho in glob.glob(os.path.join(RAIZ, "src", "*", "*.py")):
        with io.open(caminho, encoding="utf-8") as f:
            arvore = ast.parse(f.read())
        for no in ast.walk(arvore):
            modelo, args = _modelo(no)
            lugares = [i for i, c in enumerate(modelo) if c == "\x01"]
            if len(lugares) != len(args):
                continue
            for lugar, a in zip(lugares, args):
                if isinstance(a, ast.Call) and getattr(a.func, "id", "") in ("_rot", "_esc_ou", "esc_rotulo", "esc_ou"):
                    m = _ABERTO.search(modelo[:lugar])
                    # data-mudo is the question that the confirmation window shows.
                    if m and m.group(1) not in ("title", "placeholder", "aria-label", "data-mudo"):
                        achados.append("%s:%d %s" % (os.path.basename(caminho), a.lineno, m.group(1)))
    assert achados == []
