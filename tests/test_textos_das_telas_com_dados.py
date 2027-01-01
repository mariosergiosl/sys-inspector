# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_textos_das_telas_com_dados.py
# DESCRIPTION: [F-531] [F-532] Screens that only show certain texts when there is data:
#              the hours of a day of the timeline, the compliance of a host with runs,
#              the notice of a capture signed with another key. They had Portuguese on the
#              English screen and words without accents on the Portuguese one.
#
#              Also the count of events of the list of one day, which read 9 million
#              events.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import html
import re
from contextlib import closing

import pytest

from src.controllers import server_controller as sc
from src.core import calendario, events_summary, i18n, standards
from src.core.events import EventStore

DADOS = {"cis", "sshd", "root", "aide", "Titulo da regra sshd_x", "sshd_x", "aide_y", "root_z", "ssg.xml", "oscap"}
SO_EM_PORTUGUES = re.compile(
    r"\b(nao|critico|alto|medio|baixo|achados?|eventos?|hora|dia|rodadas?|regras?|ultima|perfil|conteudo|violadas?|aprovadas?|"
    r"captura|chave|sem|desde|para|todos|todas|nenhuma?|cenario|deteccao|coletor|presente|arquivo)\b", re.I)


def _nos(pagina):
    """Text nodes and hints of the page, without scripts."""
    pagina = re.sub(r"<script\b.*?</script>|<code\b.*?</code>", "", pagina, flags=re.S)
    textos = re.split(r"<[^>]*>", pagina) + re.findall(r"(?:title|placeholder)='([^']*)'", pagina)
    return [html.unescape(x).strip() for x in textos if x.strip()]


def _conformidade():
    from src.core import scap
    antes = {"regras": {"sshd_x": "fail", "root_z": "pass"}, "detalhes": {}, "vistas": [],
             "contagem": {"pass": 1, "fail": 1}, "datastream": "ssg.xml", "cruzamentos": 0}
    agora = {"regras": {"sshd_x": "fail", "aide_y": "fail", "root_z": "fail"},
             "detalhes": {"sshd_x": {"s": "high", "t": "Titulo da regra sshd_x"}, "aide_y": {"s": "unknown"}},
             "vistas": ["sshd_x"], "contagem": {"pass": 2, "fail": 3, "notapplicable": 1, "notselected": 4},
             "datastream": "ssg.xml", "cruzamentos": 1}
    limpa = dict(antes, regras={"root_z": "pass"}, contagem={"pass": 1})
    paginas = []
    for resumos in ((agora, antes), (agora, agora), (limpa,)):
        rodadas = [{"id": n, "ts": 1000.0 - n, "perfil": "cis", "resumo": r} for n, r in enumerate(resumos)]
        paginas.append(sc.corpo_da_conformidade("a" * 8, rodadas, "cis", scap,
                                                coletas={"oscap": True, "conteudo-scap": True}))
    return "".join(paginas)


def _horas():
    eventos = [{"agent_uuid": "a", "type": "finding.raised", "severity": s, "subject": "x%d" % n,
                "corrected_ts": 1000.0 + n, "capture_id": 1}
               for n, s in enumerate(("Critical", "High", "Medium", "Low"))]
    return calendario.render_horas_achados(eventos, lambda h: "/timeline", 3)


def _dia_de_capturas():
    """Hours and list of a day whose captures carry every mark: changed, off the pattern, gap and scenario."""
    base = datetime.datetime(2026, 10, 9, 10, 0, 0).timestamp()
    achados = [{"Low": 1}] * 5 + [{"Critical": 1, "High": 2, "Medium": 3, "Low": 4}, {"Low": 1}]
    linhas = [{"id": n, "agent_uuid": "g", "captured_at": base + 60 * n + (7200 if n == 6 else 0),
               "collected_at": base + 60 * n + 8000, "capture_type": "chaos" if n == 5 else "full",
               "findings_summary": f} for n, f in enumerate(achados)]
    preparadas = calendario.preparar(linhas)
    assert any(c["mudou"] and c["fora_do_padrao"] for c in preparadas) and any(c["lacuna_antes"] for c in preparadas)
    return (calendario.render_horas(preparadas, lambda h: "/h", 10)
            + calendario.render_lista_do_dia(datetime.date(2026, 10, 9), preparadas, lambda x: "",
                                             lambda u, i: "/r/%d" % i, hora=None, link_hora=lambda h: "/h"))


@pytest.mark.parametrize("tela", [_conformidade, _horas, _dia_de_capturas])
def test_screen_with_data_is_whole_in_each_language(tela):
    paginas = {}
    try:
        for idioma in (i18n.EN, i18n.PT):
            i18n.definir(idioma)        # part of the text is chosen while the page is written
            paginas[idioma] = _nos(i18n.traduzir_html(tela(), idioma))
    finally:
        i18n.definir(i18n.PT)
    ingles = [x for x in paginas[i18n.EN]
              if x not in DADOS and SO_EM_PORTUGUES.search(x)]
    assert ingles == []
    portugues = paginas[i18n.PT]
    sem = re.compile(r"\b(nao|ultima|conteudo|dominios?|execucao|correcao|titulo|critico|medio|maximo|padrao|cenario|so|ha)\b(?!-scap)", re.I)
    assert [x for x in portugues if x not in DADOS and sem.search(x)] == []


@pytest.mark.parametrize("texto", [
    "a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de "
    "aprovacao do administrador",
    "chave nova declarada", "calendario de achados", "sessao/autenticacao",
    "detectada, sem cenario que a prove: 27", "exercitada, sem deteccao (lacuna medida): 0",
    "deteccao espera_por_inspetor v1.0: nao executado (falta: inspecao)",
    "coletor(es) nao executado(s): deteccao espera_por_inspetor v1.0; deteccao yara_arquivos v1.0",
    "Leva aos processos (PID 1,2,3,4) apontados pelos achados desta tecnica",
    "cancelado por plano de coleta, janela perdida antes da entrega",
    "a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de "
    "aprovacao do administrador.",
    "/run/x/reg (arquivo comum)"])
def test_loose_texts_seen_on_the_screens(texto):
    ingles = i18n.traduzir_texto(texto, i18n.EN)
    assert not SO_EM_PORTUGUES.search(ingles) and "plano" not in ingles, ingles
    portugues = i18n.traduzir_texto(texto, i18n.PT)
    assert not re.search(r"\b(nao|aprovacao|calendario|sessao|cenario|deteccao|inspecao|tecnica)\b", portugues), portugues


def test_list_of_collectors_can_be_translated_item_by_item():
    estado, texto = standards._medir_coletores({"collector_outcome": [
        {"coletor": "deteccao a v1.0", "situacao": "nao executado"},
        {"coletor": "deteccao b v1.1", "situacao": "nao executado"}]})
    assert estado == standards.ATENCAO
    assert i18n.traduzir_texto(texto, i18n.EN) == "collector(s) not run: detection a v1.0; detection b v1.1"


def test_tab_in_use_is_marked_with_the_class_that_has_a_style():
    from src.exporters import estilo_comum
    with open(estilo_comum.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
        estilo = f.read()
    for pagina in (sc.abas_capturas_e_eventos("eventos"),
                   sc.render_trechos([3, 0, 5, 0, 0, 1], 14, 2, lambda tr: "/timeline?trecho=%s" % tr),
                   sc.render_trechos([3, 0, 5, 0, 0, 1], 14, None, lambda tr: "/timeline?trecho=%s" % tr)):
        classes = re.findall(r"class='btn ([\w-]+)'", pagina)
        assert len(classes) == 1 and "a.%s{" % classes[0] in estilo.replace(",", "{"), classes


def test_hours_of_the_day_fit_in_the_window():
    fonte = open(calendario.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    assert ".cal-horas{display:grid;grid-template-columns:repeat(12,minmax(0,1fr))" in fonte


# ------------------------------------------------------------------------------
# [F-531] Count of the events
# ------------------------------------------------------------------------------
def test_count_of_events_comes_from_the_summary_and_is_the_same(tmp_path):
    loja = EventStore(str(tmp_path / "s.db"))
    loja.add([{"ts": 1000.0 + n, "agent_uuid": "a", "capture_id": n, "type": ("process.start", "file.write")[n % 2],
               "subject": "s%d" % n, "severity": None, "detail": {}} for n in range(9)])
    contado = loja.stats()
    assert contado == {"total": 9, "by_type": {"process.start": 5, "file.write": 4}}
    lidas = []
    original = loja._conn

    def espiao():
        conn = original()
        conn.set_trace_callback(lambda sql: lidas.append(sql))
        return conn
    loja._conn = espiao
    assert loja.stats() == contado
    assert not [s for s in lidas if re.search(r"FROM events\b(?!_)", s)], lidas
    # With events still outside the summary, the count goes back to the events.
    with closing(original()) as conn:
        events_summary.pedir_de_novo(conn)
        conn.commit()
    assert loja.stats() == contado


# ------------------------------------------------------------------------------
# [F-532] Weight of the whole day, sentences with a state or an instant inside
# ------------------------------------------------------------------------------
def _dia_com(quantas):
    base = datetime.datetime(2026, 10, 9, 17, 0, 0).timestamp()
    linhas = [{"id": n, "agent_uuid": "g", "captured_at": base + 36 * n, "collected_at": base + 36 * n + 1,
               "capture_type": "full", "findings_summary": {"Low": 1}} for n in range(quantas)]
    return datetime.date(2026, 10, 9), linhas


def _lista(quantas, hora):
    dia, linhas = _dia_com(quantas)
    return calendario.render_lista_do_dia(dia, calendario.preparar(linhas), lambda x: "", lambda u, i: "/r/%d" % i,
                                          hora=hora, link_hora=lambda h: "/h/%s" % h)


def test_whole_day_lists_part_of_each_group_and_says_where_the_rest_is():
    inteiro = _lista(60, None)
    limite = calendario.CAPTURAS_POR_GRUPO
    assert "60 capturas iguais" in inteiro
    # The links to the first and to the last capture of the group stay, besides the rows.
    assert "href='/r/%d'" % (limite - 1) in inteiro and "href='/r/%d'" % limite not in inteiro
    assert "href='/r/59'" in inteiro
    assert "Mais %d captura(s) neste grupo" % (60 - limite) in i18n.sem_acento(inteiro)
    da_hora = _lista(60, 17)
    assert all("href='/r/%d'" % n in da_hora for n in range(60))
    assert "neste grupo" not in da_hora
    assert "neste grupo" not in _lista(limite, None)


def test_instant_inside_a_sentence_separates_local_and_utc():
    assert re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\)$",
                    sc._instante_em_texto(1000.0))
    assert sc._instante_em_texto(None) == "sem data"


def test_vulnerability_without_cwe_follows_the_language():
    from src.exporters import visao_tres_camadas
    with open(visao_tres_camadas.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
        fonte = f.read()
    assert 't("CWE nao informado")' in fonte and 't("em uso, PID %s")' in fonte
    assert i18n.t("em uso, PID %s", i18n.EN) % "7" == "in use, PID 7"
    assert i18n.t("CWE nao informado", i18n.EN) == "CWE not stated"


def test_state_with_a_comma_does_not_leave_the_series_line_in_portuguese():
    molde = ("%s, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, "
             "elo preservado; %d delas em arquivo frio: %s), %d sem registro de custodia.")
    with open(sc.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
        fonte = f.read()
    assert "<b>Serie conferida agora:</b> %s<br>" in fonte
    # A break in the series is in bold on the screen, and the state itself has no markup.
    assert '("%s" if ok else "<b>%s</b>") % _esc(t(estado))' in fonte
    assert "<" not in "".join(sc.estado_da_serie(*c)[1] for c in ((False, 5, 0, 0), (True, 0, 0, 0), (True, 5, 0, 1)))
    linha = i18n.t(molde, i18n.EN) % (i18n.t("elos integros, com problema na gravacao", i18n.EN), 5, 0, 0, "none", 0)
    assert linha.startswith("links intact, with a problem at write time, 5 custody record(s)")


# ------------------------------------------------------------------------------
# [F-532] Seen on the screens while taking the captures of 2.1.0
# ------------------------------------------------------------------------------
def test_portuguese_texts_carry_their_accents():
    """A word written without accent here and with accent in another text of the catalogue is a slip."""
    certas = re.compile(r"\b(catalogo|concluida|conteiner|encerra-lo|indisponivel|inocenta-lo|tipico|trafego|"
                        r"remocao|inspecao|de pe|alcanca|relanca|comentario)\b|(?:^|, )integra\b|captura e feita|\bn\u00e3o e (?:aceito|declara)", re.I)
    assert [v for v in (i18n.t(k, i18n.PT) for k in i18n.INGLES) if certas.search(v)] == []


def test_break_of_the_series_follows_the_language():
    quebra = "<li>record 7391 does not link to the previous capture (expected previous_digest ab1, found cd2)</li>"
    portugues = i18n.traduzir_html(quebra, i18n.PT)
    assert "registro 7391 n\u00e3o se liga \u00e0 captura anterior (previous_digest esperado ab1, encontrado cd2)" in portugues
    assert i18n.traduzir_html(quebra, i18n.EN) == quebra


def test_count_of_packages_follows_the_language():
    from src.exporters import pagina_pacotes
    assert "pacote(s)" not in pagina_pacotes._JS and "data-modelo" in pagina_pacotes._JS
    assert i18n.t("%d de %d pacote(s)", i18n.EN) == "%d of %d package(s)"


def test_menu_of_the_executive_report_uses_the_whole_window():
    from src.exporters import html_report
    with open(html_report.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
        fonte = f.read()
    assert "padding:24px;max-width:960px}" not in fonte and "body>.si-menu{max-width:none" in fonte


def test_legend_of_the_calendar_is_a_single_block():
    """In a flex container each piece of the sentence became a column."""
    fonte = open(calendario.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    assert "cal-legenda cal-titulo'>%s<span>%s</span></div>" in fonte


def test_finding_of_the_comparison_and_collector_not_run_with_accents():
    """The title of a finding in the comparison and the collectors of the executive page came as stored."""
    from src.controllers import tela_comparacao
    from src.core.textos_do_agente import no_idioma
    achado = {"title": "Memoria gravavel e executavel em python3.6 (PID 20223)"}
    assert no_idioma(achado, "title", i18n.PT).startswith("Mem\u00f3ria grav\u00e1vel e execut\u00e1vel em")
    assert no_idioma(achado, "title", i18n.EN) != achado["title"]
    fonte = open(tela_comparacao.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    assert 'achado.get("title")' not in fonte
    assert i18n.traduzir_frase("deteccao espera_por_inspetor v1.0", i18n.PT).startswith("detec\u00e7\u00e3o ")


def test_menu_at_the_top_reaches_both_edges():
    """With a fixed width, the menu inside a page with margins ended before the edge and cut PT | EN."""
    from src.exporters import html_report, pagina_pacotes, visao_tres_camadas
    for modulo in (html_report, pagina_pacotes, visao_tres_camadas):
        with open(modulo.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
            assert re.search(r"body>\.si-menu\{[^}]*width:auto;margin:-", f.read()), modulo.__name__


def test_labels_of_the_report_written_in_english_are_in_the_catalogue():
    """Row labels, section headings and column titles of the report, read from the source."""
    from src.exporters import html_report, web_assets
    # The same word in both languages, an acronym or a piece of a longer sentence of the source.
    iguais = set("Agente Avaliado CPU CPU% FQDN Hostname Info Interfaces Kernel Nice PID RSS NEW Objeto Rotas ARP DNS "
                 "GW ID MD5 Container Namespaces Sys-Inspector LGPD Sudo/SSH Referencias Titulo".split())
    iguais |= {"NET ERR", "CIS Controls", "PCI DSS", "ARF: SHA-256", "ISO/IEC 27001:2022"}
    fora = set()
    for modulo in (html_report, web_assets):
        with open(modulo.__file__.replace(".pyc", ".py"), encoding="utf-8") as f:
            fonte = f.read()
        achados = re.findall(r"_campo\(\"([^\"]+)\"", fonte) + re.findall(
            r"<(?:h[1-6]|td class='ctx-lbl'|b|div class='sec-title')[^>]*>([A-Z][A-Za-z/() ]{2,60}):?<", fonte)
        for texto in (a.strip() for a in achados):
            if texto not in iguais and i18n._no_catalogo(texto, i18n.EN) is None:
                fora.add(texto)
    assert sorted(fora) == []


def test_subject_of_the_events_follows_the_language():
    """The subject written by the tool is translated; what is data of the host stays as it came."""
    from src.core.textos_do_agente import assunto_do_evento
    casos = [("kernel.observed", "arquivo zerado ou cortado: python3 /tmp/x (zerado)",
              "file emptied or truncated: python3 /tmp/x (emptied)"),
             ("kernel.observed", "arquivo apagado ou renomeado: rm arquivo dos dados", "file deleted or renamed: rm arquivo dos dados"),
             ("finding.raised", "Modulo de kernel carregado fora do boot: bridge", "Kernel module loaded outside boot: bridge"),
             ("host.signal", "arquivo vigiado sumiu: /etc/passwd", "watched file is gone: /etc/passwd"),
             ("host.signal", "gatilho dos vitais: /var com 96% ocupado (limiar 95%)", "vitals trigger: /var 96% full (threshold 95%)"),
             ("process.start", "captura 10", "captura 10"), ("log.journald", "cron: arquivo sumiu", "cron: arquivo sumiu")]
    for tipo, assunto, esperado in casos:
        assert assunto_do_evento({"type": tipo, "subject": assunto}, i18n.EN) == esperado
    encerrado = {"type": "inferred.series", "subject": "captura 10", "detail": {"pid": 7}}
    assert assunto_do_evento(encerrado, i18n.EN) == "captura 10"
    assert assunto_do_evento({"type": casos[2][0], "subject": casos[2][1]}, i18n.PT).startswith("M\u00f3dulo de kernel")


def test_priority_of_the_packages_and_of_the_standards_in_the_language():
    """The internal key of the priority (planejar) and the missing signature came raw on the screen."""
    from src.exporters import pagina_pacotes, visao_tres_camadas
    linha = {"nome": "a", "versao": "1", "arch": "x", "fornecedor": "f", "chave": "", "licenca": "", "pids": [],
             "n_proc": 0, "escuta": [], "cves": [("CVE-2026-1", "planejar", None)]}
    tela = i18n.traduzir_html(pagina_pacotes._linha_html(linha, "/agent/u"), i18n.EN)
    assert "sem assinatura" not in tela and ">planejar<" not in tela
    assert '_pilula(l.get("prioridade")' not in open(
        visao_tres_camadas.__file__.replace(".pyc", ".py"), encoding="utf-8").read()


def test_counts_of_a_busy_hour_are_not_cut():
    """The last count of the hour was cut at the edge of the cell: 373 was read as 37."""
    from src.core import calendario
    assert ".cal-hora .cal-faixa{flex-wrap:wrap;height:auto}" in calendario.CSS


def test_heading_of_the_result_does_not_widen_the_command_log():
    """The long heading pushed the table of the commands past the margin of the page."""
    from src.controllers import server_controller as srv
    with open(srv.__file__.replace(".pyc", ".py"), encoding="utf-8") as arquivo:
        fonte = arquivo.read()
    assert "Resultado e para onde" not in fonte and "<th>Resultado</th></tr></thead><tbody>" in fonte
    assert "<div style='margin-top:4px;display:flex;flex-wrap:wrap'>\"\n" in fonte


def test_every_command_has_its_description_in_the_log():
    """The command of the plan showed "Acao sem descricao nesta versao" as its hint."""
    import re
    from src.controllers import server_controller as srv
    from src.core import commands
    with open(srv.__file__.replace(".pyc", ".py"), encoding="utf-8") as arquivo:
        fonte = arquivo.read()
    bloco = re.search(r"\n        ACOES = \{(.*?)\n        \}", fonte, re.S).group(1)
    comandos = set(v for n, v in vars(commands).items() if n.startswith("CMD_") and isinstance(v, str))
    assert comandos and comandos <= set(re.findall(r'^            "(\w+)": \(', bloco, re.M))


def test_description_of_a_marked_module_in_the_language():
    """The line of each kernel module came in Portuguese on the English report."""
    from src.core.textos_do_agente import descricao_do_modulo
    linha = ("vboxsf [O, E]; carregado no boot (2026-12-23 21:53:47, +1s); arquivo /lib/x.ko; confere com o modulo na "
             "memoria (srcversion); sha256 ab; pacote: nenhum pacote o possui; assinatura: sem assinatura")
    assert descricao_do_modulo(linha, i18n.EN) == (
        "vboxsf [O, E]; loaded at boot (2026-12-23 21:53:47, +1s); file /lib/x.ko; matches the module in memory "
        "(srcversion); sha256 ab; package: no package owns it; signature: unsigned")
    assert "m\u00f3dulo na mem\u00f3ria" in descricao_do_modulo(linha, i18n.PT)


def test_module_loaded_at_boot_has_no_negative_distance(monkeypatch):
    """The rounding of the boot instant gave "+-1s"."""
    from src.collectors import rootkit
    monkeypatch.setattr(rootkit, "modulos_em_sysfs", lambda raiz="": {"x": {"data_da_pasta": 1000}})
    monkeypatch.setattr(rootkit, "_boot_time", lambda raiz="": 1001)
    assert rootkit._quando_carregou("x").endswith(", +0s)")


def test_labels_of_the_probes_and_of_the_icons_in_portuguese():
    """The detail of a process and the legend of the icons came in English on the Portuguese report."""
    from src.core.badges import TAG_MAP
    from src.exporters.html_report import _PROBE_SIGNAL_ROWS
    rotulos = [linha[1] for linha in _PROBE_SIGNAL_ROWS] + [icone[2] for icone in TAG_MAP.values()]
    # io_uring and userfaultfd are names of the kernel.
    soltos = [r for r in rotulos if r not in i18n.ROTULOS_EM_INGLES and r not in i18n.INGLES
              and i18n.sem_acento(r) not in i18n.INGLES and r != "io_uring / userfaultfd"]
    assert soltos == []


def test_values_that_were_equal_in_the_two_languages():
    """Found by comparing each page in the two languages: these texts did not change."""
    for portugues, ingles in (("novos 1125", "new 1125"), ("admin (plano 5)", "admin (plan 5)"),
                              ("encerrado", "finished"), ("3 vizinho(s)", "3 neighbor(s)"), ("Marcas", "Marks")):
        assert i18n.traduzir_html("<b>%s</b>" % portugues, i18n.EN) == "<b>%s</b>" % ingles
    for ingles, portugues in (("Exited (code 0)", "Encerrado (c\u00f3digo 0)"), ("12 pass", "12 aprovadas"),
                              ("Sudo:No / SSH:Yes", "Sudo: n\u00e3o / SSH: sim")):
        assert i18n.traduzir_html("<b>%s</b>" % ingles, i18n.PT) == "<b>%s</b>" % portugues


def test_reasons_of_a_process_in_the_language():
    """The reasons of a marked process came in English on the Portuguese report and on the comparison."""
    from src.exporters.html_report import _ICONE_POR_TRECHO_DO_MOTIVO
    for ingles, portugues in (
            ("Executed from unsafe path: /tmp/x [+4]", "Executado de caminho inseguro: /tmp/x [+4]"),
            ("Process is ZOMBIE/DEFUNCT. Parent: 12", "Processo zumbi (defunct). Processo pai: 12"),
            ("... and 7 more unique blocked targets.", "... e mais 7 destinos bloqueados.")):
        assert i18n.traduzir_html("<b>%s</b>" % ingles, i18n.PT) == "<b>%s</b>" % portugues
        assert i18n.traduzir_html("<b>%s</b>" % ingles, i18n.EN) == "<b>%s</b>" % ingles
    # The icon stays out of the node of the text: two symbols before it are not a frame of a label.
    with open("src/exporters/html_report.py", encoding="utf-8") as arquivo:
        assert "&bull; {prefixo}<span>{_rot(r)}</span>" in arquivo.read()
    # Every reason with an icon has its text in the catalogue.
    textos = list(i18n.FRASES_EM_INGLES) + list(i18n.ROTULOS_EM_INGLES)
    faltam = [trecho for trecho, _tag in _ICONE_POR_TRECHO_DO_MOTIVO if not any(trecho in x for x in textos)]
    assert faltam == []


def test_letters_of_the_severities_follow_the_language():
    """The strip of the calendar showed A and B (alta, baixa) on the English screen."""
    from src.core import calendario
    composicao = {"High": 15, "Low": 3}
    try:
        i18n.definir(i18n.EN)
        ingles = calendario._faixa(composicao) + i18n.traduzir_html(calendario.resumo_das_siglas(), i18n.EN)
        i18n.definir(i18n.PT)
        portugues = calendario._faixa(composicao) + calendario.resumo_das_siglas()
    finally:
        i18n.definir(i18n.PT)
    assert ">H15<" in ingles and ">L3<" in ingles and "H15 is 15 high findings" in ingles
    assert ">H</b> high" in ingles and ">L</b> low" in ingles
    assert ">A15<" in portugues and ">B3<" in portugues and ">A</b> alto" in portugues


def test_count_of_processes_in_the_language():
    """The count beside the search came half in Portuguese on the English report."""
    from src.exporters import web_assets
    chave = "Exibindo __V__ de __T__ processos"
    assert "'%s'" % chave in open(web_assets.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    script = "<script>x = '%s';y = 'atualizado as ' + z;</script>" % chave
    assert i18n.traduzir_html(script, i18n.EN) == (
        "<script>x = 'Showing __V__ of __T__ processes';y = 'updated at ' + z;</script>")


def test_origin_of_the_key_in_words():
    """The Portuguese custody screen showed "tofu", the stored value of the first registration."""
    from src.controllers.server_controller import _resumo_valor_probatorio
    chave = {"impressao": "sha256:abc", "origem": "tofu", "registrada_em": 1700000000.0, "anteriores": {}}
    texto = _resumo_valor_probatorio(chave, {}, {})
    assert "tofu" not in texto and "primeiro contato" in texto
