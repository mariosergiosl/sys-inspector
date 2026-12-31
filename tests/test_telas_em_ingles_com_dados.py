# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_telas_em_ingles_com_dados.py
# DESCRIPTION: The server screens in English with a database that has hosts,
#              captures, findings, events and commands.
#
# WHY: On 2026-12-22 the 26 English screenshots of 2.0.3 showed Portuguese on the
#      timeline (month, weekdays), the calendar, the queue, the log, the scenarios,
#      the sources, custody, compliance, comparison and the account screen. The
#      check of the screens ran with an empty database, where those texts never
#      show, and did not visit /custodia, /conformidade, /diff and /conta.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html as _html
import io
import json
import re
import threading
import time
from http.server import HTTPServer

import pytest

from src.core import i18n
from tests.test_i18n_en_sem_vazamento import PORTUGUES, UUID, _Ctl, _get_en, _inventario, _sem_dado
from tests.test_login_perfis_e_certificados import _login, _pedido
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)

AGORA = time.time()

# Words the base list does not have and that only show with data: month and weekday
# names of the calendar, and the counters of the calendar, queue and log.
PORTUGUES_AMPLO = PORTUGUES | {
    "janeiro", "fevereiro", "marco", "abril", "maio", "junho", "julho", "agosto", "setembro",
    "outubro", "novembro", "dezembro", "seg", "ter", "qua", "qui", "sex", "sab", "dom", "hoje",
    "mudaram", "lacuna", "lacunas", "eventos", "novos", "novas", "aguardando", "processadas",
    "falhas", "solicitante", "concluida", "entregue", "obtida", "baixado", "dia", "dias", "atual",
    "apareceram", "alterados", "sumiram", "ligar", "criar", "segundo", "fator", "integra", "elo",
    "lapide", "rompida", "confere", "conferidos", "registros", "ponto", "desvio", "horas",
    "clique", "arquivo", "gravado", "apagado", "iniciou", "terminou", "conexao", "rede", "sessao",
    "executado", "ocioso", "sondas", "visto", "hora", "risco", "aconteceu", "arvore", "fonte",
    "comparar", "cadeia", "fila", "pacote", "olhar", "espera", "duracao", "solicitante", "cancelar",
    "serie", "rupturas", "conferida", "gravacao", "perfis", "regras", "confianca", "requisito",
    "normas", "pedem", "carimbo", "volatilidade", "indicio", "investigar", "contexto", "selos",
    "legenda", "sincronia", "adulteracao", "alteracao", "minima", "referencias", "informativas",
    "entrada", "ativa", "travada", "filtro", "curto", "proprio", "mes",
    # [F-508] Event row, repeated event and reading of the sequence on the timeline.
    "filho", "mais", "sequencia", "isolados", "afirmacoes", "vezes",
}


def vazamentos(pagina):
    """
    (origin, text) of each interface text with a Portuguese word, by the wider list. Text in
    <em> is a literal quote of a standard (the Brazilian CPP and LGPD are quoted in Portuguese).
    """
    sem = re.sub(r"(?is)<(script|style|code|pre|textarea|em)\b.*?</\1\s*>", " ", pagina)
    sem = re.sub(r"(?s)<!--.*?-->", " ", sem)
    textos = [(m.group(2), "attr") for m in re.finditer(
        r"""\s(?:title|placeholder|aria-label)=(['"])(.*?)\1""", sem, re.S)]
    textos += [(p, "texto") for p in re.split(r"<[^>]*>", sem) if p.strip()]
    achados = []
    for texto, origem in textos:
        limpo = _sem_dado(_html.unescape(texto))
        palavras = set(re.findall(r"[a-z]+", i18n.sem_acento(limpo).lower()))
        if palavras & PORTUGUES_AMPLO:
            achados.append((origem, " ".join(limpo.split())))
    return achados


class _CtlComDados(_Ctl):
    """The empty-database controller, with captures readable without a key."""

    def decrypt(self, bundle):
        try:
            return json.loads(bundle)
        except (TypeError, ValueError):
            return None


def _captura(segundos_atras, extra_titulo=""):
    dados = _inventario()
    dados["timestamp"] = AGORA - segundos_atras
    dados["findings"] = [dict(f) for f in dados["findings"]]
    if extra_titulo:
        dados["findings"].append({"title": extra_titulo, "severity": "High", "source": "persistence"})
    return dados


def _popular(ctl):
    db = ctl.db
    db.update_agent_status(UUID, "online", hostname="lab", ip="192.0.2.10",
                           os_info="SUSE Linux Enterprise Server 16.0", fqdn="lab.test")
    ids = []
    for atras, extra in ((7200, ""), (600, "Scheduled task runs from an unsafe path: /tmp/x")):
        dados = _captura(atras, extra)
        ids.append(db.insert_snapshot(json.dumps(dados), agent_uuid=UUID,
                                      custody={"digest": "%064x" % (atras,), "previous_digest": None},
                                      findings_summary={"Critical": 1, "High": 1 + bool(extra)}))
    ctl.events.add([
        {"ts": AGORA - 3600, "type": "process_start", "agent_uuid": UUID, "subject": "/tmp/x/run.sh",
         "detail": {"pid": 300}, "severity": "High", "capture_id": ids[0]},
        {"ts": AGORA - 500, "type": "file_change", "agent_uuid": UUID, "subject": "/etc/ld.so.preload",
         "detail": {}, "severity": "Critical", "capture_id": ids[1]},
    ])
    # [F-508] Persistence right after the process in /tmp (the reading of the sequence, twice) and
    # the same event three times with user and parent (the repeated row). Until then the test
    # database had none of the three, and their texts stayed Portuguese on the English timeline.
    ctl.events.add([
        {"ts": AGORA - 3600, "type": "process.start", "agent_uuid": UUID, "subject": "/tmp/x/run.sh",
         "detail": {"pid": 301}, "severity": "High", "capture_id": ids[0]}] + [
        {"ts": AGORA - 3595 + n, "type": "persistence.created", "agent_uuid": UUID,
         "subject": "/etc/cron.d/x", "detail": {}, "severity": "High", "capture_id": ids[n]}
        for n in range(2)] + [
        {"ts": AGORA - 3500 + n, "type": "process.start", "agent_uuid": UUID, "subject": "/usr/bin/curl",
         "detail": {"pid": 400, "ppid": 300, "user": "root"}, "severity": "Low", "capture_id": ids[0]}
        for n in range(3)])
    ctl.commands.enqueue(UUID, "collect", {"duration": 15}, requested_by="admin")
    ctl.commands.enqueue(UUID, "chaos", {"duration": 60}, requested_by="admin")
    return ids


@pytest.fixture
def servidor_com_dados(tmp_path):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _CtlComDados(str(tmp_path))
    httpd.ids = _popular(httpd.controller)
    th = threading.Thread(target=httpd.serve_forever)
    th.daemon = True
    th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


ROTAS = ["/", "/timeline", "/timeline?min=1440", "/calendario", "/queue", "/log", "/cenarios", "/fontes",
         "/conformidade", "/conformidade/{u}", "/custodia", "/custodia/{u}", "/diff/{u}?a={a}&b={b}",
         "/agent/{u}", "/executivo/{u}", "/normas/{u}", "/pacotes/{u}", "/history/{u}"]


@pytest.mark.parametrize("rota", ROTAS)
def test_tela_com_dados_sem_portugues(servidor_com_dados, rota):
    """FAILS on 2.0.3 for the timeline, calendar, queue, log, custody, compliance, comparison and account."""
    a, b = servidor_com_dados.ids
    caminho = rota.format(u=UUID, a=a, b=b)
    status, corpo = _get_en(servidor_com_dados, caminho)
    assert status == 200, (caminho, status, corpo[:300])
    assert vazamentos(corpo) == [], caminho


@pytest.mark.parametrize("rota", ["/executivo/{u}", "/normas/{u}", "/pacotes/{u}"])
def test_tela_de_uma_captura_tem_o_menu(servidor_com_dados, rota):
    """[F-532] FAILS on 99b38f4 for standards and packages, which only had the way back to the report."""
    _s, corpo = _get_en(servidor_com_dados, rota.format(u=UUID))
    assert corpo.count("<nav class='si-menu'") == 1 and "href='/calendario'" in corpo
    assert corpo.index("<body") < corpo.index("<nav class='si-menu'") < corpo.index("<h1")


def test_manager_avisa_da_troca_de_chave(servidor_com_dados, monkeypatch):
    """[F-511] The row of the host and the menu say that a change of key waits, with the link."""
    from src.controllers import server_controller as srv
    _s, antes = _get_en(servidor_com_dados, "/")
    assert "class='selo-troca'" not in antes and "class='si-trocas'" not in antes
    monkeypatch.setattr(srv.ServerHTTPHandler, "_trocas_de_chave", lambda self: {UUID})
    _s, corpo = _get_en(servidor_com_dados, "/")
    assert corpo.count("class='selo-troca' href='/custodia/%s#troca-de-chave'" % UUID) == 1
    assert "class='si-trocas'" in corpo and vazamentos(corpo) == []


def test_o_banco_de_teste_aparece_nas_telas(servidor_com_dados):
    """Without this, an empty screen would pass for a translated one."""
    _s, linha = _get_en(servidor_com_dados, "/timeline?min=1440")
    assert "/tmp/x/run.sh" in linha or "ld.so.preload" in linha
    for texto in ("Reading of the sequence", "seen 2 times", "seen 3 times, from", "child of 300",
                  "user <b>root</b>"):
        assert texto in linha, texto
    _s, fila = _get_en(servidor_com_dados, "/queue")
    assert re.search(r"collect|chaos", fila)


@pytest.mark.parametrize("rota", ["/conta", "/admin/usuarios", "/admin/acessos", "/admin/certificados"])
def test_telas_de_acesso_sem_portugues(painel, rota):  # noqa: F811
    """FAILS on 2.0.3: the account screen showed "Ligar o segundo fator" and "Criar token"."""
    cookie = _login(painel, "chefe")
    r, corpo = _pedido(painel, "GET", rota, cab={"Cookie": cookie + "; si_lang=en"})
    assert r.status == 200, (rota, r.status)
    assert vazamentos(corpo) == [], rota


def _cmd_cenario(status, entregue=None):
    """A scenario command row in the shape the banner reads."""
    return {"id": 5, "status": status, "created_at": 1000.0,
            "delivered_at": entregue, "params": '{"duration": 300}'}


@pytest.mark.parametrize("status,entregue,agora", [
    ("PENDING", None, 1010), ("SENT", 1005, 1010), ("SENT", None, 1010), ("DONE", 1005, 1100),
    ("DONE", 1005, 1400), ("FAILED", 1005, 1100), ("CANCELLED", 1005, 1100)])
def test_faixa_do_cenario_em_ingles_em_todo_estado(status, entregue, agora):
    """
    The database of the screen test only reaches the waiting state of the banner; the other
    states (running, setting up, failed, ended) were Portuguese on the English screen until
    2026-12-22.
    """
    from src.core import cenario
    est = cenario.estado_da_rodada(_cmd_cenario(status, entregue), agora)
    i18n.definir(i18n.EN)
    try:
        faixa = cenario.render_faixa(est, "ag-1", {"id": 778, "timestamp": 1017}, host="gw")
        pagina = i18n.traduzir_html(faixa)
    finally:
        i18n.definir(i18n.PT)
    assert vazamentos(pagina) == [], status


def _achados_do_coletor_de_rootkit(tmpdir):
    """
    Findings written by the rootkit collector itself, on a synthetic tree with the marks
    measured on .161 (vboxguest and vboxsf, "OE") and a module loaded after the boot: the
    Portuguese text comes from the source, not from a copy in the test.
    """
    import os
    from src.collectors.rootkit import collect_rootkit
    boot = 1700000000

    def escreve(caminho, conteudo):
        pasta = os.path.dirname(caminho)
        if not os.path.isdir(pasta):
            os.makedirs(pasta)
        with io.open(caminho, "w", encoding="utf-8") as fh:
            fh.write(conteudo)

    raiz = str(tmpdir)
    escreve(os.path.join(raiz, "proc", "stat"), "btime %d\n" % boot)
    escreve(os.path.join(raiz, "proc", "modules"), "vboxsf 45056 0 - Live 0x0 (OE)\n")
    escreve(os.path.join(raiz, "proc", "kallsyms"), "")
    escreve(os.path.join(raiz, "proc", "sys", "kernel", "tainted"), "%d\n" % ((1 << 12) | (1 << 13)))
    for nome in ("vboxguest", "vboxsf"):
        escreve(os.path.join(raiz, "sys", "module", nome, "taint"), "OE\n")
        escreve(os.path.join(raiz, "sys", "module", nome, "initstate"), "live\n")
    from src.collectors.modulos_do_kernel import achado_de_carga
    tardio = achado_de_carga("vboxsf", {"ausente_em": boot + 3000, "presente_em": boot + 4000}, "live")
    return [a.to_dict() for a in collect_rootkit(raiz, agora=boot + 4000) + [tardio]]


def test_relatorio_com_achados_do_rootkit_em_ingles(tmpdir):
    """
    FAILS on 2.0.3: the agent writes these findings in Portuguese (title, the kernel taint
    explanation with one sentence per mark, confidence), and the English report showed
    them as they came. The probe engine reason and a mechanism not run came the same way.
    """
    import os
    import tempfile
    from tests.test_i18n_en_sem_vazamento import _arvore
    from src.exporters.html_report import generate_report
    achados = _achados_do_coletor_de_rootkit(tmpdir)
    titulos = " ".join(a["title"] for a in achados)
    assert "Kernel tainted por modulo" in titulos and "carregado fora do boot" in titulos
    dados = _inventario()
    dados["findings"] = achados
    dados["probe_engine"] = {"modo": "auto", "motor": "bcc",
                             "motivo": "bcc depois de: core (kernel sem BTF (/sys/kernel/btf/vmlinux ausente))"}
    dados["detections"] = {"versao": "2026.12.2", "modulos": [
        {"nome": "bit_setid", "versao": "1.0", "situacao": "concluido"},
        {"nome": "yara_arquivos", "versao": "1.0", "situacao": "nao executado"}]}
    fd, arq = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    i18n.definir(i18n.EN)
    try:
        assert generate_report(dados, _arvore(), arq, "teste")
        pagina = io.open(arq, encoding="utf-8").read()
    finally:
        i18n.definir(i18n.PT)
        os.remove(arq)
    assert "Kernel tainted by a module of irregular origin" in pagina
    assert "O (module outside the kernel tree)" in pagina and "E (UNSIGNED module)" in pagina
    assert "kernel without BTF" in pagina and "(not run)" in pagina
    assert vazamentos(pagina) == []


def test_fontes_e_resultado_da_coleta_em_ingles():
    """
    FAILS on 2.0.3: the sources table had "Obtida em", "Conteudo de", "(N dia(s))" and the
    stored origin "baixado de <url>" in Portuguese, and the command log showed the agent
    result "captura de 15s concluida e entregue" as it came.
    """
    from src.controllers import server_controller as srv
    entrada = {"tipo": "kev", "itens": 1200, "conteudo_de": "2026-12-20", "obtido_em": AGORA - 3 * 86400,
               "sha256": "ab" * 32, "origem": "baixado de https://www.cisa.gov/kev.json", "atribuicao": "CISA"}
    cab = "<thead><tr><th>Base de dados</th><th>Itens</th><th>Conteudo de</th><th>Obtida em</th></tr></thead>"
    i18n.definir(i18n.EN)
    try:
        linha = srv._linha_da_fonte("kev", entrada, AGORA)
        pagina = i18n.traduzir_html("<table>%s<tbody>%s</tbody></table><td>captura de 15s concluida e "
                                    "entregue</td>" % (cab, linha))
    finally:
        i18n.definir(i18n.PT)
    assert "(3 day(s))" in pagina and "downloaded from https://www.cisa.gov/kev.json" in pagina
    assert "15s capture completed and delivered" in pagina
    assert vazamentos(pagina) == []


def test_link_da_ultima_hora_com_contraste(servidor_com_dados):
    """FAILS on 2.0.3: the link kept the browser default blue on the dark background."""
    _s, pagina = _get_en(servidor_com_dados, "/timeline")
    assert "style='color:#4ec9b0'>last hour</a>" in pagina
