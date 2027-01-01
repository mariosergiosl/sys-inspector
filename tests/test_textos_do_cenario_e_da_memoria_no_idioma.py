# ==============================================================================
# FILE: tests/test_textos_do_cenario_e_da_memoria_no_idioma.py
# DESCRIPTION: The report of a scenario capture showed text without accents in
#              Portuguese and Portuguese text in English: the check of the scenario,
#              the modules that did not run, the warning about copying the memory,
#              the kind of credential in the title and the reason of a collector.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html as _html
import os
import re

import pytest

from src.core import cenario, i18n
from src.core.textos_do_agente import assunto_do_evento, motivo_do_coletor
from src.detections import credenciais
from src.exporters import html_report
from tests.test_i18n_en_sem_vazamento import vazamentos

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(params=[i18n.PT, i18n.EN])
def idioma(request):
    anterior = i18n.atual()
    i18n.definir(request.param)
    yield request.param
    i18n.definir(anterior)


def _erros_do_script():
    """(module, message) of each error line of the scenario script, with its variables filled in."""
    with open(os.path.join(RAIZ, "tools", "chaos_maker.sh"), encoding="utf-8") as arq:
        texto = arq.read()
    achados = re.findall(r'log_msg "ERR" "\[(\w+)\] ([^"]+)"', texto)
    return [(m, msg.replace("${RK_NOME}", "sysinspector_demo_hide.ko").replace(
        "${RK_PASTA_INSTALADA}", "/usr/share/x")) for m, msg in achados]


def _confere(pagina, idioma):
    """Every text of the page is in the language: no Portuguese in English, no missing accent in Portuguese."""
    pagina = i18n.traduzir_html(pagina)
    if idioma == i18n.EN:
        assert vazamentos(pagina) == []
        return pagina
    sem = re.sub(r"(?is)<(script|style|code|pre)\b.*?</\1\s*>", " ", pagina)
    textos = [_html.unescape(p).strip() for p in re.split(r"<[^>]*>", sem)]
    assert [p for p in textos if i18n._com_acentos(p) != p] == []
    return pagina


def _afericao(erros, pulados, falhas=0):
    linha = {"artifact": "x", "state": cenario.OK, "description": "d"}
    ruim = {"artifact": "y", "state": cenario.NAO_VISTO, "description": "d"}
    return {"linhas": [linha] + [ruim] * falhas, "falhas": [ruim] * falhas, "erros": erros, "pulados": pulados}


@pytest.mark.parametrize("falhas", [0, 1])
def test_afericao_do_cenario(idioma, falhas):
    erros = _erros_do_script()
    assert len(erros) >= 2
    for modulo, mensagem in erros:
        _confere(cenario.render_aferimento(_afericao({modulo: mensagem}, {}, falhas)), idioma)
    pagina = _confere(cenario.render_aferimento(
        _afericao({}, dict((m, "TYPE") for m in cenario.MODULOS), falhas)), idioma)
    assert ("Test scenario check" if idioma == i18n.EN else "Aferi\xe7\xe3o do cen\xe1rio de teste") in pagina


@pytest.mark.parametrize("quantos", [1, 2, 5])
@pytest.mark.parametrize("com_pid", [True, False])
def test_aviso_de_copiar_a_memoria(idioma, quantos, com_pid):
    achados = [{"severity": "High", "category": "memory",
                "title": "Program running only from memory: demo", "target": "pid:%d" % n if com_pid else "x",
                "evidence": {"regions": [{"start": "0x1", "end": "0x2"}]}} for n in range(10, 10 + quantos)]
    pagina = _confere(html_report.render_apontamento_aquisicao(achados), idioma)
    if idioma == i18n.PT:
        assert "Program running" not in pagina
        assert "Copiar a mem\xf3ria antes de conter" in pagina
    else:
        assert "Copy the memory before containing" in pagina and "region: 0x1-0x2" in _html.unescape(pagina)


@pytest.mark.parametrize("molde", ["Credential file opened by %s: %s", "Attempt to open a credential file by %s: %s"])
def test_tipo_de_credencial_no_titulo(idioma, molde):
    for alvo in credenciais.ALVOS:
        pagina = _confere("<b>%s</b>" % _html.escape(molde % ("python3.6", alvo[1])), idioma)
        assert ("Credential file" in pagina or "credential file" in pagina) == (idioma == i18n.EN), pagina
        assert "python3.6" in pagina


def test_motivo_do_coletor_que_nao_rodou(idioma):
    for motivo in ("desligado (forensics.yara.enabled: false)", "nenhuma regra .yar ou .yara em /x",
                   "pasta de regras ausente: /x", "/etc/passwd ilegivel: [Errno 13]"):
        linha = motivo_do_coletor({"coletor": "deteccao yara_arquivos v1.1", "situacao": "nao executado",
                                   "motivo": motivo})
        _confere("<li>%s</li>" % _html.escape(linha), idioma)


def test_socket_local_na_linha_do_tempo(idioma):
    evento = {"type": "kernel.observed", "subject": "socket passando a escutar: chronyc local (nao IP)"}
    texto = assunto_do_evento(evento, idioma)
    assert texto.endswith("chronyc local (not IP)" if idioma == i18n.EN else "chronyc local (n\xe3o IP)")
