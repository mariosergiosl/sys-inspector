# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/navegador_sem_tela.py
# DESCRIPTION: Runs a page in headless Chrome and returns what a script wrote
#              into it. Used by the tests that measure the BEHAVIOUR of the
#              report JavaScript (filter, sort, reset, pivots), instead of
#              looking for strings in the source.
#
#              The scenario script runs after the page loads and writes a JSON
#              document into <pre id="si-resultado">; the DOM is dumped with
#              --dump-dom and the JSON is read back.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

CANDIDATOS = ("google-chrome", "google-chrome-stable", "chromium",
              "chromium-browser", "chrome")


def caminho_do_chrome():
    """Path of a Chrome/Chromium binary, or None when none is installed."""
    for nome in CANDIDATOS:
        achado = shutil.which(nome)
        if achado:
            return achado
    return None


def rodar_no_navegador(html, cenario_js, espera_ms=4000):
    """
    Loads html in headless Chrome, runs cenario_js after the load event and
    returns the JSON object the scenario wrote with siResultado(obj).

    Args:
        html: full page text.
        cenario_js: JavaScript body; it calls siResultado(obj) at the end.
        espera_ms: virtual time budget for the page.

    Returns:
        The decoded object, or raises AssertionError with the page errors.
    """
    chrome = caminho_do_chrome()
    if chrome is None:
        raise RuntimeError("sem Chrome")
    gancho = (
        "<pre id='si-resultado'></pre><pre id='si-erros'></pre><script>\n"
        "window.onerror = function (m, f, l) {"
        " document.getElementById('si-erros').textContent += m + ' @' + l + '\\n'; };\n"
        "function siResultado(o){ document.getElementById('si-resultado')"
        ".textContent = JSON.stringify(o); }\n"
        "window.addEventListener('load', function(){ setTimeout(function(){\n"
        "try {\n" + cenario_js + "\n} catch (e) {"
        " document.getElementById('si-erros').textContent += 'cenario: ' + e + '\\n'; }\n"
        "}, 50); });\n</script>")
    # Short setTimeout: lets the page's own load handlers run.
    # The LAST occurrence: the report JavaScript has "</body>" inside a string (printStorage), and the first one would
    # fall
    # in the middle of the script.
    corte = html.rfind("</body>")
    assert corte > 0, 'page without </body>'
    pagina = html[:corte] + gancho + html[corte:]
    pasta = tempfile.mkdtemp(prefix="si-nav-")
    try:
        arq = os.path.join(pasta, "pagina.html")
        with open(arq, "w", encoding="utf-8") as f:
            f.write(pagina)
        cmd = [chrome, "--headless", "--disable-gpu", "--no-sandbox",
               "--no-first-run", "--user-data-dir=" + os.path.join(pasta, "perfil"),
               "--virtual-time-budget=%d" % espera_ms, "--dump-dom",
               pathlib.Path(arq).as_uri()]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=120)
        dom = proc.stdout
        # AUD-071: a Chrome that exited with an error produced no page to measure.
        if proc.returncode != 0:
            raise AssertionError("Chrome saiu com %d: %s"
                                 % (proc.returncode, proc.stderr[-2000:]))
    finally:
        shutil.rmtree(pasta, ignore_errors=True)
    erros = re.search(r"<pre id=\"si-erros\">(.*?)</pre>", dom, re.S)
    if erros and erros.group(1).strip():
        raise AssertionError("erro de script na pagina: " + erros.group(1))
    m = re.search(r"<pre id=\"si-resultado\">(.*?)</pre>", dom, re.S)
    assert m and m.group(1).strip(), 'the scenario wrote no result'
    texto = (m.group(1).replace("&quot;", '"').replace("&lt;", "<")
             .replace("&gt;", ">").replace("&amp;", "&"))
    return json.loads(texto)
