# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_pagina_pacotes.py
# DESCRIPTION: Pagina "Pacotes" da captura (UX-023, 2026-11-30): inventario
#              completo com processos, escuta, CVEs, chave, fornecedor e
#              licenca; resumo; links para o processo (#pid=) e para a CVE
#              (#cve=) no relatorio; filtros e ordenacao; os dois SBOM; rota
#              /pacotes/<uuid>, botao unico na barra e link na aba
#              Vulnerabilidades so na tela.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.exporters import html_report as hr
from src.exporters.pagina_pacotes import gerar_pagina_pacotes, linhas_do_inventario
from src.exporters.web_assets import JS_BLOCK
from tests.test_idioma_e_relatorio_executivo import servidor  # noqa: F401 (fixture)


def _bloco(manager="rpm"):
    return {"manager": manager,
            "fields": ["name", "epoch", "version", "release", "arch", "vendor", "license",
                       "installtime", "sigkey"],
            "items": [["openssl", "(none)", "1.1.1", "150600.1", "x86_64", "SUSE LLC",
                       "OpenSSL", "1", "b88b2fd43dbdc284"],
                      ["openssl", "(none)", "1.1.1", "150600.1", "x86_64", "SUSE LLC",
                       "OpenSSL", "1", "b88b2fd43dbdc284"],
                      ["meu<pacote>", "(none)", "2", "1", "noarch", "", "", "1", ""]],
            "in_use": {"openssl": {"pids": [42, 43], "n": 5, "escuta": ["0.0.0.0:443"]}}}


def _vulns():
    return {"situacao": "avaliado", "linhas": [
        {"cve": "CVE-2026-0001", "prioridade": "alta", "cvss3": 7.5, "cvss4": None,
         "pacotes": [{"nome": "openssl", "instalado": "1.1.1", "corrigido_em": "1.1.2"}]},
        {"cve": "CVE-2026-0002", "prioridade": "conferir",
         "pacotes": [{"nome": "openssl"}]}]}


def _inv(bloco=None, vulns=None):
    return {"os": {"hostname": "h1"}, "generated": "2026-11-30 10:00:00",
            "packages": _bloco() if bloco is None else bloco, "vulnerabilidades": vulns}


def test_inventario_sem_repeticao_com_uso_escuta_e_cves():
    linhas = linhas_do_inventario(_bloco(), _vulns())
    assert [l["nome"] for l in linhas] == ["openssl", "meu<pacote>"]
    o = linhas[0]
    assert o["versao"] == "1.1.1-150600.1" and o["pids"] == [42, 43] and o["n_proc"] == 5
    assert o["escuta"] == ["0.0.0.0:443"]
    assert o["cves"] == [("CVE-2026-0001", "alta", 7.5), ("CVE-2026-0002", "conferir", None)]
    assert linhas[1]["chave"] == "" and linhas[1]["cves"] == []


def test_pagina_resumo_links_sbom_e_escape():
    html = gerar_pagina_pacotes(_inv(vulns=_vulns()), "9.9", "u-1", 7,
                                link_tecnico="/agent/u-1?capture=7")
    assert "<b>2 pacote(s)</b> (rpm): 1 em uso por algum processo, 1 com CVE" in html
    assert "1 sem assinatura; por chave: b88b2fd43dbdc284 (1)" in html
    assert "href='/agent/u-1?capture=7#pid=42'" in html
    assert "href='/agent/u-1?capture=7#cve=CVE-2026-0001'" in html
    assert "(5 no total)" in html
    assert "/sbom/u-1?capture=7&amp;formato=cyclonedx" in html
    assert "/sbom/u-1?capture=7&amp;formato=spdx" in html
    assert "meu<pacote>" not in html and "meu&lt;pacote&gt;" in html
    assert "<option value='b88b2fd43dbdc284'>b88b2fd43dbdc284 (1)</option>" in html
    assert "Chave GPG: <select" in html and "CVSS 7.5" in html and "sem CVSS" in html


def test_estados_escritos_dpkg_e_sem_inventario():
    html = gerar_pagina_pacotes(_inv(bloco=_bloco("dpkg")), "9.9", "u", 1)
    from src.core.i18n import sem_acento
    # [AUD-215] Em pt-BR a nota sai acentuada pelo catalogo.
    assert "pacotes .deb nao trazem chave por pacote" in sem_acento(html)
    assert "Vulnerabilidades n\u00e3o avaliadas nesta captura" in html
    assert gerar_pagina_pacotes({"findings": []}, "9.9", "u", 1) is None


def test_relatorio_tem_o_lugar_do_link_e_a_linha_tem_a_cve():
    linha = hr._linha_vuln({"cve": "CVE-2026-0001", "pacotes": [], "escuta": [], "em_uso": [],
                            "prioridade": "alta"}, set())
    assert "data-cve='CVE-2026-0001'" in linha
    tab, _n = hr.render_vulnerabilidades({"situacao": "avaliado", "linhas": [], "produto": "p"})
    assert hr.MARCA_LINK_PACOTES in tab
    assert "function pivotToCve" in JS_BLOCK and "cve=(CVE-" in JS_BLOCK


def test_rota_botao_e_link_so_na_tela():
    import inspect
    from src.controllers import server_controller as srv
    fonte = inspect.getsource(srv)
    assert "elif rota.startswith('/pacotes/'):" in fonte
    assert "MARCA_LINK_PACOTES," in fonte and "Ver todos os pacotes e baixar o SBOM" in fonte
    # O arquivo baixado (/download/) nao passa pela troca do marcador.
    bloco_download = fonte.split("elif self.path.startswith('/download/'):", 1)[1][:4000]
    assert "MARCA_LINK_PACOTES" not in bloco_download


def test_rota_pacotes_no_servidor(servidor, monkeypatch):  # noqa: F811
    from src.controllers import server_controller as srv
    from tests.test_idioma_e_relatorio_executivo import UUID, _DbExec, _get
    servidor.controller.db = _DbExec()
    servidor.controller.decrypt = lambda b: _inv() if b else None
    monkeypatch.setattr(srv.ServerHTTPHandler, "_rehydrate_tree",
                        lambda self, d: __import__(
                            "src.collectors.process_tree", fromlist=["x"]).ProcessTree())
    r, corpo = _get(servidor, "/pacotes/%s?capture=5" % UUID)
    assert r.status == 200 and "<h1>Pacotes</h1>" in corpo
    assert _get(servidor, "/pacotes/x%3Cy")[0].status == 400
    assert _get(servidor, "/pacotes/lixo/%s" % UUID)[0].status == 400
    servidor.controller.decrypt = lambda b: {"findings": []} if b else None
    r, corpo = _get(servidor, "/pacotes/%s" % UUID)
    assert r.status == 404 and "nao traz o inventario de pacotes" in corpo


def test_no_navegador_filtro_busca_e_ordenacao():
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    html = gerar_pagina_pacotes(_inv(vulns=_vulns()), "9.9", "u", 1)
    cenario = """
        var corpo = document.getElementById('pk-corpo');
        function visiveis() { return Array.prototype.filter.call(corpo.rows,
            function (r) { return r.style.display !== 'none'; }).length; }
        var inicio = visiveis();
        var uso = document.getElementById('pk-uso');
        uso.checked = true; uso.dispatchEvent(new Event('change'));
        var soUso = visiveis();
        uso.checked = false; uso.dispatchEvent(new Event('change'));
        var sem = document.getElementById('pk-sem');
        sem.checked = true; sem.dispatchEvent(new Event('change'));
        var soSem = visiveis();
        sem.checked = false; sem.dispatchEvent(new Event('change'));
        var busca = document.getElementById('pk-busca');
        busca.value = 'cve-2026-0001'; busca.dispatchEvent(new Event('input'));
        setTimeout(function () {
            var achou = visiveis();
            busca.value = ''; busca.dispatchEvent(new Event('input'));
            setTimeout(function () {
                document.querySelector("th[data-col='0']").click();
                var primeiro = corpo.rows[0].cells[0].textContent;
                siResultado({inicio: inicio, soUso: soUso, soSem: soSem, achou: achou,
                             primeiro: primeiro,
                             conta: document.getElementById('pk-conta').textContent});
            }, 300);
        }, 300);
    """
    r = rodar_no_navegador(html, cenario)
    assert r["inicio"] == 2 and r["soUso"] == 1 and r["soSem"] == 1 and r["achou"] == 1
    assert r["primeiro"] == "meu<pacote>" and r["conta"] == "2 de 2 pacote(s)"


def test_tabela_sem_quebrar_palavra_no_meio():
    html = gerar_pagina_pacotes(_inv(), "9.9", "u", 1)
    assert "overflow-wrap:anywhere" not in html
    assert "<td class='pk-nq'>x86_64</td>" in html
    assert "<td class='pk-nq'><code>b88b2fd43dbdc284</code></td>" in html


# ------------------------------------------------------------------------------
# UX-024 e AUD-107 (2026-11-30): CVEs alem de 5 recolhidas com a maior nota;
# link #cve= de CVE "conferir" abre o bloco recolhido da aba.
# ------------------------------------------------------------------------------
def test_mais_de_cinco_cves_recolhidas_com_a_maior_nota():
    linhas = [{"cve": "CVE-2026-%04d" % i, "prioridade": "planejar", "cvss3": float(i),
               "pacotes": [{"nome": "openssl"}]} for i in range(1, 8)]
    html = gerar_pagina_pacotes(_inv(vulns={"situacao": "avaliado", "linhas": linhas}),
                                "9.9", "u", 1)
    linha = html.split("<td><b>openssl</b>", 1)[1].split("</tr>", 1)[0]
    abertas = linha.split("<details>", 1)[0]
    assert abertas.count("#cve=") == 5 and "CVE-2026-0007" in abertas   # maior nota primeiro
    assert "<summary>Ver todas as 7 CVEs (maior CVSS: 7.0)</summary>" in linha
    assert "CVE-2026-0001" in linha.split("<details>", 1)[1]


def test_no_navegador_cve_conferir_abre_o_bloco():
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    pagina = ("<html><body><span class='tab' data-tab='vulns'></span>"
              "<details id='conf'><summary>A conferir</summary><table><tr class='vuln-linha' "
              "data-cve='CVE-2020-14367'><td>x</td></tr></table></details>"
              "<script>function showTab(){}</script><script>%s</script></body></html>" % JS_BLOCK)
    cenario = """
        pivotToCve('CVE-2020-14367');
        var linha = document.querySelector("tr[data-cve='CVE-2020-14367']");
        siResultado({aberto: document.getElementById('conf').open,
                     destaque: linha.classList.contains('pivot-target')});
    """
    r = rodar_no_navegador(pagina, cenario)
    assert r == {"aberto": True, "destaque": True}
