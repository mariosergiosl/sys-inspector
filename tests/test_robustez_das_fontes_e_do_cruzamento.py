# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_robustez_das_fontes_e_do_cruzamento.py
# DESCRIPTION: Achados da auditoria sobre as fontes de vulnerabilidade e de
#              controles, o cruzamento e a aba de vulnerabilidades (AUD-091 a
#              AUD-100, 2026-11-26). Cada caso diz o defeito que o fez existir
#              e reprova o codigo de 88e0aa6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import gzip
import io
import json
import os
import zipfile

import pytest

from src.collectors import packages
from src.core import controls, sbom, sqldb, vulndb
from src.core.vulndb import FonteInvalida
from src.exporters import html_report as hr
from tests.test_controles_e_resposta import _resposta_d3fend, _xlsx
from tests.test_sbom_e_vulnerabilidades import (_crit, _definicao, _estado, _folha,  # noqa: F401
                                                _inventario, _objeto, _oval,
                                                _resultados, _teste, oval)  # noqa: F401


# ------------------------------------------------------------------------------
# AUD-091: construcao que o leitor nao avalia vira "nao avaliado"
# ------------------------------------------------------------------------------
def _oval_um(tmp_path, criterios, classe="vulnerability", testes=None, estados=None):
    """OVAL com o teste 1 (produto, verdadeiro) e a definicao pedida."""
    d = _definicao(1, "CVE-2026-0101", criterios).replace(
        'class="vulnerability"', 'class="%s"' % classe)
    return _oval(str(tmp_path / "um.xml.gz"), [d],
                 testes or [_teste(1, 1, 1)], [_objeto(1, "teste-release")],
                 estados or [_estado(1, '<version operation="equals">1.0</version>')])


def test_extend_definition_nao_e_ignorado(tmp_path):
    """Ignorado, deixava o AND so com o teste verdadeiro: falso positivo."""
    crit = ('<criteria operator="AND">%s<extend_definition definition_ref="oval:t:def:9" '
            'comment="c"/></criteria>' % _folha(1))
    achados, nao = _resultados(_oval_um(tmp_path, crit), _inventario())
    assert "CVE-2026-0101" not in achados and nao == 1


@pytest.mark.parametrize("operador", ["XOR", "ONE"])
def test_operador_xor_e_one_nao_avaliados(tmp_path, operador):
    """Caiam no AND."""
    achados, nao = _resultados(_oval_um(tmp_path, _crit(_folha(1), operador=operador)),
                               _inventario())
    assert achados == {} and nao == 1


def test_teste_com_dois_states_nao_avaliado(tmp_path):
    """O segundo state sobrescrevia o primeiro."""
    teste = ('<rpminfo_test id="oval:t:tst:1" version="1" check="at least one" %s>'
             '<object object_ref="oval:t:obj:1"/><state state_ref="oval:t:ste:1"/>'
             '<state state_ref="oval:t:ste:2"/></rpminfo_test>'
             % 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"')
    caminho = _oval_um(tmp_path, _crit(_folha(1)), testes=[teste],
                       estados=[_estado(1, '<version operation="equals">1.0</version>'),
                                _estado(2, '<version operation="equals">9.9</version>')])
    achados, nao = _resultados(caminho, _inventario())
    assert achados == {} and nao == 1


def test_definicao_de_inventario_nao_e_vulnerabilidade(tmp_path):
    """class="inventory" verdadeira so diz que o produto esta instalado."""
    achados, nao = _resultados(_oval_um(tmp_path, _crit(_folha(1)), classe="inventory"),
                               _inventario())
    assert achados == {} and nao == 0


# ------------------------------------------------------------------------------
# AUD-096: kernel com "none satisfy" sai com o pacote, logo com uso e escuta
# ------------------------------------------------------------------------------
def test_none_satisfy_traz_o_pacote_e_a_versao_corrigida(oval):  # noqa: F811
    achados, _ = _resultados(oval, _inventario())
    assert achados["CVE-2026-0004"]["pacotes"] == [
        {"nome": "kernel-default", "arch": "x86_64", "instalado": "5.14-1",
         "corrigido_em": "6.0-1"}]


def test_escuta_vem_de_todos_os_processos_do_pacote(monkeypatch):
    """Com o corte em MAX_PIDS, o PID que escuta ficava fora e a aba nao via a rede."""
    uso = {"/usr/lib64/libssl.so.3": {"pids": set(range(100, 130)), "exe": False,
                                      "apagado": False}}
    monkeypatch.setattr(packages, "donos_dos_arquivos",
                        lambda tipo, caminhos: {"/usr/lib64/libssl.so.3": "libopenssl3"})
    r = packages.pacotes_em_uso("rpm", uso, {"129": ["tcp 0.0.0.0:443"]})["libopenssl3"]
    assert r["n"] == 30 and len(r["pids"]) == packages.MAX_PIDS
    assert r["pids"][0] == 129 and r["escuta"] == ["tcp 0.0.0.0:443"]


def test_cruzamento_usa_a_escuta_do_pacote(oval, tmp_path):  # noqa: F811
    fontes = vulndb.Fontes(str(tmp_path / "v"))
    fontes.importar("oval", oval, "opensuse.leap.15.6")
    bloco = {"enabled": True, "manager": "rpm", "items": _inventario(),
             "fields": list(packages.CAMPOS), "listening": {},
             "os": {"id": "opensuse-leap", "version_id": "15.6"},
             "in_use": {"kernel-default": {"pids": [1], "n": 40, "exe": True,
                                           "apagado": False, "escuta": ["tcp 0.0.0.0:22"]}}}
    linhas = dict((l["cve"], l) for l in vulndb.cruzar(bloco, fontes)["linhas"])
    assert linhas["CVE-2026-0004"]["escuta"] == ["tcp 0.0.0.0:22"]


def test_dpkg_consultado_em_lote(monkeypatch):
    """Era um subprocesso "dpkg -S" por caminho."""
    chamadas = []

    def rodar(cmd, prazo=None):
        chamadas.append(cmd)
        return 1, ("libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n"
                   "diversion by dash from: /bin/sh\n"
                   "openssh-server, outro: /usr/sbin/sshd\n")
    monkeypatch.setattr(packages, "_rodar", rodar)
    donos = packages._consultar_donos_dpkg(["/usr/lib/x86_64-linux-gnu/libc.so.6",
                                            "/usr/sbin/sshd", "/opt/nada"])
    assert len(chamadas) == 1 and chamadas[0][:2] == ["dpkg", "-S"]
    assert donos == {"/usr/lib/x86_64-linux-gnu/libc.so.6": "libc6",
                     "/usr/sbin/sshd": "openssh-server", "/opt/nada": None}


# ------------------------------------------------------------------------------
# AUD-092 e AUD-099: teto descompactado e XML sem DOCTYPE nem ENTITY
# ------------------------------------------------------------------------------
def test_oval_com_doctype_recusado(oval, tmp_path):  # noqa: F811
    with gzip.open(oval, "rt", encoding="utf-8") as arq:
        texto = arq.read()
    texto = texto.replace("<oval_definitions",
                          '<!DOCTYPE x [<!ENTITY a "aaaa">]>\n<oval_definitions', 1)
    ruim = str(tmp_path / "ruim.xml.gz")
    with gzip.open(ruim, "wt", encoding="utf-8") as arq:
        arq.write(texto)
    with pytest.raises(FonteInvalida, match="DOCTYPE"):
        vulndb.ler_oval(ruim)


def test_oval_acima_do_teto_descompactado(oval, monkeypatch):  # noqa: F811
    monkeypatch.setattr(vulndb, "TETO_DESCOMPACTADO", 1024)
    with pytest.raises(FonteInvalida, match="teto"):
        vulndb.ler_oval(oval)


def test_kev_acima_do_teto(tmp_path, monkeypatch):
    p = tmp_path / "kev.json"
    p.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-1"}] * 200}))
    monkeypatch.setattr(vulndb, "TETO_DESCOMPACTADO", 100)
    with pytest.raises(FonteInvalida, match="teto"):
        vulndb.ler_kev(str(p))


def test_planilha_com_doctype_recusada(tmp_path):
    caminho = _xlsx(tmp_path / "o.xlsx")
    ruim = str(tmp_path / "ruim.xlsx")
    with zipfile.ZipFile(caminho) as z, zipfile.ZipFile(ruim, "w") as saida:
        for nome in z.namelist():
            dados = z.read(nome)
            if nome == "xl/worksheets/sheet2.xml":
                dados = b'<!DOCTYPE x [<!ENTITY a "b">]>' + dados
            saida.writestr(nome, dados)
    with pytest.raises(FonteInvalida, match="DOCTYPE"):
        controls.ler_olir(ruim)


def test_planilha_acima_do_teto(tmp_path, monkeypatch):
    monkeypatch.setattr(controls, "TETO_XML_XLSX", 200)
    with pytest.raises(FonteInvalida, match="teto"):
        controls.ler_olir(_xlsx(tmp_path / "o.xlsx"))


def test_aba_quebrada_vira_fonte_invalida_e_o_zip_fecha(tmp_path, monkeypatch):
    """A aba era lida fora do try (ParseError cru) e o ZipFile nao era fechado."""
    caminho = _xlsx(tmp_path / "o.xlsx")
    ruim = str(tmp_path / "ruim.xlsx")
    with zipfile.ZipFile(caminho) as z, zipfile.ZipFile(ruim, "w") as saida:
        for nome in z.namelist():
            saida.writestr(nome, b"<quebrado" if nome == "xl/worksheets/sheet2.xml"
                           else z.read(nome))
    abertos = []
    original = zipfile.ZipFile

    class Rastreado(original):
        def __init__(self, *a, **k):
            original.__init__(self, *a, **k)
            abertos.append(self)
    monkeypatch.setattr(controls.zipfile, "ZipFile", Rastreado)
    with pytest.raises(FonteInvalida):
        controls.ler_olir(ruim)
    assert abertos and all(z.fp is None for z in abertos)


# ------------------------------------------------------------------------------
# AUD-094 e AUD-100: download
# ------------------------------------------------------------------------------
def test_redirecionamento_para_http_recusado():
    import urllib.request
    pedido = urllib.request.Request("https://example.org/a")
    tratador = vulndb.RedirecionamentoSoHttps()
    with pytest.raises(FonteInvalida, match="redirecionamento"):
        tratador.redirect_request(pedido, None, 302, "Found", {}, "http://10.0.0.1/a")
    novo = tratador.redirect_request(pedido, None, 302, "Found", {}, "https://example.org/b")
    assert novo.full_url == "https://example.org/b"


class _Resposta(object):
    def __init__(self, corpo, fechadas):
        self._b = io.BytesIO(corpo)
        self._fechadas = fechadas

    def read(self, n):
        return self._b.read(n)

    def close(self):
        self._fechadas.append(1)


def test_resposta_fechada_mesmo_com_erro(tmp_path):
    fechadas = []
    f = vulndb.Fontes(str(tmp_path / "v"))
    with pytest.raises(FonteInvalida):
        f.baixar("kev", abrir_url=lambda url, timeout=None: _Resposta(b"{}", fechadas))
    assert fechadas == [1]


def test_d3fend_recusa_id_fora_do_formato(tmp_path):
    pedidos = []
    f = controls.FontesDeControles(str(tmp_path / "c"))
    with pytest.raises(ValueError, match="invalido"):
        f.baixar("d3fend", tecnicas=["T1014", "../../x"],
                 abrir_url=lambda url, timeout=None: pedidos.append(url))
    assert pedidos == []


def test_d3fend_falha_parcial_guarda_o_resto(tmp_path):
    """Um 404 derrubava o download inteiro; a tecnica que falhou fica "nao avaliado"."""
    fechadas = []

    def abrir(url, timeout=None):
        if "T1053.003" in url:
            raise OSError("HTTP Error 404: Not Found")
        return _Resposta(json.dumps(_resposta_d3fend(("D3-A", "A", "Detect"))).encode(),
                         fechadas)
    f = controls.FontesDeControles(str(tmp_path / "c"))
    e = f.baixar("d3fend", abrir_url=abrir, tecnicas=["T1014", "T1053.003"])
    assert e["itens"] == 1 and fechadas == [1]
    assert f.indice("d3fend")["nao_obtidas"] == ["T1053.003"]
    por = dict((l["tecnica"], l) for l in controls.cruzar(["T1014", "T1053.003"], f)["tecnicas"])
    assert por["T1053.003"]["d3fend_estado"] == "nao avaliado"
    assert por["T1014"]["d3fend_estado"] == "ligado"
    with pytest.raises(FonteInvalida, match="nenhuma tecnica"):
        f.baixar("d3fend", abrir_url=abrir, tecnicas=["T1053.003"])


# ------------------------------------------------------------------------------
# AUD-095: travas
# ------------------------------------------------------------------------------
def test_travas_das_fontes_e_do_cache():
    from src.controllers import server_controller as srv
    assert hasattr(srv, "_TRAVA_DAS_FONTES")
    f = vulndb.Fontes("/inexistente")
    assert hasattr(f._trava, "acquire")


def test_cache_de_cruzamentos_respeita_o_teto(monkeypatch, tmp_path):
    from src.controllers import server_controller as srv

    class Db(object):
        estado_dir = str(tmp_path)

    class Ctl(object):
        db = Db()
    monkeypatch.setattr(srv.vulndb, "cruzar", lambda *a: {"linhas": [], "situacao": "x"})
    ctl = Ctl()
    for snap in range(srv.MAX_CRUZAMENTOS_GUARDADOS + 5):
        assert srv.vulnerabilidades_da_captura(ctl, snap, {})["situacao"] == "x"
    assert len(ctl._cruzamentos) == srv.MAX_CRUZAMENTOS_GUARDADOS


# ------------------------------------------------------------------------------
# AUD-093: leitura sem UnicodeDecodeError
# ------------------------------------------------------------------------------
def test_os_release_com_byte_invalido(tmp_path):
    p = tmp_path / "os-release"
    p.write_bytes(b'ID="opensuse-leap"\nVERSION_ID="15.6"\nPRETTY_NAME="x\xff"\n')
    r = packages.ler_os_release(str(p))
    assert r["id"] == "opensuse-leap" and r["version_id"] == "15.6"


def test_maps_com_byte_invalido(tmp_path):
    proc = tmp_path / "proc"
    (proc / "42").mkdir(parents=True)
    (proc / "42" / "maps").write_bytes(
        b"7f00-7f01 r-xp 00000000 08:01 123 /usr/lib64/libx\xff.so\n"
        b"7f01-7f02 r-xp 00000000 08:01 124 /usr/lib64/liby.so.1\n")
    uso = packages.arquivos_em_uso(str(proc))
    assert "/usr/lib64/liby.so.1" in uso


# ------------------------------------------------------------------------------
# AUD-097: bordas da aba de vulnerabilidades
# ------------------------------------------------------------------------------
def _linha(**k):
    base = {"cve": "CVE-2026-0001", "pacotes": [], "em_uso": [], "escuta": [],
            "prioridade": "alta", "gravidade": "Important"}
    base.update(k)
    return hr._linha_vuln(base, set())


def test_processos_compartilhados_contados_uma_vez():
    texto = _linha(em_uso=[{"pacote": "a", "pids": [1, 2], "n": 2},
                           {"pacote": "b", "pids": [2, 3], "n": 2}])
    assert "3 processo(s)" in texto and "4 processo(s)" not in texto


def test_lista_cortada_diz_que_e_piso():
    texto = _linha(em_uso=[{"pacote": "a", "pids": [1, 2], "n": 40}])
    assert "pelo menos 40 processo(s)" in texto


def test_cvss_zero_e_dado():
    assert "0.0" in _linha(cvss3=0.0) and "(v3.1)" in _linha(cvss3=0.0)


def test_sem_pid_sem_botao():
    assert "Ver processo" not in _linha(em_uso=[{"pacote": "a", "pids": [], "n": 1}])
    assert "Ver processo" not in hr._copias_apagadas([{"pacote": "a", "pids": [], "n": 1}])
    assert "Ver processo" in hr._copias_apagadas([{"pacote": "a", "pids": [7], "n": 1}])


def test_pivo_procura_o_primeiro_pid_presente():
    from src.exporters.web_assets import JS_BLOCK
    corpo = JS_BLOCK.split("function pivotToProcess", 1)[1][:1200]
    assert "for (var a = 0; a < pids.length; a++)" in corpo


# ------------------------------------------------------------------------------
# AUD-098 e AUD-100: ajustes menores
# ------------------------------------------------------------------------------
def test_frase_do_csf_sem_controle_publicado():
    bloco = hr._bloco_da_tecnica({"tecnica": "T1496.002", "nist": [],
                                  "nist_estado": "sem controle publicado", "csf": [],
                                  "cis": None, "cis_estado": "fora da base"}, {})
    assert "sem controle ligado" in bloco and "nenhuma subcategoria" not in bloco


def test_nome_de_fonte_comecando_por_ponto():
    for nome in (".", "..", ".oculto"):
        with pytest.raises(ValueError):
            vulndb.Fontes.chave("oval", nome)
    assert vulndb.Fontes.chave("oval", "sles.15.6") == "oval-sles.15.6"


def test_arquivo_temporario_nao_fica(tmp_path, monkeypatch, oval):  # noqa: F811
    f = vulndb.Fontes(str(tmp_path / "v"))

    def quebra(a, b):
        raise OSError("disco cheio")
    monkeypatch.setattr(vulndb.shutil, "copyfile", quebra)
    with pytest.raises(OSError):
        f.importar("oval", oval, "opensuse.leap.15.6")
    assert [n for n in os.listdir(f.pasta) if n.startswith(".tmp-")] == []


def test_udp_na_porta_zero_ignorado():
    udp = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
           "   uid  timeout inode\n"
           "  1: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000"
           "     0        0 7777 2\n")
    assert packages.ler_sockets_em_escuta(udp, "udp") == {}


def test_purl_sem_versao_e_ordem():
    p = sbom.purl(["lib", "", "", "", "noarch"], ["name", "epoch", "version", "release",
                                                  "arch"], "rpm",
                  {"id": "opensuse-leap", "version_id": "15.6"})
    assert "@" not in p and p.endswith("?arch=noarch&distro=opensuse-leap-15.6")


def test_regra_css_do_sinal_sem_disparo():
    from src.exporters.web_assets import CSS_BASE
    assert ".probe-sig-calado" in CSS_BASE


def test_cursor_que_falha_desfaz_a_transacao():
    """O cursor nascia fora do try: a transacao aberta ficava sem ROLLBACK."""
    executados = []

    class Cur(object):
        rowcount = 0

        def execute(self, sql):
            executados.append(sql)

        def close(self):
            pass

    class Bruta(object):
        n = 0

        def cursor(self):
            Bruta.n += 1
            if Bruta.n == 2:
                raise RuntimeError("conexao caiu")
            return Cur()
    conn = sqldb.ConexaoPg.__new__(sqldb.ConexaoPg)
    conn._c = Bruta()
    conn._em_transacao = False
    with pytest.raises(RuntimeError, match="conexao caiu"):
        conn.inserir_lote("INSERT INTO t (a) VALUES (?)", [(1,)])
    assert executados == ["BEGIN", "ROLLBACK"] and conn._em_transacao is False


# ------------------------------------------------------------------------------
# AUD-101 e AUD-103 (2026-11-27)
# ------------------------------------------------------------------------------
class _AosPoucos(io.BytesIO):
    """Entrega no maximo 5 bytes por leitura, como um fluxo lento."""

    def read(self, n=-1):
        return io.BytesIO.read(self, 5 if n is None or n < 0 else min(n, 5))


def test_marca_partida_em_leituras_curtas_e_recusada():
    """A cauda guardava so o ultimo bloco: com blocos de 5 bytes a marca escapava."""
    leitor = vulndb._LeitorLimitado(_AosPoucos(b"<?xml?><!DOCTYPE x><r/>"), 10 ** 6, xml=True)
    with pytest.raises(FonteInvalida, match="DOCTYPE"):
        while leitor.read(5):
            pass


def test_declaracao_em_utf16_recusada():
    for cod in ("utf-16-le", "utf-16-be"):
        with pytest.raises(FonteInvalida, match="ENTITY"):
            vulndb.recusar_declaracoes_xml('<!ENTITY a "b">'.encode(cod))


def test_nome_com_quebra_no_fim_recusado():
    with pytest.raises(ValueError):
        vulndb.Fontes.chave("oval", "sles.15\n")


def test_desvio_booleano_nao_e_medido():
    from src.core import standards as st
    dados = {"clock_measured": True, "clock_offset": True}
    linha = [l for l in st.avaliar_coleta(dados) if l["id"] == "relogio"][0]
    assert linha["estado"] == st.NAO_MEDIDO


def test_none_do_nist_nao_vira_item(tmp_path):
    """O NIST escreve "Mandatory Clause: None" quando nao ha clausula (66 vezes em 26/11)."""
    from tests.test_controles_e_resposta import _PLANILHA
    planilha = dict(_PLANILHA)
    linhas = list(planilha["CSF 2.0"])
    linhas[2] = ("A", "", "C", "PR.PS-01: Configuration management practices",
                 "E", "SP 800-53 Rev 5.2.0: CM-06\nISO/IEC 27001: 2022: Mandatory Clause: None\n"
                      "ISO/IEC 27001: 2022: Annex A: 8.9")
    planilha["CSF 2.0"] = linhas
    ind = controls.ler_olir(_xlsx(tmp_path / "o.xlsx", planilha))
    assert ind["subcategorias"]["PR.PS-01"]["refs"]["iso27001"] == ["2022: Annex A: 8.9"]
