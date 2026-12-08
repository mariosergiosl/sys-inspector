# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_21.py
# DESCRIPTION: Correcoes da rodada 21 da auditoria (2026-12-04): teto de
#              profundidade na leitura dos criterios do OVAL (AUD-152), filtro
#              de estado de /log no banco (AUD-153), segundo fator sem QR quando
#              o endereco nao cabe (AUD-154), bordas menores (AUD-155) e
#              acabamentos de tela (UX-032). Cada caso de correcao reprova o
#              codigo de 6a1a18d.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import sys


# ------------------------------------------------------------------------------
# AUD-152
# ------------------------------------------------------------------------------
def test_aud_152_criterios_aninhados_sem_estouro_da_pilha(tmp_path):
    from src.core import vulndb
    from tests.test_multidistro import OVAL_MEDIDO
    alvo = '<criteria operator="AND"><criterion test_ref="tst:rhel"/>'
    assert OVAL_MEDIDO.count(alvo) == 1
    # Mais fundo que o limite de recursao do Python: sem teto, a leitura
    # levantava RecursionError.
    fundo = max(sys.getrecursionlimit() + 200, 3000)
    caminho = tmp_path / "fundo.xml"
    caminho.write_text(_aninha(OVAL_MEDIDO, alvo, fundo))
    indice = vulndb.ler_oval(str(caminho))
    assert indice["meta"]["definitions"] >= 1

    def profundidade(arvore, n=0):
        if not isinstance(arvore, list) or arvore[0] in ("T", "X"):
            return n
        return max([profundidade(f, n + 1) for f in arvore[2]] or [n])
    assert max(profundidade(d["arvore"]) for d in indice["defs"]) <= vulndb.PROFUNDIDADE_MAXIMA + 2


def _aninha(oval, alvo, fundo):
    """Envolve o <criteria> alvo em 'fundo' niveis de <criteria> vazios."""
    inicio = oval.index(alvo)
    fim = oval.index("</criteria>", inicio) + len("</criteria>")
    return (oval[:inicio] + "<criteria>" * fundo + oval[inicio:fim]
            + "</criteria>" * fundo + oval[fim:])


# ------------------------------------------------------------------------------
# AUD-153 e a leitura dos parametros de /log (AUD-155)
# ------------------------------------------------------------------------------
def test_aud_153_pendente_antigo_aparece_atras_de_200_concluidos(tmp_path):
    import sqlite3
    import time
    from src.core.commands import CommandQueue
    banco = str(tmp_path / "c.db")
    fila = CommandQueue(banco)
    antigo = fila.enqueue("agente-a", "collect")
    conn = sqlite3.connect(banco)
    agora = time.time()
    conn.executemany("INSERT INTO agent_commands (agent_uuid, command, status, created_at) "
                     "VALUES (?, 'collect', 'DONE', ?)",
                     [("agente-a", agora + i) for i in range(250)])
    conn.commit()
    conn.close()
    ids = [r["id"] for r in fila.list_for(None, limit=200, status_in=("PENDING", "SENT"))]
    assert antigo in ids
    ids = [r["id"] for r in fila.list_for("agente-a", limit=200, status_in=("PENDING",))]
    assert ids == [antigo]
    assert len(fila.list_for(None, limit=200)) == 200


def test_aud_155_log_le_o_agente_por_parse_qs():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'split("agent=")' not in codigo
    assert "status_in=estados_do_filtro.get(filtro_estado)" in codigo


# ------------------------------------------------------------------------------
# AUD-154
# ------------------------------------------------------------------------------
from tests.test_login_perfis_e_certificados import painel  # noqa: E402,F401  (fixture)


def test_aud_154_segundo_fator_sem_qr_quando_o_endereco_nao_cabe(painel):  # noqa: F811
    from urllib.parse import quote
    from src.core import autenticacao as aut
    from tests.test_login_perfis_e_certificados import SENHA, _login, _pedido
    nome = "\u00e7\u00e3\u00f5\u00e9\u00ea" * 6
    # O endereco tem de passar do que o QR comporta, senao o caso nao prova nada.
    from src.core import qrcode_svg
    try:
        qrcode_svg.svg(aut.uri_totp("A" * 32, nome))
        assert False, "o nome escolhido ainda cabe no QR"
    except ValueError:
        pass
    painel.controller.autenticacao.criar_local(nome, SENHA, aut.ANALISTA)
    r, _ = _pedido(painel, "POST", "/login",
                   "usuario=%s&senha=%s&volta=/conta" % (quote(nome), SENHA))
    cookie = r.getheader("Set-Cookie").split(";")[0]
    r, corpo = _pedido(painel, "POST", "/conta", "acao=totp_iniciar&senha=%s" % SENHA,
                       cab={"Cookie": cookie})
    assert r.status == 200
    assert "n\u00e3o cabe num QR" in corpo and "Entrada manual: segredo <code>" in corpo
    # Nome curto continua com o QR.
    cookie = _login(painel, "chefe")
    r, corpo = _pedido(painel, "POST", "/conta", "acao=totp_iniciar&senha=%s" % SENHA,
                       cab={"Cookie": cookie})
    assert "<svg" in corpo and "n\u00e3o cabe num QR" not in corpo


# ------------------------------------------------------------------------------
# AUD-155: bordas menores
# ------------------------------------------------------------------------------
def test_aud_155_celulas_recortaveis_preserva_tabela_aninhada():
    from src.controllers import server_controller as srv
    linha = ("<tr><td>a</td><td><table><tr><td>dentro</td></tr></table></td>"
             "<TD class='x'>b</TD></tr>")
    saida = srv.celulas_recortaveis(linha)
    assert saida == ("<tr><td><div class='cel'>a</div></td><td><div class='cel'>"
                     "<table><tr><td>dentro</td></tr></table></div></td>"
                     "<TD class='x'><div class='cel'>b</div></td></tr>")


def test_aud_155_caminho_das_bases_so_para_o_administrador():
    from src.controllers import server_controller as srv
    entrada = {"caminho": "/var/lib/x/vuln/oval-rhel-9.raw", "itens": 1}
    assert "/var/lib/x/vuln" not in srv._linha_da_fonte("oval-rhel-9", entrada, 0)
    assert "/var/lib/x/vuln" in srv._linha_da_fonte("oval-rhel-9", entrada, 0, True)
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert '.get("perfil")\n                                     == "admin")' in codigo


def test_aud_155_setinha_acessivel():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'id="alterna-densidade" role="button" tabindex="0" aria-expanded="true" aria-label=' in codigo
    assert "el.setAttribute('aria-expanded',v?'false':'true')" in codigo
    assert "#alterna-densidade:focus-visible" in codigo


# ------------------------------------------------------------------------------
# UX-032: acabamentos de tela
# ------------------------------------------------------------------------------
def _codigo():
    from src.controllers import server_controller as srv
    return open(srv.__file__, encoding="utf-8").read()


def test_ux_032_uma_confirmacao_so_para_agente_mudo():
    codigo = _codigo()
    assert "if(mudo&&!confirm(mudo))return;" not in codigo
    assert "if(msg.length&&!confirm(msg.join('\\\\n\\\\n')))return;" in codigo
    assert "msg.push(AVISO[k]);break;" in codigo
    assert codigo.index("'/cmdclear/todos':") < codigo.index("'/cmdclear/':")


def test_ux_032_cancelamento_em_lote(tmp_path):
    from src.core.commands import CommandQueue
    fila = CommandQueue(str(tmp_path / "c.db"))
    a = fila.enqueue("agente-a", "collect")
    b = fila.enqueue("agente-b", "chaos")
    assert fila.clear_all_pending(requested_by="admin") == 2
    estados = {r["id"]: r["status"] for r in fila.list_for(None, limit=10)}
    assert estados == {a: "CANCELLED", b: "CANCELLED"}
    codigo = _codigo()
    assert 'if uuid_alvo == "todos":' in codigo and "cancelar todos os que aguardam" in codigo


def test_ux_032_rotulo_da_barra_de_cenarios_e_divisor_da_custodia():
    from src.controllers import server_controller as srv
    html = srv.faixas_agrupadas(["a", "b", "c"])
    assert "<span class='qd-fechado'>expandir</span><span class='qd-aberto'>recolher</span>" in html
    assert "details.faixas-agrupadas[open] .qd-fechado{display:none}" in html
    assert ("<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            in _codigo())


def test_ux_032_altura_do_recolhido_cabe_os_selos():
    assert "line-height:28px; height:28px; max-height:28px;" in _codigo()


def test_ux_032_conta_oidc_sem_div_vazio():
    from src.controllers import painel_acesso
    codigo = open(painel_acesso.__file__, encoding="utf-8").read()
    bloco = codigo[codigo.index("def tela_conta"):codigo.index("def acao_da_conta")]
    assert bloco.count("display:flex;flex-wrap:wrap") == 1
    assert ('    if principal["origem"] == aut.ORIGEM_LOCAL:\n'
            '        partes.append("<div style=\'display:flex') in bloco
    assert 'partes.append("</div></div>")' in bloco


def test_ux_032_agente_em_conteiner(tmp_path, monkeypatch):
    from src.core import capabilities
    monkeypatch.delenv("SI_EM_CONTEINER", raising=False)
    assert capabilities.em_conteiner(str(tmp_path)) is False
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / ".containerenv").write_text("")
    assert capabilities.em_conteiner(str(tmp_path)) is True
    vazio = tmp_path / "vazio"
    vazio.mkdir()
    monkeypatch.setenv("SI_EM_CONTEINER", "1")
    assert capabilities.em_conteiner(str(vazio)) is True
    import os
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert "ENV SI_EM_CONTEINER=1" in open(os.path.join(raiz, "containers", "agent",
                                                        "Containerfile")).read()


def test_ux_032_selo_e_ocultar_inativo_na_tela_hosts():
    codigo = _codigo()
    assert '.get("execucao") or {}).get("conteiner")' in codigo
    assert "data-nome='{host}'{inativo_attr}{ord_attrs} style=" in codigo
    assert "&#9660;</a>{ocultar_html}</span>" in codigo and "{host}</a>{selo_conteiner}" in codigo
    assert "t.closest('.fixar,.mover,.ocultar')" in codigo
    assert "r.dataset.inativo==='1'&&ocu.indexOf(r.dataset.uuid)>=0" in codigo
    assert '<div id="ocultos-aviso"' in codigo
