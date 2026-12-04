# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_fluxo_do_cenario_de_teste.py
# DESCRIPTION: Fluxo do cenario de teste na tela: estado da rodada, contagem,
#              link para a captura dela e afericao do termometro.
#
# WHY:         Conferencia do Mario em 2026-11-23 (F-357 a F-363): depois de
#              clicar no cenario nao dava para saber se rodava, quando acabava,
#              nem achar o relatorio; e a afericao nao aparecia. Decisao dele no
#              mesmo dia: o cenario roda tudo (rootkit pelo botao; no gateway a
#              degradacao de rede vai para a interface local).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

from src.core import cenario as C

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cmd(status, entregue=None, criado=1000.0, duracao=300):
    return {"id": 5, "status": status, "created_at": criado,
            "delivered_at": entregue, "params": '{"duration": %d}' % duracao}


def test_estados_da_rodada():
    assert C.estado_da_rodada(_cmd("PENDING"), 1010)["estado"] == C.AGUARDANDO
    assert C.estado_da_rodada(_cmd("SENT", 1005), 1010)["estado"] == C.MONTANDO
    ativo = C.estado_da_rodada(_cmd("DONE", 1005), 1100)
    assert ativo["estado"] == C.ATIVO
    assert ativo["fim_previsto"] == 1305 and ativo["restante"] == 205
    assert ativo["decorrido"] == 95
    assert C.estado_da_rodada(_cmd("DONE", 1005), 1400)["estado"] == C.ENCERRADO
    assert C.estado_da_rodada(_cmd("FAILED", 1005), 1100)["estado"] == C.FALHOU


def test_duracao_do_pedido():
    assert C.duracao_do_pedido('{"duration": 120}') == 120
    assert C.duracao_do_pedido("{}") == 300
    assert C.duracao_do_pedido("lixo") == 300


def test_captura_da_rodada_e_a_primeira_de_cenario_depois_da_entrega():
    capturas = [{"id": 777, "timestamp": 990, "capture_type": "full"},
                {"id": 778, "timestamp": 1017, "capture_type": "chaos"},
                {"id": 780, "timestamp": 1334, "capture_type": "full"},
                {"id": 700, "timestamp": 500, "capture_type": "chaos"}]
    assert C.captura_da_rodada(_cmd("DONE", 1005), capturas)["id"] == 778
    assert C.captura_da_rodada(_cmd("SENT", 1005), capturas[:1]) is None
    assert C.captura_da_rodada(_cmd("PENDING"), capturas) is None


def test_faixa_ativa_tem_contagem_fim_e_link():
    est = C.estado_da_rodada(_cmd("DONE", 1005), 1100)
    html = C.render_faixa(est, "ag-1", 778, host="gwlocal")
    assert "CENARIO ATIVO" in html and "gwlocal" in html
    assert "data-cen-desde='1005'" in html and "data-cen-ate='1305'" in html
    assert "/agent/ag-1?capture=778" in html
    assert "/log?agent=ag-1" in html


def test_faixa_escapa_o_host():
    est = C.estado_da_rodada(_cmd("PENDING"), 1010)
    assert "<script>alert" not in C.render_faixa(est, "ag", None,
                                                 host="<script>alert(1)")


LOG_GATEWAY = (
    "--- SAFE_ON_GATEWAY: este host possui 192.168.56.200; degradacao ---\n"
    "\x1b[0;90m[14:44:53]\x1b[0m \x1b[1;35m[TYPE]\x1b[0m [GPU] SKIPPED\n"
    "[14:44:56] [ERR] [ROOTKIT] /opt/x.ko nao existe. Compile antes\n")


def test_modulos_do_log():
    m = C.modulos_do_log(LOG_GATEWAY)
    assert m["pulados"] == {"GPU": "pulado"}
    assert "nao existe" in m["erros"]["ROOTKIT"]
    assert m["gateway"] is True and m["rootkit_carregado"] is False
    assert C.modulos_do_log("[x] sysinspector_demo_hide carregado e "
                            "ESCONDIDO")["rootkit_carregado"] is True


def test_afericao_separa_nao_gerado_de_nao_detectado():
    ps = "PID ARGS\n10 python3 /tmp/x/artifact_zombie.py\n11 /tmp/x/kryptominer\n"
    procs = {"10": {"cmd": "python3 /tmp/x/artifact_zombie.py",
                    "context_tags": ["ZOMBIE"]}}
    af = C.aferir({"ps": ps, "log": {"pulados": {"GPU": "x"}, "erros": {}},
                   "duracao": 300}, procs, [])
    estados = dict((l["artifact"], l["state"]) for l in af["linhas"])
    assert estados["artifact_zombie.py"] == C.OK
    assert estados["kryptominer"] == C.NAO_VISTO        # gerado e nao visto
    assert estados["artifact_net.py"] == C.NAO_GERADO
    assert [l["artifact"] for l in af["falhas"]] == ["kryptominer"]
    html = C.render_aferimento(af)
    assert "NAO detectado" in html and "mineracao" in html


def test_rootkit_carregado_tem_de_aparecer_nos_achados():
    chk = {"ps": "", "log": {"rootkit_carregado": True}}
    sem = C.aferir(chk, {}, [])
    assert [l["state"] for l in sem["linhas"]
            if l["artifact"] == "sysinspector_demo_hide"] == [C.NAO_VISTO]
    com = C.aferir(chk, {}, [{"title": "Modulo escondido: "
                              "sysinspector_demo_hide"}])
    assert [l["state"] for l in com["linhas"]
            if l["artifact"] == "sysinspector_demo_hide"] == [C.OK]


def test_captura_antiga_sem_afericao_nao_ganha_bloco():
    assert C.aferir(None, {}, []) is None
    assert C.render_aferimento(None) == ""


def test_cenario_completo_e_dito_completo():
    ps = "1 python3 /t/artifact_io.py\n"
    procs = {"1": {"cmd": "python3 /t/artifact_io.py", "context_tags": []}}
    html = C.render_aferimento(C.aferir({"ps": ps, "log": {}}, procs, []))
    assert "cenario completo" in html


def test_botao_roda_tudo_e_gateway_nao_desliga_rede():
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "daemon_controller.py"), encoding="utf-8").read()
    assert '"--all", "--rootkit", "--duration"' in fonte
    script = io.open(os.path.join(RAIZ, "tools", "chaos_maker.sh"),
                     encoding="utf-8").read()
    trava = script[script.index('if [ "${SAFE_ON_GATEWAY:-0}" = "1" ]'):]
    trava = trava[:trava.index("\nfi\n")]
    assert "ENABLE_NET=false" not in trava and "ENABLE_FW=false" not in trava
    assert 'NETEM_IFACE="lo"' in trava
    assert '[ -n "${NETEM_IFACE:-}" ] && IFACE="${NETEM_IFACE}"' in script


def test_rodada_falha_nao_pega_a_captura_da_seguinte():
    """REPROVA a versao anterior (AUD-060): ligava a falha a captura seguinte."""
    capturas = [{"id": 900, "timestamp": 2000, "capture_type": "chaos"}]
    assert C.captura_da_rodada(_cmd("FAILED", 1005), capturas) is None
    # Rodada ok, mas a unica captura de cenario e da rodada seguinte (1990).
    assert C.captura_da_rodada(_cmd("DONE", 1005), capturas, ate=1990) is None
    assert C.captura_da_rodada(_cmd("DONE", 1005), capturas,
                               ate=2100)["id"] == 900


def test_rodada_entregue_sem_hora_nao_derruba_a_pagina():
    """REPROVA a versao anterior (AUD-053): TypeError com delivered_at None."""
    for status in ("SENT", "DONE"):
        est = C.estado_da_rodada(_cmd(status, None), 1100)
        html = C.render_faixa(est, "ag", None)
        assert "hora de entrega nao registrada" in html


def test_faixa_ativa_diz_que_a_captura_ja_foi_feita():
    """F-366: o relatorio existe antes do fim do cenario, e a faixa diz por que."""
    est = C.estado_da_rodada(_cmd("DONE", 1005), 1100)
    html = C.render_faixa(est, "ag", {"id": 778, "timestamp": 1017})
    assert "captura ja feita as" in html and "unica da rodada" in html


def test_animacao_nao_se_repete_por_faixa():
    """AUD-060: o @keyframes vinha num <style> em cada faixa da pagina."""
    est = C.estado_da_rodada(_cmd("DONE", 1005), 1100)
    assert "<style>" not in C.render_faixa(est, "ag", None)
    assert "cen-estilo" in C.JS_CONTAGEM
