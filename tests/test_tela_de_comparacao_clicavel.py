# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_tela_de_comparacao_clicavel.py
# DESCRIPTION: [F-505] The comparison screen leads to the detail of everything it shows,
#              and [F-504] the network block lists every address, route and neighbour.
#
#              On 2026-12-23 no row of the comparison opened anything, the list of the
#              form showed another capture when the compared one was not among the 100 most
#              recent, and the network block kept addresses in a tooltip.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re

import pytest

from src.controllers import tela_comparacao as T
from src.core import i18n
from src.core.snapshot_diff import diff_snapshots
from src.exporters.html_report import render_net_block

from tests.test_etiquetas import _pedido
from tests.test_idioma_e_relatorio_executivo import servidor  # noqa: F401

U = "96eb45ff-2020-42de-9149-86294956e818"


def _proc(pid, cmd, ppid=1, uid=0, **extra):
    dados = {"pid": pid, "ppid": ppid, "cmd": cmd, "uid": uid, "username": "root" if uid == 0 else "ana",
             "start_ticks": pid * 10, "exe_path": "/usr/bin/x", "duration_str": "2m", "anomaly_score": 0}
    dados.update(extra)
    return dados


def _captura(procs, achados=()):
    return {"processes": dict((str(p["pid"]), p) for p in procs), "findings": list(achados)}


KTHREADD = _proc(2, "kthreadd", ppid=0, exe_path="")
ANTES = _captura([KTHREADD, _proc(50, "/usr/bin/velho", uid=1000), _proc(60, "nome-antigo")],
                 [{"fingerprint": "fp/velho", "title": "achado velho", "severity": "Low", "source": "x"}])
DEPOIS = _captura([KTHREADD, _proc(60, "nome-novo"), _proc(70, "kworker/0:1", ppid=2, exe_path=""),
                   _proc(80, "/tmp/<b>x", ppid=60, anomaly_score=10, connections=["192.0.2.9:443"])],
                  [{"fingerprint": "fp novo", "title": "achado novo", "severity": "Critical", "source": "y"},
                   {"title": "sem marca", "severity": "High", "source": "y"}])


def _tela(antes=ANTES, depois=DEPOIS, ts=(1000.0, 4661.0)):
    def pais(captura):
        return dict((p["pid"], p["cmd"]) for p in captura["processes"].values())
    return T.renderizar(U, {"id": 10, "ts": ts[0], "pais": pais(antes)}, {"id": 20, "ts": ts[1], "pais": pais(depois)},
                        diff_snapshots(antes, depois), "", str, lambda s: "risco %s" % s)


def _linha(tela, pid):
    return next(x for x in re.findall(r"<tr class='item'.*?</tr>", tela, re.S) if ">%d</a></td>" % pid in x)


def _secao(tela, ancora):
    return tela.split("<section class='cmp-sec' id='%s'>" % ancora)[1].split("</section>")[0]


def test_as_duas_capturas_abrem_e_a_ordem_se_inverte():
    tela = _tela()
    assert "href='/agent/%s?capture=10'" % U in tela and "href='/agent/%s?capture=20'" % U in tela
    assert "href='/diff/%s?a=20&amp;b=10'" % U in tela
    assert "1 h 1 min" in tela and "cmp-aviso'>" not in tela


def test_ordem_do_tempo_invertida_avisa():
    assert "cmp-aviso'>" in _tela(ts=(4661.0, 1000.0))


def test_cada_processo_abre_na_captura_em_que_existe():
    tela = _tela()
    assert "/agent/%s?capture=20#pid=80" % U in _linha(tela, 80)
    assert "capture=20#pid=60" in _linha(tela, 80), "the parent also opens"
    velho = _linha(tela, 50)
    assert "capture=10#pid=50" in velho and "capture=20" not in velho
    alterado = _linha(tela, 60)
    assert "capture=20#pid=60" in alterado and "capture=10#pid=60" in alterado
    linhas = re.findall(r"<tr class='item'[^>]*>", tela)
    assert linhas and all("data-href='/agent/" in x for x in linhas)


def test_cada_achado_abre_na_captura_em_que_existe():
    tela = _tela()
    novos = _secao(tela, "achados-novos")
    assert "capture=20#fnd=fp%20novo" in novos and "capture=20#aba=findings" in novos
    assert "capture=10#fnd=fp%2Fvelho" in _secao(tela, "achados-que-sumiram")


def test_cartoes_levam_as_secoes():
    tela = _tela()
    alvos = re.findall(r"class='cmp-cartao' href='#([a-z-]+)'", tela)
    assert len(alvos) == 5 and all("id='%s'" % a in tela for a in alvos)


def test_vermelho_so_quando_ha_achado_novo():
    vazio = _tela(ANTES, ANTES)
    assert "#ff4d4d" not in vazio.split("cmp-cartoes'>")[1].split("cmp-filtros'>")[0]
    assert vazio.count("Nenhum.") == 5
    assert "#ff4d4d" in _tela().split("cmp-cartoes'>")[1].split("cmp-filtros'>")[0]


def test_sinais_escritos_e_depois_do_comando():
    tela = _tela()
    cab = re.findall(r"<th(?: [^>]*)?>(.*?)</th>", _secao(tela, "apareceram"))
    assert [i18n.sem_acento(c) for c in cab] == ["PID", "Comando e origem", "Usuario", "Duracao", "Sinais", "Risco"]
    assert ">root: alcance total</span>" in _linha(tela, 60)
    assert "&#128081;" not in tela


def test_thread_do_kernel_e_dita_e_filtravel():
    tela = _tela()
    kernel = _linha(tela, 70)
    assert "data-kernel='1'" in kernel and ">thread do kernel</span>" in kernel and "root: alcance total" not in kernel
    assert "data-kernel='0'" in _linha(tela, 80)
    assert "data-risco='1'" in _linha(tela, 80) and "data-risco='0'" in kernel
    assert "ocultar threads do kernel (1)" in tela


@pytest.mark.parametrize("extra", [{"ppid": 1, "exe_path": ""}, {"ppid": 2, "exe_path": "/tmp/kworker"}])
def test_nome_de_kworker_nao_basta_para_ser_do_kernel(extra):
    """A process disguised as a kworker must not vanish with the filter."""
    assert not T.thread_do_kernel(_proc(90, "[kworker/0:1]", **extra))


def test_texto_do_host_sai_escapado():
    assert "/tmp/<b>x" not in _tela()


def test_seletor_mostra_a_captura_comparada_fora_das_cem(servidor, tmp_path):  # noqa: F811
    from src.core.database import DatabaseManager
    db = DatabaseManager(str(tmp_path / "x.db"), max_snapshots=0)
    ids = [db.insert_snapshot(ANTES, agent_uuid=U) for _ in range(103)]
    servidor.controller.db = db
    servidor.controller.decrypt = lambda blob: blob
    r, corpo = _pedido(servidor, "GET", "/diff/%s?a=%s&b=%s" % (U, ids[-1], ids[0]))
    assert r.status == 200
    for nome, ident in (("a", ids[-1]), ("b", ids[0])):
        lista = corpo.split("name='%s'>" % nome)[1].split("</select>")[0]
        assert re.findall(r"value='(\d+)' selected", lista) == [str(ident)]


def test_relatorio_abre_pelo_achado_e_pela_aba():
    from src.exporters.web_assets import JS_BLOCK
    assert "fnd=([^&]+)" in JS_BLOCK and "aba=([a-z]+)" in JS_BLOCK and "data-fp" in JS_BLOCK


REDE = {"interfaces": [{"name": "eth0", "ip": "192.0.2.10", "addresses": ["192.0.2.10", "2001:db8::10", "192.0.2.11"]}],
        "gateway": "192.0.2.1", "dns": ["192.0.2.53"],
        "routes": [{"iface": "eth0", "destination": "0.0.0.0", "gateway": "192.0.2.1", "mask": "0.0.0.0", "metric": 100},
                   {"iface": "eth0", "destination": "192.0.2.0", "gateway": "0.0.0.0", "mask": "255.255.255.0"}],
        "routes6": [{"iface": "eth0", "destination": "2001:db8::/64", "next_hop": "::"},
                    {"iface": "lo", "destination": "::/0", "next_hop": "::"}],
        "arp": [{"ip": "192.0.2.1", "mac": "02:00:00:00:00:01", "iface": "eth0", "complete": True},
                {"ip": "192.0.2.77", "mac": "00:00:00:00:00:00", "iface": "eth0", "complete": False}]}


def test_rede_inteira_no_bloco():
    visivel = re.sub(r"<[^>]*>", "\n", render_net_block(REDE))
    for texto in ("2001:db8::10", "192.0.2.11", "0.0.0.0/0 via 192.0.2.1 dev eth0", "192.0.2.0/24 direta dev eth0",
                  "::/0 sem rota (entrada nula do kernel) dev lo", "2001:db8::/64 direta dev eth0", "192.0.2.1 02:00:00:00:00:01 dev eth0",
                  "192.0.2.77 00:00:00:00:00:00 dev eth0 (sem resposta)"):
        assert texto in visivel, texto
    assert "+2" not in visivel


def test_rede_de_captura_antiga_continua_abrindo():
    html = render_net_block({"interfaces": [{"name": "eth0", "ip": "192.0.2.10"}]})
    assert "192.0.2.10" in html and html.count("<div") == html.count("</div>")
