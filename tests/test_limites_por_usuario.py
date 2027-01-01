# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_limites_por_usuario.py
# DESCRIPTION: One user or address does not take the turn of another; what waits is not lost nor hidden.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import json
import threading
import time

import pytest

from src.controllers import api_publica, painel_acesso, tela_comparacao, tela_exportacao
from src.core import autenticacao as aut, carimbo_tempo, config_painel, oidc, saida_cef
from src.core.acessos import RegistroDeAcessos


def test_consultas_por_usuario_e_nao_por_token(monkeypatch):
    """[F-728] FAILS on 6a05f87: a valid token had no limit."""
    monkeypatch.setattr(painel_acesso, "_consultas", {})
    teto = painel_acesso.MAXIMO_DE_CONSULTAS
    assert [painel_acesso._consultas_demais(1, 100.0) for _ in range(teto)] == [0] * teto
    assert painel_acesso._consultas_demais(1, 110.0) == 50
    assert painel_acesso._consultas_demais(2, 110.0) == 0
    assert painel_acesso._consultas_demais(1, 161.0) == 0


class _H(object):
    def __init__(self, usuario):
        self.principal = {"id": usuario}


def test_duas_leituras_ao_mesmo_tempo_por_usuario(monkeypatch):
    """[F-732] FAILS on 6a05f87: any number of them, each one opening up to 50 captures."""
    solta, dentro, respostas = threading.Event(), [], []
    monkeypatch.setattr(api_publica, "_ler_recentes", lambda h, c, q: (dentro.append(h.principal["id"]), solta.wait(10)))
    monkeypatch.setattr(api_publica, "_responde", lambda h, status, dados, cab=(): respostas.append((h.principal["id"], status)))
    fios = [threading.Thread(target=api_publica._recentes, args=(_H(1), None, {})) for _ in range(2)]
    [f.start() for f in fios]
    fim = time.time() + 5
    while len(dentro) < 2 and time.time() < fim:
        time.sleep(0.01)
    api_publica._recentes(_H(1), None, {})
    outro = threading.Thread(target=api_publica._recentes, args=(_H(2), None, {}))
    outro.start()
    solta.set()
    [f.join(5) for f in fios + [outro]]
    assert respostas == [(1, 429)] and sorted(dentro) == [1, 1, 2] and api_publica._lendo == {}


def test_tokens_validos_por_usuario(tmp_path):
    """[F-783] FAILS on 6a05f87: no limit. A revoked one gives its place back."""
    destino = str(tmp_path / "p.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", "Senha-Longa-123456", aut.ANALISTA)
    usuario = a.usuarios()[0]["id"]
    for n in range(aut.TOKENS_API_POR_USUARIO):
        a.criar_token_api(usuario, "t%d" % n)
    with pytest.raises(ValueError):
        a.criar_token_api(usuario, "demais")
    a.revogar_token_api(a.tokens_api(usuario)[-1]["id"], usuario, "x")
    a.criar_token_api(usuario, "novo")
    lista = a.tokens_api(usuario)
    assert [t["valido"] for t in lista] == [True] * aut.TOKENS_API_POR_USUARIO + [False]


def test_pedidos_de_um_endereco_nao_tiram_o_login_de_outro(monkeypatch):
    """[F-780] FAILS on 6a05f87: the oldest of all left, whoever it was."""
    o = oidc.ClienteOidc.__new__(oidc.ClienteOidc)
    o._estados, o._trava = {}, threading.Lock()
    o.cliente, o.retorno, o.escopos = "c", "https://x/", ["openid"]
    monkeypatch.setattr(o, "descobrir", lambda: {"authorization_endpoint": "https://idp/a"}, raising=False)
    monkeypatch.setattr(oidc, "MAX_ESTADOS", 20)
    o.iniciar_com_estado("/", "192.0.2.1")
    for _ in range(60):
        o.iniciar_com_estado("/", "192.0.2.2")
    assert len(o._estados) == 20 and [v["origem"] for v in o._estados.values()].count("192.0.2.1") == 1


def _painel(tmp_path):
    return config_painel.ConfigDoPainel(str(tmp_path / "c.db"), {})


def _por(painel, secao, valor, vale_em):
    with painel._conn() as conn:
        conn.execute("INSERT INTO panel_settings (section, value, action, created_at, created_by, effective_at) "
                     "VALUES (?, ?, 'editar', 1, 'a', ?)", (secao, json.dumps(valor), vale_em))
        conn.commit()


def test_mudanca_que_espera_continua_na_tela(tmp_path):
    """[F-730] FAILS on 6a05f87: 200 newer changes hid it, and the button that cancels it."""
    p = _painel(tmp_path)
    _por(p, config_painel.RETENCAO, {"mode": "security"}, 1e12)
    for _ in range(205):
        _por(p, config_painel.SAIDAS, {}, 1)
    assert list(p.pendentes(100.0)) == [config_painel.RETENCAO]


def test_copia_sem_o_caminho_do_webhook():
    """[F-741] FAILS on 6a05f87: the path of the address is the credential of these services."""
    copia = config_painel.mascarar("", {"destinations": [
        {"type": "webhook", "url": "https://u:s@hooks.test/services/T0/B0/abc?x=1"},
        {"type": "splunk", "url": "https://splunk.test:8088/services/collector"}]})["destinations"]
    assert copia[0]["url"] == "https://hooks.test" and copia[1]["url"].endswith("/services/collector")


class _Banco(object):
    def __init__(self, ids):
        self.registros = dict((i, {"digest": "d"}) for i in ids)
        self.feitas = []

    def get_custody_of(self, i):
        return self.registros[i], None

    def set_custody_timestamp(self, i, carimbo, _conferencia):
        self.registros[i]["timestamp_authority"] = carimbo
        self.feitas.append(i)

    def capturas_sem_carimbo(self, desde, limite):
        return [i for i in sorted(self.registros) if i > desde
                and not self.registros[i].get("timestamp_authority")][:limite]


def test_captura_pendente_recebe_o_carimbo_depois(monkeypatch):
    """[F-781] FAILS on 6a05f87: with the queue full, or the server restarted, it stayed pending for good."""
    monkeypatch.setattr(carimbo_tempo, "obter_carimbo", lambda r, cfg, enviar=None: {"status": "erro"})
    monkeypatch.setattr(carimbo_tempo, "conferir_carimbo", lambda r, ca: {"estado": "erro"})
    monkeypatch.setattr(carimbo_tempo, "PENDENTES_POR_VEZ", 4)
    banco = _Banco(range(1, 12))
    fila = carimbo_tempo.FilaDeCarimbos(banco, {}, teto=3)
    fila.pedir(11)
    fim = time.time() + 10
    while len(banco.feitas) < 11 and time.time() < fim:
        time.sleep(0.01)
    fila.encerrar()
    assert sorted(banco.feitas) == list(range(1, 12))


def test_capturas_sem_carimbo_vem_do_banco(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(str(tmp_path / "s.db"))
    ids = [db.insert_snapshot("{}", agent_uuid="u", custody={"digest": str(n)}) for n in range(3)]
    for i, estado in zip(ids, ("pendente", "desligado", "pendente")):
        assert db.set_custody_check(i, {"carimbo": {"estado": estado}})
    assert db.capturas_sem_carimbo(0, 10) == [ids[0], ids[2]] and db.capturas_sem_carimbo(ids[0], 10) == [ids[2]]


def test_estado_da_saida_cef(monkeypatch):
    """[F-729] FAILS on 6a05f87: "nothing sent yet" and "never", whatever was sent."""
    class C(object):
        siem = saida_cef.SaidaCEF({"siem": {"enabled": True, "host": "siem.test", "port": 514}})
    achado = [{"severity": "High", "fingerprint": "f", "title": "t"}]
    monkeypatch.setattr(C.siem, "_enviar", lambda m: None)
    assert "nada enviado ainda" in tela_exportacao.saidas_automaticas(C(), True, 1000.0)
    C.siem.enviar("h", "u", 1, achado, agora=1000.0)
    html = tela_exportacao.saidas_automaticas(C(), True, 1001.0)
    assert "em dia" in html and "nunca" not in html

    def cai(_m):
        raise OSError("sem rota")
    monkeypatch.setattr(C.siem, "_enviar", cai)
    C.siem.enviar("h2", "u2", 2, achado, agora=1002.0)
    assert "sem rota" in tela_exportacao.saidas_automaticas(C(), True, 1003.0)


def test_busca_do_registro_acha_o_usuario(tmp_path):
    """[F-782] The search is the way to a name the filter no longer lists."""
    a = RegistroDeAcessos(str(tmp_path / "a.db"))
    a.registrar("fulana", "192.0.2.1", "", "login", None, None)
    a.registrar("beltrano", "192.0.2.1", "", "login", None, None)
    assert [l["usuario"] for l in a.recentes(10, busca="FULA")] == ["fulana"]


def test_pid_do_agente_vai_escapado_no_endereco():
    """[F-735] FAILS on 6a05f87."""
    assert tela_comparacao._ancora("1&x=#'<") == "#pid=1%26x%3D%23%27%3C" and tela_comparacao._ancora(42) == "#pid=42"
