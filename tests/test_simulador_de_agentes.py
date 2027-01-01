# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_simulador_de_agentes.py
# DESCRIPTION: [F-073] Load test tool: the synthetic captures weigh like the ones of
#              the lab, pass the custody check of the server, and the simulated agent
#              respects the slots, the wait the server asks for and the back off.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import importlib.util
import json
import os

import pytest

from src.core.crypto import decrypt_data, generate_key_pair, load_private_key, load_public_key, verify_bytes
from src.core.custody import verify_chain, verify_payload, verify_signature

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("simulate_agents", os.path.join(RAIZ, "tools", "simulate_agents.py"))
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
BASE = ["--host", "192.0.2.1", "--token-file", "t"]


def _simulador(respostas, **campos):
    o = S.opcoes(BASE + ["--public-key", "k", "--agents", "1", "--duration", "1", "--cycle", "1"])
    sim = S.Simulador(o, "t", {}, None)
    sim.pedidos = []
    sim.envia = lambda caminho, corpo: sim.pedidos.append((caminho, corpo)) or respostas.pop(0)
    return sim


def test_captura_sintetica_pesa_como_a_do_laboratorio():
    """Measured on 2026-12-22 in 14 hosts: 328 to 1,095 KB in clear, about 2.4 KB per process."""
    dados = S.captura(1, 0, 130)
    assert len(dados["processes"]) == 130
    assert 300 * 1024 < len(json.dumps(dados)) < 1100 * 1024
    assert len(S.captura(1, 0, 1000)["processes"]) == 1000


def test_captura_preparada_passa_na_custodia(tmp_path, capsys):
    pub = str(tmp_path / "k.pub")
    generate_key_pair(str(tmp_path / "k"), pub)
    capsys.readouterr()
    corpos = S.prepara(1, 2, 5, pub, str(tmp_path), nucleos=1)
    assert capsys.readouterr().out == ""       # stdout carries only the result
    lidos = [json.loads(c.decode("ascii")) for c in corpos[0]]
    privada = load_private_key(str(tmp_path / "k"))
    chave = tmp_path / "agente.pub"
    chave.write_text(lidos[0]["agent_public_key"])
    publica = load_public_key(str(chave))
    for corpo in lidos:
        assert verify_payload(decrypt_data(corpo["bundle"], privada), corpo["custody"]) is True
        assert verify_signature(corpo["custody"], lambda d, a: verify_bytes(d, a, publica)) is True
    assert lidos[1]["custody"]["previous_digest"] == lidos[0]["custody"]["digest"]
    assert verify_chain([c["custody"] for c in lidos]) == (True, [])


def test_entrega_so_o_que_o_servidor_concedeu():
    sim = _simulador([{"granted": True, "slots": 2}, {}, {}])
    pendentes = [b"1", b"2", b"3"]
    assert sim._ciclo(0, pendentes) == 0
    assert pendentes == [b"3"] and sim.entregues == 2
    assert [c for c, _ in sim.pedidos] == ["/api/v1/queue/request", "/api/v1/ingest", "/api/v1/ingest"]


def test_espera_o_tempo_que_o_servidor_pede():
    sim = _simulador([{"granted": False, "slots": 0, "retry_after": 60}])
    pendentes = [b"1"]
    assert sim._ciclo(0, pendentes) == 60 and pendentes == [b"1"]


def test_servidor_fora_do_ar_conta_erro_e_termina():
    o = S.opcoes(["--host", "127.0.0.1", "--port", "1", "--token-file", "t", "--idle", "--agents", "3",
                  "--duration", "1", "--cycle", "0.5", "--insecure"])
    resultado = S.Simulador(o, "t", {}, None).roda()
    assert resultado["delivered"] == 0 and sum(resultado["errors"].values()) >= 3


@pytest.mark.parametrize("extra", [[], ["--public-key", "k", "--agents", "0"],
                                   ["--public-key", "k", "--ca", "c", "--insecure"]])
def test_opcoes_invalidas_sao_recusadas(extra):
    with pytest.raises(SystemExit):
        S.opcoes(BASE + extra)


def test_percentil():
    assert S.percentil([], .5) is None and S.percentil([3, 1, 2], .5) == 2 and S.percentil([3, 1, 2], 1) == 3
