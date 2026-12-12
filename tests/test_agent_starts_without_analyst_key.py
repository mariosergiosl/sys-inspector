# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agent_starts_without_analyst_key.py
# DESCRIPTION: The CORRECT configuration of an agent must be accepted at startup, and it does not declare the analyst
# private key.
#
# WHY: Found on 2026-09-18 while bringing up the lab, not by reading code. The agent refused to start with
# "Failed to provision cryptographic keys: 'private_key_path'".
#
# The forensic model of the product is explicit: the agent receives ONLY the analyst public key. It encrypts what it
# collects and cannot reopen it, and that is what keeps whoever compromised the host from reading the evidence itself.
# The provisioning routine already handled this right, generating a pair only when the PUBLIC key is missing. But
# main.py
# read the private key path with direct dictionary access and crashed before getting there.
#
# Result: the correct deployment was refused, and every agent had to declare a path to the key it must not have. That is
# what was found in the lab, a config pointing to a file that never existed, and it is also what hid the defect for so
# long.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(caminho):
    """Reads a project file as text, tolerating odd bytes."""
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8",
                 errors="replace") as fh:
        return fh.read()


def _bloco_de_provisionamento():
    """The part of main.py that provisions the keys at startup."""
    src = _fonte("main.py")
    inicio = src.index("AUTO-PROVISION CRYPTOGRAPHIC IDENTITY")
    fim = src.index("# Override Mode logic", inicio)
    return src[inicio:fim]


def test_a_chave_privada_do_analista_e_opcional_na_partida():
    """
    FAILS ON THE DEFECTIVE VERSION: the direct access `config['security']['private_key_path']` raised KeyError and
                                    brought
    the agent down before anything else.
    """
    bloco = _bloco_de_provisionamento()
    assert "config['security']['private_key_path']" not in bloco, (
        "o main.py voltou a exigir a chave privada do analista na partida, "
        "recusando a configuracao correta de um agente")
    assert "get('private_key_path')" in bloco, (
        'the private key path is no longer read as optional')


def test_a_chave_publica_continua_obrigatoria():
    """
    LOSS OF FUNCTIONALITY the fix must not cause: without the public key the agent cannot encrypt, and a clear-text
    capture
    on the disk of a compromised host is worse than no capture. That one is still required.
    """
    bloco = _bloco_de_provisionamento()
    assert "seguranca['public_key_path']" in bloco, (
        'the public key is no longer required at startup')


def test_o_destino_da_privada_fica_ao_lado_da_publica():
    """
    The path is only used when the PUBLIC key is missing and the pair must be born. In that case the private key is
    born
    next to the public one, which is where someone would look, and not in the working directory of the process.
    """
    bloco = _bloco_de_provisionamento()
    assert "os.path.dirname(caminho_publica)" in bloco, (
        'the private key destination no longer follows the public one')


def test_o_utilitario_de_decifrar_explica_a_ausencia():
    """
    Decrypting NEEDS the private key. Without it the utility must say so in one sentence, not raise KeyError: the
    message
    is what teaches that this key lives on the server and never on an agent.
    """
    src = _fonte("main.py")
    inicio = src.index("UTILITY: DECRYPTION CLI")
    bloco = src[inicio:inicio + 1200]
    assert "config['security']['private_key_path']" not in bloco
    assert "never on an agent" in bloco, (
        'the utility stopped explaining where the private key must live')


# ==============================================================================
# THE OPTION THAT DECIDES WHETHER THE EVIDENCE ARRIVES MUST NOT LIVE ONLY IN THE CODE
# ==============================================================================

def test_a_verificacao_de_certificado_esta_documentada():
    """
    Also found while bringing up the lab: against a self-signed certificate the delivery failed, the agent logged
    "Delivery failed" without a reason, and the only explanation was in the source code. The key that decides whether
    the
    evidence reaches the server must be in the configuration file, with what is gained and what is lost by turning it
    off.
    """
    cfg = _fonte("conf/config.yaml")
    assert "verify_tls" in cfg, (
        'the verify_tls key is gone from the configuration file')
    inicio = cfg.index("verify_tls")
    # The explanation comes BEFORE the key, in the comment.
    contexto = cfg[max(0, inicio - 1200):inicio]
    assert "self-signed" in contexto, (
        "a documentacao parou de dizer quando desligar a verificacao")
    assert "secrecy" in contexto or "Encryption stays" in contexto, (
        'the documentation stopped saying what is lost: identity, not secrecy')


def test_a_verificacao_nasce_ligada():
    """
    The default protects. Turning it off is an explicit choice of the operator, and the agent warns in the log every
    time
    it starts that way.
    """
    cfg = _fonte("conf/config.yaml")
    assert "verify_tls: true" in cfg, (
        "a verificacao de certificado passou a nascer DESLIGADA")

    src = _fonte("src/core/outbox.py")
    assert 'get("verify_tls", True)' in src, (
        'the verification default in the code is no longer on')
