# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_entrada_hostil.py
# DESCRIPTION: [F-039] Randomly generated input in the readers that receive text from the inspected host (which may be
# compromised) or from an external source: passwd, rpm, dpkg, /proc/net, /proc/<pid>/status, environ, ARP, oscap output,
# ARF and OVAL. No reader may raise an exception on malformed text: the capture goes on without the data, it never stops
# halfway.
#
# Generator with a fixed seed (the same set on every run, so the failure is reproducible); SI_FUZZ_CASOS raises the
# amount
# on a long run.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import random

import pytest

from src.collectors import host_posture, integrity, packages, process_security
from src.collectors import system_inventory
from src.core import scap, vulndb

CASOS = int(os.environ.get("SI_FUZZ_CASOS", "300"))
SEMENTE = 20261201
SEPARADORES = [":", " ", "\t", "\n", ",", "=", "\x00", "-", "/", ".", "\r\n", "  "]


def entradas(semente):
    """Malformed texts: random, separators, huge lines, NUL and non-ASCII."""
    r = random.Random(semente)
    for _ in range(CASOS):
        tipo = r.randrange(6)
        if tipo == 0:
            yield "".join(chr(r.randrange(0, 0x250)) for _ in range(r.randrange(0, 400)))
        elif tipo == 1:
            yield "".join(r.choice(SEPARADORES + ["a", "0", "ff", "root"])
                          for _ in range(r.randrange(0, 200)))
        elif tipo == 2:
            yield "x" * r.randrange(0, 70000)
        elif tipo == 3:
            yield "\n".join(":".join(str(r.randrange(-5, 99999)) for _ in range(r.randrange(0, 12)))
                            for _ in range(r.randrange(0, 30)))
        elif tipo == 4:
            yield bytes(r.randrange(256) for _ in range(r.randrange(0, 300))).decode(
                "latin-1")
        else:
            yield ""


LEITORES_DE_TEXTO = [
    ("passwd", host_posture.ler_passwd),
    ("rpm -V", integrity.parse_verify_line),
    ("rpm -qa", packages.ler_saida_rpm),
    ("dpkg-query", packages.ler_saida_dpkg),
    ("dpkg -S", packages.ler_saida_dpkg_s),
    ("/proc/net/tcp", lambda t: packages.ler_sockets_em_escuta(t, "tcp")),
    ("/proc/pid/status", process_security.ler_status_seguranca),
    ("/proc/net/arp", system_inventory.ler_arp),
    ("evr", vulndb.ler_evr),
    ("oscap info", scap.ler_perfis),
]


@pytest.mark.parametrize("nome,leitor", LEITORES_DE_TEXTO, ids=[n for n, _ in LEITORES_DE_TEXTO])
def test_leitor_de_texto_nao_levanta(nome, leitor):
    for i, texto in enumerate(entradas(SEMENTE)):
        try:
            leitor(texto)
        except Exception as exc:   # pragma: no cover (o assert diz qual entrada)
            pytest.fail("%s levantou %s na entrada %d: %r" % (nome, type(exc).__name__, i,
                                                              texto[:120]))


def test_environ_em_bytes_nao_levanta():
    r = random.Random(SEMENTE)
    for i in range(CASOS):
        bruto = bytes(r.randrange(256) for _ in range(r.randrange(0, 500)))
        try:
            process_security.ler_ambiente_de_risco(bruto)
        except Exception as exc:
            pytest.fail("environ levantou %s na entrada %d" % (type(exc).__name__, i))


def test_arf_e_oval_tortos_falham_de_forma_controlada(tmp_path):
    """Malformed or truncated XML: a known exception or an empty result, never hanging."""
    r = random.Random(SEMENTE)
    caminho = str(tmp_path / "torto.xml")
    base = ("<?xml version='1.0'?><arf:asset-report-collection xmlns:arf='urn:x'>"
            "<rule-result idref='a'><result>fail</result></rule-result>")
    for i in range(min(CASOS, 100)):
        corte = r.randrange(0, len(base) + 1)
        lixo = "".join(chr(r.randrange(32, 127)) for _ in range(r.randrange(0, 50)))
        with open(caminho, "w") as arq:
            arq.write(base[:corte] + lixo)
        for leitor in (scap.ler_arf, scap.ler_resultado_oval):
            try:
                leitor(caminho)
            except (ValueError, SyntaxError, KeyError, OSError):
                pass
            except Exception as exc:
                pytest.fail("%s levantou %s no caso %d" % (leitor.__name__,
                                                           type(exc).__name__, i))


def test_arf_nao_le_entidade_externa(tmp_path):
    """XXE: the ARF reader does not include a disk file in the result."""
    segredo = tmp_path / "segredo.txt"
    segredo.write_text("CONTEUDO-SECRETO")
    arf = tmp_path / "xxe.xml"
    arf.write_text("<?xml version='1.0'?><!DOCTYPE r [<!ENTITY x SYSTEM 'file://%s'>]>"
                   "<r><rule-result idref='&x;'><result>fail</result></rule-result></r>"
                   % str(segredo).replace("\\", "/"))
    try:
        resultado = scap.ler_arf(str(arf))
    except Exception:
        return
    assert "CONTEUDO-SECRETO" not in repr(resultado)
