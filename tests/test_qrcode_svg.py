# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_qrcode_svg.py
# DESCRIPTION: QR code do segundo fator (src/core/qrcode_svg.py): matriz
#              conferida modulo a modulo contra a biblioteca qrcode do Python,
#              com versao e mascara fixas, nas versoes 1 a 10 e nas oito
#              mascaras. Sem a biblioteca, so os testes de estrutura rodam.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import itertools

import pytest

from src.core import qrcode_svg as q

try:
    import qrcode as referencia
except ImportError:
    referencia = None

URI = ("otpauth://totp/Sys-Inspector:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
       "&issuer=Sys-Inspector&algorithm=SHA1&digits=6&period=30")


def _da_referencia(dados, versao, mascara):
    qr = referencia.QRCode(version=versao, error_correction=referencia.constants.ERROR_CORRECT_M,
                           border=0, mask_pattern=mascara)
    qr.add_data(dados, optimize=0)
    qr.make(fit=False)
    return [[bool(c) for c in linha] for linha in qr.get_matrix()]


@pytest.mark.skipif(referencia is None, reason="biblioteca qrcode ausente")
@pytest.mark.parametrize("versao,mascara", list(itertools.product(range(1, 11), range(8))))
def test_matriz_igual_a_da_biblioteca(versao, mascara):
    capacidade = q._capacidade(versao) - (3 if versao >= 10 else 2)
    dados = (URI.encode("ascii") * 3)[:min(capacidade, 40 + versao * 13)]
    assert q.matriz(dados, versao=versao, mascara=mascara) == _da_referencia(dados, versao, mascara)


def test_uri_do_totp_cabe_e_gera_svg():
    m = q.matriz(URI)
    assert len(m) in (17 + 4 * v for v in range(1, 11))
    s = q.svg(URI)
    assert s.startswith("<svg ") and "fill='#000000'" in s and "<script" not in s


def test_localizadores_e_modulo_escuro():
    m = q.matriz(b"abc", versao=1, mascara=0)
    for lin0, col0 in ((0, 0), (0, 14), (14, 0)):
        assert all(m[lin0][col0 + j] for j in range(7))
        assert m[lin0 + 3][col0 + 3]
    assert m[4 * 1 + 9][8] is True


def test_texto_grande_demais_recusado():
    with pytest.raises(ValueError):
        q.matriz(b"x" * 300)
