# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/qrcode_svg.py
# DESCRIPTION: QR code (ISO/IEC 18004) em SVG, sem biblioteca externa, para o
#              cadastro do segundo fator (otpauth://) no aplicativo autenticador.
#              Modo byte, correcao de erro nivel M, versoes 1 a 10 (ate 213
#              bytes), as oito mascaras com a penalidade da norma.
#
#              Conferido modulo a modulo contra a biblioteca qrcode do Python
#              (tests/test_qrcode_svg.py), com versao e mascara fixas.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

# (codewords de correcao por bloco, [(blocos, codewords de dado por bloco)])
TABELA_M = {
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
    5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)]),
}
ALINHAMENTO = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
               7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
RESTO = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}
NIVEL_M = 0  # bits do nivel M no formato

# Tabelas do corpo GF(256), polinomio primitivo 0x11D.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gerador(n):
    """Polinomio gerador de Reed-Solomon de grau n (coeficientes do maior grau)."""
    g = [1]
    for i in range(n):
        novo = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            novo[j] ^= c
            novo[j + 1] ^= _mul(c, _EXP[i])
        g = novo
    return g


def _correcao(dados, n):
    """n codewords de correcao de Reed-Solomon para os dados."""
    g = _gerador(n)
    resto = list(dados) + [0] * n
    for i in range(len(dados)):
        fator = resto[i]
        if fator:
            for j in range(1, len(g)):
                resto[i + j] ^= _mul(g[j], fator)
    return resto[len(dados):]


def _capacidade(versao):
    return sum(b * d for b, d in TABELA_M[versao][1])


def _escolher_versao(n_bytes):
    for v in range(1, 11):
        bits = 4 + (8 if v < 10 else 16) + 8 * n_bytes
        if bits <= 8 * _capacidade(v):
            return v
    raise ValueError("texto grande demais para o QR (versao 10, nivel M)")


def _codewords(dados, versao):
    """Codewords finais (dados intercalados e correcao intercalada)."""
    bits = [0, 1, 0, 0]
    tamanho = 8 if versao < 10 else 16
    bits += [(len(dados) >> i) & 1 for i in range(tamanho - 1, -1, -1)]
    for byte in dados:
        bits += [(byte >> i) & 1 for i in range(7, -1, -1)]
    total = 8 * _capacidade(versao)
    bits += [0] * min(4, total - len(bits))
    bits += [0] * ((8 - len(bits) % 8) % 8)
    palavras = [int("".join(str(b) for b in bits[i:i + 8]), 2) for i in range(0, len(bits), 8)]
    enchimento = [0xEC, 0x11]
    i = 0
    while len(palavras) < _capacidade(versao):
        palavras.append(enchimento[i % 2])
        i += 1
    n_ec, grupos = TABELA_M[versao]
    blocos, pos = [], 0
    for qtd, tam in grupos:
        for _ in range(qtd):
            blocos.append(palavras[pos:pos + tam])
            pos += tam
    corr = [_correcao(b, n_ec) for b in blocos]
    saida = []
    for i in range(max(len(b) for b in blocos)):
        saida += [b[i] for b in blocos if i < len(b)]
    for i in range(n_ec):
        saida += [c[i] for c in corr]
    return saida


def _bch(valor, gerador, grau_gerador):
    v = valor << (grau_gerador - 1)
    while v.bit_length() >= grau_gerador:
        v ^= gerador << (v.bit_length() - grau_gerador)
    return v


def _bits_de_formato(mascara):
    dados = (NIVEL_M << 3) | mascara
    return ((dados << 10) | _bch(dados, 0x537, 11)) ^ 0x5412


def _bits_de_versao(versao):
    return (versao << 12) | _bch(versao, 0x1F25, 13)


class _Matriz(object):
    def __init__(self, versao):
        self.v = versao
        self.n = 17 + 4 * versao
        self.m = [[None] * self.n for _ in range(self.n)]

    def fixa(self, lin, col, valor):
        self.m[lin][col] = bool(valor)

    def padroes(self):
        n = self.n
        for lin0, col0 in ((0, 0), (0, n - 7), (n - 7, 0)):
            for i in range(-1, 8):
                for j in range(-1, 8):
                    li, co = lin0 + i, col0 + j
                    if 0 <= li < n and 0 <= co < n:
                        dentro = 0 <= i <= 6 and 0 <= j <= 6
                        escuro = dentro and (i in (0, 6) or j in (0, 6) or (2 <= i <= 4 and 2 <= j <= 4))
                        self.fixa(li, co, escuro)
        for i in range(8, n - 8):
            self.fixa(6, i, i % 2 == 0)
            self.fixa(i, 6, i % 2 == 0)
        pos = ALINHAMENTO[self.v]
        ultimo = len(pos) - 1
        for ia, a in enumerate(pos):
            for ib, b in enumerate(pos):
                # So os tres cantos dos localizadores ficam sem alinhamento;
                # os que caem na linha de sincronismo sao desenhados por cima.
                if (ia, ib) in ((0, 0), (0, ultimo), (ultimo, 0)):
                    continue
                for i in range(-2, 3):
                    for j in range(-2, 3):
                        self.fixa(a + i, b + j, max(abs(i), abs(j)) != 1)
        self.fixa(4 * self.v + 9, 8, True)
        # Reserva das areas de formato e versao (preenchidas depois).
        for i in range(9):
            for li, co in ((8, i), (i, 8)):
                if self.m[li][co] is None:
                    self.m[li][co] = False
        for i in range(8):
            if self.m[8][n - 1 - i] is None:
                self.m[8][n - 1 - i] = False
            if self.m[n - 1 - i][8] is None:
                self.m[n - 1 - i][8] = False
        if self.v >= 7:
            bits = _bits_de_versao(self.v)
            for i in range(18):
                b = bool((bits >> i) & 1)
                self.fixa(i // 3, n - 11 + i % 3, b)
                self.fixa(n - 11 + i % 3, i // 3, b)

    def funcao(self):
        return [[c is not None for c in linha] for linha in self.m]

    def dados(self, palavras):
        n = self.n
        bits = []
        for p in palavras:
            bits += [(p >> i) & 1 for i in range(7, -1, -1)]
        bits += [0] * RESTO[self.v]
        idx = 0
        col = n - 1
        subindo = True
        while col > 0:
            if col == 6:
                col -= 1
            linhas = range(n - 1, -1, -1) if subindo else range(n)
            for lin in linhas:
                for c in (col, col - 1):
                    if self.m[lin][c] is None:
                        self.m[lin][c] = bool(bits[idx]) if idx < len(bits) else False
                        idx += 1
            subindo = not subindo
            col -= 2

    def formato(self, mascara):
        n = self.n
        bits = _bits_de_formato(mascara)
        b = [bool((bits >> i) & 1) for i in range(15)]
        # Copia em volta do localizador do canto superior esquerdo.
        for i in range(6):
            self.m[i][8] = b[i]
        self.m[7][8] = b[6]
        self.m[8][8] = b[7]
        self.m[8][7] = b[8]
        for i in range(9, 15):
            self.m[8][14 - i] = b[i]
        # Segunda copia: canto inferior esquerdo e superior direito.
        for i in range(8):
            self.m[8][n - 1 - i] = b[i]
        for i in range(8, 15):
            self.m[n - 15 + i][8] = b[i]
        self.m[n - 8][8] = True


_CONDICOES = (
    lambda i, j: (i + j) % 2 == 0,
    lambda i, j: i % 2 == 0,
    lambda i, j: j % 3 == 0,
    lambda i, j: (i + j) % 3 == 0,
    lambda i, j: (i // 2 + j // 3) % 2 == 0,
    lambda i, j: (i * j) % 2 + (i * j) % 3 == 0,
    lambda i, j: ((i * j) % 2 + (i * j) % 3) % 2 == 0,
    lambda i, j: ((i + j) % 2 + (i * j) % 3) % 2 == 0,
)


def _penalidade(m):
    n = len(m)
    pontos = 0
    for linhas in (m, [list(c) for c in zip(*m)]):
        for linha in linhas:
            seguidos, anterior = 0, None
            for v in linha:
                if v == anterior:
                    seguidos += 1
                else:
                    if seguidos >= 5:
                        pontos += seguidos - 2
                    seguidos, anterior = 1, v
            if seguidos >= 5:
                pontos += seguidos - 2
            texto = "".join("1" if v else "0" for v in linha)
            for padrao in ("10111010000", "00001011101"):
                pos = texto.find(padrao)
                while pos != -1:
                    pontos += 40
                    pos = texto.find(padrao, pos + 1)
    for i in range(n - 1):
        for j in range(n - 1):
            if m[i][j] == m[i + 1][j] == m[i][j + 1] == m[i + 1][j + 1]:
                pontos += 3
    escuros = sum(sum(1 for v in linha if v) for linha in m)
    pontos += (abs(escuros * 100 // (n * n) - 50) // 5) * 10
    return pontos


def matriz(texto, versao=None, mascara=None):
    """Matriz booleana (True = modulo escuro) do QR do texto."""
    dados = texto.encode("utf-8") if isinstance(texto, str) else bytes(texto)
    versao = versao or _escolher_versao(len(dados))
    palavras = _codewords(dados, versao)
    melhor = None
    for k in ([mascara] if mascara is not None else range(8)):
        q = _Matriz(versao)
        q.padroes()
        funcao = q.funcao()
        q.dados(palavras)
        for i in range(q.n):
            for j in range(q.n):
                if not funcao[i][j] and _CONDICOES[k](i, j):
                    q.m[i][j] = not q.m[i][j]
        q.formato(k)
        pontos = _penalidade(q.m)
        if melhor is None or pontos < melhor[0]:
            melhor = (pontos, q.m)
    return melhor[1]


def svg(texto, modulo=6, margem=4):
    """SVG do QR, escuro sobre fundo claro (o leitor do aplicativo precisa do contraste)."""
    m = matriz(texto)
    n = len(m)
    lado = (n + 2 * margem) * modulo
    caminho = "".join("M%d %dh%dv%dh-%dz" % ((j + margem) * modulo, (i + margem) * modulo,
                                             modulo, modulo, modulo)
                      for i in range(n) for j in range(n) if m[i][j])
    return ("<svg xmlns='http://www.w3.org/2000/svg' width='%d' height='%d' viewBox='0 0 %d %d' "
            "role='img' aria-label='QR code do segundo fator'><rect width='100%%' height='100%%' "
            "fill='#ffffff'/><path d='%s' fill='#000000'/></svg>" % (lado, lado, lado, lado, caminho))
