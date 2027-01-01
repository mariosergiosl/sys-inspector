# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_login_perfis_e_certificados.py
# DESCRIPTION: Round H (F-035, F-036, F-037, F-043, F-449, F-450, C-184): login with several users and profiles, second
# factor, single access log, per-agent certificate and OIDC. Each fix from the evaluation of the audit study
# (2026-11-30)
# has the case that checks it, cited by the point number.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import hashlib
import http.client
import json
import logging
import os
import stat
import threading
import time
from contextlib import closing
from http.server import HTTPServer

import pytest

from src.core import autenticacao as aut
from src.core import sqldb
from src.core.acessos import RegistroDeAcessos, hash_da_linha, INICIO_DA_CADEIA


# ------------------------------------------------------------------------------
# Apoio
# ------------------------------------------------------------------------------
def _nucleo(tmp_path, **op):
    destino = str(tmp_path / "srv.db")
    acessos = RegistroDeAcessos(destino)
    opcoes = {"max_attempts": 3, "lockout_minutes": 15}
    opcoes.update(op)
    return aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "chave.key")), acessos,
                            opcoes), acessos


SENHA = "senha-de-teste-123"


def _modo_600(caminho):
    """Permission 0600 (Windows does not apply Unix modes: there it only checks it exists)."""
    if os.name == "nt":
        return os.path.exists(caminho)
    return stat.S_IMODE(os.stat(caminho).st_mode) == 0o600


# ------------------------------------------------------------------------------
# Profiles and routes
# ------------------------------------------------------------------------------
def test_matriz_de_perfis():
    assert aut.permissao_da_rota("/login") is None
    assert aut.permissao_da_rota("/agent/x?capture=1") == aut.VER
    assert aut.permissao_da_rota("/cmd/collect/x") == aut.COMANDAR
    assert aut.permissao_da_rota("/cmd/chaos/x") == aut.COMANDO_DE_RISCO
    assert aut.permissao_da_rota("/cmdretencao") == aut.COMANDO_DE_RISCO
    assert aut.permissao_da_rota("/admin/usuarios") == aut.GERIR_USUARIOS
    assert aut.permissao_da_rota("/admin/acessos") == aut.VER_ACESSOS
    assert aut.pode(aut.AUDITOR, aut.VER) and not aut.pode(aut.AUDITOR, aut.COMANDAR)
    assert aut.pode(aut.AUDITOR, aut.VER_ACESSOS)
    assert aut.pode(aut.ANALISTA, aut.COMANDAR)
    assert not aut.pode(aut.ANALISTA, aut.COMANDO_DE_RISCO)
    assert aut.pode(aut.ANALISTA, aut.COMANDO_DE_RISCO, analista_com_risco=True)
    assert not aut.pode(aut.ANALISTA, aut.GERIR_USUARIOS)
    assert not aut.pode("desconhecido", aut.VER)


# ------------------------------------------------------------------------------
# Administrador inicial (F-449)
# ------------------------------------------------------------------------------
def test_admin_inicial_com_senha_aleatoria_em_arquivo_0600(tmp_path):
    a, _ = _nucleo(tmp_path)
    arquivo = str(tmp_path / "dashboard-password")
    feito = a.garantir_admin_inicial({}, arquivo)
    assert feito.startswith("criado: admin")
    assert _modo_600(arquivo)
    nome, senha = open(arquivo).read().split()
    usuario, motivo = a.entrar(nome, senha)
    assert motivo is None and usuario["perfil"] == aut.ADMIN and usuario["trocar_senha"]
    assert a.garantir_admin_inicial({}, arquivo) == "mantido"


def test_admin_importado_do_network_auth_antigo(tmp_path):
    a, _ = _nucleo(tmp_path)
    legado = {"username": "operador", "password_hash": aut.hash_da_senha(SENHA)}
    assert a.garantir_admin_inicial(legado, str(tmp_path / "x")).startswith("importado")
    usuario, _ = a.entrar("operador", SENHA)
    assert usuario["emergencia"] and not usuario["trocar_senha"]
    assert not os.path.exists(str(tmp_path / "x"))


# ------------------------------------------------------------------------------
# Login, lockout and second factor
# ------------------------------------------------------------------------------
def test_senha_errada_trava_a_conta_so_para_o_endereco(tmp_path):
    """FAILS on 4a01a49: whoever knew the name kept the person out from every address."""
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("ana", SENHA, aut.ANALISTA)
    for _ in range(3):
        assert a.entrar("ana", "errada", endereco="192.0.2.1")[0] is None
    assert a.entrar("ana", SENHA, endereco="192.0.2.1") == (None, "travado")
    assert a.enderecos_travados() == {uid: 1}
    assert a.entrar("ana", SENHA, endereco="192.0.2.2")[0] is not None
    assert a.entrar("ana", SENHA, endereco="192.0.2.1") == (None, "travado"), "the login elsewhere frees nothing"
    assert a.entrar("ana", SENHA, endereco="192.0.2.1", agora=time.time() + 16 * 60)[0] is not None
    assert a.enderecos_travados() == {}


def test_trava_deixada_pela_versao_anterior_nao_vale(tmp_path):
    """An account locked by the old rule, for every address, opens after the update."""
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("ana", SENHA, aut.ANALISTA)
    with closing(sqldb.conectar(a.destino)) as conn:
        conn.execute("UPDATE painel_usuarios SET travado_ate = ? WHERE id = ?", (time.time() + 900, uid))
        conn.commit()
    assert a.entrar("ana", SENHA)[0] is not None


def test_erros_antigos_nao_somam_e_nao_ficam_na_tabela(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("ana", SENHA, aut.ANALISTA)
    agora = time.time()
    for i in range(4):          # one wrong password every 16 minutes never locks
        assert a.entrar("ana", "errada", endereco="192.0.2.1", agora=agora + i * 16 * 60)[1] == "credencial"
    assert a.entrar("ana", "errada", endereco="192.0.2.1", agora=agora + 49 * 60)[1] == "credencial"
    a.entrar("ana", "errada", endereco="192.0.2.3", agora=agora - 3600)
    a.abrir_sessao(a.usuario(uid), "192.0.2.9", "")
    with closing(sqldb.conectar(a.destino)) as conn:
        assert [l[0] for l in conn.execute("SELECT endereco FROM painel_tentativas").fetchall()] == ["192.0.2.1"]


@pytest.mark.parametrize("nome", ["ana", "nao-existe"])
def test_muitos_enderecos_no_mesmo_nome_atrasam_a_resposta(tmp_path, monkeypatch, nome):
    """The lock is by address: many of them trying one name make it slower, for a name that exists or not."""
    a, acessos = _nucleo(tmp_path)          # 3 attempts: the wait starts at 12
    a.criar_local("ana", SENHA, aut.ANALISTA)
    _contar_hashes(monkeypatch)
    esperas = []
    monkeypatch.setattr(aut.time, "sleep", esperas.append)
    for i in range(60):
        assert a.entrar(nome, "errada", endereco="192.0.2.%d" % i)[1] == "credencial"
    assert esperas == [1.0] * 12 + [2.0] * 12 + [4.0] * 12 + [5.0] * 12
    linhas = [r for r in acessos.recentes(limite=200) if "respostas atrasadas" in str(r)]
    assert len(linhas) == 1, "one line in the access record when the wait starts"
    # The correct password waits too, and gets in; another name does not wait.
    if nome == "ana":
        assert a.entrar("ana", "certa", endereco="198.51.100.1")[0] is not None
        assert esperas[-1] == 5.0
    quantas = len(esperas)
    a.entrar("outro", "errada", endereco="198.51.100.2")
    assert len(esperas) == quantas
    agora = aut.time.monotonic()
    monkeypatch.setattr(aut.time, "monotonic", lambda: agora + 901)
    a.entrar(nome, "errada", endereco="198.51.100.3")
    assert len(esperas) == quantas, "the errors leave after the lock time"


def test_a_espera_acontece_fora_da_trava(tmp_path, monkeypatch):
    """The other logins do not queue behind the one that waits."""
    a, _ = _nucleo(tmp_path)
    a.criar_local("ana", SENHA, aut.ANALISTA)
    monkeypatch.setattr(a.por_nome, "espera", lambda nome: 1.0)
    preso = []
    monkeypatch.setattr(aut.time, "sleep", lambda s: preso.append(a._trava.locked()))
    assert a.entrar("ana", SENHA)[0] is not None and preso == [False]


def test_erros_por_nome_tem_teto_de_memoria(monkeypatch):
    monkeypatch.setattr(aut.ErrosPorNome, "NOMES", 5)
    e = aut.ErrosPorNome(2, 900)
    for _ in range(100):
        e.errou("alvo")
    for i in range(50):
        e.errou("nome%d" % i)
    assert len(e._erros) == 5 and len(e._erros["alvo"]) == 8 and e.espera("alvo") == 5.0


def test_senha_nova_do_administrador_tira_a_trava_e_a_espera(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("ana", SENHA, aut.ANALISTA)
    a.criar_local("raiz", SENHA, aut.ADMIN)
    for _ in range(12):
        a.por_nome.errou("ana")
    for _ in range(3):
        a.entrar("ana", "errada", endereco="192.0.2.1", agora=time.time())
        a.por_nome._erros["ana"] = a.por_nome._erros["ana"][-1:]     # without waiting in the test
    nova = a.redefinir_senha(uid, "raiz")
    assert a.por_nome._erros == {} and a.entrar("ana", nova, endereco="192.0.2.1")[0] is not None


def _contar_hashes(monkeypatch):
    """Number of PBKDF2 computations asked by the login."""
    feitos = []
    monkeypatch.setattr(aut, "confere_senha", lambda *a: feitos.append(a) or a[1] == "certa")
    return feitos


def test_limite_por_endereco_vem_antes_do_hash(tmp_path, monkeypatch):
    """FAILS on 5fb652c: every attempt, with any name, cost one password computation."""
    nucleo, acessos = _nucleo(tmp_path, max_attempts_per_address=4)
    feitos = _contar_hashes(monkeypatch)
    motivos = [nucleo.entrar("nome%d" % i, "errada", endereco="192.0.2.1")[1] for i in range(10)]
    assert motivos == ["credencial"] * 4 + ["limite"] * 6 and len(feitos) == 4
    assert nucleo.entrar("x", "errada", endereco="192.0.2.2")[1] == "credencial"
    linhas = [r for r in acessos.recentes(limite=50) if "limite de tentativas" in str(r)]
    assert len(linhas) == 1, "one line in the access record for each window"
    # The window ends.
    agora = aut.time.monotonic()
    monkeypatch.setattr(aut.time, "monotonic", lambda: agora + 61)
    assert nucleo.entrar("x", "errada", endereco="192.0.2.1")[1] == "credencial"


def test_login_certo_nao_gasta_o_limite(tmp_path, monkeypatch):
    nucleo, _ = _nucleo(tmp_path, max_attempts_per_address=2)
    nucleo.criar_local("ana", SENHA, aut.ANALISTA)
    _contar_hashes(monkeypatch)
    for _ in range(6):
        assert nucleo.entrar("ana", "certa", endereco="192.0.2.1")[0]
    assert nucleo.por_endereco._feitas == {}


def test_tentativas_ao_mesmo_tempo_nao_passam_do_limite():
    t = aut.TentativasPorEndereco(5)
    passaram = []
    linhas = [threading.Thread(target=lambda: passaram.append(t.tomar("a")[0] is not None)) for _ in range(40)]
    for linha in linhas:
        linha.start()
    for linha in linhas:
        linha.join()
    assert passaram.count(True) == 5
    assert aut.TentativasPorEndereco(0).tomar("a") == (0, None)


def test_ponto_1_codigo_errado_do_segundo_fator_conta_tentativa(tmp_path):
    """Fails the study: with the right password, the code could be tried without limit."""
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("bia", SENHA, aut.AUDITOR)
    segredo, _uri = a.iniciar_totp(uid)
    a.confirmar_totp(uid, aut.codigo_totp(segredo, int(time.time() // 30)))
    for _ in range(3):
        assert a.entrar("bia", SENHA, "000000")[0] is None
    agora = time.time() + 31
    assert a.entrar("bia", SENHA, aut.codigo_totp(segredo, int(agora // 30)),
                    agora=agora) == (None, "travado")


def test_ponto_1_mesmo_codigo_nao_vale_duas_vezes(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("caio", SENHA, aut.AUDITOR)
    segredo, _ = a.iniciar_totp(uid)
    agora = time.time()
    passo = int(agora // 30)
    a.confirmar_totp(uid, aut.codigo_totp(segredo, passo - 1))
    codigo = aut.codigo_totp(segredo, passo)
    assert a.entrar("caio", SENHA, codigo, agora=agora)[0] is not None
    assert a.entrar("caio", SENHA, codigo, agora=agora) == (None, "segundo_fator")


def test_ponto_2_segredo_do_segundo_fator_cifrado_no_banco(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("davi", SENHA, aut.AUDITOR)
    segredo, _ = a.iniciar_totp(uid)
    with closing(sqldb.conectar(a.destino)) as conn:
        guardado = conn.execute("SELECT totp_cifrado FROM painel_usuarios WHERE id = ?",
                                (uid,)).fetchone()[0]
    assert segredo not in guardado and guardado.startswith("v1:")
    assert a.cofre.decifrar(guardado) == segredo
    outro = aut.Cofre(str(tmp_path / "outra.key"))
    with pytest.raises(Exception):
        outro.decifrar(guardado)


def test_ponto_3_usuario_inexistente_tambem_calcula_hash(tmp_path, monkeypatch):
    a, _ = _nucleo(tmp_path)
    a.criar_local("eva", SENHA, aut.AUDITOR)
    chamadas = []
    original = aut._calcula
    monkeypatch.setattr(aut, "_calcula", lambda m, sal, s: chamadas.append(m) or original(m, sal, s))
    a.entrar("nao-existe", "x")
    a.entrar("eva", "x")
    assert len(chamadas) == 2 and chamadas[0] == chamadas[1]


def test_hash_no_formato_do_werkzeug():
    """The old network.auth hash (generated by Werkzeug) is still checked."""
    import binascii
    dk = binascii.hexlify(hashlib.pbkdf2_hmac("sha256", b"segredo", b"sal", 1000)).decode()
    assert aut.confere_senha("pbkdf2:sha256:1000$sal$" + dk, "segredo")
    assert not aut.confere_senha("pbkdf2:sha256:1000$sal$" + dk, "outro")
    sc = binascii.hexlify(hashlib.scrypt(b"segredo", salt=b"sal", n=1024, r=8, p=1,
                                         dklen=64)).decode()
    assert aut.confere_senha("scrypt:1024:8:1$sal$" + sc, "segredo")
    assert not aut.confere_senha("md5$x$y", "segredo")
    assert aut.hash_da_senha("abc").startswith("pbkdf2:sha256:600000$")


def test_ponto_4_conta_de_emergencia_trava_so_o_endereco(tmp_path):
    a, _ = _nucleo(tmp_path)
    a.criar_local("socorro", SENHA, aut.ADMIN, emergencia=True)
    for _ in range(5):
        a.entrar("socorro", "errada", endereco="10.0.0.66")
    assert a.entrar("socorro", SENHA, endereco="10.0.0.66") == (None, "travado")
    assert a.entrar("socorro", SENHA, endereco="10.0.0.1")[0] is not None


def test_ponto_8_troca_de_perfil_derruba_a_sessao(tmp_path):
    a, _ = _nucleo(tmp_path)
    a.criar_local("raiz", SENHA, aut.ADMIN)
    uid = a.criar_local("fabi", SENHA, aut.ANALISTA)
    usuario, _ = a.entrar("fabi", SENHA)
    token = a.abrir_sessao(usuario)
    assert a.sessao(token)["perfil"] == aut.ANALISTA
    a.alterar_perfil(uid, aut.AUDITOR, "raiz")
    assert a.sessao(token) is None


def test_troca_de_senha_derruba_as_outras_sessoes(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("gil", SENHA, aut.AUDITOR)
    usuario, _ = a.entrar("gil", SENHA)
    t1, t2 = a.abrir_sessao(usuario), a.abrir_sessao(usuario)
    sessao = a.sessao(t1)
    a.trocar_senha(uid, SENHA, "outra-senha-longa-9", sessao["sessao_hash"])
    assert a.sessao(t1) is not None and a.sessao(t2) is None
    assert a.entrar("gil", SENHA)[0] is None


def test_sessao_vence_por_inatividade_e_por_validade(tmp_path):
    a, _ = _nucleo(tmp_path, session_idle_minutes=30, session_max_hours=8)
    a.criar_local("hugo", SENHA, aut.AUDITOR)
    usuario, _ = a.entrar("hugo", SENHA)
    agora = time.time()
    token = a.abrir_sessao(usuario, agora=agora)
    assert a.sessao(token, agora=agora + 29 * 60) is not None
    assert a.sessao(token, agora=agora + 29 * 60 + 31 * 60) is None
    assert a.sessao(token, agora=agora + 9 * 3600) is None


def test_ultimo_admin_local_protegido(tmp_path):
    a, _ = _nucleo(tmp_path)
    uid = a.criar_local("iris", SENHA, aut.ADMIN)
    with pytest.raises(ValueError):
        a.desativar(uid, True, "x")
    with pytest.raises(ValueError):
        a.alterar_perfil(uid, aut.AUDITOR, "x")


def test_senha_curta_e_nome_com_marcacao_recusados(tmp_path):
    a, _ = _nucleo(tmp_path)
    with pytest.raises(ValueError):
        a.criar_local("joao", "curta", aut.AUDITOR)
    with pytest.raises(ValueError):
        a.criar_local("<b>x</b>", SENHA, aut.AUDITOR)


# ------------------------------------------------------------------------------
# Single access log (points 11 and 12)
# ------------------------------------------------------------------------------
def test_ponto_11_login_vai_para_o_mesmo_registro_encadeado(tmp_path):
    a, acessos = _nucleo(tmp_path)
    a.criar_local("kai", SENHA, aut.AUDITOR)
    a.entrar("kai", "errada", endereco="10.1.1.1")
    a.entrar("kai", SENHA, endereco="10.1.1.1")
    linhas = acessos.recentes(10, tipo="autenticacao")
    assert [l["resultado"] for l in linhas[:2]] == ["ok", "recusado"]
    assert acessos.conferir_cadeia() == (True, 3)  # creation, refusal, login


def test_ponto_12_banco_recusa_alterar_ou_apagar(tmp_path):
    r = RegistroDeAcessos(str(tmp_path / "a.db"))
    r.registrar("admin", "x", "/a", "abriu", "u", 1)
    with closing(sqldb.conectar(r.destino)) as conn:
        for comando in ("UPDATE evidence_access SET usuario = 'outro'",
                        "DELETE FROM evidence_access"):
            with pytest.raises(Exception):
                conn.execute(comando)


def test_ponto_12_conferencia_parte_do_ultimo_ponto(tmp_path):
    r = RegistroDeAcessos(str(tmp_path / "a.db"))
    for i in range(5):
        r.registrar("u%d" % i, "x", "/a", "abriu", "u", i)
    assert r.conferir_cadeia(completa=False) == (True, 5)
    r.registrar("u9", "x", "/a", "abriu", "u", 9)
    assert r.conferir_cadeia(completa=False) == (True, 6)
    with closing(sqldb.conectar(r.destino)) as conn:
        conn.execute("DROP TRIGGER trg_evidence_access_sem_update")
        conn.execute("UPDATE evidence_access SET usuario = 'outro' WHERE id = 2")
        conn.commit()
    # A incremental parte do ponto (linha 6) e nao ve a linha 2; a completa ve.
    assert r.conferir_cadeia(completa=False) == (True, 6)
    assert r.conferir_cadeia(completa=True) == (False, 2)


def test_linhas_da_versao_1_continuam_conferidas(tmp_path):
    destino = str(tmp_path / "a.db")
    with closing(sqldb.conectar(destino)) as conn:
        conn.execute("CREATE TABLE evidence_access (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "instante REAL NOT NULL, usuario TEXT NOT NULL, origem TEXT, rota TEXT, "
                     "acao TEXT NOT NULL, agent_uuid TEXT, capture_id INTEGER, "
                     "hash_anterior TEXT NOT NULL, hash TEXT NOT NULL)")
        linha = {"instante": 1.0, "usuario": "admin", "origem": "x", "rota": "/a",
                 "acao": "abriu", "agent_uuid": "u", "capture_id": 1}
        h = hash_da_linha(INICIO_DA_CADEIA, linha)
        conn.execute("INSERT INTO evidence_access (instante, usuario, origem, rota, acao, "
                     "agent_uuid, capture_id, hash_anterior, hash) VALUES (?,?,?,?,?,?,?,?,?)",
                     (1.0, "admin", "x", "/a", "abriu", "u", 1, INICIO_DA_CADEIA, h))
        conn.commit()
    r = RegistroDeAcessos(destino)
    r.registrar("admin", "x", "/b", "abriu", "u", 2)
    assert r.conferir_cadeia() == (True, 2)


# ------------------------------------------------------------------------------
# Per-agent certificate (F-035, F-036; points 6 and 7)
# ------------------------------------------------------------------------------
UUID = "0b1c2d3e-0000-4000-8000-000000000001"


def _ca(tmp_path):
    from src.core import mtls
    ca = (str(tmp_path / "ca.pem"), str(tmp_path / "ca.key"))
    assert mtls.garantir_ca(*ca)
    assert _modo_600(ca[1])
    return ca, open(ca[0], "rb").read(), open(ca[1], "rb").read()


def _der(pem):
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    return x509.load_pem_x509_certificate(pem, default_backend()).public_bytes(
        serialization.Encoding.DER)


def test_csr_assinado_e_identidade_do_certificado(tmp_path):
    from src.core import mtls
    _, ca_pem, ca_key = _ca(tmp_path)
    csr, _chave = mtls.gerar_pedido(UUID)
    pem, meta = mtls.assinar_pedido(csr, ca_pem, ca_key, UUID)
    ident = mtls.identidade(_der(pem))
    assert ident["agent_uuid"] == UUID and ident["serial"] == meta["serial"]
    assert 89 < mtls.dias_restantes(pem) <= 90
    with pytest.raises(mtls.ErroMtls):
        mtls.assinar_pedido(csr, ca_pem, ca_key, "outro-uuid")


def test_ponto_6_certificado_trocado_so_vale_na_janela(tmp_path):
    from src.core import mtls
    _, ca_pem, ca_key = _ca(tmp_path)
    cert = mtls.Certificados(str(tmp_path / "c.db"), transicao_horas=24)
    pem1, meta1 = mtls.assinar_pedido(mtls.gerar_pedido(UUID)[0], ca_pem, ca_key, UUID)
    cert.registrar(meta1)
    id1 = mtls.identidade(_der(pem1))
    assert cert.autorizar(id1, UUID) == (True, "ok")
    pem2, meta2 = mtls.assinar_pedido(mtls.gerar_pedido(UUID)[0], ca_pem, ca_key, UUID)
    cert.registrar(meta2)
    assert cert.autorizar(mtls.identidade(_der(pem2)), UUID) == (True, "ok")
    assert cert.autorizar(id1, UUID)[0] is True
    assert cert.autorizar(id1, UUID, agora=time.time() + 25 * 3600)[0] is False
    assert cert.autorizar(id1, "outro")[0] is False
    cert.revogar(meta1["serial"], "admin")
    assert cert.autorizar(id1, UUID) == (False, "certificado revogado")


def _certificado(cert, tmp_path, validade=0):
    """Registers one more certificate of UUID, valid for validade seconds (0: the normal 90 days)."""
    from src.core import mtls
    pasta = tmp_path / ("ca%d" % len(os.listdir(str(tmp_path))))
    pasta.mkdir()
    _, ca_pem, ca_key = _ca(pasta)
    _pem, meta = mtls.assinar_pedido(mtls.gerar_pedido(UUID)[0], ca_pem, ca_key, UUID)
    if validade:
        meta = dict(meta, ate=time.time() + validade)
    cert.registrar(meta)
    return meta


def test_certificado_valido_para_a_recusa_do_token(tmp_path):
    from src.core import mtls
    cert = mtls.Certificados(str(tmp_path / "c.db"))
    assert not cert.tem_valido(UUID)
    meta = _certificado(cert, tmp_path, validade=600)
    assert cert.tem_valido(UUID) and not cert.tem_valido("outro")
    assert not cert.tem_valido(UUID, agora=time.time() + 601), "an expired one gives the token back"
    cert.revogar(meta["serial"], "admin")
    assert not cert.tem_valido(UUID), "a revoked one too"


def test_ponto_7_token_de_registro_nao_passa_do_limite_em_paralelo(tmp_path):
    from src.core import mtls
    cert = mtls.Certificados(str(tmp_path / "c.db"))
    bruto = cert.criar_token("admin", usos_max=3)
    resultados = []
    fios = [threading.Thread(target=lambda: resultados.append(
        cert.consumir_token(bruto, UUID))) for _ in range(20)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert resultados.count(True) == 3
    so_um = cert.criar_token("admin", so_uuid=UUID)
    assert not cert.consumir_token(so_um, "outro-agente")
    assert cert.consumir_token(so_um, UUID)


def test_outbox_registra_e_grava_o_par(tmp_path, monkeypatch):
    """The agent generates the key, sends the CSR with the token and empties the token file."""
    from src.core import mtls, outbox
    _, ca_pem, ca_key = _ca(tmp_path)
    token = tmp_path / "token"
    token.write_text("si_enroll_abc\n")
    cfg = {"daemon": {"server_ip": "srv", "server_port": 8444,
                      "client_cert": str(tmp_path / "a.pem"),
                      "client_key": str(tmp_path / "a.key"),
                      "enroll_token_file": str(token)}}

    class _Db(object):
        agent_id = UUID

    o = outbox.Outbox(_Db(), cfg)
    assert o.enabled
    enviado = {}

    class _Resp(object):
        def __init__(self, corpo):
            self.corpo = corpo

        def read(self):
            return self.corpo

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _abrir(pedido, timeout=None, context=None):
        enviado["auth"] = pedido.get_header("Authorization")
        dados = json.loads(pedido.data.decode("utf-8"))
        pem, _ = mtls.assinar_pedido(dados["csr_pem"].encode("ascii"), ca_pem, ca_key,
                                     dados["agent_uuid"])
        return _Resp(json.dumps({"cert_pem": pem.decode("ascii")}).encode("utf-8"))

    monkeypatch.setattr(outbox.urllib.request, "urlopen", _abrir)
    assert o.garantir_certificado() == "registrado"
    assert enviado["auth"] == "Bearer si_enroll_abc"
    assert _modo_600(str(tmp_path / "a.key"))
    assert token.read_text() == ""
    assert o._tem_certificado()


# ------------------------------------------------------------------------------
# OIDC (point 9 and id_token check)
# ------------------------------------------------------------------------------
def _jwt(chave, corpo, alg="RS256", kid="k1"):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from src.core.oidc import b64url
    cab = b64url(json.dumps({"alg": alg, "kid": kid}).encode())
    cor = b64url(json.dumps(corpo).encode())
    assinatura = chave.sign((cab + "." + cor).encode(), padding.PKCS1v15(), hashes.SHA256())
    return cab + "." + cor + "." + b64url(assinatura)


def _par_rsa():
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import rsa
    from src.core.oidc import b64url
    chave = rsa.generate_private_key(65537, 2048, default_backend())
    n = chave.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "k1", "n": b64url(n.n.to_bytes((n.n.bit_length() + 7) // 8,
                                                               "big")),
           "e": b64url(n.e.to_bytes(3, "big"))}
    return chave, jwk


def test_id_token_conferido_e_alteracao_recusada():
    from src.core import oidc
    chave, jwk = _par_rsa()
    token = _jwt(chave, {"sub": "1"})
    assert oidc.conferir_assinatura(token, jwk)[1]["sub"] == "1"
    cab, cor, ass = token.split(".")
    falso = cab + "." + oidc.b64url(json.dumps({"sub": "2"}).encode()) + "." + ass
    with pytest.raises(oidc.ErroOidc):
        oidc.conferir_assinatura(falso, jwk)
    sem_alg = oidc.b64url(json.dumps({"alg": "none"}).encode()) + "." + cor + "."
    with pytest.raises(oidc.ErroOidc):
        oidc.conferir_assinatura(sem_alg, jwk)


def test_cliente_oidc_confere_reivindicacoes_e_perfil(monkeypatch):
    from src.core import oidc
    chave, jwk = _par_rsa()
    c = oidc.ClienteOidc({"issuer": "https://idp.test/r", "client_id": "si",
                          "redirect_uri": "https://si.test/auth/oidc/callback",
                          "role_map": {"analista": ["forense"]}})
    c._descoberta = {"issuer": "https://idp.test/r",
                     "authorization_endpoint": "https://idp.test/r/auth",
                     "token_endpoint": "https://idp.test/r/token",
                     "jwks_uri": "https://idp.test/r/jwks"}
    c._chaves, c._chaves_em = {"k1": jwk}, time.time()
    url = c.iniciar("/agent/x")
    estado = url.split("state=")[1].split("&")[0]
    nonce = list(c._estados.values())[0]["nonce"]
    agora = int(time.time())
    base = {"iss": "https://idp.test/r", "aud": "si", "exp": agora + 300, "nonce": nonce,
            "sub": "abc", "preferred_username": "lu", "groups": ["forense"]}
    monkeypatch.setattr(c, "_json", lambda url, form=None: {"id_token": _jwt(chave, base)})
    ident = c.concluir(estado, "codigo")
    assert ident["perfil"] == "analista" and ident["volta"] == "/agent/x"
    with pytest.raises(oidc.ErroOidc):
        c.concluir(estado, "codigo")  # single-use state
    for campo, valor in (("aud", "outro"), ("nonce", "x"), ("exp", agora - 600)):
        ruim = dict(base, **{campo: valor})
        with pytest.raises(oidc.ErroOidc):
            c.conferir_id_token(_jwt(chave, ruim), nonce)
    assert oidc.perfil_dos_grupos(["outros"], {"admin": ["a"]}) is None


def test_ponto_9_redirecionamento_para_http_recusado():
    from src.core import oidc
    with pytest.raises(oidc.ErroOidc):
        oidc.ClienteOidc({"issuer": "http://idp.test", "client_id": "x",
                          "redirect_uri": "https://si.test/cb"})
    tratador = [h for h in oidc.ClienteOidc(
        {"issuer": "https://idp.test", "client_id": "x",
         "redirect_uri": "https://si.test/cb"})._abrir().handlers
        if type(h).__name__ == "RedirecionamentoSoHttps"]
    assert tratador
    with pytest.raises(Exception):
        tratador[0].redirect_request(None, None, 302, "", {}, "http://evil.test/")


# ------------------------------------------------------------------------------
# End-to-end panel (HTTP, without TLS, with the actual core)
# ------------------------------------------------------------------------------
class _Ctl(object):
    def __init__(self, tmp_path):
        self.autenticacao, self.acessos = _nucleo(tmp_path)
        self.logger = logging.getLogger("teste")
        self.config = {"server": {}}
        self.db = None
        self.oidc = None
        self.certificados = None
        self.auth_enabled = True
        self.auth_user, self.auth_hash = "", ""


@pytest.fixture
def painel(tmp_path):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl(tmp_path)
    httpd.controller.autenticacao.criar_local("chefe", SENHA, aut.ADMIN)
    httpd.controller.autenticacao.criar_local("leitor", SENHA, aut.AUDITOR)
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _pedido(httpd, metodo, caminho, corpo=None, cab=None):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    cabecalhos = {"Sec-Fetch-Site": "same-origin"}
    cabecalhos.update(cab or {})
    if corpo is not None:
        cabecalhos["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(metodo, caminho, body=corpo, headers=cabecalhos)
    r = c.getresponse()
    texto = r.read().decode("utf-8", "replace")
    c.close()
    return r, texto


def _login(httpd, nome):
    r, _ = _pedido(httpd, "POST", "/login", "usuario=%s&senha=%s&volta=/conta" % (nome, SENHA))
    assert r.status == 303, r.status
    return r.getheader("Set-Cookie").split(";")[0]


@pytest.mark.parametrize("rota", ["PATH_INGEST", "PATH_SLOT", "PATH_COMMAND_RESULT", "PATH_AGENT_KEY"])
def test_token_compartilhado_nao_fala_por_quem_tem_certificado(painel, tmp_path, rota):
    """FAILS on 4a01a49: in hybrid mode the shared token spoke for an agent already with a certificate."""
    from src.controllers import agentes_mtls, server_controller as srv
    from src.core import mtls
    rota = getattr(srv, rota)
    ctl = painel.controller
    ctl.certificados = mtls.Certificados(str(tmp_path / "c.db"))
    ctl.modo_dos_agentes, ctl.ingest_token, ctl.token_anterior = "hibrido", "abc", ("", 0)
    # Whoever passes the check stops at the next one, before the queue.
    ctl.config = {"server": {"allowed_agents": ["so-este"]}}
    agentes_mtls._RECUSAS.clear()

    def _pede():
        r, corpo = _pedido(painel, "POST", rota, json.dumps({"agent_uuid": UUID}),
                           cab={"Authorization": "Bearer abc"})
        return r.status, json.loads(corpo)["status"]
    assert _pede() == (403, "agent_not_allowed"), "host without a certificate: the token still works"
    meta = _certificado(ctl.certificados, tmp_path)
    assert _pede() == (403, "certificate_required") and _pede() == (403, "certificate_required")
    linhas = [r for r in ctl.acessos.recentes(limite=50) if "tem certificado valido" in str(r)]
    assert len(linhas) == 1
    ctl.modo_dos_agentes = "token"
    assert _pede() == (403, "agent_not_allowed")
    ctl.modo_dos_agentes = "hibrido"
    ctl.certificados.revogar(meta["serial"], "admin")
    assert _pede() == (403, "agent_not_allowed")


def test_agente_diz_por_que_o_token_foi_recusado(caplog):
    import io
    import urllib.error
    from src.core import outbox
    ag = outbox.Outbox.__new__(outbox.Outbox)
    ag._failures, ag._next_attempt = 0, 0.0
    with caplog.at_level(logging.WARNING):
        ag._register_failure(urllib.error.HTTPError("https://x", 403, "Forbidden", {},
                                                    io.BytesIO(b'{"status": "certificate_required"}')))
    assert "registration token bound to this uuid" in caplog.text
    caplog.clear()
    ag._failures = 0
    with caplog.at_level(logging.WARNING):
        ag._register_failure(urllib.error.HTTPError("https://x", 403, "Forbidden", {}, io.BytesIO(b"{}")))
        ag._register_failure(ValueError("x"))
    assert "First delivery failure" in caplog.text and "registration token" not in caplog.text


def test_painel_sem_sessao_vai_para_o_login(painel):
    r, _ = _pedido(painel, "GET", "/timeline")
    assert r.status == 303 and r.getheader("Location").startswith("/login?volta=%2Ftimeline")
    r, corpo = _pedido(painel, "GET", "/login")
    assert r.status == 200 and "name='senha'" in corpo


def test_cookie_da_sessao_protegido_e_conta_abre(painel):
    r, _ = _pedido(painel, "POST", "/login", "usuario=chefe&senha=%s" % SENHA)
    cookie = r.getheader("Set-Cookie")
    for atributo in ("HttpOnly", "Secure", "SameSite=Lax"):
        assert atributo in cookie
    r, corpo = _pedido(painel, "GET", "/conta", cab={"Cookie": cookie.split(";")[0]})
    assert r.status == 200 and "chefe" in corpo and "/admin/usuarios" in corpo


def test_auditor_nao_comanda_nem_gere_usuarios(painel):
    cookie = _login(painel, "leitor")
    r, _ = _pedido(painel, "GET", "/admin/usuarios", cab={"Cookie": cookie})
    assert r.status == 403
    r, _ = _pedido(painel, "POST", "/cmd/collect/" + UUID, "", cab={"Cookie": cookie})
    assert r.status == 403
    r, corpo = _pedido(painel, "GET", "/admin/acessos", cab={"Cookie": cookie})
    assert r.status == 200 and "login" in corpo


def test_login_errado_mesma_frase_e_volta_externa_recusada(painel):
    r, corpo = _pedido(painel, "POST", "/login", "usuario=chefe&senha=x")
    r2, corpo2 = _pedido(painel, "POST", "/login", "usuario=ninguem&senha=x")
    assert r.status == r2.status == 401
    assert "invalidos" in corpo and "invalidos" in corpo2
    r, _ = _pedido(painel, "POST", "/login",
                   "usuario=chefe&senha=%s&volta=//evil.test/x" % SENHA)
    assert r.getheader("Location") == "/"


def test_login_acima_do_limite_responde_429(painel):
    painel.controller.autenticacao.por_endereco.maximo = 1
    corpo = "usuario=chefe&senha=errada&codigo="
    assert _pedido(painel, "POST", "/login", corpo)[0].status == 401
    r, pagina = _pedido(painel, "POST", "/login", corpo)
    assert r.status == 429 and "<form method='post' action='/login'" in pagina


def test_login_de_outra_origem_recusado(painel):
    r, _ = _pedido(painel, "POST", "/login", "usuario=chefe&senha=%s" % SENHA,
                   cab={"Sec-Fetch-Site": "cross-site"})
    assert r.status == 403


def test_saida_revoga_a_sessao(painel):
    cookie = _login(painel, "chefe")
    r, _ = _pedido(painel, "POST", "/logout", "", cab={"Cookie": cookie})
    assert r.status == 303 and "Max-Age=0" in r.getheader("Set-Cookie")
    r, _ = _pedido(painel, "GET", "/conta", cab={"Cookie": cookie})
    assert r.status == 303


def test_basic_para_scripts_e_401_sem_desafio(painel):
    cred = base64.b64encode(("leitor:" + SENHA).encode()).decode()
    r, _ = _pedido(painel, "GET", "/conta", cab={"Authorization": "Basic " + cred})
    assert r.status == 200
    errado = base64.b64encode(b"leitor:x").decode()
    r, _ = _pedido(painel, "GET", "/conta", cab={"Authorization": "Basic " + errado})
    assert r.status == 401 and r.getheader("WWW-Authenticate") is None


def test_admin_cria_usuario_com_senha_temporaria(painel):
    cookie = _login(painel, "chefe")
    r, corpo = _pedido(painel, "POST", "/admin/usuarios",
                       "acao=criar&nome=novo&perfil=analista", cab={"Cookie": cookie})
    assert r.status == 200 and "Usuario novo criado" in corpo
    senha = corpo.split("<code>")[1].split("</code>")[0]
    r, _ = _pedido(painel, "POST", "/login", "usuario=novo&senha=%s" % senha)
    assert r.getheader("Location") == "/conta?aviso_conta=trocar"
    cookie_novo = r.getheader("Set-Cookie").split(";")[0]
    r, _ = _pedido(painel, "GET", "/timeline", cab={"Cookie": cookie_novo})
    assert r.status == 303 and r.getheader("Location").startswith("/conta")


def test_requested_by_e_o_usuario_da_sessao():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'requested_by="dashboard"' not in codigo
    # Fifth point on 2026-12-04: batch cancellation in /log (UX-032).
    assert codigo.count("requested_by=self._usuario_do_pedido(controller)") == 5


def test_porta_dos_agentes_sem_telas_e_painel_sem_api():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert 'getattr(self.server, "papel", "ambos") == "agentes"' in codigo
    assert '{"status": "use_agent_port"}' in codigo


def test_segredo_lido_de_arquivo_e_token_anterior(tmp_path):
    from src.controllers import server_controller as srv
    f = tmp_path / "t"
    f.write_text("abc\nignorado\n")
    os.chmod(str(f), 0o600)
    assert srv.ler_segredo(str(f), "x") == "abc"
    assert srv.ler_segredo("", "direto") == "direto"
    assert srv.instante_iso("2026-12-31") == 1798675200.0
    with pytest.raises(RuntimeError):
        srv.instante_iso("31/12/2026")
