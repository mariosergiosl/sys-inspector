# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_20.py
# DESCRIPTION: Correcoes da rodada 20 da auditoria (2026-12-02): certificado
#              recusado sem segunda chance pelo token (AUD-141), hash do login
#              fora da trava (AUD-142), dpkg/rpm sem resposta nao e integro
#              (AUD-143) e expressao regular do OVAL validada (AUD-144). Cada
#              caso reprova o codigo de 648f7fc.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import threading
import time

import pytest

from src.core import autenticacao as aut
from src.core.acessos import RegistroDeAcessos

SENHA = "senha-de-teste-123"


# ------------------------------------------------------------------------------
# AUD-141
# ------------------------------------------------------------------------------
class _Ctl(object):
    def __init__(self, modo, token):
        self.modo_dos_agentes = modo
        self.ingest_token = token
        self.token_anterior = ("", 0)
        self.certificados = None


class _Handler(object):
    def __init__(self, cabecalho="", recusado=False):
        self.headers = {"Authorization": cabecalho}
        self.server = type("S", (), {"papel": "agentes"})()
        self.recusado = recusado


def _autorizado(h, ctl, monkeypatch):
    from src.controllers import server_controller as srv
    from src.controllers import agentes_mtls

    def _falso(handler, controller):
        handler.certificado_recusado = handler.recusado
        return False
    monkeypatch.setattr(agentes_mtls, "autorizado_pelo_certificado", _falso)
    return srv.ServerHTTPHandler._authorized(h, ctl)


def test_aud_141_certificado_recusado_nao_cai_no_token(monkeypatch):
    ctl = _Ctl("hibrido", "abc")
    assert _autorizado(_Handler("Bearer abc"), ctl, monkeypatch)
    assert not _autorizado(_Handler("Bearer abc", recusado=True), ctl, monkeypatch)


def test_aud_141_hibrido_sem_token_nao_fica_aberto(monkeypatch):
    assert not _autorizado(_Handler(""), _Ctl("hibrido", ""), monkeypatch)
    assert not _autorizado(_Handler(""), _Ctl("mtls", ""), monkeypatch)
    assert _autorizado(_Handler(""), _Ctl("token", ""), monkeypatch)


# ------------------------------------------------------------------------------
# AUD-142
# ------------------------------------------------------------------------------
def test_aud_142_hash_fora_da_trava(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", SENHA, aut.ADMIN)
    original = aut.confere_senha
    trava_presa = []

    def _lento(guardado, senha):
        trava_presa.append(a._trava.locked())
        return original(guardado, senha)
    monkeypatch.setattr(aut, "confere_senha", _lento)
    assert a.entrar("ana", SENHA)[0] is not None
    assert a.entrar("ninguem", "x")[0] is None
    assert trava_presa and not any(trava_presa)


def test_aud_142_logins_simultaneos_nao_enfileiram(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", SENHA, aut.ADMIN)
    monkeypatch.setattr(aut, "confere_senha", lambda g, s: time.sleep(0.5) or False)
    inicio = time.time()
    fios = [threading.Thread(target=lambda: a.entrar("ana", "x", endereco="10.0.0.%d" % i))
            for i in range(4)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert time.time() - inicio < 1.6     # em serie seriam 2 s


def test_aud_142_senha_trocada_entre_as_leituras_nao_vale(tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    uid = a.criar_local("ana", SENHA, aut.ADMIN)
    original = aut.confere_senha

    def _troca_no_meio(guardado, senha):
        r = original(guardado, senha)
        from contextlib import closing
        with closing(a._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET hash_senha = ? WHERE id = ?",
                         (aut.hash_da_senha("outra-senha-qualquer"), uid))
            conn.commit()
        return r
    monkeypatch.setattr(aut, "confere_senha", _troca_no_meio)
    assert a.entrar("ana", SENHA)[0] is None


# ------------------------------------------------------------------------------
# AUD-143
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("gerenciador", ["dpkg", "rpm"])
def test_aud_143_sem_resposta_e_desconhecido(monkeypatch, gerenciador):
    from src.collectors import integrity
    integrity.clear_cache()
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: gerenciador == "rpm")
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda p, **k: "pacote")
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(integrity, "_run", lambda cmd: (integrity.RC_SEM_RESPOSTA, ""))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        assert integrity.verify_file("/usr/bin/x") is None
    finally:
        integrity.clear_cache()


def test_aud_143_tempo_esgotado_devolve_codigo_proprio(monkeypatch):
    from src.collectors import integrity
    monkeypatch.setattr(integrity, "_CMD_TIMEOUT", 0.2)
    rc, out = integrity._run(["sleep", "5"]) if integrity.shutil.which("sleep") else (-1, "")
    assert rc == integrity.RC_SEM_RESPOSTA and out == ""


# ------------------------------------------------------------------------------
# AUD-144
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("padrao", ["(a+)+$", "(.*)*x", "[", "x" * 500])
def test_aud_144_padrao_torto_fica_nao_avaliado(padrao):
    from src.core import vulndb
    assert vulndb.padrao_seguro(padrao) is None
    item = ["p", "0", "1", "1", "x86_64", "", "", None, ""]
    assert vulndb._satisfaz(item, {"arch": padrao}) is None
    assert vulndb._satisfaz(item, {"version_padrao": padrao}) is None


def test_aud_144_padroes_publicados_continuam_valendo():
    from src.core import vulndb
    item = ["p", "0", "9.5", "1.el9", "x86_64", "", "", None, ""]
    assert vulndb._satisfaz(item, {"arch": "aarch64|ppc64le|s390x|x86_64"}) is True
    assert vulndb._satisfaz(item, {"arch": "^x86_64$"}) is True
    assert vulndb._satisfaz(item, {"version_padrao": "^9"}) is True
    assert vulndb._satisfaz(item, {"release_padrao": "el8"}) is False


# ------------------------------------------------------------------------------
# AUD-145: OIDC
# ------------------------------------------------------------------------------
def _cliente():
    from src.core import oidc
    c = oidc.ClienteOidc({"issuer": "https://idp.test/r", "client_id": "si",
                          "redirect_uri": "https://si.test/auth/oidc/callback"})
    c._descoberta = {"issuer": "https://idp.test/r",
                     "authorization_endpoint": "https://idp.test/r/auth",
                     "token_endpoint": "https://idp.test/r/token", "jwks_uri": "https://idp.test/r/j"}
    return c


def test_aud_145_estados_cheios_tiram_o_mais_antigo(monkeypatch):
    from src.core import oidc
    monkeypatch.setattr(oidc, "MAX_ESTADOS", 3)
    c = _cliente()
    for _ in range(5):
        c.iniciar("/")
    assert len(c._estados) == 3


def test_aud_145_retorno_exige_o_cookie_do_mesmo_navegador():
    from src.controllers import painel_acesso
    codigo = open(painel_acesso.__file__, encoding="utf-8").read()
    assert 'raise ValueError("state sem o cookie de correlacao deste navegador")' in codigo
    assert "si_oidc=%s; Path=/auth/oidc/; HttpOnly; Secure" in codigo
    url, estado = _cliente().iniciar_com_estado("/x")
    assert "state=" + estado in url


# ------------------------------------------------------------------------------
# AUD-146: segundo fator com senha e sessoes; migracao limpa sessoes
# ------------------------------------------------------------------------------
def test_aud_146_segundo_fator_derruba_as_outras_sessoes(tmp_path):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    uid = a.criar_local("ana", SENHA, aut.ADMIN)
    u, _ = a.entrar("ana", SENHA)
    minha, outra = a.abrir_sessao(u), a.abrir_sessao(u)
    hash_minha = a.sessao(minha)["sessao_hash"]
    segredo, _ = a.iniciar_totp(uid)
    a.confirmar_totp(uid, aut.codigo_totp(segredo, int(time.time() // 30)), hash_minha)
    assert a.sessao(minha) is not None and a.sessao(outra) is None


def test_aud_146_tela_pede_senha_e_migracao_limpa_sessoes():
    import os
    from src.controllers import painel_acesso
    codigo = open(painel_acesso.__file__, encoding="utf-8").read()
    assert 'if acao in ("totp_iniciar", "totp_desligar"):' in codigo
    assert '_form_com_senha("totp_iniciar"' in codigo
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ferramenta = open(os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py")).read()
    assert 'SEM_COPIA = ("painel_sessoes", "painel_tentativas")' in ferramenta


# ------------------------------------------------------------------------------
# AUD-147, AUD-148, AUD-149, AUD-151
# ------------------------------------------------------------------------------
def test_aud_147_recusa_de_registro_uma_vez_por_janela():
    from src.controllers import agentes_mtls
    agentes_mtls._RECUSAS.clear()
    assert agentes_mtls._registrar_recusa("10.0.0.9", agora=1000)
    assert not agentes_mtls._registrar_recusa("10.0.0.9", agora=1100)
    assert agentes_mtls._registrar_recusa("10.0.0.10", agora=1100)
    assert agentes_mtls._registrar_recusa("10.0.0.9", agora=1000 + 601)


def test_aud_147_zap_reprova_aviso():
    import os
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    texto = open(os.path.join(raiz, ".github", "workflows", "security.yml")).read()
    linha = [l for l in texto.splitlines() if "zap-report.html" in l and "-t " in l][0]
    assert " -I " not in linha


def test_aud_148_profundidade_com_teto():
    from src.core import vulndb
    arvore = ["T", 0, False]
    for _ in range(200):
        arvore = ["AND", False, [arvore]]
    testes = [["p", "all", {}]]
    assert vulndb._avaliar(arvore, testes, {"p": [["p", "0", "1", "1", "x", "", "", None, ""]]},
                           {}, []) is None


def test_aud_149_uri_do_totp_codificada():
    uri = aut.uri_totp("ABC", "ana maria:x&y")
    assert "ana%20maria%3Ax%26y" in uri and "secret=ABC" in uri


def test_aud_151_atribuicao_por_fornecedor(tmp_path):
    from src.core import vulndb
    assert "Red Hat" in vulndb.atribuicao("oval", "rhel-9")
    assert "Oracle" in vulndb.atribuicao("oval", "ol9")
    assert "Debian" in vulndb.atribuicao("oval", "debian-13")
    assert "Canonical" in vulndb.atribuicao("oval", "ubuntu-24.04")
    assert "SUSE" in vulndb.atribuicao("oval", "opensuse.leap.15.6")
    import json
    import os
    pasta = tmp_path / "vuln"
    pasta.mkdir()
    (pasta / "fontes.json").write_text(json.dumps({"oval-rhel-9": {
        "tipo": "oval", "produto": "rhel-9", "atribuicao": vulndb.ATRIBUICAO["oval"]}}))
    e = vulndb.Fontes(str(pasta)).manifesto()["oval-rhel-9"]
    assert "Red Hat" in e["atribuicao"] and e["caminho"].endswith("oval-rhel-9.raw")


def test_qr_na_tela_do_segundo_fator():
    from src.controllers import painel_acesso
    codigo = open(painel_acesso.__file__, encoding="utf-8").read()
    assert "qr_svg(segredo[1])" in codigo


def test_aud_148_rpmverifyfile_de_outro_arquivo_fica_nao_avaliado(tmp_path):
    from src.core import vulndb
    from tests.test_multidistro import OVAL_MEDIDO
    caminho = tmp_path / "o.xml"
    caminho.write_text(OVAL_MEDIDO.replace("<linux:filepath>/etc/redhat-release",
                                           "<linux:filepath>/etc/outro"))
    indice = vulndb.ler_oval(str(caminho))
    rpm = [["kpkg", "0", "1", "1", "x86_64", "", "", None, ""],
           ["oraclelinux-release", "0", "9.5", "1", "x86_64", "", "", None, ""]]
    achados, nao = vulndb.avaliar_oval(indice, rpm)
    assert "CVE-2026-2" not in [a["definicao"]["cve"] for a in achados] and nao >= 1


# ------------------------------------------------------------------------------
# AUD-150: dpkg por pacote, arquitetura e arquivo de configuracao; OVAL sem
# reter os elementos lidos
# ------------------------------------------------------------------------------
def test_aud_150_dpkg_com_arquitetura_cache_e_configuracao(monkeypatch):
    from src.collectors import integrity
    assert integrity._parse_dpkg_search("libc6:amd64: /lib/x\n", True) == "libc6:amd64"
    assert integrity._parse_dpkg_search("libc6:amd64: /lib/x\n") == "libc6"
    integrity.clear_cache()
    chamados = []
    saida = "??5??????   /usr/bin/a\n??5?????? c /etc/a.conf\n"
    monkeypatch.setattr(integrity, "_rpm_owns", lambda p: False)
    monkeypatch.setattr(integrity, "_dpkg_owner", lambda p, **k: "pac:amd64")
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/dpkg" if n == "dpkg" else None)
    monkeypatch.setattr(integrity, "_run", lambda cmd: chamados.append(cmd) or (1, saida))
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    try:
        assert integrity.verify_file("/usr/bin/a") == ["content digest differs"]
        assert integrity.verify_file("/etc/a.conf") == ["configuration file differs from the package"]
    finally:
        integrity.clear_cache()
    assert chamados == [["dpkg", "--verify", "pac:amd64"]]


def test_aud_150_ler_oval_solta_os_lidos(monkeypatch):
    from src.core import vulndb
    soltos = []
    original = vulndb._soltar
    monkeypatch.setattr(vulndb, "_soltar", lambda el, pilha: soltos.append(bool(pilha))
                        or original(el, pilha))
    import tempfile
    import os
    from tests.test_multidistro import OVAL_DEBIAN
    with tempfile.TemporaryDirectory() as d:
        caminho = os.path.join(d, "o.xml")
        with open(caminho, "w") as arq:
            arq.write(OVAL_DEBIAN)
        indice = vulndb.ler_oval(caminho)
    assert indice["meta"]["definitions"] == 2 and soltos and all(soltos)


# ------------------------------------------------------------------------------
# AUD-149: endurecimentos menores
# ------------------------------------------------------------------------------
def test_aud_149_csr_com_chave_fraca_recusado(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from src.core import mtls
    ca = (str(tmp_path / "ca.pem"), str(tmp_path / "ca.key"))
    mtls.garantir_ca(*ca)
    uid = "0b1c2d3e-0000-4000-8000-000000000009"
    fraca = rsa.generate_private_key(65537, 1024, default_backend())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, uid)]))
           .sign(fraca, hashes.SHA256(), default_backend()).public_bytes(serialization.Encoding.PEM))
    with pytest.raises(mtls.ErroMtls):
        mtls.assinar_pedido(csr, open(ca[0], "rb").read(), open(ca[1], "rb").read(), uid)


def test_aud_149_token_de_registro_revogavel_e_situacao(tmp_path):
    from src.core import mtls
    cert = mtls.Certificados(str(tmp_path / "c.db"))
    bruto = cert.criar_token("admin")
    ident = cert.tokens()[0]["id"]
    assert cert.revogar_token(ident) and not cert.revogar_token(ident)
    assert not cert.consumir_token(bruto, "qualquer")
    assert cert.situacao("nao-existe") is None


def test_aud_149_sessoes_vencidas_expurgadas(tmp_path):
    from contextlib import closing
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    a.criar_local("ana", SENHA, aut.ADMIN)
    u, _ = a.entrar("ana", SENHA)
    a.abrir_sessao(u, agora=time.time() - 3 * 86400)
    a.abrir_sessao(u)
    with closing(a._conn()) as conn:
        assert conn.execute("SELECT COUNT(*) FROM painel_sessoes").fetchone()[0] == 1


def test_aud_149_oidc_azp_e_chave_de_assinatura():
    from src.core import oidc
    codigo = open(oidc.__file__, encoding="utf-8").read()
    assert 'k.get("use", "sig") == "sig"' in codigo
    assert 'raise ErroOidc("id_token com varios publicos sem azp deste cliente")' in codigo


def test_aud_149_basic_recusado_registrado_e_sessao_nova_na_troca():
    from src.controllers import painel_acesso
    codigo = open(painel_acesso.__file__, encoding="utf-8").read()
    assert '"login por Basic", "recusado"' in codigo
    assert 'autz.encerrar_sessao(cookie_do_pedido(h.headers), motivo="senha trocada")' in codigo
