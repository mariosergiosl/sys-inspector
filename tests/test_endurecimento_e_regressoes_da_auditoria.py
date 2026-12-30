# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_endurecimento_e_regressoes_da_auditoria.py
# DESCRIPTION: Defects of the three commits of 2026-11-20 pointed out by the external audit, and the hardening of the
# server, the agent and the report.
#
# WHY: Lot of 2026-11-23. Each test exercises the function or the route, not the code text: the audit showed that the
# tests that read the source let through the .bashrc flagged as High, the recent change that never rose above Info and
# the
# GENESIS accepted in the middle of the series. The cases of each defect fail on the previous code.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import sqlite3
import time
import zlib

import pytest

from src.collectors import persistence as P
from src.core import custody as C
from src.core.findings import SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ------------------------------------------------------------------------------
# PERSISTENCE: SEVERITY (audit AUD-038 and AUD-039)
# ------------------------------------------------------------------------------
def _meta(nome, recente=False):
    agora = time.time()
    quando = agora - 60 if recente else agora - 30 * 86400
    return {"path": "/home/ana/" + nome, "mtime": quando, "ctime": quando,
            "world_writable": False}


def test_bashrc_da_conta_nao_e_nome_oculto(monkeypatch):
    """FAILS on the previous code: every .bashrc came out High for 'hidden name'."""
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    sev, motivos = P._escalate(_meta(".bashrc"), base=SEV_INFO,
                               nome_oculto_esperado=True)
    assert sev == SEV_INFO and "hidden name" not in motivos
    # Outside the shell files, the dot is still a signal.
    sev, motivos = P._escalate(_meta(".x"), base=SEV_INFO)
    assert sev == SEV_HIGH and "hidden name" in motivos


def test_alteracao_recente_sobe_a_partir_de_info(monkeypatch):
    """FAILS on the previous code: only the Low base rose to Medium."""
    monkeypatch.setattr(P, "_is_recent", lambda m: True)
    assert P._escalate(_meta("sudoers"), base=SEV_INFO)[0] == SEV_MEDIUM
    assert P._escalate(_meta("sudoers"), base=SEV_LOW)[0] == SEV_MEDIUM
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    assert P._escalate(_meta("sudoers"), base=SEV_INFO)[0] == SEV_INFO


def test_bashrc_limpo_nao_gera_achado_alem_do_inventario(monkeypatch, tmp_path):
    """Checks the WHOLE returned set, not only the titles with 'unsafe'."""
    home = tmp_path / "home" / "ana"
    home.mkdir(parents=True)
    (home / ".bashrc").write_text("alias ll='ls -l'\n")
    (home / ".profile").write_text("PATH=$HOME/bin:$PATH\n")
    monkeypatch.setattr(P, "_iter_user_homes",
                        lambda: [("ana", str(home), "/bin/bash")])
    monkeypatch.setattr(P, "ARQUIVOS_SHELL_SISTEMA", ())
    monkeypatch.setattr(P, "_stat_info",
                        lambda c: {"path": c, "world_writable": False})
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    achados = P._collect_user_shell_init()
    assert [a.severity for a in achados] == [SEV_INFO]
    assert achados[0].title == "Arquivos de inicializacao do shell inventariados"


def test_bashrc_alterado_agora_e_dito_como_medium(monkeypatch, tmp_path):
    home = tmp_path / "home" / "bia"
    home.mkdir(parents=True)
    (home / ".bashrc").write_text("alias ll='ls -l'\n")
    monkeypatch.setattr(P, "_iter_user_homes",
                        lambda: [("bia", str(home), "/bin/bash")])
    monkeypatch.setattr(P, "ARQUIVOS_SHELL_SISTEMA", ())
    monkeypatch.setattr(P, "_stat_info",
                        lambda c: {"path": c, "world_writable": False})
    monkeypatch.setattr(P, "_is_recent", lambda m: True)
    alterados = [a for a in P._collect_user_shell_init()
                 if "modificado recentemente" in a.title]
    assert [a.severity for a in alterados] == [SEV_MEDIUM]


# ------------------------------------------------------------------------------
# PERSISTENCE: SUDO, DOAS AND UNITS (audit AUD-047)
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("regra, esperado", [
    ("permit nopass maria", True),
    ("permit keepenv nopass maria", True),
    ("permit persist keepenv nopass :wheel", True),
    ("permit nopass ana cmd reboot", False),
    ("permit maria", False),
    ("deny nopass maria", False),
])
def test_doas_com_opcoes_antes_de_nopass(regra, esperado):
    assert P._doas_sem_senha_sem_cmd(regra) is esperado


def test_sudoers_sem_leitura_nao_conta_como_conferido(monkeypatch, tmp_path):
    local = tmp_path / "sudoers"
    local.write_text("")
    monkeypatch.setattr(P.glob, "glob", lambda p: [])
    monkeypatch.setattr(P.os.path, "isfile", lambda c: c == "/etc/sudoers")
    monkeypatch.setattr(P.os, "access", lambda c, m: False)
    monkeypatch.setattr(P, "_read_text", lambda c, limit=8192: "")
    monkeypatch.setattr(P, "_stat_info", lambda c: {"path": c})
    inv = [a for a in P._collect_sudoers() if a.title.endswith("inventariadas")]
    assert inv[0].evidence["unreadable"] == ["/etc/sudoers"]
    assert inv[0].evidence["count"] == 0
    assert "NOT checked" in inv[0].description


@pytest.mark.parametrize("unit, esperado", [
    ('ExecStart=/bin/sh -ec "/tmp/x"', "/tmp/x"),
    ("ExecStart=/usr/bin/env /tmp/evil", "/tmp/evil"),
    ("ExecStart=/usr/bin/env -i A=1 /dev/shm/e", "/dev/shm/e"),
    ('ExecStart=/bin/sh -c ". /tmp/lib.sh"', "/tmp/lib.sh"),
    ('ExecStart=/bin/sh -c "source /tmp/a"', "/tmp/a"),
    ('ExecStart=/bin/sh -c "eval /tmp/a"', "/tmp/a"),
    ("ExecStart=/usr/bin/timeout 5 /tmp/t", "/tmp/t"),
    ("ExecStart=/bin/bash \\\n    /tmp/cont.sh", "/tmp/cont.sh"),
    # Runs nothing from the unsafe directories:
    ("ExecStart=/usr/bin/env python3 /usr/lib/x.py", None),
    ('ExecStart=/bin/sh -ec "cat /tmp/x > /var/log/y"', None),
    ("ExecStart=/usr/bin/timeout 5 /usr/bin/true", None),
])
def test_formas_de_executar_que_escapavam(unit, esperado):
    assert P.unit_executa_de_caminho_inseguro(unit) == esperado


# ------------------------------------------------------------------------------
# CUSTODY ON INGESTION AND IN THE SERIES (audit AUD-040, AUD-041, AUD-047)
# ------------------------------------------------------------------------------
def test_genesis_com_anterior_guardada_e_cadeia_reiniciada():
    """FAILS on the previous code: 'first capture' link and no problem."""
    r = C.conferir_na_ingestao({"digest": "d9", "previous_digest": C.GENESIS},
                               None, {"digest": "d8"})
    assert r["elo"] == "cadeia reiniciada"
    assert any("inicio de cadeia" in p for p in r["problemas"])


def test_genesis_sem_anterior_continua_primeira_captura():
    r = C.conferir_na_ingestao({"digest": "d0", "previous_digest": C.GENESIS},
                               None, None)
    assert r["elo"] == "primeira captura" and not r["problemas"]


def test_falha_de_decifragem_nao_vira_sem_chave():
    """FAILS on the previous code: the corrupted package passed silently."""
    reg = {"digest": "d1", "previous_digest": C.GENESIS}
    falha = C.conferir_na_ingestao(reg, None, None, falha_decifragem=True)
    assert falha["conteudo"] == "falha ao decifrar"
    # FAILS on 4a01a49: the sentence named only corruption and tampering.
    assert any("nao conseguiu decifrar" in p and "chave publica do agente diferente" in p
               for p in falha["problemas"])
    sem = C.conferir_na_ingestao(reg, None, None)
    assert sem["conteudo"].startswith("nao conferido") and not sem["problemas"]


def test_troca_de_chave_escondida_atras_de_registro_sem_impressao():
    """FAILS on the previous code, which only compared i with i-1."""
    regs = [{"digest": "a", "previous_digest": C.GENESIS,
             "agent_key_fingerprint": "K1"},
            {"digest": "b", "previous_digest": "a"},
            {"digest": "c", "previous_digest": "b",
             "agent_key_fingerprint": "K2"}]
    ok, problemas = C.conferir_serie(regs)
    assert not ok and any("record 2" in p for p in problemas)
    regs[2]["agent_key_event"] = "created"
    assert C.conferir_serie(regs)[0] is True


# ------------------------------------------------------------------------------
# SERVER: INPUTS (audit AUD-042, AUD-031, SEC-005)
# ------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def srv():
    from src.controllers import server_controller
    return server_controller


def test_id_com_quebra_de_linha_final_e_recusado(srv):
    """FAILS on the pattern with $: 'abc' followed by a newline passed."""
    assert srv.id_valido("abc-123")
    assert not srv.id_valido("abc\n")
    assert not srv.id_valido("<script>")
    assert srv.destino_do_log("/cmdcancel/3?agent=abc%0a") == "/log"
    assert srv.destino_do_log("/cmdcancel/3?agent=abc") == "/log?agent=abc"


@pytest.mark.parametrize("valor, esperado", [
    ("10", 10), ("0", 0), ("", 0), (None, 0),
    ("abc", None), ("-1", None), (str(300 * 1024 * 1024), None),
])
def test_tamanho_do_corpo(srv, valor, esperado):
    cab = {} if valor is None else {"Content-Length": valor}
    assert srv.tamanho_do_corpo(cab) == esperado


def test_parametro_inteiro_da_timeline_nao_derruba_a_rota(srv):
    assert srv.inteiro_da_consulta({"min": ["abc"]}, "min", 60, 1, 100) == 60
    assert srv.inteiro_da_consulta({"min": ["-5"]}, "min", 60, 1, 100) == 1
    assert srv.inteiro_da_consulta({"min": ["999"]}, "min", 60, 1, 100) == 100
    assert srv.inteiro_da_consulta({}, "min", 60, 1, 100) == 60


def test_descompressao_com_teto():
    from src.core.crypto import descomprime_com_teto
    pequeno = zlib.compress(b"x" * 1000)
    assert descomprime_com_teto(pequeno, teto=1000) == b"x" * 1000
    bomba = zlib.compress(b"\0" * (5 * 1024 * 1024))
    assert len(bomba) < 64 * 1024
    with pytest.raises(ValueError):
        descomprime_com_teto(bomba, teto=1024 * 1024)


# ------------------------------------------------------------------------------
# SERVER: HEADERS, TLS AND TEMPORARY FILE (SEC-007, AUD-004B, AUD-043)
# ------------------------------------------------------------------------------
def test_toda_resposta_leva_os_cabecalhos_de_seguranca(srv):
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h.request_version = "HTTP/1.1"
    h._headers_buffer = []
    h.wfile = io.BytesIO()
    h.end_headers()
    enviado = h.wfile.getvalue().decode("latin-1")
    for nome in ("Content-Security-Policy", "X-Content-Type-Options",
                 "X-Frame-Options", "Cache-Control", "Strict-Transport-Security"):
        assert nome + ":" in enviado
    assert "frame-ancestors 'none'" in enviado


def test_avisos_do_zap_corrigidos(srv):
    """F-461: Server without version, full cache, Permissions-Policy and COEP/COOP/CORP."""
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h.request_version = "HTTP/1.1"
    h._headers_buffer = []
    h.wfile = io.BytesIO()
    h.end_headers()
    enviado = h.wfile.getvalue().decode("latin-1")
    assert h.version_string() == "Sys-Inspector"
    assert "Cache-Control: no-store, no-cache, must-revalidate" in enviado
    for nome in ("Permissions-Policy", "Cross-Origin-Embedder-Policy",
                 "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"):
        assert nome + ":" in enviado


def test_tls_minimo_e_1_2():
    import ssl
    from src.core.tls import tls_minimo_12
    ctx = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    if hasattr(ctx, "minimum_version"):
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    else:
        assert ctx.options & ssl.OP_NO_TLSv1 and ctx.options & ssl.OP_NO_TLSv1_1


def test_certificado_autoassinado_traz_ip(tmp_path):
    from cryptography import x509
    from src.core.tls import ensure_self_signed_cert
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    assert ensure_self_signed_cert(cert, chave)
    from cryptography.hazmat.backends import default_backend
    # default_backend: the SLE 15 cryptography (older than 3.1) requires the argument (AUD-062).
    c = x509.load_pem_x509_certificate(io.open(cert, "rb").read(),
                                       default_backend())
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    # Since AUD-102 the SAN also carries ::1 and the machine addresses.
    assert "127.0.0.1" in [str(i) for i in san.value.get_values_for_type(x509.IPAddress)]
    if os.name == "posix":
        assert (os.stat(chave).st_mode & 0o777) == 0o600


def test_par_tls_lido_de_server_e_depois_de_network(srv):
    assert srv.caminhos_tls({"server": {"ssl_cert": "/a", "ssl_key": "/b"},
                             "network": {"ssl_cert": "/x", "ssl_key": "/y"}}) \
        == ("/a", "/b")
    assert srv.caminhos_tls({"network": {"ssl_cert": "/x", "ssl_key": "/y"}}) \
        == ("/x", "/y")
    assert srv.caminhos_tls({})[0].endswith("server_cert.pem")


@pytest.mark.skipif(os.name != "posix", reason="modo de arquivo POSIX")
def test_chave_privada_nasce_com_0600(tmp_path):
    from src.core.crypto import grava_privado
    alvo = tmp_path / "k.pem"
    alvo.write_text("velho")
    os.chmod(str(alvo), 0o644)
    grava_privado(str(alvo), b"segredo")
    assert (os.stat(str(alvo)).st_mode & 0o777) == 0o600
    assert alvo.read_bytes() == b"segredo"


class _BancoDoRelatorio(object):
    def get_history(self, *a, **k):
        return [{"id": 7, "timestamp": time.time(), "agent_uuid": "ag"}]

    def get_snapshot_details(self, i):
        return {"bundle": 1}

    def get_fleet_status(self):
        return []

    def get_captured_at(self, i):
        return None

    def get_custody_of(self, i):
        # Capture custody in the report (C-160), called since 2026-11-23.
        return None, None


def test_relatorio_temporario_some_quando_a_geracao_falha(srv, tmp_path,
                                                          monkeypatch):
    """FAILS on the previous code: the file stayed in the temporary folder."""
    import tempfile

    class _Ctl(object):
        db = _BancoDoRelatorio()

        def decrypt(self, b):
            return {"processes": {}, "os": {"hostname": "h"}}

    def quebra(*a, **k):
        raise RuntimeError("falha no meio da geracao")

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(srv, "generate_report", quebra)
    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    with pytest.raises(RuntimeError):
        h._relatorio_de(_Ctl(), "ag")
    assert [n for n in os.listdir(str(tmp_path))
            if n.startswith("si-relatorio-")] == []


# ------------------------------------------------------------------------------
# SERVER: /diff ONLY WITH CAPTURES OF THE AGENT IN THE URL (SEC-003B)
# ------------------------------------------------------------------------------
def test_diff_recusa_captura_de_outro_agente(srv):
    respostas = []
    decifradas = []

    class _Db(object):
        def get_history(self, a, b, agent_filter=None):
            return [{"id": 1, "timestamp": 1.0}, {"id": 2, "timestamp": 2.0}]

        def capture_times(self, agent_uuid, ids):
            return dict((i, float(i)) for i in ids if i in (1, 2))

        def get_snapshot_details(self, i):
            decifradas.append(i)
            return {}

    class _Ctl(object):
        db = _Db()

        def decrypt(self, b):
            return None

    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h._set_headers = lambda status=200, content_type="text/html": \
        respostas.append(status)
    # Revised on 2026-11-24 (F-063): the error is a page inside the screen frame.
    h._responde_erro = lambda status, texto, cabecalhos=None: respostas.append(status)
    h.wfile = io.BytesIO()
    h.path = "/diff/ag-1?a=1&b=99"
    h._serve_diff(_Ctl())
    assert respostas == [404] and decifradas == []


# ------------------------------------------------------------------------------
# COMMAND QUEUE (audit AUD-044)
# ------------------------------------------------------------------------------
def test_resultado_so_fecha_comando_entregue(tmp_path):
    from src.core import commands as K
    fila = K.CommandQueue(str(tmp_path / "c.db"))
    cid = fila.enqueue("ag", "collect", requested_by="dashboard")
    cid = cid if isinstance(cid, int) else cid.get("id", cid)
    # PENDING (never delivered) does not accept a result.
    assert fila.report(cid, True, "x", agent_uuid="ag") is False
    fila.take_for("ag")
    assert fila.report(cid, True, "ok", agent_uuid="ag") is True
    # DONE is not rewritten by a second outcome.
    assert fila.report(cid, False, "tarde", agent_uuid="ag") is False
    conn = sqlite3.connect(str(tmp_path / "c.db"))
    status, resultado = conn.execute(
        "SELECT status, result FROM agent_commands WHERE id = ?",
        (cid,)).fetchone()
    conn.close()
    assert (status, resultado) == (K.ST_DONE, "ok")


def test_resultado_atrasado_substitui_o_sem_retorno(tmp_path):
    from src.core import commands as K
    fila = K.CommandQueue(str(tmp_path / "c.db"))
    cid = fila.enqueue("ag", "collect")
    cid = cid if isinstance(cid, int) else cid.get("id", cid)
    fila.take_for("ag")
    assert fila.expire_stuck(limite=-1) == 1
    assert fila.report(cid, True, "chegou", agent_uuid="ag") is True
    assert fila.report(cid, True, "outro", agent_uuid="outro") is False


# ------------------------------------------------------------------------------
# AVISO (auditoria SEC-006)
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("url, esperado", [
    ("https://hooks.example/x", True), ("http://10.0.0.1:8080/h", True),
    ("file:///etc/passwd", False), ("ftp://x/y", False),
    ("gopher://x", False), ("https://", False), ("", False),
])
def test_webhook_so_http_e_https(url, esperado):
    from src.core.notify import webhook_aceito
    assert webhook_aceito(url) is esperado


def test_token_do_telegram_nao_vai_para_o_log():
    from src.core.notify import sem_segredo
    msg = sem_segredo("erro em https://api.telegram.org/bot123:ABC/send",
                      "123:ABC")
    assert "123:ABC" not in msg and "***" in msg


def test_redirecionamento_do_webhook_e_recusado():
    import urllib.error
    import urllib.request
    from src.core.notify import _SemRedirecionamento
    req = urllib.request.Request("https://hooks.example/x")
    with pytest.raises(urllib.error.HTTPError):
        _SemRedirecionamento().redirect_request(
            req, None, 302, "Found", {}, "http://169.254.169.254/")


# ------------------------------------------------------------------------------
# AGENT: SCENARIO, HIDDEN PROCESSES, MEMORY, ACQUISITION
# ------------------------------------------------------------------------------
# Default 90 s since 2026-11-23 (project decision); before it was 300 s.
@pytest.mark.parametrize("valor, esperado", [
    (None, 90), ("", 90), ("abc", 90), ("5", 30), ("600", 600),
    ("999999", 3600), (120, 120),
])
def test_duracao_do_cenario_limitada(valor, esperado):
    from src.controllers.daemon_controller import duracao_do_cenario
    assert duracao_do_cenario(valor) == esperado


def test_faixa_cobre_pid_alto_depois_da_volta(monkeypatch):
    """REPROVA o codigo anterior: com ns_last_pid baixo a faixa caia a 65536."""
    from src.collectors import hidden
    valores = {"pid_max": 4194304, "ns_last_pid": 300}
    monkeypatch.setattr(hidden, "_le_inteiro",
                        lambda c: valores[c.rsplit("/", 1)[-1]])
    assert hidden.limite_da_faixa() == 65536
    assert hidden.limite_da_faixa(3000000) == 3004096


def test_thread_divergente_uma_vez_so_nao_e_acusada(monkeypatch):
    from src.collectors import hidden
    leituras = {"n": 0}

    def divergencia(pid):
        leituras["n"] += 1
        if pid == 10:
            return (3, 2)                       # diverge sempre
        if pid == 20 and leituras["n"] <= 3:
            return (5, 4)  # only on the first run
        return None
    monkeypatch.setattr(hidden, "_pids_listados", lambda: {10, 20, 30})
    monkeypatch.setattr(hidden, "_divergencia_de_threads", divergencia)
    assert [d["pid"] for d in hidden.find_hidden_threads()] == [10]


def test_binario_trocado_por_cima_e_dito_substituido(monkeypatch):
    """FAILS on the previous code: '(deleted)' returned replaced=False."""
    from src.collectors import memory_forensics as M

    class _St(object):
        st_ino = 222
    monkeypatch.setattr(M.os, "readlink",
                        lambda c: "/usr/sbin/svc (deleted)")
    monkeypatch.setattr(M, "_ler_mapas", lambda pid: [
        {"path": "/usr/sbin/svc (deleted)", "perms": "r-xp", "inode": 111}])
    monkeypatch.setattr(M.os, "stat", lambda c: _St())
    r = M.check_executable_backing(42)
    assert r["replaced"] is True and r["deleted"] is True
    assert (r["mapped_inode"], r["disk_inode"]) == (111, 222)


def test_binario_apagado_sem_arquivo_novo_nao_e_substituicao(monkeypatch):
    from src.collectors import memory_forensics as M

    def sem_arquivo(c):
        raise OSError("sumiu")
    monkeypatch.setattr(M.os, "readlink", lambda c: "/tmp/x (deleted)")
    monkeypatch.setattr(M.os, "stat", sem_arquivo)
    r = M.check_executable_backing(42)
    assert r["deleted"] is True and r["replaced"] is False


def test_hash_de_objeto_sem_tamanho_que_estoura_o_teto_e_prefixo():
    from src.core.acquisition import Acquirer
    a = Acquirer.__new__(Acquirer)
    a.cfg = {"hash_max_bytes": 1000, "excerpt_bytes": 100, "read_max_bytes": 10 ** 6}
    a._por_dono = {}
    dados = io.BytesIO(b"a" * 5000)
    _sha, escopo, _rec, lidos = a._digere(dados.read, 0)
    assert escopo == "prefix" and lidos == 1000
    pequeno = io.BytesIO(b"a" * 500)
    assert a._digere(pequeno.read, 0)[1] == "full"


# ------------------------------------------------------------------------------
# CONFIGURACAO (auditoria AUD-003)
# ------------------------------------------------------------------------------
def test_configuracao_carregada_nao_divide_objeto_com_o_padrao(tmp_path):
    from src.utils import config_loader as L
    arq = tmp_path / "c.yaml"
    arq.write_text("general:\n  mode: daemon\n")
    cfg = L.load_config(str(arq))
    chave = next(k for k, v in L.DEFAULT_CONFIG.items()
                 if isinstance(v, dict) and k not in ("general",))
    cfg[chave]["__marca__"] = 1
    assert "__marca__" not in L.DEFAULT_CONFIG[chave]


def test_yaml_que_nao_e_mapeamento_e_recusado(tmp_path):
    from src.utils import config_loader as L
    arq = tmp_path / "c.yaml"
    arq.write_text("- so\n- uma lista\n")
    with pytest.raises(SystemExit):
        L.load_config(str(arq))


# ------------------------------------------------------------------------------
# REPORT AND SCREENS (audit SEC-002, AUD-046)
# ------------------------------------------------------------------------------
def test_disco_e_contexto_do_host_saem_escapados():
    from src.exporters import html_report as H
    disco = H.render_disk_block({"roots": [{
        "name": "sda<img src=x>", "size": "1G", "model": "M'x",
        "children": [{"name": "sda1", "mountpoint": "/mnt/<b>",
                      "fstype": "xfs"}]}]})
    # AUD-062: a conferencia antiga ("<b>/") nao pegava "/mnt/<b>".
    assert "<img" not in disco and "/mnt/<b>" not in disco
    assert "/mnt/&lt;b&gt;" in disco
    assert "toggleDisk(\"sda_img_src_x_\")" in disco
    ctx = H._format_security_context("u:r:<script>:s0")
    assert "<script>" not in ctx and "[SELinux]" in ctx


def test_estado_da_serie_nao_fica_verde_sem_medida(srv):
    assert srv.estado_da_serie(True, 0, 0, 0)[0] != "#6bcB77"
    assert srv.estado_da_serie(True, 5, 2, 0)[0] != "#6bcB77"
    assert srv.estado_da_serie(True, 5, 0, 1)[0] == "#ff4d4d"
    assert srv.estado_da_serie(False, 5, 0, 0)[1] == "com ruptura"
    assert srv.estado_da_serie(True, 5, 0, 0) == ("#6bcB77", "integra")


def test_calendario_anterior_traz_so_as_capturas_pedidas(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    for i in range(8):
        db.insert_snapshot({"i": i}, agent_uuid="a",
                           custody={"digest": "d%d" % i})
    conn = sqlite3.connect(db.db_path)
    conn.execute("UPDATE snapshots SET timestamp = id")
    conn.commit()
    conn.close()
    linhas = db.get_calendar_rows_before(7, n=3, agent_filter="a")
    assert [l["id"] for l in linhas] == [4, 5, 6]


def test_toda_tecnica_citada_no_codigo_tem_verbete():
    """Every Txxxx cited in src/ (finding, text or comment) exists in the catalogue."""
    from src.core.attack import TECHNIQUES
    citadas = set()
    for base, _d, nomes in os.walk(os.path.join(RAIZ, "src")):
        for nome in nomes:
            if nome.endswith(".py"):
                texto = io.open(os.path.join(base, nome), encoding="utf-8").read()
                citadas.update(re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", texto))
    assert sorted(citadas - set(TECHNIQUES)) == []


def test_duas_rodadas_de_cenario_no_mesmo_segundo_tem_logs_distintos(tmp_path,
                                                                     monkeypatch):
    """
    Defect of the lot itself, found by the suite on .161 on 2026-11-23: with an instant+pid name and O_EXCL, the
    second run
    in the same second was aborted. Revised (AUD-062): exercises the DaemonController, with the clock stopped in the
    same
    second, and not the standard library mkstemp.
    """
    import subprocess
    import threading
    from src.controllers import daemon_controller as D

    class _Vivo(object):
        returncode = None

        def poll(self):
            return None

    def _popen(args, stdout=None, stderr=None, start_new_session=None, env=None):
        stdout.write(D.DaemonController.CHAOS_READY_MARK + "\n")
        stdout.flush()
        return _Vivo()

    class _Daemon(object):
        CHAOS_READY_MARK = D.DaemonController.CHAOS_READY_MARK
        CHAOS_SETUP_TIMEOUT = 2
        CHAOS_LOG_DIR = str(tmp_path)
        _run_chaos = D.DaemonController._run_chaos
        _esperar_chaos_pronto = D.DaemonController._esperar_chaos_pronto
        _log_tem_marcador = D.DaemonController._log_tem_marcador
        _final_do_log = staticmethod(D.DaemonController._final_do_log)

        def __init__(self):
            self.shutdown_event = threading.Event()
            # REV-005: the scenario runs only where the agent allows it.
            self.config = {"daemon": {"allow_scenarios": True}}

        def _limpar_logs_de_chaos_antigos(self):
            pass

    monkeypatch.setattr(subprocess, "Popen", _popen)
    monkeypatch.setattr(D.time, "time", lambda: 1795455893.0)
    daemon = _Daemon()
    daemon._run_chaos({"duration": 30})
    daemon._run_chaos({"duration": 30})
    logs = sorted(os.listdir(str(tmp_path)))
    assert len(logs) == 2 and logs[0] != logs[1]
    assert all(n.startswith("si_chaos_1795455893-") for n in logs)
