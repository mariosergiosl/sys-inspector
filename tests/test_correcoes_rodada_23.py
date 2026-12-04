# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_23.py
# DESCRIPTION: Correcoes da auditoria da rodada 23 (AUD-156 a AUD-167), em
#              2026-12-04: caminho com '..' na copia de seguranca, tabelas novas
#              na migracao para PostgreSQL, tetos de leitura do journald e do
#              audit.log, tela Saude sem HTML escapado, endereco dos links dos
#              alertas, LIMIT e NaN na API publica, SIEM fora da thread de
#              ingestao, tokens da API depois de reativar a conta ou redefinir
#              a senha, gravacao exclusiva e tar so com membros regulares,
#              mascara de segredos nos logs do host, e os itens menores.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import json
import os
import socket
import tarfile
import time

import pytest

from src.core import autenticacao as aut
from src.core import backup
from src.core import tar_seguro
from src.core.acessos import RegistroDeAcessos

SENHA = "senha-de-teste-123"
POSIX = os.name == "posix"


def _tar(caminho, membros):
    """Tar.gz com (nome, bytes) ou (nome, TarInfo pronto, None)."""
    with tarfile.open(caminho, "w:gz") as tar:
        for m in membros:
            if len(m) == 3:
                tar.addfile(m[1])
                continue
            info = tarfile.TarInfo(m[0])
            info.size = len(m[1])
            tar.addfile(info, io.BytesIO(m[1]))
    return caminho


def _copia_com_origem(tmp_path, origem):
    dado = b"conteudo"
    manifesto = {"formato": backup.FORMATO, "itens": [
        {"origem": origem, "nome": "arquivos/0000_x", "papel": "arquivo", "modo": 0o644,
         "sha256": hashlib.sha256(dado).hexdigest(), "tamanho": len(dado)}]}
    return _tar(str(tmp_path / "copia.tar.gz"),
                [(backup.MANIFESTO, json.dumps(manifesto).encode()), ("arquivos/0000_x", dado)])


# --------------------------------------------------------------------- AUD-156
def test_aud_156_origem_com_ponto_ponto_e_recusada(tmp_path):
    arquivo = _copia_com_origem(tmp_path, "/etc/../../../tmp/fora")
    with pytest.raises(backup.ErroDeBackup, match="Caminho de origem invalido"):
        backup.restaurar(arquivo, raiz=str(tmp_path / "raiz"))
    assert not (tmp_path / "tmp").exists()


def test_aud_156_destino_tem_de_ficar_dentro_da_raiz(tmp_path):
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    assert backup._destino("/etc/x.yaml", str(raiz)).startswith(str(raiz))
    if POSIX:
        # Link simbolico dentro da raiz apontando para fora tambem e recusado.
        os.symlink(str(tmp_path), str(raiz / "etc"))
        with pytest.raises(backup.ErroDeBackup, match="fora da raiz"):
            backup._destino("/etc/x.yaml", str(raiz))


# --------------------------------------------------------------------- AUD-157
def test_aud_157_tabelas_novas_na_migracao():
    import importlib.util
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    caminho = os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py")
    spec = importlib.util.spec_from_file_location("copiar23", caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tabelas = dict(mod.TABELAS)
    assert tabelas.get("painel_tokens_api") == "id" and "painel_tokens_api" in mod.COM_SEQUENCIA
    assert tabelas.get("agent_labels") == "agent_uuid" and "agent_labels" in mod.CHAVE_DE_TEXTO
    assert tabelas.get("archive_files") == "nome" and "archive_files" in mod.CHAVE_DE_TEXTO
    assert "arquivo_frio.preparar(conn)" in open(caminho, encoding="utf-8").read()


# --------------------------------------------------------------- AUD-158 e 167
class _Saida(object):
    def __init__(self, stdout=b"", returncode=0, stderr=b""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def test_aud_158_journalctl_com_limite_e_bytes_invalidos():
    from src.collectors import logs_do_host as logs
    vistos = []
    linha = json.dumps({"__REALTIME_TIMESTAMP": "150000000", "MESSAGE": "ok"}).encode()

    def executar(comando, **kw):
        vistos.append(comando)
        assert "universal_newlines" not in kw
        return _Saida(linha + b"\n\xff\xfe lixo\n")
    entradas, estado = logs.ler_journald(100, 200, 7, executar=executar)
    assert vistos[0][vistos[0].index("-n") + 1] == "7"
    assert estado["estado"] == "ok" and len(entradas) == 1


def test_aud_167_limite_zero_nao_devolve_tudo(tmp_path):
    from src.collectors import logs_do_host as logs
    chamado = []
    assert logs.ler_journald(100, 200, 0, executar=lambda c, **k: chamado.append(c))[0] == []
    assert not chamado
    audit = tmp_path / "audit.log"
    audit.write_text("type=USER_LOGIN msg=audit(150.0:1): res=failed\n")
    assert logs.ler_auditd(100, 200, 0, str(audit))[0] == []


# --------------------------------------------------------------------- AUD-159
@pytest.mark.skipif(not POSIX, reason="link simbolico e FIFO")
def test_aud_159_audit_log_link_ou_fifo_nao_e_lido(tmp_path):
    from src.collectors import logs_do_host as logs
    real = tmp_path / "real.log"
    real.write_text("type=USER_LOGIN msg=audit(150.0:1): res=failed\n")
    link = tmp_path / "audit.log"
    os.symlink(str(real), str(link))
    assert logs.ler_auditd(100, 200, 10, str(link))[1]["estado"] == "erro"
    fifo = tmp_path / "fifo.log"
    os.mkfifo(str(fifo))
    inicio = time.time()
    assert logs.ler_auditd(100, 200, 10, str(fifo))[1]["estado"] == "erro"
    assert time.time() - inicio < 5


def test_aud_159_leitura_com_teto():
    from src.collectors import logs_do_host as logs
    codigo = open(logs.__file__, encoding="utf-8").read()
    assert "arq.read(LEITURA_AUDIT)" in codigo


# --------------------------------------------------------------------- AUD-160
def test_aud_160_saude_nao_escapa_o_html_da_data():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    inicio = codigo.index("def _serve_saude")
    trecho = codigo[inicio:codigo.index("def ", inicio + 10)]
    assert "_esc(valor)" not in trecho
    assert "% (_esc(m.nome), _esc(rot), valor, _esc(m.ajuda))" in trecho


# --------------------------------------------------------------------- AUD-161
def test_aud_161_url_publica_sem_curinga():
    from src.controllers.server_controller import url_publica
    assert url_publica({"bind_address": "0.0.0.0", "bind_port": 8443},
                       nome_da_maquina="srv.lab") == "https://srv.lab:8443"
    assert url_publica({"bind_address": "::", "bind_port": 8443},
                       nome_da_maquina="srv.lab") == "https://srv.lab:8443"
    assert url_publica({"public_url": "https://painel.lab:8443/", "bind_address": "0.0.0.0"}
                       ) == "https://painel.lab:8443"
    assert url_publica({"bind_address": "10.0.0.5", "bind_port": 9}) == "https://10.0.0.5:9"
    assert "0.0.0.0" not in url_publica({"bind_address": "0.0.0.0", "bind_port": 1})


def test_aud_161_titulos_iguais_agrupados_e_texto_em_ingles():
    from src.core.notify import Notifier
    n = Notifier({"notify": {"enabled": False}})
    f = {"severity": "High", "title": "Scheduled task with suspicious attributes"}
    texto = n.compose("lab", {"send": [f, dict(f), dict(f), {"severity": "High", "title": "B"}],
                              "suppressed": 2, "total_matching": 6}, url="https://x/agent/a")
    assert "- [High] 3x Scheduled task with suspicious attributes" in texto
    assert texto.count("Scheduled task") == 1 and "- [High] B" in texto
    for pt in ("ALERTA", "Achados", "nao listados", "Detalhes", "Origem"):
        assert pt not in texto
    assert "Details: https://x/agent/a" in texto and "(+2 more not listed" in texto


# --------------------------------------------------------------------- AUD-162
def test_aud_162_nan_e_infinito_recusados():
    from src.controllers.api_publica import _numero
    for v in ("nan", "inf", "-inf", "NaN"):
        with pytest.raises(ValueError):
            _numero(v, 0.0, inteiro=False)
    assert _numero("12.5", 0.0, inteiro=False) == 12.5


def test_aud_162_limit_no_sql(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    for i in range(5):
        db.insert_snapshot({"timestamp": 1000.0 + i, "findings": []},
                           agent_uuid="11111111-2222-3333-4444-555555555555")
    assert len(db.get_history(0, 1e12)) == 5
    assert len(db.get_history(0, 1e12, limit=2)) == 2


# --------------------------------------------------------------------- AUD-163
def _porta_livre():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    porta = s.getsockname()[1]
    s.close()
    return porta


def test_aud_163_falha_pausa_os_envios_seguintes():
    from src.core.saida_cef import SaidaCEF
    s = SaidaCEF({"siem": {"enabled": True, "host": "127.0.0.1", "port": _porta_livre(),
                           "protocol": "tcp"}})
    achado = {"severity": "High", "fingerprint": "f", "title": "t"}
    assert s.enviar("h", "a", 1, [achado], agora=1000.0).get("error")
    assert s.enviar("h", "a", 2, [achado], agora=1001.0) == {"sent": 0, "skipped": "backoff"}
    assert s.descartados_total == 1
    assert s.enviar("h", "a", 3, [achado], agora=1006.0).get("error")
    # Segunda falha seguida dobra a pausa.
    assert s.enviar("h", "a", 4, [achado], agora=1012.0)["skipped"] == "backoff"


def test_aud_163_ingestao_so_enfileira():
    from src.core import saida_cef
    s = saida_cef.SaidaCEF({"siem": {"enabled": True, "host": "127.0.0.1", "port": 1,
                                     "protocol": "tcp"}})
    lento = []
    s.enviar = lambda *a, **k: lento.append(time.sleep(2)) or {"sent": 0}
    inicio = time.time()
    assert s.enfileirar("h", "a", 1, [{"severity": "High"}])
    assert time.time() - inicio < 0.5


def test_aud_167_utf8_nao_partido_e_memoria_com_teto(monkeypatch):
    from src.core import saida_cef
    assert saida_cef.cortar_utf8(("a" + chr(233)).encode("utf-8"), 2) == b"a"
    monkeypatch.setattr(saida_cef, "MAXIMO_LEMBRADOS", 3)
    s = saida_cef.SaidaCEF({})
    s._enviados = dict((("a", str(i)), 1000.0 + i) for i in range(6))
    s._podar(1001.0)
    assert len(s._enviados) == 3 and ("a", "5") in s._enviados


# --------------------------------------------------------------------- AUD-164
def _autz(tmp_path):
    destino = str(tmp_path / "s.db")
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino))
    uid = a.criar_local("ana", SENHA, aut.ANALISTA)
    return a, uid


def test_aud_164_reativar_nao_revive_token(tmp_path):
    a, uid = _autz(tmp_path)
    token = a.criar_token_api(uid, "script")
    assert a.principal_do_token(token) is not None
    a.desativar(uid, True, "admin")
    a.desativar(uid, False, "admin")
    assert a.principal_do_token(token) is None


def test_aud_164_senha_redefinida_barra_o_token(tmp_path):
    a, uid = _autz(tmp_path)
    token = a.criar_token_api(uid, "script")
    a.redefinir_senha(uid, "admin")
    assert a.principal_do_token(token) is None


def test_aud_167_revogacao_administrativa(tmp_path):
    a, uid = _autz(tmp_path)
    tokens = [a.criar_token_api(uid, "s%d" % i) for i in range(2)]
    assert a.revogar_tokens_api_do_usuario(uid, "admin") == 2
    assert all(a.principal_do_token(t) is None for t in tokens)


def test_aud_167_rota_de_token_por_segmento_e_freio():
    from src.controllers import painel_acesso as pa
    assert pa.e_rota_de_token("/metrics") and pa.e_rota_de_token("/api/pub/v1/hosts")
    assert not pa.e_rota_de_token("/metricsx") and not pa.e_rota_de_token("/metrics/x")
    pa._recusas.clear()
    for _ in range(pa.MAXIMO_DE_RECUSAS):
        assert not pa._recusas_demais("10.9.9.9", agora=100.0, somar=True)
    assert pa._recusas_demais("10.9.9.9", agora=101.0, somar=True)
    assert not pa._recusas_demais("10.9.9.9", agora=100.0 + pa.JANELA_DE_RECUSAS + 1)


# --------------------------------------------------------------------- AUD-165
def test_aud_165_gravacao_exclusiva_sem_bits_especiais(tmp_path):
    alvo = str(tmp_path / "a")
    tar_seguro.gravar_exclusivo(alvo, b"x", 0o104755)
    if POSIX:
        assert os.stat(alvo).st_mode & 0o7777 == 0o755
    with pytest.raises(OSError):
        tar_seguro.gravar_exclusivo(alvo, b"y")
    assert open(alvo, "rb").read() == b"x"


def test_aud_165_tar_com_link_e_recusado(tmp_path):
    from src.core import arquivo_frio
    link = tarfile.TarInfo("capturas/1.json")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
    arquivo = _tar(str(tmp_path / "f.tar.gz"),
                   [(arquivo_frio.MANIFESTO, b'{"formato": 1, "capturas": []}'),
                    ("capturas/1.json", link, None)])
    with pytest.raises(arquivo_frio.ErroDeArquivo, match="nao e arquivo regular"):
        arquivo_frio._ler(arquivo)
    with pytest.raises(backup.ErroDeBackup, match="nao e arquivo regular"):
        backup.conferir(arquivo)


def test_aud_165_membro_acima_do_teto(tmp_path):
    arquivo = _tar(str(tmp_path / "g.tar.gz"), [("x", b"0123456789")])
    with tarfile.open(arquivo, "r:gz") as tar:
        with pytest.raises(tar_seguro.ErroDeTar, match="teto"):
            tar_seguro.ler_membro(tar, "x", teto=5)
        assert tar_seguro.ler_membro(tar, "x", teto=10) == b"0123456789"


def test_aud_165_rowcount_da_lapide():
    from src.core import arquivo_frio
    codigo = open(arquivo_frio.__file__, encoding="utf-8").read()
    assert "viraram += conn.execute(" in codigo and '"viraram_lapide": viraram' in codigo


# --------------------------------------------------------------------- AUD-166
def test_aud_166_segredos_mascarados():
    from src.collectors.logs_do_host import mascarar, _campos
    texto = mascarar("login user=ana password=Segredo123 token: abc.def "
                     "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9xyz")
    for segredo in ("Segredo123", "abc.def", "eyJhbGciOiJIUzI1NiJ9xyz"):
        assert segredo not in texto
    assert "user=ana" in texto
    assert _campos("op=x acct=\"ana\" exe=\"/bin/su\"")["acct"] == "ana"


def test_aud_166_coletor_usa_a_mascara():
    from src.collectors import logs_do_host as logs
    linha = json.dumps({"__REALTIME_TIMESTAMP": "150000000",
                        "MESSAGE": "curl -u x --pass=Segredo123"}).encode()
    entradas, _ = logs.ler_journald(100, 200, 5, executar=lambda c, **k: _Saida(linha))
    assert "Segredo123" not in entradas[0]["mensagem"]


# ----------------------------------------------------------------- AUD-167 resto
def test_aud_167_stix_sem_fingerprint_nao_colide():
    from src.exporters.stix import bundle_da_captura
    dados = {"findings": [{"title": "a", "severity": "High"},
                          {"title": "b", "severity": "High"}]}
    b = bundle_da_captura(dados, "h", "11111111-2222-3333-4444-555555555555", 1, 1000.0)
    b = json.loads(b) if isinstance(b, str) else b
    notas = [o for o in b["objects"] if o["type"] == "note"]
    assert len(notas) == 2 and notas[0]["id"] != notas[1]["id"]


def test_aud_167_prometheus_escapa_retorno_de_carro():
    from src.core.metricas import Metrica, texto_prometheus
    saida = texto_prometheus([Metrica("x", "gauge", "a\rb", 1, {"r": "c\rd"})])
    assert "\r" not in saida and 'r="c\\rd"' in saida


def test_aud_167_notify_segredo_ilegivel_e_permissao(tmp_path, caplog):
    from src.core.notify import _ler_segredo
    binario = tmp_path / "t"
    binario.write_bytes(b"\xff\xfe\x00")
    assert _ler_segredo(str(binario), "padrao") == "padrao"
    if POSIX:
        aberto = tmp_path / "aberto"
        aberto.write_text("valor\n")
        os.chmod(str(aberto), 0o644)
        assert _ler_segredo(str(aberto), "p") == "valor"
        assert "chmod 600" in caplog.text


def test_aud_167_etiquetas_so_com_comandar_e_agente_existente():
    from src.controllers import server_controller as srv
    assert aut.permissao_da_rota("/etiquetas/x") == aut.COMANDAR
    codigo = open(srv.__file__, encoding="utf-8").read()
    inicio = codigo.index("def _grava_etiquetas")
    assert "Agente nao encontrado" in codigo[inicio:inicio + 900]


def test_aud_167_esteira_sem_escrita_aberta_no_repositorio():
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    texto = open(os.path.join(raiz, ".github", "workflows", "security.yml"),
                 encoding="utf-8").read()
    assert 'chmod a+w "$PWD"' not in texto and '$RUNNER_TEMP/zap' in texto


def test_aud_165_teto_grande_nao_reserva_memoria(tmp_path):
    """
    Em 2026-12-04, no Python 3.6 da .161, read(teto + 1) com o teto de 8 GB
    levantou MemoryError em toda leitura de copia e de arquivo frio.
    """
    arquivo = _tar(str(tmp_path / "h.tar.gz"), [("x", b"abc")])
    with tarfile.open(arquivo, "r:gz") as tar:
        assert tar_seguro.ler_membro(tar, "x", teto=2 ** 62) == b"abc"
