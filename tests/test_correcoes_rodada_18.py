# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_18.py
# DESCRIPTION: Correcoes da rodada 18 da auditoria (AUD-119 a AUD-130, UX-026,
#              UX-027). Os casos de defeito reprovam o codigo de f4b0547.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import errno
import io
import json
import os
import stat
import tarfile
import threading

import pytest

from src.core import provisionamento as pv

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(rel):
    return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()


# ------------------------------------------------------------------------------
# Provisionamento (AUD-119 a AUD-124, AUD-130)
# ------------------------------------------------------------------------------
def test_senha_do_postgresql_fora_da_linha_de_comando(tmp_path):
    vistos = []

    def executar(cmd, entrada=None):
        vistos.append((cmd, entrada))
        if "pg_roles" in (entrada or ""):
            return 0, "\n"
        if "PASSWORD" in (entrada or ""):
            return 1, "ERROR: ... PASSWORD 'segredo' ..."
        return 0, ""
    with pytest.raises(RuntimeError) as erro:
        pv.preparar_postgresql_local("db", "us", str(tmp_path / "p"), executar=executar,
                                     passos=pv.Passos(lambda *_a: None))
    assert all("PASSWORD" not in " ".join(c) for c, _e in vistos)
    assert any("PASSWORD" in (e or "") for _c, e in vistos)
    assert "segredo" not in str(erro.value) and "PASSWORD" not in str(erro.value)


def test_pgpass_escapa_e_recusa_quebra_de_linha():
    assert pv.linha_pgpass("h", 5432, "d", "u", "a:b\\c") == "h:5432:d:u:a\\:b\\\\c"
    for ruim in ("x\ny", "x\rz"):
        with pytest.raises(ValueError):
            pv.linha_pgpass("h", 5432, "d", "u", ruim)


def test_copia_de_seguranca_nasce_0600(tmp_path):
    alvo = tmp_path / "config.yaml"
    alvo.write_text("a: 1\n")
    os.chmod(str(alvo), 0o640)
    os.umask(0o022)
    pv.gravar(str(alvo), "a: 2\n")
    copias = [n for n in os.listdir(str(tmp_path)) if n.startswith("config.yaml.bak-")]
    assert len(copias) == 1
    assert stat.S_IMODE(os.stat(str(tmp_path / copias[0])).st_mode) == 0o600


def _pacote(tmp_path, ca=b"CA", pub=b"PUB", extra=None, ca_manifesto=None):
    pasta = tmp_path / "p"
    pasta.mkdir(exist_ok=True)
    arquivos = {"public_key.pem": pub, "server_ca.pem": ca,
                "agent.json": json.dumps({"daemon": {"server_ip": "s"}}).encode(),
                "manifesto.json": json.dumps({
                    "public_key_sha256": __import__("hashlib").sha256(pub).hexdigest(),
                    "server_ca_sha256": ca_manifesto or __import__("hashlib").sha256(ca).hexdigest()
                }).encode()}
    arquivos.update(extra or {})
    destino = tmp_path / "pacote.tar.gz"
    with tarfile.open(str(destino), "w:gz") as tar:
        for nome, dados in arquivos.items():
            info = tarfile.TarInfo(nome)
            info.size = len(dados)
            tar.addfile(info, io.BytesIO(dados))
    return str(destino)


def test_pacote_confere_a_ca_e_o_conjunto(tmp_path):
    destino = tmp_path / "x"
    destino.mkdir()
    assert pv._abrir_pacote(_pacote(tmp_path), str(destino)) == {"server_ip": "s"}
    for caso in (dict(ca_manifesto="0" * 64), dict(extra={"outro": b"x"})):
        d = tmp_path / ("y%d" % len(os.listdir(str(tmp_path))))
        d.mkdir()
        with pytest.raises(RuntimeError):
            pv._abrir_pacote(_pacote(tmp_path, **caso), str(d))
    d = tmp_path / "grande"
    d.mkdir()
    with pytest.raises(RuntimeError):
        pv._abrir_pacote(_pacote(tmp_path, pub=b"x" * (pv.MAX_MEMBRO + 1)), str(d))


def test_endereco_e_impressao_validados_antes_do_token(tmp_path):
    with pytest.raises(ValueError):
        pv.pedir_chave_publica("srv/../x", 8443, "t", "/ca")
    with pytest.raises(ValueError):
        pv.pedir_chave_publica("srv", 70000, "t", "/ca")
    cfg = tmp_path / "config.yaml"
    cfg.write_text(io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8").read())
    token = tmp_path / "t"
    token.write_text("tok")
    enviados = []
    args = pv.parser().parse_args(["init-agent", "--server", "srv", "--token-file", str(token),
                                   "--ca", str(cfg), "--fetch-pubkey", "--pubkey-sha256", "abc"])
    rc = pv.init_agent(args, pasta=str(tmp_path), saida=lambda *_a: None,
                       pedir=lambda *a: enviados.append(a))
    assert rc == pv.SAIDA_RECUSA and enviados == []


def test_agente_provisionado_so_muda_com_force(tmp_path):
    texto = io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8").read()
    (tmp_path / "config.yaml").write_text(pv.definir(texto, ["daemon", "auth_token"], "ja"))
    args = pv.parser().parse_args(["init-agent", "--server", "s", "--token-file", "/x",
                                   "--ca", "/y"])
    assert pv.init_agent(args, pasta=str(tmp_path), saida=lambda *_a: None,
                         pedir=lambda *a: b"") == pv.SAIDA_RECUSA


def test_pacote_exportado_com_membros_0600(tmp_path):
    pub, ca = tmp_path / "pub.pem", tmp_path / "ca.pem"
    pub.write_text("PUB")
    ca.write_text("CA")
    args = pv.parser().parse_args(["init-server", "--server-name", "s"])
    destino = str(tmp_path / "b.tar.gz")
    pv.exportar_pacote_do_agente(destino, str(pub), str(ca), "tok", args)
    with tarfile.open(destino) as tar:
        assert all(m.mode == 0o600 for m in tar.getmembers())


def test_spec_para_sem_btf_e_arquivos_no_lugar():
    spec = _fonte("sys-inspector.spec")
    build = spec.split("%build")[1].split("%install")[0]
    assert "exit 1" in build and "test -s src/probes/core/base_trace.bpf.o" in build
    assert "WARNING" not in build
    cenarios = spec.split("%files scenarios")[1].split("%changelog")[0]
    assert "config.yaml" not in cenarios and "sys-inspector.service" not in cenarios
    agente = spec.split("%files agent")[1].split("%files server")[0]
    assert "%{_unitdir}/sys-inspector.service" in agente
    base = spec.split("%files\n")[1].split("%files agent")[0]
    assert "%dir /etc/sys-inspector" in base
    assert "/etc/sys-inspector/config-agent.yaml" in agente
    assert "%pre agent" in spec and "\n%pre\n" not in spec


# ------------------------------------------------------------------------------
# Motor (AUD-125, AUD-126, AUD-130)
# ------------------------------------------------------------------------------
class _LibFalsa(object):
    """libbpf simulada: so o que o BackendCore chama nos casos abaixo."""

    def __init__(self, rc_poll=0):
        self.rc_poll = rc_poll

    def ring_buffer__poll(self, rb, ms):
        return self.rc_poll

    def bpf_map_lookup_elem(self, fd, chave, valor):
        return -errno.ENOENT


def test_poll_com_erro_sobe_e_interrupcao_nao():
    from src.probes.backend_core import BackendCore
    b = BackendCore(log=lambda *_a: None, objeto="/x", lib=_LibFalsa(-errno.EBADF))
    b._rings, b._fds = [1], {"si_perdidos": 3}
    with pytest.raises(OSError):
        b.sondar(10)
    b.lib.rc_poll = -errno.EINTR
    b.sondar(10)
    b.lib.rc_poll = 5
    b.sondar(10)


def test_contagem_da_comparacao_so_com_a_janela_aberta():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock = threading.RLock()
    m.secundario = object()
    m._contagem = {"principal": {}, "secundario": {}}
    m.em_janela = False
    m._contar("principal", "dns")
    assert m._contagem["principal"] == {}
    m.em_janela = True
    m._contar("principal", "dns")
    assert m._contagem["principal"] == {"dns": 1}


def test_descritor_do_execveat_com_sinal():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    assert E._com_sinal((1 << 64) - 100) == -100 and E._com_sinal(5) == 5


def test_cenario_com_buffer_novo_e_arquivo_sem_execucao():
    chaos = _fonte("tools/chaos_maker.sh")
    bloco = chaos.split("probe_f436_uring_uffd.py")[1].split("EOF")[0]
    assert bloco.index("def toca") < bloco.index("create_string_buffer(120)")
    assert "0o4644" in chaos and "0o4755" not in chaos


# ------------------------------------------------------------------------------
# Telas (AUD-128, AUD-129, UX-026, UX-027)
# ------------------------------------------------------------------------------
def test_numeros_tortos_do_banco_nao_quebram_a_tela():
    from src.exporters.tela_ocioso import cor_do_alarme, selo_do_ocioso, bloco_rede
    for quando in ("ontem", float("nan"), True, None):
        cor_do_alarme({"mudanca": "sumiu", "quando": quando}, 100)
    html = selo_do_ocioso({"uuid": "u", "heartbeat_em": float("inf"),
                           "sugestoes": [{}, {}]}, 100)
    assert "sem heartbeat" in html and "<b>2</b>" not in html
    assert "polyline" not in bloco_rede([(1, {"rede": {"TCP": {"inuse": float("nan")}}})])


def test_registro_de_acessos_sem_corrida_na_repeticao(tmp_path):
    from src.core.acessos import RegistroDeAcessos
    r = RegistroDeAcessos(str(tmp_path / "a.db"))
    fios = [threading.Thread(target=r.registrar,
                             args=("admin", "x", "/a", "abriu", "u", 1, 1000.0))
            for _ in range(20)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert r.conferir_cadeia() == (True, 1)


def test_data_sem_marcacao_no_seletor_e_na_lista_de_cenarios():
    srv = pytest.importorskip("src.controllers.server_controller")
    html = srv.seletor_de_comparacao("u", [{"id": 2, "timestamp": 1796000000},
                                           {"id": 1, "timestamp": 1795990000}])
    assert "&lt;span" not in html and "&lt;div" not in html
    assert "color:#4ec9b0" in html.split("<button")[1]
    assert '_esc(_fmt_datahora(c.get("created_at")))' not in _fonte(
        "src/controllers/server_controller.py")


def test_ajuda_do_calendario_abre_por_clique():
    from src.core.calendario import bolha, resumo_das_siglas
    b = bolha("Titulo", "texto")
    assert "alternarAjuda(this)" in b and "teclaAjuda(event, this)" in b
    assert "fechar-ajuda" in b
    r = resumo_das_siglas()
    assert "Como ler" in r and "Capturado" in r and "Coletado" in r
    srv = _fonte("src/controllers/server_controller.py")
    assert "r.left < 8" in srv


def test_cenario_encerrado_discreto_e_com_data():
    from src.core import cenario
    assert len(cenario._hora(1796000000)) == len("2026-12-01 00:00:00")
    est = {"estado": cenario.ENCERRADO, "inicio": 1796000000, "fim_previsto": 1796000090,
           "duracao": 90, "decorrido": 90, "restante": 0, "pedido_em": 1796000000}
    html = cenario.render_faixa(est, "u")
    assert "border:1px solid transparent" in html and "white-space:normal" in html
    ativo = dict(est, estado=cenario.ATIVO)
    assert "border:1px solid transparent" not in cenario.render_faixa(ativo, "u")


def test_retencao_explica_e_mostra_limites_em_palavras():
    from src.exporters.tela_ocioso import corpo_da_retencao, limites_legiveis
    assert limites_legiveis({"max_age_days": 90, "max_total_mb": 10240,
                             "max_per_agent": 500}) == "90 dias, 10 GB no total ou 500 por agente"
    html = corpo_da_retencao({"mode": "security", "por_tipo": {
        "full": {"politica": {"max_age_days": 90}, "auto": False}}})
    assert "Para que serve" in html and "L\u00e1pide" in html and "class='ret si-ordenavel'" in html
    assert "max_age_days=" not in html
