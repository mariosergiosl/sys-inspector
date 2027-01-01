# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_setid_varredura_parcial.py
# DESCRIPTION: [F-570] A setuid scan that stops at the time limit does not erase what was
#              already known, and the outcome says that it is incomplete until a scan ends.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src import detections
from src.core import i18n
from src.core.snapshot_diff import diff_snapshots
from src.core.textos_do_agente import motivo_do_coletor
from src.detections import Contexto
from src.detections import setid_fora_de_pacote as M

pytestmark = pytest.mark.skipif(os.name == "nt", reason="setuid bit needs a POSIX file system")

DIA = 24 * 3600
OPT, WWW = "/opt/a", "/var/www/.x"


def _arquivo(raiz, rel, modo=0o4755):
    cheio = os.path.join(str(raiz), rel.lstrip("/"))
    os.makedirs(os.path.dirname(cheio), exist_ok=True)
    with open(cheio, "w") as arq:
        arq.write("x")
    os.chmod(cheio, modo)
    return cheio


class Host(object):
    """A host with two folders to scan; alcance is how many of them fit in the time limit."""

    def __init__(self, raiz, estado, monkeypatch):
        self.raiz, self.estado, self.alcance, self.nao_lidas, self.varreduras = str(raiz), str(estado), 2, [], 0
        varrer = M.varrer

        def com_limite(contexto, teto=M.TETO_S):
            self.varreduras += 1
            contexto.pastas_nao_lidas.extend(self.nao_lidas)
            leituras = iter([0.0] * (1 + self.alcance) + [teto + 1] * 1000)
            return varrer(contexto, teto, relogio=lambda: next(leituras))
        monkeypatch.setattr(M, "PASTAS", ("/opt", "/var/www"))
        monkeypatch.setattr(M, "varrer", com_limite)
        monkeypatch.setattr(M, "_dono_de_pacote", lambda _arquivo: None)

    def captura(self, agora):
        """(targets, outcome of the collector, findings) of one capture, as the agent sends it."""
        desfecho = []
        achados, _inventario = detections.executar(
            Contexto(processos={}, raiz=self.raiz, estado_dir=self.estado, agora=agora), desfecho)
        nossos = [a.to_dict() for a in achados if "setid_fora_de_pacote" in a.coletor]
        item = [d for d in desfecho if "setid_fora_de_pacote" in d["coletor"]][0]
        self.payload = {"process_tree": {}, "findings": nossos, "collector_outcome": desfecho}
        return sorted(a["target"] for a in nossos), item, dict((a["target"], a) for a in nossos)


@pytest.fixture
def host(tmp_path, monkeypatch):
    raiz, estado = tmp_path / "raiz", tmp_path / "estado"
    estado.mkdir()
    _arquivo(raiz, OPT)
    _arquivo(raiz, WWW)
    return Host(raiz, estado, monkeypatch)


def test_completa_parcial_e_completa(host):
    alvos, item, _a = host.captura(1000.0)
    assert (alvos, item["situacao"]) == ([OPT, WWW], "concluido")

    host.alcance = 1
    alvos, item, achados = host.captura(1000.0 + DIA)
    assert alvos == [OPT, WWW] and item["situacao"] == "incompleto"
    assert "120 segundos" in item["motivo"] and "nao_lidas" not in item
    assert achados[WWW]["evidence"]["visto_em"] == "1970-01-01 00:16 UTC"
    assert "1970-01-01 00:16 UTC" in achados[WWW]["description"]
    assert "visto_em" not in achados[OPT]["evidence"] and "last saw it" not in achados[OPT]["description"]

    # The captures that use the state, until a scan ends.
    alvos, item, achados = host.captura(1000.0 + DIA + 60)
    assert host.varreduras == 2 and alvos == [OPT, WWW] and item["situacao"] == "incompleto"
    assert achados[WWW]["evidence"]["visto_em"] == "1970-01-01 00:16 UTC"

    # Another partial scan keeps the date of the one that saw the file.
    _alvos, item, achados = host.captura(1000.0 + DIA + M.NOVA_TENTATIVA_S)
    assert host.varreduras == 3 and achados[WWW]["evidence"]["visto_em"] == "1970-01-01 00:16 UTC"

    host.alcance = 2
    alvos, item, achados = host.captura(1000.0 + DIA + 2 * M.NOVA_TENTATIVA_S)
    assert host.varreduras == 4 and alvos == [OPT, WWW] and item["situacao"] == "concluido"
    assert "motivo" not in item and "visto_em" not in achados[WWW]["evidence"]


@pytest.mark.parametrize("sai", ["removido", "sem o bit", "virou pasta"])
@pytest.mark.parametrize("quando", ["antes da parcial", "depois da parcial"])
def test_o_que_saiu_do_host_sai_do_relatorio(host, sai, quando):
    host.captura(1000.0)
    host.alcance = 1
    if quando == "depois da parcial":
        assert host.captura(1000.0 + DIA)[0] == [OPT, WWW]
    cheio = os.path.join(host.raiz, WWW.lstrip("/"))
    if sai == "sem o bit":
        os.chmod(cheio, 0o755)
    else:
        os.remove(cheio)
    if sai == "virou pasta":
        os.mkdir(cheio)
    assert host.captura(1000.0 + DIA + 60)[0] == [OPT]


def test_arquivo_que_ganhou_dono_sai_na_captura_seguinte(host, monkeypatch):
    host.captura(1000.0)
    host.alcance = 1
    monkeypatch.setattr(M, "_dono_de_pacote", lambda arquivo: "pacote" if arquivo == WWW else None)
    assert host.captura(1000.0 + DIA)[0] == [OPT, WWW]
    assert host.captura(1000.0 + DIA + 60)[0] == [OPT]


def test_arquivo_que_ninguem_consegue_conferir_continua(host, monkeypatch):
    host.captura(1000.0)
    host.alcance = 1
    lstat = os.lstat

    def negado(caminho, *resto, **nomeados):
        if str(caminho).endswith(WWW):
            raise PermissionError(13, "Permission denied")
        return lstat(caminho, *resto, **nomeados)
    monkeypatch.setattr(M.os, "lstat", negado)
    assert host.captura(1000.0 + DIA)[0] == [OPT, WWW]


def test_primeira_varredura_parcial_nao_e_concluida(host):
    host.alcance = 1
    alvos, item, _a = host.captura(1000.0)
    assert alvos == [OPT] and item["situacao"] == "incompleto"


def test_limite_de_tempo_junto_com_pasta_nao_lida(host):
    host.captura(1000.0)
    host.alcance, host.nao_lidas = 1, ["/opt/fechada"]
    alvos, item, _a = host.captura(1000.0 + DIA)
    assert alvos == [OPT, WWW] and "nao_lidas" not in item
    assert "120 segundos" in item["motivo"] and "/opt/fechada" in item["motivo"]
    assert motivo_do_coletor(item, i18n.EN).endswith(
        "incomplete (the scan stopped at the limit of 120 seconds; folder(s) not read: /opt/fechada)")
    portugues = motivo_do_coletor(item, "pt-BR")
    assert "a varredura parou no limite de 120 segundos; pasta(s) n\xe3o lida(s): /opt/fechada" in portugues


def test_so_pasta_nao_lida_mantem_o_achado_dela_e_leva_a_lista_na_captura(host):
    """The list was left in the inventory of the modules and did not reach the outcome of the capture."""
    host.captura(1000.0)
    host.nao_lidas = ["/var/www"]
    varrer = M.varrer

    def sem_a_pasta(contexto, teto):
        arquivos, completa = varrer(contexto, teto)
        contexto.setid_total -= 1       # the file of that folder was not seen
        return [a for a in arquivos if not a["arquivo"].startswith("/var/www/")], completa
    M.varrer = sem_a_pasta          # monkeypatch of the fixture puts the original back
    alvos, item, achados = host.captura(1000.0 + DIA)
    assert alvos == [OPT, WWW] and item["nao_lidas"] == ["/var/www"]
    assert achados[WWW]["evidence"]["visto_em"] == "1970-01-01 00:16 UTC"


def test_comparacao_nao_da_por_sumido_o_que_a_varredura_nao_alcancou(host):
    """Without the state (a new agent folder), only the outcome can say that the file was not looked for."""
    host.captura(1000.0)
    antes = host.payload
    os.remove(os.path.join(host.estado, "deteccao_setid_fora_de_pacote.json"))
    host.alcance = 1
    host.captura(1000.0 + DIA)
    diferenca = diff_snapshots(antes, host.payload)["findings"]
    assert not diferenca["gone"]
    assert [a["target"] for a in diferenca["unchecked"]] == [WWW]


@pytest.mark.parametrize("quantos,no_relatorio,trechos", [
    (50, 50, []),
    (60, 50, ["60 achados, no relatorio so os primeiros 50"]),
    (510, 50, ["10 arquivos com o bit sem conferir o pacote: ja havia 500 fora de pacote", "500 achados"]),
])
def test_corte_de_quantidade_aparece_no_desfecho(host, monkeypatch, quantos, no_relatorio, trechos):
    arquivos = [{"arquivo": _arquivo(host.raiz, "/opt/m/%03d" % n)[len(host.raiz):], "setuid": True}
                for n in range(quantos)]
    monkeypatch.setattr(M, "varrer", lambda contexto, teto: (arquivos, True))
    for agora in (1000.0, 1060.0):
        alvos, item, _a = host.captura(agora)
        assert len(alvos) == no_relatorio
        assert item["situacao"] == ("incompleto" if trechos else "concluido")
        assert all(t in item["motivo"] for t in trechos)
        if trechos:
            assert "only the first 50 in the report" in motivo_do_coletor(item, i18n.EN)


@pytest.mark.parametrize("calado", [False, True])
def test_achado_mantido_tem_o_texto_nos_dois_idiomas(calado):
    texto = (M.DESCRICAO_CALADO if calado else M.DESCRICAO) + M.MANTIDO % "2026-12-29 10:00 UTC"
    portugues = i18n.traduzir_frase(texto, "pt-BR")
    assert portugues.startswith("Este arquivo tem o bit") and "2026-12-29 10:00 UTC" in portugues
    assert "last saw it" not in portugues


# ------------------------------------------------------------------------------
# [F-571] WHAT COMES FIRST WHEN A LIMIT CUTS
# ------------------------------------------------------------------------------
def _donos(monkeypatch, dono):
    """The owner of each path as the test says it, without being root."""
    def ajusta(st, caminho):
        uid = dono(caminho.replace(os.sep, "/"))
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, 1, uid, uid) + tuple(st)[6:10])
    lstat = os.lstat
    varrer = os.scandir

    class Entrada(object):
        def __init__(self, entrada):
            self.entrada, self.name, self.path = entrada, entrada.name, entrada.path

        def inode(self):
            return self.entrada.inode()

        def stat(self, follow_symlinks=True):
            return ajusta(self.entrada.stat(follow_symlinks=follow_symlinks), self.path)

    class Pasta(object):
        def __init__(self, pasta):
            self.entradas = varrer(pasta)

        def __iter__(self):
            return (Entrada(e) for e in self.entradas)

        def __enter__(self):
            return iter(self)

        def __exit__(self, *_erro):
            self.entradas.close()
    monkeypatch.setattr(M.os, "lstat", lambda c: ajusta(lstat(c), str(c)))
    monkeypatch.setattr(M.os, "scandir", Pasta)


def test_usuario_com_600_arquivos_nao_empurra_o_do_root(host, monkeypatch):
    """The files of the user come first in the folder order, and there are more than the ceiling."""
    for n in range(600):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n)
    _arquivo(host.raiz, "/var/www/zz/doroot")
    _donos(monkeypatch, lambda c: 1000 if "/opt/ana" in c else 0)
    perguntas = []
    monkeypatch.setattr(M, "_dono_de_pacote", lambda a: perguntas.append(a))
    host.alcance = 100
    alvos, item, _a = host.captura(1000.0)
    assert "/var/www/zz/doroot" in alvos and OPT in alvos and len(alvos) == M.MAX_ACHADOS
    assert "sem conferir o pacote" in item["motivo"] and len(perguntas) == M.MAX_GUARDADOS


def test_pasta_do_usuario_fica_para_depois_das_do_root(host, monkeypatch):
    """The time ends in the folders of the user, after every folder of root was read."""
    for n in range(30):
        _arquivo(host.raiz, "/opt/ana/d%02d/x" % n)
    _donos(monkeypatch, lambda c: 1000 if "/opt/ana" in c else 0)
    host.alcance = 5
    alvos, item, _a = host.captura(1000.0)
    assert WWW in alvos and OPT in alvos and "parou no limite" in item["motivo"]


def test_pasta_grande_lida_em_lotes(host, monkeypatch):
    monkeypatch.setattr(M, "LOTE", 7)
    for n in range(30):
        _arquivo(host.raiz, "/opt/b%02d" % n)
    host.alcance = 100
    assert len(host.captura(1000.0)[0]) == 32


def test_limite_padrao_cabe_num_host_comum():
    assert M.TETO_S >= 2 * 46


# ------------------------------------------------------------------------------
# [F-576] MEMORY WHILE THE DISK IS READ
# ------------------------------------------------------------------------------
def _so_ana(caminho):
    return 1000 if "/ana" in caminho else 0


def test_arquivos_do_usuario_alem_do_teto_so_sao_contados(host, monkeypatch):
    monkeypatch.setattr(M, "MAX_LIDOS", 20)
    for n in range(90):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n)
    _arquivo(host.raiz, "/var/www/zz/doroot")
    _donos(monkeypatch, _so_ana)
    host.alcance = 1000
    ctx = Contexto(processos={}, raiz=host.raiz, estado_dir=host.estado, agora=1000.0)
    arquivos, completa = M.varrer(ctx)
    assert completa and len(arquivos) == 20 and ctx.setid_total == 93
    assert set(a["arquivo"] for a in arquivos if a["uid"] == 0) == {OPT, WWW, "/var/www/zz/doroot"}
    alvos, item, _a = host.captura(1000.0)
    assert {OPT, WWW, "/var/www/zz/doroot"} <= set(alvos)
    assert item["situacao"] == "incompleto" and "93 arquivos com o bit no host, analisados so 20" in item["motivo"]


def test_a_lista_nunca_passa_de_duas_vezes_o_teto(host, monkeypatch):
    monkeypatch.setattr(M, "MAX_LIDOS", 20)
    maior, junta = [0], M._Achados.junta

    def medida(self, st, rel):
        junta(self, st, rel)
        maior[0] = max(maior[0], len(self.itens))
    monkeypatch.setattr(M._Achados, "junta", medida)
    for n in range(200):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n)
    host.alcance = 1000
    host.captura(1000.0)
    assert 0 < maior[0] < 40


def test_links_para_um_arquivo_do_root_nao_tiram_os_outros_do_root(host, monkeypatch):
    """With protected_hardlinks=0 a common user makes links to a setuid file of root: same owner, other names."""
    monkeypatch.setattr(M, "MAX_LIDOS", 12)
    for n in range(50):
        os.makedirs(os.path.join(host.raiz, "opt/ana"), exist_ok=True)
        os.link(os.path.join(host.raiz, "opt/a"), os.path.join(host.raiz, "opt/ana/l%02d" % n))
    _arquivo(host.raiz, "/var/www/zz/doroot")
    lstat = os.lstat

    def _st(caminho):
        st = lstat(caminho)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0) + tuple(st)[6:10])
    achados = M._Achados()
    for rel in ["/opt/a"] + ["/opt/ana/l%02d" % n for n in range(50)] + [WWW, "/var/www/zz/doroot"]:
        achados.junta(_st(os.path.join(host.raiz, rel.lstrip("/"))), rel)
    nomes = [a["arquivo"] for a in achados.primeiros()]
    assert sorted(nomes[:3]) == sorted([OPT, WWW, "/var/www/zz/doroot"])
    assert len(nomes) == 12 and achados.total == 53


@pytest.mark.parametrize("modo,uid,gid,do_root", [
    ("0o4755", 0, 0, True), ("0o4755", 0, 100, True), ("0o2755", 1000, 0, True),
    # A setuid file of the user created in a folder of group root gives no power of root.
    ("0o4755", 1000, 0, False), ("0o4755", 1000, 1000, False)])
def test_o_que_da_os_poderes_do_root(modo, uid, gid, do_root):
    assert M._do_root({"modo": modo, "uid": uid, "gid": gid, "arquivo": "/x"}) is do_root


def test_arquivo_conhecido_fora_do_teto_continua_enquanto_existir(host, monkeypatch):
    """A file of the user already in the report, then hundreds of others read before it."""
    conhecido = _arquivo(host.raiz, "/opt/ana/zz/antigo")
    _donos(monkeypatch, _so_ana)
    host.alcance = 10000
    assert "/opt/ana/zz/antigo" in host.captura(1000.0)[0]
    monkeypatch.setattr(M, "MAX_LIDOS", 60)
    for n in range(200):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n)
    alvos, item, _a = host.captura(1000.0 + DIA)
    assert "/opt/ana/zz/antigo" in alvos and item["situacao"] == "incompleto"
    os.remove(conhecido)
    assert "/opt/ana/zz/antigo" not in host.captura(1000.0 + 2 * DIA)[0]


def test_arquivo_conhecido_sem_consulta_ao_pacote_continua(host, monkeypatch):
    """[F-576] Seen by the scan and not asked about, because there were enough others: it left the report."""
    _arquivo(host.raiz, "/var/www/ana/antigo")
    _donos(monkeypatch, _so_ana)
    host.alcance = 10000
    assert "/var/www/ana/antigo" in host.captura(1000.0)[0]
    monkeypatch.setattr(M, "MAX_GUARDADOS", 30)
    for n in range(100):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n)
    alvos, _item, achados = host.captura(1000.0 + DIA)
    assert "/var/www/ana/antigo" in alvos
    assert "visto_em" not in achados["/var/www/ana/antigo"]["evidence"]     # this scan did see it


def test_fila_de_pastas_do_usuario_tem_teto_e_a_do_root_nao(host, monkeypatch):
    monkeypatch.setattr(M, "MAX_FILA", 40 * (M.PESO_DA_PASTA + 80))
    monkeypatch.setattr(M, "MAX_FILA_DONO", 20 * (M.PESO_DA_PASTA + 80))
    for n in range(100):
        os.makedirs(os.path.join(host.raiz, "opt/ana/d%03d" % n))
        os.makedirs(os.path.join(host.raiz, "opt/zz/r%03d" % n))
    _arquivo(host.raiz, "/opt/zz/r099/doroot")
    os.chmod(os.path.join(host.raiz, "opt/zz"), 0o1777)      # read in the second part, owner root
    _donos(monkeypatch, _so_ana)
    host.alcance = 10000
    alvos, item, _a = host.captura(1000.0)
    assert "/opt/zz/r099/doroot" in alvos
    assert item["situacao"] == "incompleto" and "pastas de usuario comum sem ler" in item["motivo"]


def test_pasta_enorme_de_um_usuario_nao_atrasa_a_dos_outros(host, monkeypatch):
    """One batch for each owner in turn: the time ends in the folder with more files."""
    monkeypatch.setattr(M, "LOTE", 5)
    for n in range(100):
        _arquivo(host.raiz, "/opt/ana/f%03d" % n, 0o644)
    _arquivo(host.raiz, "/var/www/beto/x")
    _donos(monkeypatch, lambda c: 1000 if "/ana" in c else 1001 if "/beto" in c else 0)
    host.alcance = 12
    alvos, item, _a = host.captura(1000.0)
    assert "/var/www/beto/x" in alvos and "parou no limite" in item["motivo"]


@pytest.mark.parametrize("abertas", [0, 64])
def test_nada_se_perde_com_muitas_pastas_grandes(host, monkeypatch, abertas):
    monkeypatch.setattr(M, "LOTE", 3)
    monkeypatch.setattr(M, "MAX_ABERTAS", abertas)
    esperado = {OPT, WWW}
    for p in range(8):
        for n in range(5):
            esperado.add("/opt/ana/p%d/s/f%d" % (p, n))
            _arquivo(host.raiz, "/opt/ana/p%d/s/f%d" % (p, n))
            _arquivo(host.raiz, "/opt/ana/p%d/n%d" % (p, n), 0o644)
    _donos(monkeypatch, _so_ana)
    host.alcance = 10000
    alvos, item, _a = host.captura(1000.0)
    assert set(alvos) == esperado and item["situacao"] == "concluido"


def test_configuracao_distribuida_nao_encurta_o_limite():
    """The configuration of a new installation had the old limit written, which wins over the one of the code."""
    import yaml
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "conf", "config.yaml")) as arq:
        cfg = yaml.safe_load(arq)["detections"]
    assert (cfg["setid_scan_timeout_s"], cfg["setid_scan_interval_s"]) == (M.TETO_S, M.INTERVALO_S)


def test_pastas_do_mesmo_dono_na_ordem_declarada(host, monkeypatch):
    """The time ends after one folder: it is the first of PASTAS, also when a common user owns them all."""
    _donos(monkeypatch, lambda c: 1000)
    host.alcance = 1
    assert host.captura(1000.0)[0] == [OPT]
