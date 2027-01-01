# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_modulos_do_kernel.py
# DESCRIPTION: [F-579] Load after the boot and module outside any package, each with its proof.
#
#              Until 2.0.3 the date of /sys/module/<name> was the load time. On 2026-12-29,
#              dropping the cache of the kernel gave every module of a host the date of now,
#              and one finding of late load each, with nothing loaded.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.collectors import integrity, modulos_do_kernel as K, rootkit
from src.core import i18n
from src.core.textos_do_agente import descricao_do_modulo
from src.detections import Contexto
from tests.test_rootkit import BOOT, _escreve, _host, _linha_modulo

FORA = "carregado fora do boot"


class Host(object):
    """Synthetic host with captures in sequence, over the same state folder."""

    def __init__(self, tmpdir):
        self.raiz, self.estado = str(tmpdir.mkdir("raiz")), str(tmpdir.mkdir("estado"))

    def captura(self, modulos, quando, boot_id="b1", data=None, entre=None, processos=None, btime=BOOT):
        pasta = os.path.join(self.raiz, "sys", "module")
        for nome in os.listdir(pasta) if os.path.isdir(pasta) else []:
            if os.path.exists(os.path.join(pasta, nome, "initstate")):
                os.unlink(os.path.join(pasta, nome, "initstate"))
        _host(self.raiz, "".join(_linha_modulo(m) for m in modulos),
              dict((m, ("live", data or BOOT + 5)) for m in modulos), btime=btime)
        _escreve(os.path.join(self.raiz, "proc/uptime"), "%d.0 1.0\n" % (quando - btime))
        _escreve(os.path.join(self.raiz, "proc/sys/kernel/random/boot_id"), boot_id + "\n")
        achados = rootkit.collect_rootkit(self.raiz, agora=quando, entre_capturas=entre, contexto=Contexto(
            processos=processos, estado_dir=self.estado))
        return dict((a.title.split(": ")[1], a) for a in achados if FORA in a.title)


def _evento(*quem):
    return {"registros": [{"tipo": "M", "ts": BOOT + 1010, "pid": p, "comm": c} for p, c in quem]
            + [{"tipo": "U", "ts": BOOT + 1010, "pid": 9, "comm": "rm"}]}


@pytest.fixture
def host(tmpdir):
    return Host(tmpdir)


def test_cache_liberado_sem_modulo_novo_nao_e_carga(host):
    """FAILS on 9d43442: each module of the host became a finding."""
    assert host.captura(["xfs", "dummy"], BOOT + 1000) == {}
    assert host.captura(["xfs", "dummy"], BOOT + 2000, data=BOOT + 1990) == {}


def test_primeira_captura_longe_do_boot_nao_gera_onda(host):
    """FAILS on 9d43442. The same for the first capture after an upgrade: there is no state yet."""
    assert host.captura(["xfs", "dummy"], BOOT + 90000, data=BOOT + 80000) == {}


def test_modulo_ausente_antes_e_presente_agora(host):
    host.captura(["xfs"], BOOT + 1000)
    # root gives the folder the date of the boot: the comparison does not read it.
    achado = host.captura(["xfs", "tarde"], BOOT + 1030, data=BOOT + 1)["tarde"]
    assert achado.severity == "Low" and "nao registrou quem carregou" in achado.description
    assert "loaded_at" not in achado.evidence and achado.evidence["absent_at"] < achado.evidence["present_at"]
    # Stays while it is loaded, with the same instants, and leaves when unloaded.
    depois = host.captura(["xfs", "tarde"], BOOT + 1060)["tarde"]
    assert depois.evidence == achado.evidence and depois.description == achado.description
    assert host.captura(["xfs"], BOOT + 1090) == {} == host.captura(["xfs"], BOOT + 1120)
    assert list(host.captura(["xfs", "tarde"], BOOT + 1150)) == ["tarde"]


def test_um_modulo_novo_e_evento_e_ligacao_provavel(host):
    host.captura(["xfs"], BOOT + 1000)
    achado = host.captura(["xfs", "tarde"], BOOT + 1030, entre=_evento((42, "modprobe")))["tarde"]
    assert "modprobe (PID 42, " in achado.description and "provavel, nao confirmada" in achado.description
    assert achado.evidence["module_loads_seen"] == ["modprobe (PID 42, %s)" % K._data(BOOT + 1010)]


def test_varios_modulos_novos_sao_candidatos(host):
    host.captura(["xfs"], BOOT + 1000)
    achados = host.captura(["xfs", "a", "b"], BOOT + 1030, processos={7: {
        "pid": 7, "exe_path": "/usr/bin/kmod", "kernel_module_loads": 2}})
    assert sorted(achados) == ["a", "b"]
    for achado in achados.values():
        assert "kmod (PID 7)" in achado.description and "Candidatos, os modulos novos do intervalo: a, b." in \
            achado.description and "provavel" not in achado.description


def test_a_sonda_que_da_o_nome_liga_cada_modulo_ao_programa(host):
    """[F-797] FAILS on 8be973e: every module of the interval was a candidate of every program."""
    host.captura(["xfs"], BOOT + 1000)
    registros = [{"tipo": "M", "ts": BOOT + 1010, "pid": 5, "comm": "sudo", "uid": 1000, "marcas": 0},
                 {"tipo": "M", "ts": BOOT + 1011, "pid": 6, "comm": "modprobe", "marcas": 8},
                 {"tipo": "M", "ts": BOOT + 1011, "pid": 6, "comm": "modprobe", "marcas": 40, "arquivo": "a"},
                 {"tipo": "M", "ts": BOOT + 1012, "pid": 7, "comm": "insmod", "marcas": 40, "arquivo": "b"}]
    achados = host.captura(["xfs", "a", "b"], BOOT + 1030, entre={"registros": registros})
    assert achados["a"].evidence["module_loads_seen"] == ["modprobe (PID 6, %s)" % K._data(BOOT + 1011)]
    assert "registrou a carga deste modulo por insmod (PID 7, " in achados["b"].description
    assert "recorded the load of this module by insmod" in i18n.traduzir_frase(achados["b"].description, i18n.EN)


def test_programas_da_carga_tem_limite():
    eventos = [{"ts": i, "pid": i, "comm": "x"} for i in range(1, K.MAX_PROGRAMAS + 8)]
    programas = K._programas(eventos)
    assert len(programas) == K.MAX_PROGRAMAS + 1 and programas[-1] == "(+7)"


def test_evento_sem_modulo_novo_nao_acusa(host):
    """The probe does not give the name: without a comparison there is nothing to accuse."""
    assert host.captura(["xfs"], BOOT + 1000, entre=_evento((42, "modprobe"))) == {}
    assert host.captura(["xfs"], BOOT + 1030, entre=_evento((42, "modprobe"))) == {}


def test_reboot_entre_capturas_comeca_de_novo(host):
    host.captura(["xfs"], BOOT + 1000)
    assert "tarde" in host.captura(["xfs", "tarde"], BOOT + 1030)
    assert host.captura(["xfs", "tarde", "outro"], BOOT + 9000, boot_id="b2", btime=BOOT + 8000) == {}


def test_captura_durante_o_boot_e_so_ponto_de_partida(host):
    host.captura(["xfs"], BOOT + 60)
    assert host.captura(["xfs", "udev_tarde"], BOOT + 400) == {}
    assert list(host.captura(["xfs", "udev_tarde", "z"], BOOT + 430)) == ["z"]


def test_lista_vazia_nao_apaga_o_ponto_de_partida(host):
    host.captura(["xfs"], BOOT + 1000)
    assert host.captura([], BOOT + 1030) == {}
    assert host.captura(["xfs"], BOOT + 1060) == {}


def test_linha_do_modulo_marcado_diz_o_que_se_sabe(host):
    host.captura(["xfs"], BOOT + 1000)
    _escreve(os.path.join(host.raiz, "sys/module/tarde/taint"), "OE\n")
    _escreve(os.path.join(host.raiz, "proc/sys/kernel/tainted"), "12288\n")
    provas = {"tarde": {"ausente_em": BOOT + 1000, "presente_em": BOOT + 1030}}
    linha = rootkit._camada_taint(host.raiz, provas)[0].evidence["modulos_com_a_marca"][0]
    assert linha.startswith("tarde [O, E]; apareceu entre as capturas de ")
    assert "appeared between the captures of" in descricao_do_modulo(linha, i18n.EN)


# ------------------------------------------------------------------------------
# OUTSIDE ANY PACKAGE
# ------------------------------------------------------------------------------
MODINFO = """filename:       /lib/modules/6/kernel/xfs.ko.zst
license:        GPL
srcversion:     AAAA
signer:         SUSE
sig_key:        11:22
filename:       /lib/modules/6/misc/vbox-guest.ko
srcversion:     BBBB
name:
filename:       (builtin)
srcversion:     ZZZZ
"""


def _situacao(nomes, memoria=None, donos=None, conhecidos=None, perguntados=None):
    def donos_de(arquivos):
        (perguntados if perguntados is not None else []).extend(arquivos)
        return dict((a, (donos or {}).get(a, "kernel-default")) for a in arquivos)
    return K.procedencia(nomes, memoria or {}, K.fichas(MODINFO), conhecidos or {}, donos_de)


def test_leitura_do_modinfo_de_varios():
    assert K.fichas(MODINFO) == {
        "xfs": {"arquivo": "/lib/modules/6/kernel/xfs.ko.zst", "srcversion": "AAAA", "signer": "SUSE"},
        "vbox_guest": {"arquivo": "/lib/modules/6/misc/vbox-guest.ko", "srcversion": "BBBB", "signer": ""}}
    assert K.fichas(None) == {}


def test_situacoes_do_modulo():
    situacao, _m = _situacao(["xfs", "vbox_guest", "de_tmp"], {"xfs": "AAAA"},
                             {"/lib/modules/6/misc/vbox-guest.ko": None})
    assert situacao == {"xfs": "pacote", "vbox_guest": "fora", "de_tmp": "sem_arquivo"}
    assert _situacao(["xfs"], {"xfs": "outro"})[0] == {"xfs": "difere"}
    assert _situacao(["xfs"], donos={"/lib/modules/6/kernel/xfs.ko.zst": False})[0] == {"xfs": "sem_resposta"}


def test_arquivo_ja_conferido_nao_e_perguntado_de_novo():
    perguntados = []
    _s, conhecidos = _situacao(["xfs"], {"xfs": "AAAA"}, perguntados=perguntados)
    assert _situacao(["xfs"], {"xfs": "AAAA"}, conhecidos=conhecidos, perguntados=perguntados)[0] == {"xfs": "pacote"}
    assert len(perguntados) == 1
    _situacao(["xfs"], {}, conhecidos=conhecidos, perguntados=perguntados)
    assert len(perguntados) == 2


def test_fora_de_pacote_e_acusado_sem_a_data():
    """FAILS on 9d43442: only a module with a late date had its package checked."""
    situacao = {"xfs": "pacote", "vbox_guest": "fora", "de_tmp": "sem_arquivo", "novo": "difere", "x": "sem_resposta"}
    ficha = dict(K.fichas(MODINFO), novo={"arquivo": "/lib/modules/6/novo.ko", "srcversion": "C", "signer": "S"})
    achados = dict((a.target, a) for a in K.achados_fora_de_pacote(situacao, ficha, lambda _a: "ab12"))
    assert sorted(achados) == ["kmod:de_tmp", "kmod:novo", "kmod:vbox_guest"]
    assert set(a.severity for a in achados.values()) == {"Medium"}
    assert achados["kmod:vbox_guest"].evidence == {
        "module": "vbox_guest", "owned_by_package": False, "file": "/lib/modules/6/misc/vbox-guest.ko",
        "sha256": "ab12", "signer": "sem assinatura"}


def _achados(situacao):
    achados = K.achados_fora_de_pacote(situacao, {})
    grupo = [a for a in achados if a.target == "kernel"]
    return grupo[0] if grupo else None, sorted(a.target[5:] for a in achados if a.target != "kernel")


def _de(qual, quantos, letra="m"):
    return dict(("%s%d" % (letra, i), qual) for i in range(quantos))


def test_kernel_compilado_no_host_e_um_achado_so():
    grupo, proprios = _achados(_de("fora", 60))
    assert grupo.title.endswith(": 60") and "nenhum pacote possui: 60;" in grupo.description and proprios == []
    assert _achados({"a": "fora", "b": "fora"})[1] == [] and _achados({"xfs": "pacote"}) == (None, [])


@pytest.mark.parametrize("qual,chave,texto", [
    ("sem_arquivo", "without_file", "Sem arquivo em /lib/modules: 57; causa provavel, o pacote do kernel em uso foi "
     "removido"), ("difere", "differ_from_file", "em disco: 57; causa provavel, o pacote foi atualizado")])
def test_kernel_removido_ou_atualizado_sem_reboot(qual, chave, texto):
    """FAILS on d97a8c9: the finding blamed a kernel built on the host."""
    grupo, proprios = _achados(dict(_de(qual, 57), **_de("pacote", 3, "p")))
    assert texto in grupo.description and "nenhum pacote possui: 0;" in grupo.description
    assert list(grupo.evidence) == [chave] and proprios == []


@pytest.mark.parametrize("qual", ["sem_arquivo", "difere"])
def test_modulo_fora_de_pacote_nao_some_no_grupo(qual):
    """FAILS on d97a8c9: with more than 20, every module went into the same list."""
    grupo, proprios = _achados(dict(_de(qual, 57), vboxsf="fora"))
    assert grupo.title.endswith(": 57") and proprios == ["vboxsf"] and "vboxsf" not in str(grupo.evidence)
    # One loaded from /tmp while the rest was updated: another situation, a finding of its own.
    outro = {"sem_arquivo": "difere", "difere": "sem_arquivo"}[qual]
    assert _achados(dict(_de(qual, 57), de_tmp=outro, vboxsf="fora"))[1] == ["de_tmp", "vboxsf"]


@pytest.mark.parametrize("qual,quantos,chave", [("sem_arquivo", 90, "without_file"), ("difere", 90, "differ_from_file"),
                                                ("fora", 41, "outside_packages")])
def test_evidencia_do_grupo_traz_todos_os_nomes(qual, quantos, chave):
    """FAILS on b781e62: the list stopped at 40 names, and "zmau" was in no finding."""
    nomes = dict(_de(qual, quantos), zmau=qual)
    grupo, proprios = _achados(nomes)
    assert grupo.evidence[chave].split(", ") == sorted(nomes) and proprios == []
    from src.exporters.html_report import _texto_evidencia
    assert _texto_evidencia(grupo.evidence[chave]).endswith(", zmau")


def test_muitas_cargas_no_intervalo_ficam_todas_na_evidencia():
    """FAILS on b781e62: 40 candidates and 5 programs were kept, without saying so."""
    base, _p = K.cargas_tardias({}, ["xfs"], 1000, "b", True)
    base, _p = K.cargas_tardias(base, ["xfs"], 2000, "b", True)
    novos = ["m%02d" % i for i in range(60)] + ["zmau"]
    eventos = [{"ts": 2500, "pid": 100 + i, "comm": "modprobe"} for i in range(61)]
    _e, provas = K.cargas_tardias(base, ["xfs"] + novos, 3000, "b", True, eventos)
    achado = K.achado_de_carga("zmau", provas["zmau"])
    assert len(provas) == 61 and achado.evidence["new_modules_in_interval"] == sorted(novos)
    assert len(achado.evidence["module_loads_seen"]) == 61 and achado.description.count("(+21)") == 2


def test_teto_de_achados_proprios():
    todos = dict(_de("fora", 18, "f"), **dict(_de("sem_arquivo", 4, "s"), **_de("pacote", 9, "p")))
    grupo, proprios = _achados(todos)
    assert len(proprios) == 18 and sorted(grupo.evidence) == ["without_file"]
    assert len(_achados(dict(_de("fora", 21), p="pacote"))[1]) == 0


def _conferir(monkeypatch, texto, donos, caminhos=None):
    monkeypatch.setattr(rootkit, "_modinfo_de_todos", lambda _n: texto)
    monkeypatch.setattr(rootkit, "_caminho_do_ko", lambda n: (caminhos or {}).get(n))
    monkeypatch.setattr(rootkit, "_donos", lambda arquivos: dict((a, donos) for a in arquivos))
    falhas = []
    return rootkit._fora_de_pacote({"xfs": {}, "vbox_guest": {}}, "", {}, falhas)[0], falhas


@pytest.mark.parametrize("texto,donos,falha", [(None, {}, "modinfo"), (MODINFO, False, "rpm/dpkg")])
def test_o_que_nao_foi_conferido_e_dito_e_nao_acusa(monkeypatch, texto, donos, falha):
    achados, falhas = _conferir(monkeypatch, texto, donos)
    assert achados == [] and len(falhas) == 1 and falhas[0].startswith("sem resposta de: " + falha)
    assert i18n._valor_no_idioma(falhas[0], "en", 0).startswith("no answer from: ")


def test_pasta_do_kernel_em_uso_removida(monkeypatch):
    """modinfo runs and finds nothing: it is an answer, and the finding gives the probable cause."""
    achados, falhas = _conferir(monkeypatch, "", "p")
    assert [a.title for a in achados] == ["Modulos de kernel fora de pacote: 2"] and falhas == []


def test_arquivo_que_o_modinfo_nao_descreve_ainda_tem_pacote(monkeypatch):
    arquivos = {"xfs": "/lib/x.ko", "vbox_guest": "/lib/v.ko"}
    assert _conferir(monkeypatch, "", "kernel", arquivos) == ([], [])


def test_dono_do_pacote_sem_resposta_e_diferente_de_nenhum(monkeypatch):
    integrity.clear_cache()
    monkeypatch.setattr(rootkit.shutil, "which", lambda _n: "/usr/bin/x")
    monkeypatch.setattr(integrity, "preparar_donos", lambda _a: None)
    monkeypatch.setattr(integrity, "_run", lambda c, a=None: (integrity.RC_SEM_RESPOSTA, ""))
    monkeypatch.setattr(integrity.os.path, "exists", lambda _p: True)
    assert rootkit._donos(["/lib/x.ko"]) == {"/lib/x.ko": False}
    integrity.clear_cache()


def test_agente_em_conteiner_nao_pergunta_pelo_pacote(monkeypatch, tmpdir):
    chamadas = []
    monkeypatch.setattr(rootkit, "_fora_de_pacote", lambda *a: chamadas.append(a) or ([], {}))
    for conteiner in ("abc", None):
        contexto = Contexto(estado_dir=str(tmpdir), conteiner_do_agente=conteiner)
        rootkit._camadas_de_modulo({"xfs": {}}, "", BOOT, contexto, None, [])
    assert len(chamadas) == 1


def test_textos_nas_duas_linguas(host):
    host.captura(["xfs"], BOOT + 1000)
    achados = [host.captura(["xfs", "t"], BOOT + 1030)["t"]]
    host.captura(["xfs"], BOOT + 1060)
    achados.append(host.captura(["xfs", "t"], BOOT + 1090, entre=_evento((4, "insmod")))["t"])
    host.captura(["xfs"], BOOT + 1120)
    achados.append(host.captura(["xfs", "t", "u"], BOOT + 1150, entre=_evento((4, "insmod"), (5, "kmod")))["t"])
    situacao = {"vbox_guest": "fora", "xfs": "difere", "de_tmp": "sem_arquivo", "ok": "pacote"}
    achados += K.achados_fora_de_pacote(situacao, K.fichas(MODINFO))
    achados += K.achados_fora_de_pacote(_de("sem_arquivo", 9), {})
    for achado in achados:
        for texto in (achado.title, achado.description, achado.recommendation):
            ingles, portugues = (i18n.traduzir_frase(texto, lingua) for lingua in ("en", "pt-BR"))
            assert " the " in " %s " % ingles.lower() or "Kernel module" in ingles, texto
            assert portugues != texto and i18n.sem_acento(portugues) == texto, texto
