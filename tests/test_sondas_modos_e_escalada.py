# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sondas_modos_e_escalada.py
# DESCRIPTION: Probe modes between captures and escalation (F-241, C-155,
#              C-174, C-026, C-130). Decision of 2026-11-24: three modes
#              (captura, hibrido, continuo), hybrid with escalation by trigger,
#              each new finding of an escalation capture triggers the next one,
#              within limits (minimum interval, chain length, chain window).
#
#              The kernel side (si_nivel map, I/O summed in io_soma) was
#              measured on the .161 host, kernel 6.4 (recorded in the backlog,
#              item F-241); here
#              the rules, the limits, the agent decisions, the timeline, the
#              alert and the report are measured on the real code.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import io
import logging
import os
import re
import sys
import threading

import pytest

from src.core import i18n, textos_ilegiveis
from src.core import vigilancia as V
from src.core.identidade_do_programa import identidade

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# SI_M_* of src/probes/core/common.h.
M_PRIVILEGIADO, M_CAP_SETUID, M_DO_KERNEL, M_PERMITIDO, M_PROG_SETUID, M_ACEITO = 1, 2, 4, 8, 16, 32


def _reg(tipo, comm="x", arquivo="", uid=1000, **extra):
    return V.registro_do_evento(tipo, 10, 1, uid, comm, arquivo, agora=100.0, **extra)


# ------------------------------------------------------------------------------
# Mode and rules
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("config, esperado", [
    ({}, "hibrido"), ({"daemon": {"probe_mode": "CAPTURA"}}, "captura"),
    ({"daemon": {"probe_mode": "continuo"}}, "continuo"),
    ({"daemon": {"probe_mode": "outro"}}, "hibrido"),
])
def test_modo_da_config(config, esperado):
    assert V.modo_da_config(config) == esperado


@pytest.mark.parametrize("registro, regra", [
    (_reg("M", "insmod", "x.ko", uid=0), "modulo_de_kernel"),
    (_reg("K", uid=0), "kexec"),
    (_reg("P", "gdb", pid_alvo=1), "memoria_alheia"),
    (_reg("S", "bash", uid_novo=0), "root_sem_trocador"),
    (_reg("S", "sudo", uid_novo=0), "root_sem_trocador"),      # the name proves nothing (F-593)
    (_reg("S", "bash", uid=0, uid_novo=0), None),  # was already root
    (_reg("S", "bash", uid_novo=1001), None),  # did not become root
    (_reg("E", "x", "/tmp/.a/x"), "executavel_inseguro"),
    (_reg("E", "x", "/dev/shm/x"), "executavel_inseguro"),
    (_reg("E", "useradd", "/usr/sbin/useradd"), "conta_alterada"),
    (_reg("E", "ls", "/usr/bin/ls"), None),
    (_reg("U", "rm", ""), None),
])
def test_regras_de_gatilho(registro, regra):
    assert V.regra_disparada(registro) == regra


def _setuid(monkeypatch, inodes=None, do_pid_1=(700, 701)):
    monkeypatch.setattr(V, "_setuid_do_host", dict(((8, i, 3), c) for i, c in (inodes or {}).items()))
    monkeypatch.setattr(V, "_programas_do_pid_1", [(8, i, 3) for i in do_pid_1], raising=False)


def _troca(comm, marcas, ino=0, uid=1000, ppid=77, uid_novo=0, euid_novo=0):
    return V.registro_do_evento("S", 10, ppid, uid, comm, agora=1.0, marcas=marcas, exe_ino=ino, exe_dev=8, exe_ger=3,
                                uid_novo=uid_novo, euid_novo=euid_novo)


def test_programa_que_vira_root_por_oficio_nao_escala(monkeypatch):
    """Values measured on 2026-12-30 on three kernels: sudo, passwd, runuser, a service of systemd."""
    _setuid(monkeypatch, {429296: "/usr/bin/sudo", 391014: "/usr/bin/passwd"})
    assert V.regra_disparada(_troca("sudo", M_PROG_SETUID, 429296, uid_novo=1000)) is None
    assert V.regra_disparada(_troca("passwd", M_PROG_SETUID, 391014, uid_novo=1000)) is None
    assert V.regra_disparada(_troca("runuser", M_PRIVILEGIADO | M_CAP_SETUID, 395087)) is None
    assert V.regra_disparada(_troca("(true)", M_CAP_SETUID, 700, uid=65534 % 1000, ppid=1)) is None
    # A setuid program that is not one of the system, and no setuid program at all.
    for marcas in (M_PROG_SETUID, 0, M_CAP_SETUID):
        assert V.regra_disparada(_troca("si-id", marcas, 2360073)) == "root_sem_trocador"


@pytest.mark.parametrize("nome", ["sudo", "su", "sshd", "(systemd)", "(sd-pam)", "exim4", "cron"])
def test_o_nome_do_processo_nao_isenta(monkeypatch, nome):
    """[F-593] FAILS on 6a05f87: a process that called itself sudo became root without firing the rule."""
    _setuid(monkeypatch, {1: "/usr/bin/sudo", 2: "/usr/sbin/exim4"})
    assert V.regra_disparada(_troca(nome, 0, 999)) == "root_sem_trocador"


@pytest.mark.parametrize("novo, efetivo, regra", [
    (1000, 0, "root_sem_trocador"), (0, 1000, "root_sem_trocador"), (0, 0, "root_sem_trocador"),
    (1000, 1000, None), (1001, 1001, None)])
def test_o_uid_efetivo_tambem_vira_root(monkeypatch, novo, efetivo, regra):
    """[F-594] FAILS on 6a05f87: euid 0 with uid 1000 did not fire the rule."""
    _setuid(monkeypatch)
    assert V.regra_disparada(_troca("x", 0, 9, uid_novo=novo, euid_novo=efetivo)) == regra


def test_atualizacao_do_pacote_do_sudo_nao_vira_alarme(monkeypatch):
    """The update writes the program again, with another inode, at the same path."""
    _setuid(monkeypatch, {5: "/usr/bin/sudo"})
    monkeypatch.setattr(V, "_tem_o_inode", lambda caminho, _i: caminho == "/usr/bin/sudo")
    monkeypatch.setattr(V, "_identidade_setuid", lambda caminho: (8, 6, 3))
    assert V.regra_disparada(_troca("sudo", M_PROG_SETUID, 6)) is None
    assert V.regra_disparada(_troca("sudo", M_PROG_SETUID, 7)) == "root_sem_trocador"


def test_isencao_do_systemd_pela_configuracao(monkeypatch):
    """F-528: pid1 (default, by the kernel), name (the rule before D-071) and none, in the file and per agent."""
    _setuid(monkeypatch)
    filho = _troca("(fwupdmgr)", M_PRIVILEGIADO | M_CAP_SETUID, 700, uid=989, ppid=1)
    disfarce = _troca("(nginx)", 0, 55, uid=33, ppid=1)
    esperado = {"pid1": (None, "root_sem_trocador"), "name": (None, None),
                "none": ("root_sem_trocador", "root_sem_trocador"),
                "outra": (None, "root_sem_trocador")}
    for isencao, (do_filho, do_disfarce) in esperado.items():
        assert (V.regra_disparada(filho, isencao=isencao), V.regra_disparada(disfarce, isencao=isencao)) == \
            (do_filho, do_disfarce), isencao
    # An orphan of a common user is not a service account.
    assert V.regra_disparada(_troca("(nginx)", 0, 55, uid=1000, ppid=1), isencao="name") == "root_sem_trocador"
    esc = V.Escalada({"daemon": {"escalation": {}}})
    assert esc.isencao_systemd == "pid1"
    assert V.Escalada({"daemon": {"escalation": {"systemd_exemption": "x"}}}).isencao_systemd == "pid1"
    esc = V.Escalada({"daemon": {"escalation": {"systemd_exemption": "name"}}})
    vig = V.Vigilancia()
    vig.escalada = esc
    assert vig.registrar(disfarce) is None
    esc.aplicar({"systemd_exemption": "none"})
    assert vig.registrar(filho) == "root_sem_trocador"
    esc.aplicar({"systemd_exemption": "y"})
    assert esc.isencao_systemd == "none"


def test_isencao_do_systemd_no_painel():
    from src.core import heartbeat as hb
    assert hb.validar_ajustes({"systemd_exemption": "name"}) == {"systemd_exemption": "name"}
    assert hb.validar_ajustes({"systemd_exemption": "tudo"}) == {}
    assert hb.ajustes_recusados({"systemd_exemption": "tudo"}) == ["systemd_exemption"]
    assert hb.efetivos({}, {})["systemd_exemption"] == {"valor": "pid1", "origem": "global"}
    assert hb.efetivos({"systemd_exemption": "none"}, {"systemd_exemption": "name"})["systemd_exemption"] == \
        {"valor": "name", "origem": "agente"}
    from src.exporters import tela_ocioso
    html = tela_ocioso.bloco_ajustes("ag", {}, {})
    assert "name='systemd_exemption'" in html
    for valor in ("pid1", "name", "none"):
        assert "value='%s'" % valor in html


def test_isencao_frouxa_avisa_no_log(caplog):
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc (so Linux)")
    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste-isencao")
    d.escalada = V.Escalada({"daemon": {"escalation": {"systemd_exemption": "name"}}})
    with caplog.at_level(logging.WARNING, logger="teste-isencao"):
        d._avisar_isencao_frouxa()
    assert "systemd_exemption=name" in caplog.text
    caplog.clear()
    d.escalada.aplicar({"systemd_exemption": "pid1"})
    with caplog.at_level(logging.WARNING, logger="teste-isencao"):
        d._avisar_isencao_frouxa()
    assert caplog.text == ""


def test_programa_do_proprio_processo_e_do_pid_1():
    if not os.path.exists("/proc/self/exe"):
        pytest.skip("sem /proc")
    assert V._programa(os.getpid()) == os.path.realpath(sys.executable)
    assert V._programa(-5) is None and V._programa("x") is None


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="creates files of root")
def test_lista_de_programas_setuid_do_host(tmp_path):
    for nome, modo in (("exim4", 0o4755), ("um-nome-bem-comprido", 0o4755), ("ls", 0o755), ("bash", 0o4755)):
        (tmp_path / nome).write_text("x")
        os.chmod(str(tmp_path / nome), modo)
    (tmp_path / "alheio").write_text("x")
    os.chown(str(tmp_path / "alheio"), 1000, 1000)
    os.chmod(str(tmp_path / "alheio"), 0o4755)
    nomes = ("exim4", "um-nome-bem-comprido")
    assert V.programas_setuid((str(tmp_path), "/nao/existe"), ()) == dict(
        (identidade(str(tmp_path / n))[:3], str(tmp_path / n)) for n in nomes)


def test_regra_desligada_nao_dispara():
    assert V.regra_disparada(_reg("M"), ligadas={"kexec"}) is None


def test_tipos_de_seguranca_iguais_no_kernel_e_no_python():
    """The si_pode_enviar switch in the .c must have the same types."""
    c = io.open(os.path.join(RAIZ, "src/probes/base_trace.c"), encoding="utf-8").read()
    corpo = c[c.index("static __always_inline int si_pode_enviar"):]
    corpo = corpo[:corpo.index("return 0;\n}")]
    assert sorted(re.findall(r"case '(\w)':", corpo)) == sorted(V.TIPOS_SEGURANCA)


def test_todo_envio_das_sondas_passa_pelo_nivel():
    c = io.open(os.path.join(RAIZ, "src/probes/base_trace.c"), encoding="utf-8").read()
    # [F-699] FAILS on 6a05f87: the event was filled in, with its reads of the memory of the process,
    # and only then the level was asked.
    funcoes = c.split("\n}\n")
    quantas, copias = 0, 0
    for corpo in funcoes:
        if "si_envia(" not in corpo and "args_events.perf_submit(" not in corpo or "void si_envia(" in corpo:
            continue
        # [F-890] The text the kernel copied: only for a call whose entry already went through the level.
        if "si_repete(&t)" in corpo:
            assert corpo.index("return 0;") < corpo.index("si_repete(&t)")
            copias += 1
            continue
        # [F-889] The arguments of an execution, called only by the probe of the execution, after its event.
        if "void si_args_executados(" in corpo:
            assert c.count("si_args_executados(") == 3 and "si_envia(" not in corpo
            continue
        # The request to execute a program goes through its own channel, with the level of 'E'.
        tipo, = set(re.findall(r"data->type_id = '(\w)'", corpo)) or "E"
        pergunta = re.search(r"if \((?:!args \|\| )?!si_pode_enviar\('%s'\)\) return 0;" % tipo, corpo).start()
        preenche = "populate_basic_info(data)" if tipo != "D" else "data->pid"
        reserva = re.search(r"si_evento_zerado\(\)|exec_rascunho\.lookup", corpo).start()
        assert pergunta < reserva < corpo.index(preenche), corpo[:80]
        quantas += 1
    assert quantas >= 38 and copias == 4
    # The DNS body has two entries, IPv4 and IPv6, and each one asks the level first.
    assert c.count("return si_consulta_dns(") == 2 and c.count("si_pode_enviar('Q')") == 2
    assert c.count("si_pode_enviar('Y')") == 1
    assert "type_id = 'R'" not in c and "type_id = 'W'" not in c   # C-174


# ------------------------------------------------------------------------------
# Records between captures
# ------------------------------------------------------------------------------
def test_vigilancia_guarda_conta_o_teto_e_zera():
    relogio = [100.0]
    v = V.Vigilancia(maximo=2, agora=lambda: relogio[0])
    assert v.registrar(_reg("E", "ls", "/usr/bin/ls")) is None
    assert v.registrar(_reg("M", uid=0)) == "modulo_de_kernel"
    v.registrar(_reg("E"))
    v.somar(5, "dd", "W", 4096)
    v.somar(5, "dd", "O", arquivo="/etc/x")
    relogio[0] = 160.0
    bloco = v.recolher("continuo")
    assert len(bloco["registros"]) == 2 and bloco["descartados"] == 1
    assert bloco["desde"] == 100.0 and bloco["ate"] == 160.0
    assert bloco["somados_por_processo"]["5"]["gravados"] == 4096
    assert bloco["somados_por_processo"]["5"]["arquivos"] == ["/etc/x"]
    vazio = v.recolher("continuo")
    assert vazio["registros"] == [] and vazio["descartados"] == 0 and vazio["desde"] == 160.0


# ------------------------------------------------------------------------------
# Escalation limits
# ------------------------------------------------------------------------------
def _escalada(relogio, **cfg):
    base = {"min_interval": 60, "max_chain": 2, "chain_window": 600}
    base.update(cfg)
    return V.Escalada({"daemon": {"escalation": base}}, agora=lambda: relogio[0])


def test_escalada_respeita_intervalo_e_teto_da_cadeia():
    relogio = [1000.0]
    e = _escalada(relogio)
    assert e.pedir({"regra": "a"}) and e.pronta()["regra"] == "a"
    info = e.iniciar()
    assert info["cadeia"] == 1 and e.pronta() is None
    assert e.pedir({"regra": "a"})
    assert e.pronta() is None  # before the minimum interval
    relogio[0] += 61
    assert e.pronta()["regra"] == "a"
    assert e.iniciar()["cadeia"] == 2
    assert e.pedir({"regra": "a"}) is False  # cap: 2 per rule in the chain
    assert e.teto_atingido["cadeia"] == 2


@pytest.mark.parametrize("regra", V.REGRAS_DE_ROOT)
def test_regras_de_usuario_comum_nao_gastam_a_captura_do_modulo_e_do_kexec(regra):
    """[F-585] FAILS on db906de: after the ceiling, the module load was refused."""
    relogio = [1000.0]
    e = _escalada(relogio)
    comuns = ["executavel_inseguro", "root_sem_trocador", "memoria_alheia", "conta_alterada", "achado_novo"]
    feitas = 0
    for _volta in range(5):
        for comum in comuns:
            if e.pedir({"regra": comum}):
                e.iniciar()
                feitas += 1
    assert feitas == e._cadeia == 5 and e.teto_atingido  # first of each rule; the whole (2 x 2) is spent
    assert e.pedir({"regra": regra}) and e.pronta() is None
    relogio[0] += 61
    assert e.pronta()["regra"] == regra
    info = e.iniciar()
    assert (info["cadeia"], info["max_cadeia"], info["total_da_cadeia"], info["max_geral"]) == (1, 2, 6, 4)
    assert e.pedir({"regra": regra}) is False


@pytest.mark.parametrize("tipo, regra", [("M", "modulo_de_kernel"), ("K", "kexec")])
def test_chamada_recusada_de_usuario_comum_nao_gasta_a_captura_do_root(tipo, regra):
    """[F-585] FAILS on 6a05f87: three refused calls of a common user used up the rule of the module."""
    relogio = [1000.0]
    e = _escalada(relogio)

    def chamada(uid):
        reg = V.registro_do_evento(tipo, 50, 1, uid, "x", "")
        return e.pedir({"regra": V.regra_disparada(reg, set(V.REGRAS)), "registro": reg})
    capturas = 0
    for _i in range(6):
        capturas += bool(chamada(1000) and e.iniciar())
        relogio[0] += 61
    assert capturas == e.max_cadeia
    assert chamada(0) and e.iniciar()["gatilho"]["regra"] == regra
    assert "tentativa" in V.REGRAS[V.TENTATIVA_DE[regra]]


PERMITIDA, AUTOMATICA = M_PERMITIDO, M_PERMITIDO | M_DO_KERNEL


def _carga(marcas, uid=0, comm="modprobe", **extra):
    return V.registro_do_evento("M", 50, 9, uid, comm, extra.pop("arquivo", ""), marcas=marcas, **extra)


def test_carga_automatica_nao_gasta_a_captura_do_root():
    """
    [F-797] FAILS on 8be973e: a common user makes the kernel load modules (AF_ALG), which arrive
    with uid 0 and the name modprobe, and three of them used up the captures of the load made by root.
    """
    relogio = [1000.0]
    e = _escalada(relogio)

    def chega(reg):
        relogio[0] += 61
        regra = V.regra_disparada(reg, set(V.REGRAS))
        return regra, bool(e.pedir({"regra": regra, "registro": reg}) and e.iniciar())
    automaticas = [chega(_carga(AUTOMATICA)) for _i in range(6)]
    assert set(r for r, _c in automaticas) == {"modulo_automatico"}
    assert sum(c for _r, c in automaticas) == e.max_cadeia
    assert chega(_carga(PERMITIDA)) == ("modulo_de_kernel", True)
    # A module without a valid signature, loaded by the kernel itself: a capture of its own.
    assert chega(_carga(AUTOMATICA | M_ACEITO, arquivo="mau", procedencia="OE")) == ("modulo_sem_procedencia", True)


@pytest.mark.parametrize("marcas, uid, extra, regra", [
    (PERMITIDA, 0, {}, "modulo_de_kernel"),
    (PERMITIDA, 1000, {}, "modulo_de_kernel"),              # setuid program: the uid is of who runs it
    (0, 0, {}, "tentativa_de_modulo"),                      # uid 0 without the capability (container)
    (0, 1000, {}, "tentativa_de_modulo"),
    (M_DO_KERNEL, 0, {}, "tentativa_de_modulo"),
    (PERMITIDA | M_ACEITO, 0, {"arquivo": "xfs"}, None),  # its call already had a rule
])
def test_regra_da_carga_pelo_que_o_kernel_diz(marcas, uid, extra, regra):
    assert V.regra_disparada(_carga(marcas, uid, "sudo", **extra)) == regra


def test_carga_automatica_continua_registrada():
    vig = V.Vigilancia()
    for _i in range(3):
        assert vig.registrar(_carga(AUTOMATICA)) == "modulo_automatico"
    assert [r["gatilho"] for r in vig.recolher("hibrido")["registros"]] == ["modulo_automatico"] * 3


def test_as_marcas_sao_as_mesmas_nos_dois_motores_e_no_python():
    for fonte in ("src/probes/core/common.h", "src/probes/base_trace.c"):
        c = io.open(os.path.join(RAIZ, fonte), encoding="utf-8").read()
        marcas = dict((n, int(v)) for n, v in re.findall(r"#define SI_(M_\w+)\s+(\d+)", c))
        assert marcas == dict((n, getattr(V, n, None) or getattr(textos_ilegiveis, n)) for n in marcas), fonte
        assert len(marcas) == 12, fonte


def test_fatos_do_evento_viram_o_registro():
    class Ev(object):
        marcas, exe_ino, valor, new_uid, new_euid = M_ACEITO | M_PERMITIDO, 7, (1 << 12) | (1 << 13), 0, 0
    fatos = V.fatos_do_evento("M", Ev)
    assert fatos["procedencia"] == "OE" and "sem assinatura valida" in fatos["descricao"]
    Ev.valor = 0
    assert V.fatos_do_evento("M", Ev)["descricao"] == "modulo de kernel carregado"
    for tipo, marcas, trecho in (("M", 0, "recusada pelo kernel"), ("K", 0, "recusada pelo kernel"),
                                 ("M", AUTOMATICA, "pedida pelo kernel"), ("M", PERMITIDA, "pedido de carga"),
                                 ("S", 0, "sem programa setuid"), ("S", M_PROG_SETUID, "fora da lista")):
        Ev.marcas = marcas
        descricao = V.fatos_do_evento(tipo, Ev)["descricao"]
        assert trecho in descricao
        assert i18n.traduzir_frase(descricao, "en") != descricao


def test_a_tentativa_acompanha_a_regra_do_root():
    reg = V.registro_do_evento("M", 50, 1, 1000, "x", "")
    assert V.regra_disparada(reg, {"modulo_de_kernel"}) == "tentativa_de_modulo"
    assert V.regra_disparada(reg, {"kexec", "executavel_inseguro"}) is None
    # A list written in the configuration before the rules of 2026-12-30 turns them on too.
    assert V.regra_disparada(_carga(AUTOMATICA), {"modulo_de_kernel"}) == "modulo_automatico"
    assert set(V.SEGUE_A_REGRA) | {"modulo_de_kernel", "root_sem_trocador", "memoria_alheia", "kexec",
                                   "executavel_inseguro", "conta_alterada"} == set(V.REGRAS)


def test_a_lista_de_modulos_confirma_a_tentativa(tmp_path):
    lista, relogio = tmp_path / "modules", [1000.0]
    lista.write_text("xfs 1 0 - Live 0x0\n")
    carga = V.CargaNoKernel(str(lista), agora=lambda: relogio[0])
    lista.write_text("xfs 1 0 - Live 0x0\nmau 1 0 - Loading 0x0\n")
    assert carga.conferir() == []                       # no call seen, nothing is read
    carga.anotar({"tipo": "M", "uid": 1000})
    gatilho, = carga.conferir()
    assert gatilho["regra"] == "modulo_de_kernel" and gatilho["modulos"] == ["mau"]
    assert "confirmed by the module list: mau" in i18n.traduzir_frase(gatilho["descricao"], "en")
    assert carga.conferir() == []
    carga.anotar({"tipo": "M", "uid": 0})               # the load of root already asked for its capture
    lista.write_text("xfs 1\nmau 1\noutro 1\n")
    assert carga.conferir() == []
    lista.unlink()
    relogio[0] += 5
    assert carga.conferir() == []


def test_modulo_da_carga_automatica_nao_e_atribuido_a_tentativa_de_outro(tmp_path):
    """[F-797] FAILS on 8be973e: the module the kernel loaded confirmed the refused call of a common user."""
    lista, relogio = tmp_path / "modules", [1000.0]
    lista.write_text("xfs 1 0 - Live 0x0\n")
    carga = V.CargaNoKernel(str(lista), agora=lambda: relogio[0])
    carga.anotar(_carga(0, 1000))
    carga.anotar(_carga(AUTOMATICA))
    lista.write_text("xfs 1 0 - Live 0x0\nmd4 1 0 - Live 0x0\n")
    assert carga.conferir() == []
    lista.write_text("xfs 1 0 - Live 0x0\nmd4 1 0 - Live 0x0\nmau 1 0 - Live 0x0 (OE)\nvisto 1 0 - Live 0x0 (E)\n")
    carga.anotar(_carga(AUTOMATICA | M_ACEITO, arquivo="visto", procedencia="E"))
    gatilho, = carga.conferir()                     # the one the tracepoint did not announce
    assert gatilho["regra"] == "modulo_sem_procedencia" and gatilho["modulos"] == ["mau"]
    assert "without a valid signature" in i18n.traduzir_frase(gatilho["descricao"], "en")


def test_carga_confirmada_pede_captura_mesmo_com_a_cota_da_tentativa_gasta(tmp_path):
    """A setuid program that loads a module after another user spent the quota of the attempts."""
    d = _agente()
    lista = tmp_path / "modules"
    lista.write_text("xfs 1\n")
    d._carga_no_kernel = V.CargaNoKernel(str(lista))
    reg = V.registro_do_evento("M", 50, 1, 1000, "x", "")
    for _i in range(d.escalada.max_cadeia + 1):
        d._gatilho({"regra": "tentativa_de_modulo", "descricao": "t", "registro": reg})
        d._conferir_carga_no_kernel()
        if d.escalada.tem_pendente():
            d.escalada.iniciar()
    assert d.escalada.teto_atingido and not d.escalada.tem_pendente()
    d._gatilho({"regra": "tentativa_de_modulo", "descricao": "t", "registro": reg})
    lista.write_text("xfs 1\nmau 1\n")
    d._conferir_carga_no_kernel()
    assert d.escalada.pendente["modulos"] == ["mau"]


def test_modulo_sem_procedencia_achado_na_lista_segue_a_regra_do_root(tmp_path):
    d = _agente()
    lista = tmp_path / "modules"
    lista.write_text("xfs 1 0 - Live 0x0\n")
    d._carga_no_kernel = V.CargaNoKernel(str(lista))
    d.escalada.regras = {"modulo_de_kernel"}
    d._carga_no_kernel.anotar(_carga(AUTOMATICA))
    lista.write_text("xfs 1 0 - Live 0x0\nmau 1 0 - Live 0x0 (E)\n")
    d._conferir_carga_no_kernel()
    assert d.escalada.pendente["regra"] == "modulo_sem_procedencia"


def test_uma_regra_sozinha_tem_o_max_chain_e_nao_o_geral():
    e = _escalada([1000.0], max_chain=3)
    assert [e.pedir({"regra": "a"}) and e.iniciar()["cadeia"] for _i in range(5)] == [1, 2, 3, False, False]
    assert e.pedir({"regra": "b"})


def test_regras_que_esperam_juntas_saem_na_mesma_captura():
    """[F-585] FAILS on db906de: only the first trigger was cited."""
    from src.controllers.server_controller import origem_da_escalada
    from src.exporters.html_report import render_escalada
    e = _escalada([1000.0])
    e.pedir({"regra": "executavel_inseguro", "descricao": V.REGRAS["executavel_inseguro"],
             "registro": {"pid": 7, "comm": "v", "arquivo": "/tmp/v"}})
    e.pedir({"regra": "executavel_inseguro", "descricao": "repetido"})
    e.pedir({"regra": "modulo_de_kernel", "descricao": V.REGRAS["modulo_de_kernel"],
             "registro": {"pid": 9, "comm": "insmod"}})
    info = e.iniciar()
    assert info["gatilho"]["regra"] == "modulo_de_kernel"
    assert [g["regra"] for g in info["outros_gatilhos"]] == ["executavel_inseguro"]
    assert e._por_regra == {"executavel_inseguro": 1, "modulo_de_kernel": 1} and e.pendente is None
    html = render_escalada(dict(info, achados_novos=0))
    assert "PID 9, insmod" in html and "PID 7, v /tmp/v" in html and "repetido" not in html
    assert "regra modulo_de_kernel, executavel_inseguro, 1 de 2" in origem_da_escalada({"escalation": info})


@pytest.mark.parametrize("outros", ["x", 5, {"a": 1}, [None, "x", {"regra": "<b>", "descricao": "<b>"}]])
def test_outros_gatilhos_de_um_agente_que_mente(outros):
    from src.controllers.server_controller import origem_da_escalada
    from src.exporters.html_report import render_escalada
    esc = {"gatilho": {"regra": "kexec"}, "outros_gatilhos": outros}
    assert "<b><b>" not in render_escalada(esc) and "kexec" in origem_da_escalada({"escalation": esc})


def test_cadeia_recomeca_sem_achado_novo_e_depois_da_janela():
    relogio = [1000.0]
    e = _escalada(relogio, max_chain=1)
    e.pedir({"regra": "a"})
    e.iniciar()
    assert e.pedir({"regra": "a"}) is False
    e.encerrar_cadeia()
    assert e.pedir({"regra": "a"}) is True
    e.iniciar()
    assert e.pedir({"regra": "a"}) is False
    relogio[0] += 601                                # passou a janela da cadeia
    assert e.pedir({"regra": "a"}) is True


def test_escalada_desligada_e_limites_saneados():
    e = V.Escalada({"daemon": {"escalation": {"enabled": False, "min_interval": 1,
                                              "max_chain": 999, "rules": ["kexec", "x"]}}})
    assert e.pedir({"regra": "a"}) is False
    assert e.intervalo_minimo == 30 and e.max_cadeia == 20 and e.regras == {"kexec"}


def test_achados_novos_so_medium_ou_acima_e_fora_dos_conhecidos():
    conhecidos = {("A", "t")}
    achados = [{"title": "A", "target": "t", "severity": "High"},
               {"title": "B", "target": "t", "severity": "Low"},
               {"title": "C", "target": "t", "severity": "Medium"}]
    assert [a["title"] for a in V.achados_novos(achados, conhecidos)] == ["C"]


# ------------------------------------------------------------------------------
# The agent: trigger, reason, re-escalation
# ------------------------------------------------------------------------------
def _agente(relogio=None):
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc")
    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste")
    d.escalada = V.Escalada({"daemon": {"escalation": {"min_interval": 30}}},
                            **({"agora": (lambda: relogio[0])} if relogio else {}))
    d._acorda = threading.Event()
    d._achados_conhecidos = collections.OrderedDict()
    d.shutdown_event = threading.Event()
    d.idle_mode, d.capture_every, d._ultima_captura = True, 3600, 0.0
    d._cenario_ate = 0
    return d


def test_gatilho_acorda_o_agente_e_vira_motivo_de_captura():
    d = _agente()
    d._ultima_captura = __import__("time").time()
    assert d._motivo_para_capturar() is None
    d._gatilho({"regra": "modulo_de_kernel", "descricao": "modulo"})
    assert d._acorda.is_set()
    assert d._motivo_para_capturar() == "escalation"


def _linhas(caplog):
    linhas = [r.getMessage() for r in caplog.records if "[ESCALATION]" in r.getMessage()]
    caplog.clear()
    return linhas


def _no_teto(caplog, relogio=None):
    """Agent with the chain at the ceiling and 500 refused triggers of two rules."""
    d = _agente(relogio or [1000.0])
    d.escalada.max_cadeia = 1
    for regra in ("a", "kexec", "executavel_inseguro"):
        d.escalada.pedir({"regra": regra})
    d.escalada.iniciar()
    caplog.set_level(logging.DEBUG, logger="teste")
    for i in range(500):
        d._gatilho({"regra": "kexec" if i == 7 else "executavel_inseguro", "descricao": "de /tmp"})
    return d


def test_laco_de_gatilhos_depois_do_teto_da_um_aviso_e_o_total(caplog):
    """FAILS on b781e62: one line in the log per trigger."""
    d = _no_teto(caplog)
    assert len(_linhas(caplog)) == 2 and not d._acorda.is_set()      # one per rule
    assert d.escalada.teto_atingido["recusados"] == {"executavel_inseguro": 499, "kexec": 1}
    d.escalada.encerrar_cadeia()
    d._avisar_da_escalada()
    fim = _linhas(caplog)
    assert len(fim) == 1 and "500 gatilho(s)" in fim[0] and "executavel_inseguro: 499, kexec: 1" in fim[0]
    assert d.escalada.teto_atingido is None and d.escalada.recolher_avisos() == []


def test_cadeia_nova_depois_do_prazo(caplog):
    relogio = [1000.0]
    d = _no_teto(caplog, relogio)
    _linhas(caplog)
    relogio[0] += d.escalada.janela_da_cadeia + 1
    d._avisar_da_escalada()                      # the main loop, without any new trigger
    assert "500 gatilho(s)" in _linhas(caplog)[0] and d.escalada.teto_atingido is None
    d._gatilho({"regra": "a", "descricao": "novo"})
    assert _linhas(caplog) == ["[ESCALATION] Gatilho: novo"] and d._acorda.is_set()


@pytest.mark.parametrize("ajuste", [{"mode": "suggest"}, {"enabled": False}])
def test_teto_nao_vale_mais_em_suggest_nem_com_a_escalada_desligada(caplog, ajuste):
    """FAILS on b781e62: the log kept saying the ceiling had been hit."""
    d = _no_teto(caplog)
    _linhas(caplog)
    d.escalada.aplicar(ajuste)
    assert d.escalada.teto_atingido is None
    for _i in range(50):
        d._gatilho({"regra": "a", "descricao": "x"})
    linhas = _linhas(caplog)
    assert len(linhas) == 1 and "500 gatilho(s)" in linhas[0]
    dados = {"escalation": {}}
    d._reescalar(dados, [{"title": "N", "target": "t", "severity": "High"}], {"cadeia": 1})
    assert "teto_atingido" not in dados["escalation"] and not any("teto" in x for x in _linhas(caplog))


def test_teto_aumentado_volta_a_capturar_e_parada_escreve_o_total(caplog):
    d = _no_teto(caplog)
    d.escalada.aplicar({"max_chain": 3, "enabled": True})
    assert d.escalada.teto_atingido is None and d.escalada.pedir({"regra": "a"})
    d = _no_teto(caplog)
    _linhas(caplog)
    d._avisar_da_escalada(parando=True)
    assert "500 gatilho(s)" in _linhas(caplog)[0]


def test_cenario_de_teste_da_um_aviso_e_o_total(caplog):
    """FAILS on b781e62: one line per event of the scenario."""
    d = _agente()
    caplog.set_level(logging.DEBUG, logger="teste")
    agora = __import__("time").time()
    d._cenario_ate = agora + 60
    for _i in range(300):
        d._gatilho({"regra": "executavel_inseguro", "descricao": "de /tmp"})
    assert len(_linhas(caplog)) == 1
    d._cenario_ate = agora - 1
    d._avisar_da_escalada()
    assert "Fim do cenario de teste: 300 gatilho(s)" in _linhas(caplog)[0]


def test_gatilho_durante_o_cenario_de_teste_e_ignorado():
    d = _agente()
    d._cenario_ate = __import__("time").time() + 60
    d._gatilho({"regra": "modulo_de_kernel", "descricao": "modulo"})
    assert d.escalada.pendente is None and not d._acorda.is_set()


def test_achado_novo_na_escalada_pede_a_seguinte_e_sem_novo_a_cadeia_acaba():
    relogio = [1000.0]
    d = _agente(relogio)
    d._achados_conhecidos = collections.OrderedDict([(("velho", "t"), True)])
    d.escalada.pedir({"regra": "modulo_de_kernel"})
    info = d.escalada.iniciar()
    dados = {"escalation": dict(info)}
    d._reescalar(dados, [{"title": "velho", "target": "t", "severity": "High"},
                         {"title": "novo", "target": "t", "severity": "High"}], info)
    assert dados["escalation"]["achados_novos"] == 1
    assert d.escalada.pendente["regra"] == "achado_novo" and d._acorda.is_set()
    relogio[0] += 31
    info2 = d.escalada.iniciar()
    dados2 = {"escalation": dict(info2)}
    d._reescalar(dados2, [{"title": "novo", "target": "t", "severity": "High"}], info2)
    assert dados2["escalation"]["achados_novos"] == 0
    assert d.escalada.pendente is None and d.escalada._cadeia == 0


def test_teto_fica_registrado_na_captura():
    relogio = [1000.0]
    d = _agente(relogio)
    d.escalada.max_cadeia = 1
    d.escalada.pedir({"regra": "achado_novo"})
    info = d.escalada.iniciar()
    dados = {"escalation": dict(info)}
    d._reescalar(dados, [{"title": "x", "target": "t", "severity": "Critical"}], info)
    assert dados["escalation"]["teto_atingido"] is True


def test_dormir_acaba_no_gatilho():
    import time
    d = _agente()
    d._acorda.set()
    inicio = time.time()
    d._dormir(30)
    assert time.time() - inicio < 2


# ------------------------------------------------------------------------------
# Server: timeline, alert, report
# ------------------------------------------------------------------------------
def _payload():
    return {"timestamp": 2000.0, "processes": {}, "findings": [],
            "eventos_entre_capturas": {"modo": "hibrido", "desde": 1000.0, "ate": 2000.0,
                                       "descartados": 0, "registros": [
                                           dict(_reg("E", "x", "/tmp/x"), ts=1500.0, gatilho="executavel_inseguro"),
                                           dict(_reg("U", "rm"), ts=1600.0)]},
            "escalation": {"gatilho": {"regra": "executavel_inseguro",
                                       "descricao": "programa executado de /tmp",
                                       "registro": _reg("E", "x", "/tmp/x")},
                           "cadeia": 1, "max_cadeia": 3, "duracao": 30, "achados_novos": 0},
            "eventos_perdidos": 7}


def test_registros_entram_na_linha_do_tempo_com_o_instante_deles():
    from src.core.events import events_from_capture, EV_KERNEL
    eventos = [e for e in events_from_capture(_payload(), "ag") if e["type"] == EV_KERNEL]
    assert [e["ts"] for e in eventos] == [1500.0, 1600.0]
    assert eventos[0]["severity"] == "Medium" and eventos[1]["severity"] == ""
    assert eventos[0]["detail"]["fora_da_janela"] is True


def test_alerta_diz_a_origem_da_escalada():
    pytest.importorskip("src.controllers.server_controller",
                        reason="server_controller importa process_tree (pwd, so Linux)")
    from src.core.notify import Notifier
    from src.controllers.server_controller import origem_da_escalada
    origem = origem_da_escalada(_payload())
    assert origem == "captura de escalada (regra executavel_inseguro, 1 de 3)"
    n = Notifier({})
    texto = n.compose("lab", {"send": [{"severity": "High", "title": "t"}],
                              "total_matching": 1, "suppressed": 0}, origem=origem)
    assert "Source: captura de escalada" in texto and "/tmp/x" not in texto
    assert origem_da_escalada({"findings": []}) == ""


def test_relatorio_mostra_a_escalada_e_os_eventos_de_fora():
    from src.exporters.html_report import render_escalada, render_eventos_entre_capturas
    p = _payload()
    faixa = render_escalada(p["escalation"])
    assert "Captura de escalada 1 de 3" in faixa and "/tmp/x" in faixa
    bloco = render_eventos_entre_capturas(p["eventos_entre_capturas"], 7)
    assert "2 evento(s) de seguranca, 1 com gatilho" in bloco
    assert "7 evento(s) descartado(s)" in bloco and " open" in bloco
    assert "nao observado" in render_eventos_entre_capturas(None)
    assert "nada foi observado" in render_eventos_entre_capturas({"modo": "captura"})


def test_executivo_diz_que_a_captura_veio_de_escalada():
    pt = pytest.importorskip("src.collectors.process_tree",
                             reason="process_tree importa pwd (so Linux)")
    from src.exporters.html_report import gerar_relatorio_executivo
    ProcessTree = pt.ProcessTree
    html = gerar_relatorio_executivo(_payload(), ProcessTree(), "9")
    assert "Captura disparada por escalada 1/3: programa executado de /tmp" in html
