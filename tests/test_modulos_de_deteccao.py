# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_modulos_de_deteccao.py
# DESCRIPTION: Detection mechanisms as modules (C-120 to C-123) and the new detectors: reverse shell (C-039),
#              credentials
# and /proc/<pid>/mem (C-040), accounts and keys (C-041), YARA (C-042), container escape (C-047), host baseline (C-059),
# connection periodicity (C-038) and the routing in the old collectors (C-135).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import threading
import types

import pytest

from src import detections
from src.detections import _comum


def _ctx(tmp_path, processos=None, config=None, raiz=None, estado=True):
    pasta = tmp_path / "estado"
    pasta.mkdir(exist_ok=True)
    return detections.Contexto(processos=processos or {}, config=config or {},
                               estado_dir=str(pasta) if estado else None,
                               raiz=str(raiz) if raiz else "/")


# ------------------------------------------------------------------------------
# Interface (C-120 a C-122)
# ------------------------------------------------------------------------------
def test_descoberta_acha_os_modulos_com_contrato_valido():
    achados = detections.descobrir()
    nomes = [n for n, _m, _p in achados]
    assert {"shell_reverso", "credenciais", "contas_e_chaves", "yara_arquivos",
            "primeira_execucao", "fuga_de_conteiner"} <= set(nomes)
    assert all(p == [] for _n, _m, p in achados), [(n, p) for n, _m, p in achados if p]
    assert "_comum" not in nomes


def test_execucao_diz_o_desfecho_de_cada_modulo(tmp_path):
    def modulo(nome, meta_extra=None, funcao=None):
        m = types.ModuleType(nome)
        m.META = dict(nome=nome, versao="1.0", descricao="x", custo="captura",
                      precisa=["processos"], motor_minimo="1.0", emite=[])
        m.META.update(meta_extra or {})
        m.detectar = funcao or (lambda ctx: [])
        return nome, m, detections.validar_meta(m.META)

    def falha(ctx):
        raise RuntimeError("quebrou")

    def nao_roda(ctx):
        raise _comum.NaoExecutado("sem regras")
    mods = [modulo("ok"), modulo("futuro", {"motor_minimo": "9.0"}),
            modulo("sem_proc"), modulo("falha", funcao=falha),
            modulo("nao", funcao=nao_roda), modulo("torto", {"custo": "caro"})]
    desfecho = []
    ctx = _ctx(tmp_path, processos={"1": {}})
    ctx_vazio = _ctx(tmp_path)
    _a, inv = detections.executar(ctx, desfecho, versao_do_motor="1.4.1", modulos=mods)
    situ = dict((i["nome"], i["situacao"]) for i in inv)
    assert situ == {"ok": "concluido", "futuro": "nao executado", "sem_proc": "concluido",
                    "falha": "falhou", "nao": "nao executado", "torto": "recusado"}
    assert any(d["coletor"] == "deteccao falha v1.0" and "quebrou" in d["motivo"]
               for d in desfecho)
    _a, inv = detections.executar(ctx_vazio, None, versao_do_motor="1.4.1", modulos=mods[2:3])
    assert inv[0]["situacao"] == "nao executado" and "processos" in inv[0]["motivo"]


# ------------------------------------------------------------------------------
# Detectores
# ------------------------------------------------------------------------------
def test_shell_reverso_pelos_descritores(tmp_path):
    from src.detections import shell_reverso
    fd = tmp_path / "proc" / "4242" / "fd"
    fd.mkdir(parents=True)
    os.symlink("socket:[777]", str(fd / "0"))
    os.symlink("socket:[777]", str(fd / "1"))
    fd2 = tmp_path / "proc" / "4243" / "fd"
    fd2.mkdir(parents=True)
    os.symlink("/dev/pts/0", str(fd2 / "0"))
    os.symlink("/dev/pts/0", str(fd2 / "1"))
    procs = {"4242": {"exe_path": "/usr/bin/bash", "cmd": "bash -i"},
             "4243": {"exe_path": "/usr/bin/bash", "cmd": "bash"},
             "4244": {"exe_path": "/usr/bin/python3", "cmd": "python3"}}
    achados = shell_reverso.detectar(_ctx(tmp_path, procs, raiz=tmp_path))
    assert [a.target for a in achados] == ["pid 4242 (bash -i)"]
    assert achados[0].technique == "T1059.004" and achados[0].severity == "High"


def test_credenciais_abertas_por_programa_alheio(tmp_path):
    from src.detections import credenciais
    procs = {"1": {"exe_path": "/usr/bin/python3",
                   "open_files": ["/home/ana/.ssh/id_ed25519", "/etc/hosts"]},
             "2": {"exe_path": "/usr/bin/ssh", "open_files": ["/home/ana/.ssh/id_ed25519"]},
             "3": {"exe_path": "/usr/bin/cat", "open_files": ["/etc/ssh/ssh_host_rsa_key",
                                                              "/etc/ssh/ssh_host_rsa_key.pub"]}}
    achados = credenciais.detectar(_ctx(tmp_path, procs))
    assert sorted(a.target for a in achados) == ["/etc/ssh/ssh_host_rsa_key",
                                                 "/home/ana/.ssh/id_ed25519"]


def test_contas_e_chaves_com_linha_de_base(tmp_path):
    from src.detections import contas_e_chaves
    raiz = tmp_path / "raiz"
    (raiz / "etc").mkdir(parents=True)
    (raiz / "home/ana/.ssh").mkdir(parents=True)
    (raiz / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n"
                                     "ana:x:1000:1000::/home/ana:/bin/bash\n")
    (raiz / "home/ana/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA1 ana\n")
    ctx = _ctx(tmp_path, raiz=raiz)
    primeira = contas_e_chaves.detectar(ctx)
    assert len(primeira) == 1 and primeira[0].severity == "Info"
    assert contas_e_chaves.detectar(ctx) == []
    with open(str(raiz / "etc/passwd"), "a") as arq:
        arq.write("intruso:x:0:0::/tmp:/bin/sh\n")
    with open(str(raiz / "home/ana/.ssh/authorized_keys"), "a") as arq:
        arq.write("ssh-rsa BBBB2 atacante\n")
    achados = contas_e_chaves.detectar(ctx)
    titulos = sorted(a.title for a in achados)
    assert titulos == ["Account created since the previous capture: intruso",
                       "SSH key added to /home/ana/.ssh/authorized_keys"]
    assert [a.severity for a in achados if "intruso" in a.title] == ["High"]
    estado = os.path.join(ctx.estado_dir, "deteccao_contas_e_chaves.json")
    assert oct(os.stat(estado).st_mode & 0o777) == "0o600"


def test_yara_desligado_sem_regras_e_com_regra(tmp_path):
    from src.detections import yara_arquivos
    procs = {"10": {"exe_path": "/tmp/x", "anomaly_score": 10}}
    with pytest.raises(_comum.NaoExecutado):
        yara_arquivos.detectar(_ctx(tmp_path, procs))
    regras = tmp_path / "regras"
    regras.mkdir()
    cfg = {"forensics": {"yara": {"enabled": True, "rules_dir": str(regras)}}}
    with pytest.raises(_comum.NaoExecutado):
        yara_arquivos.detectar(_ctx(tmp_path, procs, cfg), yara_mod=object())
    (regras / "a.yar").write_text("rule X { condition: true }")
    raiz = tmp_path / "raiz"
    (raiz / "tmp").mkdir(parents=True)
    (raiz / "tmp" / "x").write_bytes(b"MZ conteudo")

    class _Regras(object):
        def match(self, data=None, timeout=None):
            return [types.SimpleNamespace(rule="X", tags=["teste"])] if b"MZ" in data else []
    falso = types.SimpleNamespace(compile=lambda filepaths=None: _Regras())
    achados = yara_arquivos.detectar(_ctx(tmp_path, procs, cfg, raiz=raiz), yara_mod=falso)
    assert [a.title for a in achados] == ["YARA rule X matched /tmp/x"]
    assert achados[0].referral


def test_primeira_execucao_depois_da_base(tmp_path):
    from src.detections import primeira_execucao
    base = {"1": {"exe_path": "/usr/bin/a"}}
    ctx = _ctx(tmp_path, base)
    for _ in range(primeira_execucao.CAPTURAS_PARA_A_BASE):
        assert primeira_execucao.detectar(ctx) == []
    ctx.processos = {"1": {"exe_path": "/usr/bin/a"}, "2": {"exe_path": "/tmp/novo"}}
    achados = primeira_execucao.detectar(ctx)
    assert len(achados) == 1 and achados[0].evidence["executaveis"] == ["/tmp/novo"]
    assert primeira_execucao.detectar(ctx) == []


def test_fuga_de_conteiner(tmp_path):
    from src.detections import fuga_de_conteiner
    procs = {"5": {"container_id": "abc", "ns_changes": 1, "mount_ops": ["/host (flags 0x1000)"]},
             "6": {"container_id": "", "ns_changes": 2},
             "7": {"container_id": "def"},
             # [F-820] A browser or a nested container: whoever creates the child does not leave its namespace.
             "8": {"container_id": "ghi", "ns_children": ["processo filho em namespace novo: user, mnt"]}}
    achados = fuga_de_conteiner.detectar(_ctx(tmp_path, procs))
    assert len(achados) == 1 and achados[0].technique == "T1611"


def test_conexao_periodica_so_com_instante_do_kernel():
    from src.core.correlation import rule_beacon_periodicity

    def ev(ts, tipo="kernel.observed", subj="conexao de saida: curl 10.0.0.9:443"):
        return {"type": tipo, "agent_uuid": "a", "subject": subj, "corrected_ts": ts,
                "detail": {"tipo": "N"}}
    regular = [ev(1000 + 60 * i + (i % 2)) for i in range(6)]
    assert len(rule_beacon_periodicity(regular)) == 1
    irregular = [ev(t) for t in (1000, 1010, 1200, 1210, 1700, 1720)]
    assert rule_beacon_periodicity(irregular) == []
    da_captura = [ev(1000 + 60 * i, tipo="network.connect") for i in range(6)]
    assert rule_beacon_periodicity(da_captura) == []


def test_leitura_de_proc_mem_e_acesso_a_memoria_alheia():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    pt = pytest.importorskip("src.collectors.process_tree")
    from src.probes.backend_core import EventoT
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock = threading.RLock()
    m.tree = pt.ProcessTree()
    m.em_janela = True
    m.secundario = None
    m._execucoes = E.Execucoes()
    pid = os.getpid() + 200000
    for nome in (b"/proc/1/mem", b"/proc/%d/mem" % pid, b"/proc/1/status"):
        ev = EventoT()
        ev.pid, ev.ppid, ev.type_id, ev.filename, ev.comm, ev.prio = pid, 1, b"O", nome, b"t", 120
        m._trata_evento_bpf(ev)
    assert m.tree.nodes[pid].mem_access == ["leitura de /proc/1/mem"]


def test_persistencia_fora_de_pacote_ganha_encaminhamento(monkeypatch):
    pytest.importorskip("pwd")
    from src.collectors import persistence
    from src.core.findings import Finding, SEV_HIGH, SRC_PERSISTENCE
    monkeypatch.setattr(persistence, "describe_provenance", lambda p: {"package": None})
    f = persistence._apply_provenance(Finding("x", SEV_HIGH, SRC_PERSISTENCE), "/etc/cron.d/x")
    assert f.referral and f.referral.get("object") == "/etc/cron.d/x"


def test_relatorio_mostra_a_versao_dos_mecanismos():
    from src.exporters.html_report import render_mecanismos
    assert "nao registrados" in render_mecanismos(None)
    html = render_mecanismos({"versao": "2026.12.1", "modulos": [
        {"nome": "shell_reverso", "versao": "1.0", "situacao": "concluido"},
        {"nome": "yara_arquivos", "versao": "1.0", "situacao": "nao executado"}]})
    assert "2026.12.1" in html and "yara_arquivos 1.0 (n\u00e3o executado)" in html
