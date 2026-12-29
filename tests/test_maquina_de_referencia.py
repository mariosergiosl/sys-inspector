# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_maquina_de_referencia.py
# DESCRIPTION: [C-049] Comparison of a capture with a reference machine: packages,
#              ports by program, enabled services, accounts and scheduled tasks, one
#              notice per kind; the reference is stored with who chose it, when, and
#              the digest of the capture; the agent collects the new host state.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import urllib.parse

import pytest

from src.core import autenticacao
from src.core.database import DatabaseManager
from src.core.referencia import comparar
from src.collectors import estado_do_host as E
from tests.test_etiquetas import _pedido
from tests.test_idioma_e_relatorio_executivo import servidor  # noqa: F401 (fixture)

A, B = "a" * 8 + "-1111-2222-3333-" + "4" * 12, "b" * 8 + "-1111-2222-3333-" + "4" * 12


def _cap(pacotes, escuta=None, servicos=None, contas=None, tarefas=None, procs=None):
    return {"packages": {"enabled": True, "items": [[n, None, v, "1.1", "x86_64"] for n, v in pacotes],
                         "listening": escuta or {}},
            "processes": procs or {},
            "estado_do_host": {"servicos_habilitados": servicos, "contas": contas, "tarefas": tarefas}}


BASE = _cap([("bash", "5.2"), ("openssh", "9.6")], {"10": ["tcp 0.0.0.0:22", "tcp 10.0.0.5:9100"]},
            ["sshd.service"], [{"nome": "root", "uid": 0, "shell": "/bin/bash"}],
            [{"arquivo": "/etc/crontab", "sha256": "aa"}],
            {"10": {"pid": 10, "exe_path": "/usr/sbin/sshd"}})


def test_maquinas_iguais_dao_tudo_igual():
    r = comparar(BASE, BASE)
    assert set(r) == {"pacotes", "portas", "servicos_habilitados", "contas", "tarefas"}
    assert all(v["situacao"] == "igual" for v in r.values())


def test_porta_comparada_pelo_programa_e_nao_pelo_pid_nem_pelo_ip():
    outra = _cap([("bash", "5.2"), ("openssh", "9.6")], {"77": ["tcp 0.0.0.0:22", "tcp 10.0.0.9:9100"]},
                 ["sshd.service"], [{"nome": "root", "uid": 0, "shell": "/bin/bash"}],
                 [{"arquivo": "/etc/crontab", "sha256": "aa"}], {"77": {"pid": 77, "exe_path": "/usr/sbin/sshd"}})
    assert comparar(BASE, outra)["portas"]["situacao"] == "igual"


def test_o_que_foi_acrescentado_aparece_com_contagem():
    alterada = _cap([("bash", "5.3"), ("openssh", "9.6"), ("nmap", "7.9")],
                    {"10": ["tcp 0.0.0.0:22"], "20": ["tcp 0.0.0.0:8099"]},
                    ["sshd.service", "ensaio.service"],
                    [{"nome": "root", "uid": 0, "shell": "/bin/bash"}, {"nome": "eve", "uid": 1001, "shell": "/bin/sh"}],
                    [{"arquivo": "/etc/crontab", "sha256": "bb"}, {"arquivo": "/etc/cron.d/x", "sha256": "cc"}],
                    {"10": {"pid": 10, "exe_path": "/usr/sbin/sshd"}, "20": {"pid": 20, "exe_path": "/opt/x/srv"}})
    r = comparar(BASE, alterada)
    assert r["pacotes"]["acrescentados"] == ["nmap.x86_64"] and r["pacotes"]["alterados"][0]["item"] == "bash.x86_64"
    assert r["pacotes"]["contagem"] == 2
    assert "srv tcp 0.0.0.0:8099" in r["portas"]["acrescentados"]
    assert r["portas"]["retirados"] == ["sshd tcp IP:9100"]
    assert r["servicos_habilitados"]["acrescentados"] == ["ensaio.service"]
    assert r["contas"]["acrescentados"] == ["eve"]
    assert r["tarefas"]["acrescentados"] == ["/etc/cron.d/x"] and r["tarefas"]["alterados"][0]["item"] == "/etc/crontab"


def test_dado_ausente_e_nao_coletado_e_nao_diferenca():
    antiga = {"packages": {"enabled": True, "items": [["bash", None, "5.2", "1.1", "x86_64"]]}}
    r = comparar(antiga, BASE)
    assert r["servicos_habilitados"] == {"situacao": "nao_coletado", "contagem": 0, "falta_na": "referencia"}
    assert r["portas"]["situacao"] == "nao_coletado"


def test_coletor_le_arquivos_sem_senha(tmp_path):
    (tmp_path / "etc/systemd/system/multi-user.target.wants").mkdir(parents=True)
    (tmp_path / "etc/systemd/system/multi-user.target.wants/sshd.service").write_text("")
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    (tmp_path / "etc/cron.d/backup").write_text("0 1 * * * root /bin/true\n")
    (tmp_path / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n#c\nana:$6$hash:1000:100::/home/ana:/bin/sh\n")
    estado = E.coletar_estado(str(tmp_path))
    assert estado["servicos_habilitados"] == ["sshd.service"]
    assert [c["nome"] for c in estado["contas"]] == ["root", "ana"]
    assert "$6$hash" not in str(estado)
    assert estado["tarefas"][0]["arquivo"] == "/etc/cron.d/backup" and len(estado["tarefas"][0]["sha256"]) == 64


def test_coletor_sem_passwd_devolve_none(tmp_path):
    assert E.contas(str(tmp_path)) is None and E.tarefas(str(tmp_path)) == []


def _banco(tmp_path):
    db = DatabaseManager(str(tmp_path / "s.db"), estado_dir=str(tmp_path))
    conn = db._get_conn()
    conn.executemany("INSERT INTO agents (uuid, hostname, ip_address, status) VALUES (?, ?, ?, 'ONLINE')",
                     [(A, "web01", "10.0.0.1"), (B, "ref01", "10.0.0.2")])
    conn.commit()
    conn.close()
    return db


def test_banco_grava_quem_quando_e_resumo(tmp_path):
    db = _banco(tmp_path)
    assert db.get_reference(A) is None
    assert db.set_reference(A, B, 7, "d1", quem="ana")
    ref = db.get_reference(A)
    assert (ref["ref_agent_uuid"], ref["ref_capture_id"], ref["ref_digest"], ref["updated_by"]) == (B, 7, "d1", "ana")
    assert ref["updated_at"] > 0
    assert db.set_reference(A) and db.get_reference(A) is None


def test_gravacao_exige_comandar_e_tabela_vai_para_o_postgresql():
    assert autenticacao.permissao_da_rota("/cmdreferencia/%s" % A) == autenticacao.COMANDAR
    import importlib.util
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("copia", os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert dict(mod.TABELAS)["reference_machines"] == "agent_uuid" and "reference_machines" in mod.CHAVE_DE_TEXTO


def test_formulario_recusa_captura_inexistente(servidor, tmp_path):  # noqa: F811
    servidor.controller.db = _banco(tmp_path)
    r, _t = _pedido(servidor, "POST", "/cmdreferencia/%s" % A,
                    urllib.parse.urlencode({"ref_agent": B, "ref_capture": "999"}))
    assert r.status == 302 and r.getheader("Location").endswith("aviso=referencia_invalida")
    assert servidor.controller.db.get_reference(A) is None
    r, html = _pedido(servidor, "GET", "/referencia/%s" % A)
    assert r.status == 200 and "<option value='%s'" % B in html and "/cmdreferencia/%s" % A in html
    assert _pedido(servidor, "GET", "/cmdreferencia/%s" % A)[0].status == 405


def test_agente_coleta_o_estado_do_host():
    import io
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    daemon = io.open(os.path.join(raiz, "src", "controllers", "daemon_controller.py"), encoding="utf-8").read()
    assert "full_data['estado_do_host'] = coletar_estado(" in daemon


def test_programa_vazio_ou_apagado_nao_derruba_a_comparacao():
    """[AUD-268] exe_path made only of blanks or of " (deleted)" has no first word."""
    from src.core.referencia import _portas
    for exe in (" (deleted)", "   "):
        assert list(_portas({"packages": {"listening": {"5": ["tcp 0.0.0.0:22"]}},
                             "processes": {"5": {"exe_path": exe}}}))[0].startswith("? ")


def _completa():
    cap = _cap([("bash", "5.2")], escuta={"10": ["tcp 0.0.0.0:22"]}, servicos=["sshd.service"],
               contas=[{"nome": "ana", "uid": 1000, "shell": "/bin/bash"}],
               tarefas=[{"arquivo": "/etc/crontab", "sha256": "ab"}], procs={"10": {"exe_path": "/usr/sbin/sshd"}})
    cap["estado_do_host"]["cortes"] = []
    cap["estado_do_host"]["fontes_de_tarefa"] = ["/etc/crontab"]
    return cap


@pytest.mark.parametrize("bloco,parte,valor,tipo", [
    ("estado_do_host", "cortes", 7, "contas"), ("estado_do_host", "contas", 7, "contas"),
    ("estado_do_host", "contas", "texto", "contas"), ("estado_do_host", "contas", [{"nome": ["x"]}], "contas"),
    ("estado_do_host", "servicos_habilitados", [["x"], 3], "servicos_habilitados"),
    ("estado_do_host", "tarefas", [{"arquivo": 9}], "tarefas"), ("estado_do_host", "nao_lidas", 3, "tarefas"),
    ("packages", "listening", {"10": 22}, "portas"), ("packages", "listening", {"10": "tcp 0.0.0.0:22"}, "portas"),
    ("packages", "items", [4], "pacotes")])
def test_parte_malformada_e_nao_coletada(bloco, parte, valor, tipo):
    """[F-577] Never an exception, and never a difference that nobody read."""
    ruim = _completa()
    ruim[bloco][parte] = valor
    for referencia, atual, lado in ((_completa(), ruim, "captura"), (ruim, _completa(), "referencia")):
        aviso = comparar(referencia, atual)[tipo]
        assert (aviso["situacao"], aviso["falta_na"]) == ("nao_coletado", lado)


@pytest.mark.parametrize("valor", [7, 0, "texto", ["x"], [1], {"x": 1}, {"10": 3}, True, None, 1.5, [None], [{}]])
def test_nenhum_formato_derruba_a_comparacao(valor):
    casos = [valor]
    for bloco in ("packages", "estado_do_host", "processes"):
        casos.append(dict(_completa(), **{bloco: valor}))
        for parte in _completa()[bloco]:
            casos.append(dict(_completa(), **{bloco: dict(_completa()[bloco], **{parte: valor})}))
    casos.append(dict(_completa(), packages=dict(_completa()["packages"], listening_max=valor)))
    for ruim in casos:
        for par in ((_completa(), ruim), (ruim, _completa()), (ruim, ruim)):
            assert set(comparar(*par)) == {"pacotes", "portas", "servicos_habilitados", "contas", "tarefas"}
