# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_conteiner_privilegiado.py
# DESCRIPTION: [C-204] Privileged container: CapBnd equal to that of PID 1 of the
#              host with Seccomp off, for root and for a common user (CapEff does
#              not separate them). The cases are those measured on 2026-12-22
#              with Podman and Docker 28.5.1.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import SEV_INFO, SEV_MEDIUM
from src.detections import Contexto, descobrir, executar
from src.detections import conteiner_privilegiado as C

HOST = "000001ffffffffff"
COMUM = "00000000a80425fb"          # default set of the runtimes, no SYS_ADMIN
COM_SYS_ADMIN = "00000000a82425fb"  # the same plus CAP_SYS_ADMIN (bit 21)


def _no(pid, cid=None, bnd=COMUM, seccomp=2, eff="0000000000000000", cmd="/usr/bin/sleep 600", uid=0):
    no = {"pid": pid, "ppid": 1, "cmd": cmd, "exe_path": cmd.split()[0], "uid": uid,
          "seguranca": {"cap_eff": eff, "cap_bnd": bnd, "seccomp": seccomp}}
    if cid:
        no.update(container_id=cid, container_type="podman")
    return no


def _achados(*nos, **kw):
    processos = {"1": _no(1, bnd=HOST, seccomp=0, cmd="/usr/lib/systemd/systemd")}
    processos.update({str(n["pid"]): n for n in nos})
    return C.detectar(Contexto(processos=processos, **kw))


def test_privilegiado_com_root_e_com_usuario_comum():
    """With a common user CapEff is zero: only CapBnd and Seccomp give it away."""
    for uid, eff in ((0, HOST), (990, "0000000000000000")):
        a = _achados(_no(100, "c1", bnd=HOST, seccomp=0, eff=eff, uid=uid))
        assert [(f.severity, f.technique, f.evidence["container_id"]) for f in a] == [(SEV_MEDIUM, "T1611", "c1")]


def test_um_achado_por_conteiner():
    a = _achados(_no(100, "c1", bnd=HOST, seccomp=0), _no(101, "c1", bnd=HOST, seccomp=0))
    assert len(a) == 1 and a[0].evidence["pids"] == ["100", "101"]


def test_conteiner_comum_fica_fora():
    assert _achados(_no(100, "c1"), _no(101, "c2", eff=COMUM)) == []


def test_so_sys_admin_e_informacao():
    a = _achados(_no(100, "c1", bnd=COM_SYS_ADMIN))
    assert [(f.severity, f.evidence["caps_do_host"]) for f in a] == [(SEV_INFO, ["CAP_SYS_ADMIN"])]
    assert a[0].technique == ""


def test_so_sem_seccomp_e_informacao():
    a = _achados(_no(100, "c1", seccomp=0))
    assert [(f.severity, f.evidence["seccomp_desligado"]) for f in a] == [(SEV_INFO, True)]


def test_conjunto_do_host_com_seccomp_ligado_nao_e_privilegiado():
    a = _achados(_no(100, "c1", bnd=HOST, seccomp=2))
    assert [f.severity for f in a] == [SEV_INFO]


def test_processo_do_host_nao_e_avaliado():
    """Host processes have the bounding set of PID 1 and often Seccomp off."""
    assert _achados(_no(100, bnd=HOST, seccomp=0)) == []


def test_conteiner_do_agente_e_identificado_e_nao_escondido():
    a = _achados(_no(100, "c9", bnd=HOST, seccomp=0), conteiner_do_agente="c9")
    assert len(a) == 1 and a[0].evidence["agente"] is True and a[0].severity == SEV_MEDIUM
    assert a[0].title.startswith("Privileged container of the Sys-Inspector agent") and a[0].technique == ""


def test_sem_cap_bnd_nada_e_concluido():
    """Captures before C-204 have no cap_bnd: nothing is proven."""
    no = _no(100, "c1", bnd=None, seccomp=0)
    assert [f.severity for f in _achados(no)] == [SEV_INFO]
    no["seguranca"].pop("cap_bnd")
    assert [f.severity for f in _achados(no)] == [SEV_INFO]


def test_modulo_descoberto_e_executado():
    nomes = {n: (m, p) for n, m, p in descobrir()}
    assert "conteiner_privilegiado" in nomes and nomes["conteiner_privilegiado"][1] == []
    ctx = Contexto(processos={"1": _no(1, bnd=HOST, seccomp=0), "5": _no(5, "c1", bnd=HOST, seccomp=0)})
    achados, inventario = executar(ctx, modulos=[("conteiner_privilegiado", C, [])])
    item = [i for i in inventario if i["nome"] == "conteiner_privilegiado"][0]
    assert item["situacao"] == "concluido" and item["achados"] == 1


def test_textos_nos_dois_idiomas():
    from src.core import i18n
    for texto in (C.DESCRICAO_PRIVILEGIADO, C.DESCRICAO_AGENTE, C.DESCRICAO_PARCIAL, C.RECOMENDACAO):
        assert texto in i18n.FRASES_EM_INGLES
        assert i18n.traduzir_frase(texto, "pt-BR") != texto


def test_nome_do_agente_na_linha_de_comando_nao_disfarca():
    """[AUD-262] The name of the product in the arguments took T1611 and the referral away."""
    no = _no(100, "c1", bnd=HOST, seccomp=0, cmd="/bin/sh -c 'sleep 999 # sys-inspector'")
    for do_agente in (None, "c9"):
        a = _achados(no, conteiner_do_agente=do_agente)
        assert [(f.technique, f.evidence["agente"], bool(f.referral)) for f in a] == [("T1611", False, True)]


def test_conteiner_do_proprio_agente_vem_do_cgroup_dele(monkeypatch):
    from src.collectors import process_tree
    lidos = []
    monkeypatch.setattr(process_tree, "_get_container_info", lambda pid: lidos.append(pid) or ("abc", "podman"))
    assert process_tree.conteiner_deste_processo() == "abc" and lidos == ["self"]
