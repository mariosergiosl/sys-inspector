# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_privilegio_lido_antes_de_largar_o_root.py
# DESCRIPTION: Capabilities read while a process was root are not charged to the user it became.
#
# WHY: On 2026-12-30 a lab capture had a High finding for "chronyc reload sources": the program starts as root
#      and gives root up at once. The capabilities had been read before the change and the user after it.
#
#      The events of one process also arrive by several channels and out of order: one made before the change put
#      root back, and half of the chronyc processes ended the capture as root.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import threading

import pytest

from src.collectors import process_security as P
from src.collectors import process_tree
from src.core import forma_da_captura

TODAS = "000001ffffffffff"
TITULO = "Non-root process holds high-impact capabilities"


def _status(real, efetivo, caps):
    return "Uid:\t%d\t%d\t%d\t%d\nCapEff:\t%s\n" % (real, efetivo, efetivo, efetivo, caps)


def _achados(uid, seg, **campos):
    proc = dict(campos, uid=uid, cmd="/opt/x/programa", seguranca=seg)
    return [a for a in P.collect_process_security({"10": proc}) if a.title.startswith(TITULO)]


def test_reading_of_root_is_not_charged_to_the_user():
    assert _achados(985, P.ler_status_seguranca(_status(0, 0, TODAS)), foi_root=True) == []


@pytest.mark.parametrize("campos", [{}, {"foi_root": True, "virou_root": True}])
def test_common_user_that_became_root_is_still_a_finding(campos):
    """The user of a service reaches root before /proc is read, and may give it up afterwards."""
    achado, = _achados(33, P.ler_status_seguranca(_status(0, 0, TODAS)), **campos)
    assert achado.severity == "High" and achado.evidence["uid_efetivo"] == 0


@pytest.mark.parametrize("efetivo", [985, 0])
def test_reading_of_the_user_is_still_a_finding(efetivo):
    """Kept capabilities, and a setuid program (real user common, effective root)."""
    achado, = _achados(985, P.ler_status_seguranca(_status(985, efetivo, TODAS)))
    assert achado.severity == "High"


def test_capture_without_the_field_behaves_as_before():
    seg = P.ler_status_seguranca(_status(985, 985, TODAS))
    del seg["uid_real"]
    assert len(_achados(985, seg)) == 1


@pytest.fixture
def _arvore(monkeypatch):
    """A tree whose process 4242 was read as root; the text of the next reading is set by the test."""
    atual = {"texto": _status(0, 0, TODAS)}
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False: atual["texto"] if caminho.endswith("/status") else None)
    arvore = process_tree.ProcessTree()
    arvore.add_or_update(4242, 1, "/opt/x/programa", 0, 120)
    assert arvore.nodes[4242].seguranca["uid_real"] == 0
    return arvore, atual


@pytest.mark.parametrize("depois, achados", [
    (_status(985, 985, "0" * 16), 0),      # gave everything up
    (None, 0),                             # already ended
    (_status(985, 985, TODAS), 1),         # kept the capabilities on purpose
])
def test_process_that_leaves_root(_arvore, depois, achados):
    arvore, atual = _arvore
    atual["texto"] = depois
    arvore.add_or_update(4242, 1, "programa", 985, 120, troca_identidade=False)
    no = arvore.nodes[4242]
    assert no.uid == 985 and no.foi_root
    assert len(_achados(no.uid, no.seguranca, foi_root=no.foi_root)) == achados
    if not achados:
        assert no.seguranca["uid_efetivo"] == 0      # still the evidence of the root it was


@pytest.mark.parametrize("passos", [[33], [33, 0, 33]])
def test_tree_of_a_service_that_reaches_root(monkeypatch, passos):
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False:
                        _status(0, 0, TODAS) if caminho.endswith("/status") else None)
    arvore = process_tree.ProcessTree()
    for uid in passos:
        arvore.add_or_update(4242, 1, "/opt/x/programa", uid, 120, troca_identidade=False)
    no = arvore.nodes[4242]
    campos = {nome: getattr(no, nome, False) for nome in ("foi_root", "virou_root")}
    assert len(_achados(no.uid, no.seguranca, **campos)) == 1


def test_the_server_accepts_the_field():
    captura = {"processes": {"10": {"pid": 10, "foi_root": True, "virou_root": True,
                                    "seguranca": P.ler_status_seguranca(_status(985, 0, TODAS))}}}
    forma_da_captura.sanear_captura(captura)
    processo = captura["processes"]["10"]
    assert processo["seguranca"]["uid_real"] == 985 and processo["foi_root"] and processo["virou_root"]
    assert "invalid_fields" not in processo


@pytest.fixture
def _motor(monkeypatch):
    """An engine whose processes are always read as root in /proc."""
    from src.core import engine
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False:
                        _status(0, 0, TODAS) if caminho.endswith("/status") else None)
    motor = engine.SysInspectorEngine.__new__(engine.SysInspectorEngine)
    motor.lock, motor.tree, motor.em_janela, motor.secundario = threading.RLock(), process_tree.ProcessTree(), True, None
    motor._execucoes = engine.Execucoes()
    return motor


def _passa(motor, eventos):
    """Events (instant, kind, uid, new uid) in the order of arrival; the process at the end, as in the capture."""
    from src.probes.backend_core import EventoT
    pid = os.getpid() + 100000
    for quando, tipo, uid, novo in eventos:
        evento = EventoT()
        for nome, valor in dict(pid=pid, ppid=1, uid=uid, comm=b"teste", prio=120, type_id=tipo, new_uid=novo,
                                new_euid=novo, quando=quando).items():
            setattr(evento, nome, valor)
        motor._trata_evento_bpf(evento)
    return json.loads(json.dumps(motor.tree.to_json()))[str(pid)]


@pytest.mark.parametrize("ordem", [(0, 1, 2, 3), (0, 1, 3, 2), (0, 3, 1, 2), (0, 2, 1, 3)])
def test_late_event_does_not_put_root_back(_motor, ordem):
    """chronyc: root at 10 and 20, the change at 30, user 985 at 40, in any order of arrival."""
    fatos = [(10, b"R", 0, 0), (20, b"R", 0, 0), (30, b"S", 0, 985), (40, b"R", 985, 0)]
    no = _passa(_motor, [fatos[i] for i in ordem])
    assert no["uid"] == 985 and no["foi_root"] and not no.get("virou_root")
    assert no["cred_changes"] == ["0->985"]
    assert "_uid_em" not in no
    assert [a for a in P.collect_process_security({"10": no}) if a.title.startswith(TITULO)] == []


@pytest.mark.parametrize("eventos", [
    [(10, b"R", 33, 0), (20, b"S", 33, 0), (30, b"S", 0, 33)],                          # reached root and left it
    [(10, b"R", 0, 0), (20, b"S", 0, 33), (30, b"S", 33, 0), (40, b"S", 0, 33)],        # born root, left, came back
])
def test_user_that_reached_root_and_left_is_still_a_finding(_motor, eventos):
    no = _passa(_motor, eventos)
    assert no["uid"] == 33 and no["virou_root"]
    achado, = [a for a in P.collect_process_security({"10": no}) if a.title.startswith(TITULO)]
    assert achado.severity == "High"


VIROU = "Process became root without sudo"
SUDO_INODE, OUTRO_INODE = 5, 6
SETUID, PRIVILEGIADO = 16, 1                # SI_M_PROG_SETUID, SI_M_PRIVILEGIADO


def _troca(motor, monkeypatch, trocas, loginuid=4294967295, depois=()):
    """Credential changes (uid, euid before is in the marks, new uid, new euid, marks, inode), then other events."""
    from src.core import vigilancia
    from src.probes.backend_core import EventoT
    monkeypatch.setattr(vigilancia, "_setuid_do_host", {(0, SUDO_INODE, 0): "/usr/bin/sudo"})
    pid = os.getpid() + 100000
    eventos = [dict(type_id=b"S", uid=u, new_uid=n, new_euid=e, marcas=m, exe_ino=i) for u, n, e, m, i in trocas]
    for ordem, campos in enumerate(eventos + [dict(type_id=b"E", uid=0, filename=nome) for nome in depois]):
        evento = EventoT()
        for nome, valor in dict(dict(pid=pid, ppid=1, comm=b"teste", prio=120, loginuid=loginuid,
                                     quando=10 + ordem), **campos).items():
            setattr(evento, nome, valor)
        motor._trata_evento_bpf(evento)
    no = json.loads(json.dumps(motor.tree.to_json()))[str(pid)]
    return no, [a for a in P.collect_process_security({str(pid): no}) if a.category == "privilege"]


SEM_PROGRAMA = [(33, 0, 0, 0, 0)]                                   # a kernel bug: no setuid program at all
PROGRAMA_ESTRANHO = [(33, 33, 0, SETUID, OUTRO_INODE), (33, 0, 0, SETUID | PRIVILEGIADO, OUTRO_INODE)]


@pytest.mark.parametrize("trocas", [SEM_PROGRAMA, PROGRAMA_ESTRANHO, PROGRAMA_ESTRANHO[1:]])
@pytest.mark.parametrize("depois", [(), (b"/usr/bin/sleep",)])
def test_service_that_becomes_root_and_stays_root(_motor, monkeypatch, trocas, depois):
    """FAILS on 8451a75: the process is root in the capture, and no rule looked at a root process of a service."""
    no, achados = _troca(_motor, monkeypatch, trocas, depois=depois)
    assert no["uid"] == 0
    achado, = achados
    assert achado.severity == "High" and achado.title.startswith(VIROU)
    assert achado.evidence["uid_antes"] == 33


@pytest.mark.parametrize("trocas", [
    [(33, 33, 0, SETUID, SUDO_INODE), (33, 0, 0, SETUID | PRIVILEGIADO, SUDO_INODE)],     # sudo
    [(33, 0, 0, PRIVILEGIADO, 0)],                                                        # a daemon with root saved
    [(0, 33, 33, PRIVILEGIADO, 0), (33, 0, 0, PRIVILEGIADO, 0)],                          # goes and comes back
])
@pytest.mark.parametrize("depois", [(), (b"/usr/bin/sleep",)])
def test_known_way_to_root_is_not_a_finding(_motor, monkeypatch, trocas, depois):
    """sudo runs the command in its own PID: who judges is the program at the time of the change."""
    no, achados = _troca(_motor, monkeypatch, trocas, depois=depois)
    assert no["uid"] == 0 and "root_sem_oficio" not in no and achados == []


@pytest.mark.parametrize("pai,titulo", [("sshd", "Root process in a user session"), ("sudo", VIROU), (None, VIROU)])
def test_session_of_a_user_has_one_high_finding(_motor, monkeypatch, pai, titulo):
    """root_sem_mediador answers for the session; the kernel ends the doubt of the orphan and of the child of sudo."""
    from types import SimpleNamespace
    from src.detections import root_sem_mediador as R
    monkeypatch.setattr(R, "_instalado", lambda contexto, no, cache: no.get("exe_path") or "")
    no, achados = _troca(_motor, monkeypatch, SEM_PROGRAMA, loginuid=1000)
    assert achados == []
    processos = {str(no["pid"]): no, "1": {"pid": 1, "ppid": 0, "uid": 0}}
    if pai:
        no["ppid"] = 50
        processos["50"] = {"pid": 50, "ppid": 1, "uid": 0, "exe_path": "/usr/bin/" + pai}
    achado, = R.detectar(SimpleNamespace(processos=processos, raiz="/"))
    assert achado.severity == "High" and achado.title.startswith(titulo)


@pytest.mark.parametrize("programa", ["/usr/bin/su", "/usr/bin/sudo", "/usr/sbin/sshd"])
@pytest.mark.parametrize("pai,titulo", [("sshd", "Root process in a user session"), ("bash", VIROU)])
def test_mediator_run_after_the_change_does_not_hide_it(_motor, monkeypatch, programa, pai, titulo):
    """FAILS on 3033a5d: a flaw gave root, and the same PID then ran su."""
    from types import SimpleNamespace
    from src.detections import root_sem_mediador as R
    monkeypatch.setattr(R, "_instalado", lambda contexto, no, cache: no.get("exe_path") or "")
    no, _achados_do_coletor = _troca(_motor, monkeypatch, SEM_PROGRAMA, loginuid=1000, depois=(programa.encode(),))
    no.update(ppid=50, exe_path=programa)
    pais = {"50": {"pid": 50, "ppid": 1, "uid": 0, "exe_path": "/usr/sbin/" + pai}, "1": {"pid": 1, "ppid": 0}}
    achado, = R.detectar(SimpleNamespace(processos=dict(pais, **{str(no["pid"]): no}), raiz="/"))
    assert achado.severity == "High" and achado.title.startswith(titulo)
    no.pop("root_sem_oficio")              # the legitimate su of the session
    assert R.detectar(SimpleNamespace(processos=dict(pais, **{str(no["pid"]): no}), raiz="/")) == []


def test_new_fields_are_in_the_shape_of_the_capture_and_the_text_is_translated(_motor, monkeypatch):
    from src.core import forma_da_captura, i18n
    no, (achado,) = _troca(_motor, monkeypatch, SEM_PROGRAMA)
    assert {"root_sem_oficio", "programa_da_troca", "virou_root"} <= set(no) & set(forma_da_captura.PROCESSO)
    assert "Processo virou root" in i18n.traduzir_texto(achado.title, "pt-BR")
    assert i18n.traduzir_texto(achado.description, "pt-BR") != achado.description


@pytest.mark.parametrize("programa", ["pkexec", "crontab", "mount", "fusermount3", "polkit-agent-helper-1"])
@pytest.mark.parametrize("de_pacote", [True, False])
def test_setuid_program_of_a_package_is_a_mediator(monkeypatch, programa, de_pacote):
    """pkexec waits for the password with the power of root; a copy of it, outside a package, stays a finding."""
    from src.collectors import integrity
    monkeypatch.setattr(integrity, "package_owner", lambda exe: "polkit" if de_pacote else "")
    achados = _achados(1000, {"uid_real": 1000, "uid_efetivo": 0, "caps_altas": ["CAP_SYS_ADMIN"]},
                       exe_path="/usr/bin/" + programa, cmd=programa)
    assert [a.severity for a in achados] == ([] if de_pacote else ["High"])
