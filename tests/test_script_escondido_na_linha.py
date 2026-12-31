# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_script_escondido_na_linha.py
# DESCRIPTION: F-892. A script of a temporary folder with options before it, or with its path
#              written in another way, was left without a finding: the line of a process born in
#              the capture has eight arguments of 47 characters, and the folder was compared by the
#              start of the text.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types

import pytest

from src.collectors import tetos_da_captura as L
from src.core import temp_exec as T
from src.core import vigilancia as V
from src.detections import Contexto
from src.detections import pasta_temporaria as PT

SEM_ROOT = not hasattr(os, "geteuid") or os.geteuid() != 0


@pytest.mark.parametrize("caminho", [
    "/./tmp/x.sh", "//tmp/x.sh", "/usr/../tmp/x.sh", "/proc/self/root/tmp/x.sh", "/../tmp//./x.sh",
    "/proc/thread-self/root/proc/1/root/tmp/x.sh", "/proc/self/task/7/root/tmp/x.sh", "/proc/self/root/../tmp/x.sh",
    "/tmp/a/../x.sh", "/" + "./" * 200 + "tmp/x.sh"])
def test_outras_formas_do_mesmo_caminho(caminho):
    """FAILS on 752b651, except for the last but one."""
    assert T.programa_em_pasta_temporaria("bash " + caminho) == "/tmp/x.sh"
    assert T.programa_em_pasta_temporaria(caminho + " -v") == "/tmp/x.sh"
    if len(caminho) < 256:                  # what the event has room for
        reg = V.registro_do_evento("E", 2 ** 22 + 9, 1, 1000, "x", caminho)
        assert V.regra_disparada(reg) == "executavel_inseguro"


@pytest.mark.parametrize("linha", [
    "bash /tmp/../opt/x.sh", "/tmp/../usr/bin/vim /etc/a", "bash /proc/self/tmp/x.sh", "bash /tmpx/x.sh", "bash x.sh"])
def test_caminho_que_sai_da_pasta_temporaria(linha):
    assert T.programa_em_pasta_temporaria(linha) is None


@pytest.mark.parametrize("linha", [
    "bash x.sh", "bash ./x.sh", "sh -e ../tmp/x.sh", "bash -eo pipefail x.sh", "./x.sh", "timeout 5 bash x.sh",
    "bash /proc/self/cwd/x.sh", "python3 -uW ignore x.sh", "sh -c ./x.sh"])
def test_caminho_relativo_pela_pasta_atual(linha):
    assert T.programa_em_pasta_temporaria(linha, "/tmp") == "/tmp/x.sh"
    assert T.programa_em_pasta_temporaria(linha, "/opt/app") is None


@pytest.mark.parametrize("linha", [
    "vim x", "tar czf b.tgz a", "cat x.sh", "bash -c ls", "bash -s arg", "python3 - arg", "python3 -m http.server",
    "python3 -uc print(1)", "awk {print} dados", "perl -ne print dados", "java Main dados", "php -r 1; dados",
    "sh -c cd /opt; bash x.sh", "node -e 1 dados", "ruby -ne print dados", "grep a b", "bash"])
def test_na_pasta_temporaria_sem_executar_nada_dela(linha):
    """A relative name is of the current folder only where a program is expected."""
    assert T.programa_em_pasta_temporaria(linha, "/tmp") is None


@pytest.mark.parametrize("linha", [
    "bash -eo pipefail /tmp/x.sh", "bash -o posix -O extglob /tmp/x.sh", "bash -rcfile /etc/a /tmp/x.sh",
    "bash -norc /tmp/x.sh", "bash -- /tmp/x.sh", "bash - /tmp/x.sh", "perl -Mstrict -w /tmp/x.sh",
    "perl -I lib /tmp/x.sh", "lua -e 1 /tmp/x.sh", "node --require a /tmp/x.sh", "node -r /tmp/x.sh a.js",
    "java -cp a -jar /tmp/x.sh", "python3 -bX dev /tmp/x.sh", "gawk -v a=1 -f /tmp/x.sh d", "php -d a=1 /tmp/x.sh",
    "expect -c 1 /tmp/x.sh", "ruby -W2 -I lib /tmp/x.sh"])
def test_opcoes_antes_do_script(linha):
    assert T.programa_em_pasta_temporaria(linha) == "/tmp/x.sh"


@pytest.mark.parametrize("linha,esperado", [
    (["python3", "-X", "a b", "/tmp/x.py"], "/tmp/x.py"), (["python3", "-X", "a;b", "/tmp/x.py"], "/tmp/x.py"),
    (["python3", "-X", "", "/tmp/x.py"], "/tmp/x.py"), (["bash", "--rcfile", "a b", "/tmp/x.sh"], "/tmp/x.sh"),
    (["bash", "-c", "cd /; . /tmp/a | /tmp/x.sh"], "/tmp/a"), (["bash", "-c", "ls", "/tmp/x.sh"], None),
    (["bash", "/opt/a b", "/tmp/x.sh"], None), (["ssh", "host", "cd /; /tmp/x.sh"], None),
    (["bash", "/tmp/a b.sh"], "/tmp/a b.sh"), (["bash", "", "/tmp/x.sh"], None), (["bash", "-e", ""], None)])
def test_argumento_com_espaco_ou_vazio(linha, esperado):
    """
    FAILS on 752b651: the line was read as one text, and the space or the ";" ended the search.
    FAILS on 818f5dc: an empty argument after a shell raised IndexError, and the capture was lost. [F-908]
    """
    assert T.programa_em_pasta_temporaria(linha) == esperado


def test_argumentos_do_evento_chegam_separados():
    from src.core import eventfmt as F
    texto = F.junta_argumentos([b"-X", b"a b", b"", b"/tmp/x.py", b"", b""])
    assert texto == "-X a b /tmp/x.py" and texto.lista == ["-X", "a b", "", "/tmp/x.py"]
    assert F.junta_argumentos([b"a"], 1).lista == ["a", "..."]
    assert T.argumentos_separados(b"bash\0a b\0\0c\0") == ["bash", "a b", "", "c"]
    assert T.argumentos_separados(b"titulo novo") == ["titulo novo"]
    assert T.programa_em_pasta_temporaria(["sshd: ana/0"], "/tmp") is None      # a title, not a program


OITO = "/bin/bash" + " -e" * 8 + " ..."


@pytest.mark.parametrize("linha,abertos,esperado", [
    (OITO, ["/tmp/x.sh"], ("/tmp/x.sh", "aberto")),
    (OITO, ["/dev/shm/x.sh", "/opt/a"], ("/dev/shm/x.sh", "aberto")),
    (OITO, ["/opt/ok.sh", "/tmp/dados"], (None, "")),           # what it reads after is data
    (OITO, [], (None, "")),
    ("bash /" + "./" * 23 + "...", ["/" + "./" * 40 + "tmp/x.sh"], ("/tmp/x.sh", "comeco")),
    ("bash /opt/" + "a" * 42 + "...", ["/tmp/dados", "/opt/" + "a" * 60], (None, "")),
    ("bash /tmp/" + "a" * 42 + "...", ["/tmp/" + "a" * 60], ("/tmp/" + "a" * 60, "comeco")),
    ("bash /tmp/" + "a" * 42 + "...", [], ("/tmp/" + "a" * 42 + "...", "linha")),
    ("bash [?] ...", ["/tmp/x.sh"], ("/tmp/x.sh", "aberto")),
    ("bash /opt/ok.sh a b c d e f g ...", ["/opt/ok.sh", "/tmp/dados"], (None, "")),
    ("bash -c " + "a" * 47 + "...", ["/tmp/dados"], (None, "")),
    ("sh -c [ -z x | awk ... - a", ["/tmp/dados"], (None, "")),
    ("bash -c cat a | python3 ...", ["/tmp/dados"], (None, "")),
    ("tar -a -b -c -d -e -f -g -h ...", ["/tmp/x"], (None, "")),
    ("awk -v a=1 -v b=2 -v c=3 -v d=4 ...", ["/tmp/dados"], (None, "")),
    ("awk -v a=1 -v b=2 -v c=3 -f ...", ["/tmp/x.awk", "/tmp/dados"], ("/tmp/x.awk", "aberto")),
    ("vim [?]", ["/tmp/x"], (None, ""))])
def test_linha_cortada_usa_o_que_o_interpretador_abriu(linha, abertos, esperado):
    assert T.programa_de_linha_cortada(linha, abertos) == esperado


@pytest.mark.parametrize("caminho,direto", [
    ("/usr/bin/x", "/usr/bin/x"), ("/a/.b/c", "/a/.b/c"), ("/a/b/", "/a/b"), ("/", "/"), ("/proc/1/root/tmp/x", "/tmp/x"),
    ("/proc/1/fd", "/proc/1/fd"), ("/a..b/c.", "/a..b/c."), ("/a/..", "/"), ("x", None)])
def test_forma_direta_do_caminho(caminho, direto):
    assert T.sem_voltas(caminho) == direto


@pytest.mark.parametrize("programa,precisa", [
    ("/usr/bin/bash", True), ("/usr/bin/python3.12", True), ("/usr/bin/timeout", True), ("./x", True), ("", True),
    ("/usr/bin/ls", False), ("/tmp/x", False)])
def test_pasta_atual_lida_so_quando_pode_ser_usada(programa, precisa):
    """[F-896] It is read at each execution, before the process ends."""
    assert T.usa_a_pasta_atual(programa) is precisa


def test_o_que_o_interpretador_abre_para_si_nao_e_o_script():
    lista = T.Abertos()
    lista.abriu("/tmp/antes", 5)
    lista.abriu("/opt/b", 12)                   # read before the execution, by another channel
    lista.executou("/bin/bash", 10)
    for nome in ("/etc/ld.so.cache", "/lib64/libc.so.6", "/usr/lib/locale/locale-archive", "/home/u/.bash_profile",
                 "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache", "/dev/tty", "/dev/shm/x.sh", ".", ""):
        lista.abriu(nome, 11)
    assert lista.em_ordem() == ["/dev/shm/x.sh", "/opt/b"]
    lista.executou("/usr/bin/python3", 15)
    for nome in ("/usr/lib64/python3.6/os.py", "/home/u/.local/lib/python3.6/site-packages/a.pth",
                 "/usr/bin/python3.13._pth", "/usr/bin/pybuilddir.txt", "/usr/bin/firewalld"):
        lista.abriu(nome, 16)
    assert lista.em_ordem() == ["/usr/bin/firewalld"]
    lista.executou("/usr/bin/java", 20)
    for nome in ("/tmp/hsperfdata_u/7", "/tmp/dados", "/tmp/a.jar"):
        lista.abriu(nome, 21)
    assert lista.em_ordem() == ["/tmp/a.jar"]
    lista.executou("/usr/bin/tar", 30)
    lista.abriu("/tmp/x", 31)
    assert lista.em_ordem() == []


@pytest.mark.parametrize("nome", [".profile", "x.so", "lib/python/x", "package.json", ".bash_x", "site-packages/x"])
@pytest.mark.parametrize("programa", ["/bin/bash", "/usr/bin/python3"])
def test_script_com_nome_de_arquivo_do_interpretador(nome, programa):
    """FAILS on cf301de: these names were left out in any folder. [F-894]"""
    lista = T.Abertos()
    lista.executou(programa, 10)
    lista.abriu("/tmp/x/" + nome, 11)
    lista.abriu("/opt/dado", 12)
    assert T.programa_de_linha_cortada(programa + " -B" * 8 + " ...", lista.em_ordem()) == ("/tmp/x/" + nome, "aberto")


@pytest.mark.parametrize("nome", ["/usr/lib/app/run.sh", "/usr/share/app/run", "/usr/bin/tool", "/usr/libexec/x.sh"])
def test_script_do_sistema_que_le_um_dado_temporario(nome):
    """FAILS on cf301de: the script was taken for a file of the shell, and the data for the script. [F-894]"""
    lista = T.Abertos()
    lista.executou("/bin/bash", 10)
    lista.abriu(nome, 11)
    lista.abriu("/tmp/dado", 12)
    assert T.programa_de_linha_cortada(OITO, lista.em_ordem()) == (None, "")


def _achados(tmp_path, **no):
    no = dict({"pid": 5, "ppid": 1, "uid": 1000, "exe_path": "/usr/bin/bash"}, **no)
    return PT.detectar(Contexto(processos={"5": no}, raiz=str(tmp_path)))


def test_texto_do_achado_diz_de_onde_vem_o_script(tmp_path):
    achado, = _achados(tmp_path, cmd=OITO, temp_program="/tmp/x.sh", temp_program_via="aberto")
    assert "first file the interpreter opened" in achado.description and "cut" in achado.description
    assert achado.evidence["programa"] == "/tmp/x.sh"
    assert "may be data" in achado.description
    achado, = _achados(tmp_path, cmd=OITO, temp_program="/tmp/x.sh", temp_program_via="comeco")
    assert "with that beginning" in achado.description and "may be data" not in achado.description
    achado, = _achados(tmp_path, cmd="bash /tmp/x.sh", temp_program="/tmp/x.sh", temp_program_via="linha")
    assert "cut" not in achado.description


@pytest.mark.parametrize("via,conexao,severidade", [
    ("aberto", [], "Medium"), ("aberto", ["192.0.2.9:443 -> 198.51.100.7:443"], "High"), ("comeco", [], "High"), ("linha", [], "High")])
def test_arquivo_apagado_que_pode_ser_dado_nao_agrava(tmp_path, via, conexao, severidade):
    """FAILS on cf301de: High for data read and removed, with the command in the part of the line not seen. [F-893]"""
    achado, = _achados(tmp_path, cmd=OITO, temp_program="/tmp/x", temp_program_via=via, connections=conexao)
    assert achado.severity == severidade and achado.evidence["arquivo_apagado"]
    assert ("no longer on the disk" in achado.description) is (via != "aberto")


def test_script_de_conteiner_nao_e_procurado_no_disco_do_host(tmp_path):
    """FAILS on 752b651: High, as if the file had been removed."""
    assert [a.severity for a in _achados(tmp_path, cmd="bash /tmp/x.sh", container_id="ab")] == ["Medium"]
    assert [a.severity for a in _achados(tmp_path, cmd="bash /tmp/x.sh", ns_diff=["mnt"])] == ["Medium"]
    assert [a.severity for a in _achados(tmp_path, cmd="bash /tmp/x.sh")] == ["High"]


@pytest.fixture
def pasta():
    caminho = tempfile.mkdtemp(prefix="si-escondido-", dir="/tmp")
    os.chmod(caminho, 0o755)
    fora = tempfile.mkdtemp(prefix="si-escondido-", dir="/opt")
    os.chmod(fora, 0o755)
    yield caminho, fora
    shutil.rmtree(caminho)
    shutil.rmtree(fora)


def _casos(tmp, fora):
    """{name: (command, current folder, whether it is a finding)}; {q} is "curto" or "vivo"."""
    def alvo(nome):
        return "%s/{q}-%s" % (tmp, nome)
    longo = "/" + "./" * 40
    bash, py = ["/bin/bash"], [sys.executable, "-I"]
    casos = {
        "direto": (bash + [alvo("direto")], "/", True),
        "oito": (bash + ["-e"] * 8 + [alvo("oito")], "/", True),
        "python": (py + ["-B"] * 8 + [alvo("python")], "/", True),
        "longo": (bash + [longo + alvo("longo")[1:]], "/", True),
        "espaco": (py + ["-X", "a b;c", alvo("espaco")], "/", True),
        "pontos": (bash + ["/." + alvo("pontos")], "/", True),
        "barras": (bash + ["/" + alvo("barras")], "/", True),
        "volta": (bash + ["/usr/.." + alvo("volta")], "/", True),
        "raiz": (bash + ["/proc/self/root" + alvo("raiz")], "/", True),
        "relativo": (bash + ["{q}-relativo"], tmp, True),
        "oitorel": (bash + ["-e"] * 8 + ["{q}-oitorel"], tmp, True),
        "ledado": (bash + ["-e"] * 8 + ["%s/{q}-ledado" % fora], "/", False),
        "tar": (["tar", "cf", "/dev/null", "-C", tmp] + ["--totals"] * 6 + ["{q}-tar"], "/", False),
        "cat": (["cat"] + ["-u"] * 8 + [alvo("cat")], "/", False),
    }
    return casos


FILHO = r'''
import json, os, subprocess, sys, time
for c, d in sorted(json.load(open(sys.argv[1])), key=lambda x: x[1]):
    os.chdir(d)
    p = subprocess.Popen(c, stdout=subprocess.DEVNULL)
    if "/curto-" in " ".join(c) or " curto-" in " ".join(c):
        p.wait()
time.sleep(3)          # the folder of a relative path comes from here when the short one is gone
'''


def _motor(nome):
    E = pytest.importorskip("src.core.engine")
    m = E.SysInspectorEngine({"general": {}, "daemon": {"probe_engine": nome}})
    return m


@pytest.mark.skipif(SEM_ROOT, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_captura_acha_cada_forma_e_so_o_que_executa(nome, pasta):
    """FAILS on 752b651 in the eight options, the long path, the other forms and the relative path."""
    import json
    tmp, fora = pasta
    comandos, esperado = [], {}
    for q in ("curto", "vivo"):
        for caso, (comando, onde, acha) in _casos(tmp, fora).items():
            ficheiro = "%s/%s-%s" % (fora if caso == "ledado" else tmp, q, caso)
            espera = "sleep 6\n" if q == "vivo" else ""
            texto = "read x < %s/%s-dado\n%s:\n" % (tmp, q, espera) if caso == "ledado" else espera + ":\n"
            if caso in ("python", "espaco"):
                texto = "import time\ntime.sleep(%d)\n" % (6 if q == "vivo" else 0)
            with open(ficheiro, "w") as arq:
                arq.write(texto)
            comandos.append([[x.replace("{q}", q) for x in comando], onde])
            esperado[ficheiro] = acha
        with open("%s/%s-dado" % (tmp, q), "w") as arq:
            arq.write("dado\n")
        esperado["%s/%s-dado" % (tmp, q)] = False
    with open(fora + "/c.json", "w") as arq:
        json.dump(comandos, arq)
    m = _motor(nome)
    p = None
    try:
        m.start()
        if (m.motor_info or {}).get("motor") != nome:
            pytest.skip("engine %s does not load on this host" % nome)
        time.sleep(1.0)
        p = subprocess.Popen([sys.executable, "-I", "-c", FILHO, fora + "/c.json"], cwd="/")
        time.sleep(4)
    finally:
        m.stop()
        m.cleanup()         # stop() keeps the engine loaded: about 425 open files for each one
        if p is not None:
            p.wait()
    processos = dict((str(k), v) for k, v in json.loads(json.dumps(m.tree.to_json(), default=str)).items())
    achados = PT.detectar(Contexto(processos=processos, raiz="/"))
    vistos = [a.evidence["programa"] for a in achados]
    erros = [(x, processos_de(processos, x)) for x, acha in esperado.items() if (x in vistos) != acha]
    assert not erros, erros
    por_programa = dict((a.evidence["programa"], a) for a in achados)
    # The live one has its whole line, and the finding does not speak of a cut; of the short one it is said.
    assert "cut" not in por_programa[tmp + "/vivo-oito"].description
    assert "cut" in por_programa[tmp + "/curto-oito"].description
    marcados = set(v["temp_program"] for v in processos.values() if "UNSAFE" in v["context_tags"] and v["temp_program"])
    assert set(x for x, acha in esperado.items() if acha) <= marcados


def processos_de(processos, arquivo):
    nome = os.path.basename(arquivo)
    return [(v["cmd"][:90], v["exited"], v["temp_program"]) for v in processos.values()
            if nome in v["cmd"] or any(nome in str(f) for f in v["open_files"])]


def _no(P, pid, cmd, **campos):
    no = P.ProcessNode(pid, 1, cmd, 1000, 120)
    for campo, valor in campos.items():
        setattr(no, campo, valor)
    return no


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_linha_inteira_so_do_mesmo_processo_e_programa():
    """The whole line replaces the cut one only when the start, the program and the pieces seen agree."""
    P = pytest.importorskip("src.collectors.process_tree")
    p = subprocess.Popen(["/bin/bash", "-c", "read x; exit 0"] + ["a%d" % i for i in range(12)], stdin=subprocess.PIPE)
    try:
        while os.path.basename(os.readlink("/proc/%d/exe" % p.pid)) != "bash":
            time.sleep(0.01)
        time.sleep(0.2)
        certo = {"exe_path": os.readlink("/proc/%d/exe" % p.pid), "start_ticks": P.ticks_de_inicio(p.pid),
                 "exec_args": "-c read x; exit 0 a0 ...", "_cmd_inteiro": False,
                 "_linha_cortada": ["/bin/bash", "-c", "read x; exit 0", "a0", "..."]}
        for troca, muda in (({}, True), ({"exe_path": "/usr/bin/outro"}, False), ({"exited": True}, False),
                            ({"start_ticks": certo["start_ticks"] + 1}, False), ({"exec_args": "-c outra ..."}, False)):
            arvore = P.ProcessTree()
            arvore.nodes[p.pid] = _no(P, p.pid, " ".join(certo["_linha_cortada"]), **dict(certo, **troca))
            arvore.completa_linhas_cortadas()
            assert arvore.nodes[p.pid].cmd.endswith(" a11") is muda, troca
    finally:
        p.communicate(b"\n")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_programa_que_reescreve_a_propria_linha():
    """The line cut at the execution keeps answering when the whole one, read later, says another thing."""
    P = pytest.importorskip("src.collectors.process_tree")
    no = _no(P, 2 ** 22 + 5, "/usr/bin/python3 -B -B -B -B -B -B -B -B /opt/ok.py",
             _linha_cortada="/usr/bin/python3 -B -B -B -B -B -B -B -B ...")
    no._abertos.executou("/usr/bin/python3", 1)
    no._abertos.abriu("/tmp/x.py", 2)
    no._abertos.abriu("/opt/ok.py", 3)
    no.guarda_programa_temporario()
    assert (no.temp_program, no.temp_program_via) == ("/tmp/x.py", "aberto")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_relativo_de_processo_vivo_e_encerrado(tmp_path):
    P = pytest.importorskip("src.collectors.process_tree")
    pasta = tempfile.mkdtemp(prefix="si-escondido-", dir="/tmp")
    try:
        open(pasta + "/x.sh", "w").close()
        no = _no(P, 2 ** 22 + 5, "bash x.sh", _cwd="/", _descritores=[pasta + "/x.sh"])     # it changed folders
        no.guarda_programa_temporario()
        assert (no.temp_program, no.temp_program_via) == (pasta + "/x.sh", "linha")
        no = _no(P, 2 ** 22 + 5, "bash x.sh", _cwd=pasta, _descritores=["/opt/x.sh"])
        no.guarda_programa_temporario()
        assert no.temp_program == ""
        for nome, acha in (("x.sh", pasta + "/x.sh"), ("outro.sh", "")):
            no = _no(P, 2 ** 22 + 5, "bash " + nome, _cwd="", _cwd_do_pai=pasta)
            no.guarda_programa_temporario()
            assert no.temp_program == acha
        no = _no(P, 2 ** 22 + 5, "bash x.sh", _cwd="", _cwd_do_pai=pasta, container_id="ab")
        no.guarda_programa_temporario()
        assert no.temp_program == ""
    finally:
        shutil.rmtree(pasta)


def _registro(arquivo, args, pid=2 ** 22 + 9, ppid=1):
    return dict(V.registro_do_evento("E", pid, ppid, 1000, "x", arquivo), args=args)


def test_escalada_pelo_script_do_interpretador():
    """FAILS on 752b651: only the program itself was looked at."""
    v = V.Vigilancia()
    r = _registro("/bin/bash", "-e /usr/../tmp/x.sh")
    assert v.script_de_pasta_insegura(r) == "executavel_inseguro" and r["executavel"] == "/tmp/x.sh"
    assert v.script_de_pasta_insegura(r) is None            # once per record
    assert v.script_de_pasta_insegura(_registro("/bin/bash", "/opt/x.sh /tmp/dado")) is None
    assert v.script_de_pasta_insegura(_registro("/usr/bin/vim", "/tmp/x")) is None
    assert V.Vigilancia(regras=["kexec"]).script_de_pasta_insegura(_registro("/bin/bash", "/tmp/x.sh")) is None


def test_escalada_poupa_o_instalador_do_sistema(monkeypatch):
    v = V.Vigilancia()
    monkeypatch.setattr(V, "_uid_do_processo", lambda pid: 0)
    monkeypatch.setattr(V, "_programa", lambda pid: "/usr/bin/rpm")
    assert v.script_de_pasta_insegura(_registro("/bin/sh", "/var/tmp/rpm-tmp.Ab1 1")) is None
    monkeypatch.setattr(V, "_uid_do_processo", lambda pid: 1000)
    assert v.script_de_pasta_insegura(_registro("/bin/sh", "/var/tmp/rpm-tmp.Ab1 1")) == "executavel_inseguro"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_escalada_le_a_linha_inteira_do_processo_vivo():
    pasta = tempfile.mkdtemp(prefix="si-escondido-", dir="/tmp")
    try:
        with open(pasta + "/x.sh", "w") as arq:
            arq.write("read x\n")
        p = subprocess.Popen(["/bin/bash"] + ["-e"] * 8 + ["x.sh"], stdin=subprocess.PIPE, cwd=pasta)
        time.sleep(0.3)
        from src.collectors.process_tree import ticks_de_inicio
        certo = ticks_de_inicio(p.pid)
        for inicio, regra in ((certo, "executavel_inseguro"), (certo + 1, None)):
            r = _registro("/bin/bash", "-e " * 8 + "...", p.pid)
            assert V.Vigilancia().script_de_pasta_insegura(r, inicio) == regra
        p.communicate(b"\n")
    finally:
        shutil.rmtree(pasta)


def test_aviso_da_escalada_sai_quando_os_argumentos_chegam():
    E = pytest.importorskip("src.core.engine")
    from src.core import execucoes as X
    avisos = []
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock, m.vigilancia, m._execucoes, m.modo = threading.RLock(), V.Vigilancia(), X.Execucoes(), V.MODO_HIBRIDO
    m.ao_gatilho = avisos.append
    ev = types.SimpleNamespace(pid=2 ** 22 + 9, ppid=1, uid=1000, comm=b"bash", type_id=b"E", quando=100, inicio=0,
                               prio=120)
    m._fora_da_janela(ev, "E", "/bin/bash")
    assert avisos == []
    m._execucoes.pedido(X.Pedido(pid=ev.pid, uid=1000, quando=90, arquivo="/bin/bash", args="/tmp/x.sh",
                                 via_descritor=False, descritor=0, falhas=0))
    assert [a["regra"] for a in avisos] == ["executavel_inseguro"]


ANA, BIA = 1000, 1001


def _linha(limites, uid, quantos, pid=7):
    bruto = b"/bin/bash\0" + b"-e\0" * quantos + b"/tmp/x.sh\0"
    return limites.linha_de_comando(pid, uid, io.BytesIO(bruto))


def test_linha_comum_nao_gasta_a_parte_do_usuario():
    """[F-895] The usual line is always examined, whatever the others spent."""
    limites = L.Tetos([])
    for n in range(20):
        _linha(limites, ANA, 50000, n)
    bruto, lista, lida, toda = _linha(limites, ANA, 40)
    assert lida and toda and lista[-1] == "/tmp/x.sh" and len(lista) == 42 and bruto.endswith(b"/tmp/x.sh\0")


def test_linhas_longas_tem_limite_por_usuario():
    """FAILS on cf301de: every argument of every process was examined, more than once. [F-895]"""
    limites = L.Tetos([])
    respostas = [_linha(limites, ANA, 180000, n) for n in range(60)]
    examinados = sum(len(r[1]) for r in respostas)
    assert examinados <= L.POR_USUARIO["argumentos"][0] + 60 * L.ARGUMENTOS_LIVRES
    lidos = sum(len(r[0]) for r in respostas)
    assert lidos <= L.POR_USUARIO["linhas"][0] + 60 * L.LINHA_LIVRE
    assert not any(r[3] for r in respostas) and limites.linhas_em_parte == 60
    assert limites.limites() == [(L.MOTIVO_LINHAS, [60, "uid 1000: 60"])]
    # Another user and root still have theirs.
    assert _linha(limites, BIA, 50000)[3] and _linha(limites, 0, 100000)[3]


def test_linha_lida_so_no_comeco_diz_que_o_tamanho_nao_e_conhecido():
    curto, corte = L.Tetos([]).comando(ANA, "a" * 5000, lida=False)
    assert curto == "a" * 5000 and corte == {"tamanho": 0, "sha256": ""}
    H = pytest.importorskip("src.exporters.html_report")
    texto = H._cortes_do_processo(types.SimpleNamespace(cmd=curto, cmd_cut=corte))
    assert "5000" in texto and "SHA-256" not in texto


@pytest.mark.parametrize("quantos, toda", [(63, True), (64, True), (65, False)])
def test_o_zero_do_fim_nao_e_um_argumento(quantos, toda):
    """FAILS on 818f5dc: 64 arguments, all read, were counted as a line read in part. [F-907]"""
    limites = L.Tetos([])
    limites._parte("argumentos", ANA, 10 ** 9)
    for fim in (b"\0", b""):
        _bruto, lidos, lida, inteira = limites.linha_de_comando(5, ANA, io.BytesIO(b"\0".join([b"a"] * quantos) + fim))
        assert len(lidos) == min(quantos, 64) and lida and inteira is toda
    assert limites.linhas_em_parte == (0 if toda else 2)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
@pytest.mark.parametrize("some", [False, True])
def test_arquivo_aberto_pode_ser_dado_mesmo_pela_pasta_do_pai(tmp_path, some):
    """FAILS on 818f5dc: the reason became the folder of the parent, and data read and removed was High. [F-904]"""
    P = pytest.importorskip("src.collectors.process_tree")
    pasta = tempfile.mkdtemp(prefix="si-escondido-", dir="/tmp")
    try:
        open(pasta + "/dados.txt", "w").close()
        no = _no(P, 2 ** 22 + 5, OITO, _separados=OITO.split(), _cmd_inteiro=False, _linha_cortada=OITO.split(),
                 _cwd="", _cwd_do_pai=pasta)
        no._abertos.executou("/bin/bash", 1)
        no._abertos.abriu("dados.txt", 2)
        no.guarda_programa_temporario()
        assert (no.temp_program, no.temp_program_via) == (pasta + "/dados.txt", "aberto")
        achado, = _achados(tmp_path if some else "/", cmd=OITO, temp_program=no.temp_program,
                           temp_program_via=no.temp_program_via)
        assert achado.severity == "Medium" and "may be data" in achado.description
    finally:
        shutil.rmtree(pasta)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_cada_linha_e_examinada_uma_vez(monkeypatch):
    """FAILS on cf301de: the whole line was examined again at each look at the process. [F-895]"""
    P = pytest.importorskip("src.collectors.process_tree")
    vezes = []
    verdadeira = P.programa_em_pasta_temporaria
    monkeypatch.setattr(P, "programa_em_pasta_temporaria", lambda *a: vezes.append(a) or verdadeira(*a))
    no = _no(P, 2 ** 22 + 5, "bash -e x.sh", _cwd="/opt")
    for _ in range(5):
        no.guarda_programa_temporario()
    assert len(vezes) == 3 and no.temp_program == ""            # as it is, relative, and from the folder it has
    no.cmd = "bash /tmp/x.sh"
    no.guarda_programa_temporario()
    assert no.temp_program == "/tmp/x.sh"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_primeira_leitura_e_releitura_respeitam_o_limite(monkeypatch):
    """[F-895] Long lines of processes alive before the capture, and of the ones that arrived cut."""
    P = pytest.importorskip("src.collectors.process_tree")
    monkeypatch.setitem(L.POR_USUARIO, "argumentos", (5000, None))
    vivos = [subprocess.Popen(["/bin/bash"] + ["-e"] * 4000 + ["-c", "read x; exit 0"], stdin=subprocess.PIPE)
             for _ in range(3)]
    try:
        time.sleep(0.5)
        P.iniciar_captura() if hasattr(P, "iniciar_captura") else None
        monkeypatch.setitem(P._TETOS, "atual", L.Tetos([]))
        arvore = P.ProcessTree()
        for p in vivos:
            assert arvore._ler_processo("/proc/%d" % p.pid, arvore._uptime(), 0) == 1
        nos = [arvore.nodes[p.pid] for p in vivos]
        # Root has twice the part, which is two of these.
        fator = L.FATOR_DO_ROOT if os.geteuid() == 0 else 1
        assert [no._cmd_inteiro for no in nos] == [True] * fator + [False] * (3 - fator)
        assert all(no.cmd.startswith("/bin/bash -e -e") for no in nos)
        fora = dict(P.tetos().limites())
        assert fora[L.MOTIVO_LINHAS][0] == 3 - fator
        # Already read in this capture: not again.
        antes = P.tetos().linhas_em_parte
        assert arvore.completa_linhas_cortadas() == [] and P.tetos().linhas_em_parte == antes
    finally:
        for p in vivos:
            p.communicate(b"\n")


def test_escalada_com_linhas_longas_tem_limite_e_e_contada(monkeypatch):
    """[F-895] Between captures, the same limit for each minute, and what went past it is in the next capture."""
    horas = [100.0]
    v = V.Vigilancia(agora=lambda: horas[0])
    usados = []

    def falsa(pid, inicio, uid, limites):
        usados.append(limites)
        limites.linhas_em_parte += 1
        return ["/bin/bash", "-e"], False
    monkeypatch.setattr(V, "_linha_inteira", falsa)
    for hora in (100.0, 130.0, 161.0):
        horas[0] = hora
        assert v.script_de_pasta_insegura(_registro("/bin/bash", "-e " * 8 + "...")) is None
    assert usados[0] is usados[1] and usados[1] is not usados[2]
    bloco = v.recolher(V.MODO_HIBRIDO)
    assert bloco["linhas_em_parte"] == 3 and "linhas_em_parte" not in v.recolher(V.MODO_HIBRIDO)
    H = pytest.importorskip("src.exporters.html_report")
    assert any(x.startswith("3 ") for x in H._notas_das_execucoes(bloco))


@pytest.mark.skipif(SEM_ROOT, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_usos_comuns_com_a_linha_cortada(nome, pasta):
    """FAILS on cf301de: High for data removed after awk read it, and nothing for ".profile". [F-893, F-894]"""
    import json
    tmp, fora = pasta
    dado = tmp + "/dado"
    with open(dado, "w") as arq:
        arq.write("a b\n")
    maus = [tmp + "/" + n for n in (".profile", "x.so", "package.json", ".bash_x")]
    for n in maus:
        with open(n, "w") as arq:
            arq.write("exit 0\n")
    comandos = [["/bin/bash"] + ["-e"] * 8 + [n] for n in maus]
    # The program opens the file of before the execution: it is not its script.
    comandos += [["/bin/sh", "-c", "exec 3< %s; exec /bin/bash -e -e -e -e -e -e -e -e -e -c :" % dado],
                 ["/bin/sh", "-c", "cp %s %s/some; awk -v a=1 -v b=2 -v c=3 -v d=4 '{print $1}' %s/some; rm %s/some" % (
                     dado, tmp, tmp, tmp)]]
    with open(fora + "/c.json", "w") as arq:
        json.dump([[c, "/"] for c in comandos], arq)
    m = _motor(nome)
    try:
        m.start()
        if (m.motor_info or {}).get("motor") != nome:
            pytest.skip("engine %s does not load on this host" % nome)
        time.sleep(1.0)
        subprocess.call([sys.executable, "-I", "-c", FILHO.replace("if ", "if True or ").replace("sleep(3)", "sleep(0)"),
                         fora + "/c.json"], cwd="/")
        time.sleep(1.5)
    finally:
        m.stop()
        m.cleanup()
    processos = dict((str(k), v) for k, v in json.loads(json.dumps(m.tree.to_json(), default=str)).items())
    achados = PT.detectar(Contexto(processos=processos, raiz="/"))
    assert sorted(a.evidence["programa"] for a in achados if tmp in a.title) == sorted(maus)
