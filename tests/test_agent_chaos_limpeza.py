# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agent_chaos_limpeza.py
# DESCRIPTION: Locks the cleanup of tools/agent_chaos.sh at the end of the run and the preservation of an
# /etc/ld.so.preload the host already had.
#
# WHY: Measured on 2026-10-09: the artifacts planted on 2026-08-12 (/etc/cron.d/evil-cron, /etc/cron.d/.hidden-cron,
# /etc/systemd/system/evil-backdoor.service) were still on the three lab VMs, and every capture of those hosts reported
# the planted persistence. The script only cleaned up at the START of the next run. Requested on 2026-10-09:
# agent_chaos.sh must clean up everything it uses when it finishes.
#
# And the cleanup did "rm -f /etc/ld.so.preload": on a host with a legitimate preload, data loss.
#
# The test runs the actual script, in bash, on a copy with every path constant pointing to a temporary directory.
# Nothing touches the host's /etc or its processes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import shutil
import subprocess
import tempfile

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(RAIZ, "tools", "agent_chaos.sh")

pytestmark = pytest.mark.skipif(shutil.which("bash") is None
                                or os.name == "nt",
                                reason="exige bash de Linux")


def _caixa(tmp_path):
    """Copy of the script with every host path inside tmp_path."""
    with io.open(SCRIPT, encoding="ascii") as fh:
        texto = fh.read()
    # Without the --cleanup option, the script treats the argument as a DURATION and plants for real. Measured on
    # 2026-10-09: the first version of this test, run against the old script on .161, launched the actual chaos_maker
    # --all
    # four times (it found a copy in /tmp), truncated the host's /tmp/chaos.log and left four miner.sh in a loop. Fail
    # BEFORE
    # running.
    if "--cleanup)" not in texto:
        pytest.fail("agent_chaos.sh sem a opcao --cleanup: nao executo, "
                    "porque o argumento viraria duracao e o script plantaria")
    raiz = str(tmp_path)
    # Where the script looks for chaos_maker and where it writes the run log: everything inside the box, so nothing on
    # the
    # host is found or truncated.
    for real in ("/usr/bin/chaos_maker.sh", "/tmp/chaos_maker.sh",
                 "/usr/lib/python3.6/site-packages/tools/chaos_maker.sh",
                 "/tmp/chaos.log"):
        texto = texto.replace(real, raiz + "/nada" + real.replace("/", "_"))
    for nome, caminho in (("MARK", "mark"), ("SYS_LIB_DIR", "usrlocallib"),
                          ("SHM_LIB", "shm/libinject.so"),
                          ("PRELOAD_FILE", "etc/ld.so.preload"),
                          ("SVC_FILE", "etc/systemd/evil-backdoor.service"),
                          ("CRON_EVIL", "etc/cron.d/evil-cron"),
                          ("CRON_HIDDEN", "etc/cron.d/.hidden-cron"),
                          ("MINER", "shm/miner.sh"),
                          ("CHAOS_HOME", "chaos_home")):
        texto, n = re.subn(r'^%s="[^"]*"' % nome,
                           '%s="%s/%s"' % (nome, raiz, caminho), texto,
                           flags=re.M)
        assert n == 1, nome
    # Never kill a chaos_maker of the host running the suite.
    texto, n = re.subn(r'^\s*ps -eo pid,args \| grep "\[c\]haos_maker".*$',
                       "    :", texto, flags=re.M)
    assert n == 1
    for d in ("mark", "usrlocallib", "shm", "etc/systemd", "etc/cron.d"):
        os.makedirs(os.path.join(raiz, d), exist_ok=True)
    copia = os.path.join(raiz, "agent_chaos.sh")
    with io.open(copia, "w", encoding="ascii", newline="\n") as fh:
        fh.write(texto)
    return copia, raiz


def _rodar(copia, *args):
    return subprocess.run(["bash", copia] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=30)


def _escreve(caminho, conteudo):
    with io.open(caminho, "w", encoding="ascii") as fh:
        fh.write(conteudo)


def test_cleanup_remove_a_persistencia_plantada(tmp_path):
    """REPROVA A VERSAO ANTERIOR: nao existia --cleanup."""
    copia, raiz = _caixa(tmp_path)
    plantados = ["etc/cron.d/evil-cron", "etc/cron.d/.hidden-cron",
                 "etc/systemd/evil-backdoor.service"]
    for rel in plantados:
        _escreve(os.path.join(raiz, rel), "x\n")
    saida = _rodar(copia, "--cleanup")
    assert saida.returncode == 0, saida.stdout
    assert "AGENT_CHAOS_CLEANED" in saida.stdout
    for rel in plantados:
        assert not os.path.exists(os.path.join(raiz, rel)), rel


def test_preload_que_o_host_ja_tinha_volta_intacto(tmp_path):
    """REPROVA A VERSAO ANTERIOR: a limpeza apagava o arquivo inteiro."""
    copia, raiz = _caixa(tmp_path)
    preload = os.path.join(raiz, "etc/ld.so.preload")
    _escreve(preload, "/usr/lib64/libsnoopy.so\n")
    _escreve(preload + ".agent_chaos.bak", "/usr/lib64/libsnoopy.so\n")
    _escreve(preload, os.path.join(raiz, "usrlocallib/libhealthcheck.so"))
    _rodar(copia, "--cleanup")
    with io.open(preload, encoding="ascii") as fh:
        assert fh.read() == "/usr/lib64/libsnoopy.so\n"
    assert not os.path.exists(preload + ".agent_chaos.bak")


def test_preload_alheio_sem_copia_nao_e_apagado(tmp_path):
    copia, raiz = _caixa(tmp_path)
    preload = os.path.join(raiz, "etc/ld.so.preload")
    _escreve(preload, "/usr/lib64/outra.so\n")
    saida = _rodar(copia, "--cleanup")
    assert os.path.exists(preload), saida.stdout
    assert "left untouched" in saida.stdout


def test_preload_so_nosso_e_removido(tmp_path):
    copia, raiz = _caixa(tmp_path)
    preload = os.path.join(raiz, "etc/ld.so.preload")
    _escreve(preload, os.path.join(raiz, "usrlocallib/libhealthcheck.so"))
    _rodar(copia, "--cleanup")
    assert not os.path.exists(preload)


def test_a_rodada_agenda_a_limpeza_ao_terminar():
    """
    The script returns right after planting; the cleanup must be scheduled after the scenario AND on the path without
    chaos_maker.
    """
    with io.open(SCRIPT, encoding="ascii") as fh:
        texto = fh.read()
    corpo = texto.split("run_chaos() {")[1].split("\n}\n")[0]
    assert corpo.count("schedule_cleanup ") == 2, (
        'the cleanup at the end is no longer scheduled on one of the two paths')
    assert "--cleanup\" " in texto or "--cleanup\"" in texto
    assert 'setsid nohup bash "${maker}"' not in texto, (
        'launches the scenario again without the cleanup at the end')


def test_versao_do_script_acompanha_o_cabecalho():
    """REPROVA A VERSAO ANTERIOR: --version respondia 1.0.1 num 1.3.1."""
    from src.version import __version__
    saida = subprocess.run(["bash", SCRIPT, "--version"],
                           stdout=subprocess.PIPE, universal_newlines=True)
    assert saida.stdout.strip() == "agent_chaos.sh %s" % __version__


def test_a_caixa_nao_deixa_nada_real_ao_alcance(tmp_path):
    """
    Defect of the test material itself: the copy must not contain any host path the script writes, removes or runs.
    """
    copia, raiz = _caixa(tmp_path)
    with io.open(copia, encoding="ascii") as fh:
        # The WHOLE path inside the box becomes a marker: "<box>/etc/x" contains "/etc/" and is not the host's /etc.
        texto = re.sub(re.escape(raiz) + r"[^\s\"']*", "<CAIXA>", fh.read())
    for real in ("/etc/", "/dev/shm/", "/usr/local/lib", "/tmp/chaos",
                 "/usr/bin/chaos_maker.sh", "/opt/sys-inspector"):
        linhas = [l for l in texto.splitlines()
                  if real in l and not l.lstrip().startswith("#")
                  and not l.lstrip().startswith("echo")]
        assert not linhas, (real, linhas)


def test_prefere_o_chaos_maker_ao_lado_do_script():
    """On .161 there was an old copy in /tmp, which came first in the loop."""
    with io.open(SCRIPT, encoding="ascii") as fh:
        texto = fh.read()
    corpo = texto.split("find_chaos_maker() {")[1].split("\n}\n")[0]
    primeiro = corpo.index('"$(dirname "${SELF}")/chaos_maker.sh"')
    assert primeiro < corpo.index("/tmp/chaos_maker.sh")
    assert primeiro < corpo.index("/usr/bin/chaos_maker.sh")


def test_limpeza_mata_o_fallback_de_conteiner():
    """
    2026-12-09 and 2026-12-24: without podman/docker the container module runs unshare with a process of its own as
    PID 1 of the namespace. The two ignore SIGTERM, stayed after the cleanup and held up the agent stop for 90 s. The
    lines of the script run here on processes that ignore SIGTERM, as those do, without needing root.
    """
    with io.open(os.path.join(RAIZ, "tools", "chaos_maker.sh"), encoding="ascii") as fh:
        fonte = fh.read()
    assert re.search(r'unshare --fork --pid --mount-proc /bin/bash -c "sleep 9999" &\n\s*CONT_PID=\$!', fonte)
    limpeza = fonte.split("\ncleanup() {", 1)[1].split("\n}", 1)[0]
    bloco = limpeza[limpeza.index('    if [ -n "${CONT_PID:-}" ]'):]
    bloco = bloco[:bloco.index("\n    fi") + 7]
    roteiro = """
trap '' TERM
bash -c 'sleep 60 & echo $!; wait' > "$1" &
CONT_PID=$!
for _ in $(seq 50); do [ -s "$1" ] && break; sleep 0.1; done
DENTRO=$(cat "$1")
%s
wait 2>/dev/null
for _ in $(seq 20); do [ -e "/proc/$DENTRO" ] || break; sleep 0.1; done
for p in $CONT_PID $DENTRO; do
    grep -q '^State:[[:space:]]*[^Z]' "/proc/$p/status" 2>/dev/null && echo "vivo $p"
done
echo fim
""" % bloco
    with tempfile.TemporaryDirectory() as pasta:
        saida = subprocess.run(["bash", "-c", roteiro, "x", os.path.join(pasta, "pid")], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30).stdout
    assert saida.split() == ["fim"]
