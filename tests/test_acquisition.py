# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_acquisition.py
# DESCRIPTION: Guards directed acquisition (C-043) and the D-032 boundary.
#
# WHY: This module is the only one in the project that WRITES on the inspected host. Two things must be inviolable, and
# each protects against a different accident:
#
# 1. Off by default. An agent already deployed must not start writing on the measured host just because the tool was
# updated.
# 2. The caps always apply. D-032 says we collect enough to IDENTIFY and DIRECT, never the bulk. A cap that leaks turns
# the agent into a bulk collector, which is exactly what the decision forbids.
#
# And the third, which is about honesty and not resources: every cap reached must show in the result. A silently
# truncated excerpt is read as the whole artifact, and a sha256 of the excerpt shown as if it were the object's
# identifies the wrong thing.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import threading

import pytest

from src.core.acquisition import (Acquirer, PADRAO, NAO_LIGADA, SEM_ORCAMENTO,
                                  ILEGIVEL, NAO_E_ARQUIVO_COMUM)
from src.core.findings import CUSTODY_NONE, CUSTODY_HASH, CUSTODY_FULL


def _cfg(**kwargs):
    """Configuration with acquisition ON and the caps the test wants."""
    valores = {"enabled": True}
    valores.update(kwargs)
    return {"forensics": {"acquisition": valores}}


def _arquivo(tmpdir, nome, conteudo):
    caminho = os.path.join(str(tmpdir), nome)
    with io.open(caminho, "wb") as fh:
        fh.write(conteudo)
    return caminho


# ------------------------------------------------------------------------------
# A TRAVA PRINCIPAL: DESLIGADA POR PADRAO
# ------------------------------------------------------------------------------
def test_desligada_por_padrao_sem_nenhuma_configuracao():
    """
    Without any configuration, nothing is acquired. This test exists so that nobody flips the default "for
    convenience":
    turning acquisition on makes the agent write on the host it measures, and that is the operator's decision.
    """
    assert PADRAO["enabled"] is False
    assert Acquirer(None).enabled is False
    assert Acquirer({}).enabled is False


def test_desligada_devolve_o_motivo_em_vez_de_ficar_calada(tmpdir):
    """
    D-020: "not collected" is a different answer from "there was nothing", and the report must be able to say which of
    the
    two it is. Returning None would make both look the same on screen.
    """
    alvo = _arquivo(tmpdir, "amostra.bin", b"conteudo")
    resultado = Acquirer({}).acquire_file(alvo)
    assert resultado["acquired"] is False
    assert resultado["reason"] == NAO_LIGADA
    assert resultado["level"] == CUSTODY_NONE


# ------------------------------------------------------------------------------
# WHAT IS PRESERVED: HASH OF THE WHOLE, METADATA, EXCERPT
# ------------------------------------------------------------------------------
def test_hash_cobre_o_objeto_inteiro_mesmo_com_recorte_pequeno(tmpdir):
    """
    The core of D-032. The excerpt is small on purpose, but the HASH is of the whole object: it is what identifies the
    sample later, when the file no longer exists on the host. A hash of only the excerpt would identify the excerpt.
    """
    conteudo = b"\x7fELF" + os.urandom(50000)
    alvo = _arquivo(tmpdir, "grande.bin", conteudo)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq"), excerpt_bytes=128))

    r = a.acquire_file(alvo)
    assert r["sha256"] == hashlib.sha256(conteudo).hexdigest()
    assert r["hash_scope"] == "full"
    assert r["excerpt_bytes"] == 128
    assert r["truncated"] is True
    assert r["size"] == len(conteudo)


def test_objeto_grande_demais_tem_hash_do_recorte_e_diz_isso(tmpdir):
    """
    Above the hash cap the read stops, because scanning a huge object on the measured host costs I/O nobody asked for.
    What
    must NOT happen is the result looking the same as the previous case: the scope changes, and the report shows the
    difference.
    """
    conteudo = os.urandom(20000)
    alvo = _arquivo(tmpdir, "enorme.bin", conteudo)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq"),
                      hash_max_bytes=1000, excerpt_bytes=256))

    r = a.acquire_file(alvo)
    assert r["hash_scope"] == "excerpt"
    assert r["sha256"] != hashlib.sha256(conteudo).hexdigest()
    assert r["truncated"] is True


def test_metadados_do_arquivo_acompanham_a_aquisicao(tmpdir):
    alvo = _arquivo(tmpdir, "meta.bin", b"x" * 100)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    r = a.acquire_file(alvo)
    for campo in ("mtime", "ctime", "uid", "mode", "acquired_at"):
        assert campo in r, campo


# ------------------------------------------------------------------------------
# FULL COPY: ONLY FOR SMALL ARTIFACTS
# ------------------------------------------------------------------------------
def test_artefato_pequeno_vira_copia_integral(tmpdir):
    """
    The CUSTODY_FULL case of D-032: it fits whole within the cap, so the examiner receives the sample and does not
    need to
    go back to a host that may no longer exist.
    """
    alvo = _arquivo(tmpdir, "pequeno.bin", b"amostra pequena")
    destino = os.path.join(str(tmpdir), "acq")
    a = Acquirer(_cfg(dir=destino, copy_max_bytes=1024))

    r = a.acquire_file(alvo)
    assert r["level"] == CUSTODY_FULL
    assert os.path.exists(r["copy_path"])
    with io.open(r["copy_path"], "rb") as fh:
        assert fh.read() == b"amostra pequena"


def test_artefato_grande_nao_e_copiado_e_para_no_hash(tmpdir):
    """The boundary in one line: above the cap, identify without transporting."""
    alvo = _arquivo(tmpdir, "grande.bin", b"y" * 5000)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq"), copy_max_bytes=100))

    r = a.acquire_file(alvo)
    assert r["level"] == CUSTODY_HASH
    assert "copy_path" not in r


def test_o_nome_da_copia_carrega_o_hash(tmpdir):
    """
    Two files with the same name from different hosts or paths must not overwrite each other in the acquisition
    directory.
    The hash prefix solves that and, as a bonus, makes the file name verifiable.
    """
    alvo = _arquivo(tmpdir, "igual.bin", b"conteudo A")
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    r = a.acquire_file(alvo)
    assert os.path.basename(r["copy_path"]).startswith(r["sha256"][:16])


# ------------------------------------------------------------------------------
# CAPTURE BUDGET
# ------------------------------------------------------------------------------
def test_orcamento_da_captura_e_respeitado(tmpdir):
    """
    Without a per-capture cap, a host with 200 findings acquires 200 times the individual cap, and the individual cap
    stops
    meaning anything.
    """
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq"),
                      excerpt_bytes=1024, capture_max_bytes=2048,
                      copy_max_bytes=0))
    alvos = [_arquivo(tmpdir, "a%d.bin" % i, b"z" * 4000) for i in range(5)]

    resultados = [a.acquire_file(c) for c in alvos]
    adquiridos = [r for r in resultados if r.get("acquired")]
    recusados = [r for r in resultados if not r.get("acquired")]

    assert adquiridos, 'the budget must not run out before the first acquisition'
    assert recusados, 'the budget has to stop somewhere'
    assert all(r["reason"] == SEM_ORCAMENTO for r in recusados)


def test_o_orcamento_e_por_captura_e_nao_perpetuo(tmpdir):
    """
    One Acquirer per capture. If the object were long-lived, spending would accumulate across captures and acquisition
    would turn itself off after a few hours, without warning, which is the failure of the agent that goes silent
    (D-015).
    """
    cfg = _cfg(dir=os.path.join(str(tmpdir), "acq"), excerpt_bytes=1024,
               capture_max_bytes=1024, copy_max_bytes=0)
    alvo = _arquivo(tmpdir, "a.bin", b"z" * 4000)

    primeiro = Acquirer(cfg)
    primeiro.acquire_file(alvo)
    assert primeiro.acquire_file(alvo)["acquired"] is False

    # Next capture: new instance, full budget again.
    assert Acquirer(cfg).acquire_file(alvo)["acquired"] is True


# ------------------------------------------------------------------------------
# WHAT CANNOT BE READ
# ------------------------------------------------------------------------------
def test_arquivo_inexistente_diz_que_nao_conseguiu_ler(tmpdir):
    """
    A file that vanished between detection and acquisition is the NORMAL case in a forensic tool: the attacker
    deletes.
    That must not become an exception rising to the collection loop, nor vanish unexplained from the report.
    """
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    r = a.acquire_file(os.path.join(str(tmpdir), "nunca-existiu.bin"))
    assert r["acquired"] is False
    assert r["reason"] == ILEGIVEL
    assert "error" in r


def test_regiao_de_memoria_invalida_nao_explode(tmpdir):
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    assert a.acquire_memory_region(1, "zzz", "www")["acquired"] is False
    assert a.acquire_memory_region(1, "1000", "1000")["acquired"] is False


@pytest.mark.skipif(not os.path.exists("/proc/self/mem"),
                    reason="exige /proc (Linux)")
def test_regiao_de_memoria_do_proprio_processo_e_lida():
    """
    Proof on actual memory, without depending on a target process: reads a region of the test process itself. What is
    measured is the mechanics (seek, read, hash, excerpt, caps), the same used on the W+X region of a suspicious
    process.
    """
    candidatas = []
    with io.open("/proc/self/maps", "r") as fh:
        for linha in fh:
            partes = linha.split()
            if len(partes) >= 2 and partes[1].startswith("r"):
                candidatas.append(partes[0])
    assert candidatas, "nenhuma regiao legivel encontrada"

    # Hash cap low on purpose: the test measures the MECHANICS, and the chosen region may be large. Scanning megabytes
    # here
    # would only make the suite slow.
    a = Acquirer(_cfg(dir="/tmp/sys-inspector-test-acq", excerpt_bytes=256,
                      hash_max_bytes=65536, capture_max_bytes=1024 * 1024))

    # Walks until one succeeds, instead of requiring the FIRST.
    #
    # Found when running this on the VM: not every region marked readable in /proc/PID/maps can be read through
    # /proc/PID/mem. The first entries (the mapping of the executable itself) return EIO on kernel 6.4. That is not a
    # module
    # defect, it is a property of the interface, and that is exactly why the module treats a read failure as "could not
    # read", with the reason stated, instead of letting the exception rise.
    lido = None
    for regiao in candidatas:
        inicio, fim = regiao.split("-")
        r = a.acquire_memory_region(os.getpid(), inicio, fim)
        if r.get("acquired"):
            lido = (regiao, r)
            break

    assert lido, 'none of the readable regions could be acquired'
    regiao, r = lido
    assert r["excerpt_bytes"] > 0
    assert r["sha256"]
    assert r["region"] == regiao


@pytest.mark.skipif(not os.path.exists("/proc/self/mem"),
                    reason="exige /proc (Linux)")
def test_regiao_ilegivel_devolve_o_motivo_em_vez_de_excecao():
    """
    The other half of the finding above. A region listed as readable that cannot be read is a frequent case; it must
    not
    break the capture nor vanish unexplained from the report.
    """
    a = Acquirer(_cfg(dir="/tmp/sys-inspector-test-acq"))
    # High address, certainly unmapped.
    r = a.acquire_memory_region(os.getpid(), "7ffffffff000", "7ffffffff100")
    assert r["acquired"] is False
    assert r["reason"] == ILEGIVEL


# ------------------------------------------------------------------------------
# TYPE GUARD: THE FIFO THAT TURNS THE AGENT OFF
# ------------------------------------------------------------------------------
# Found in review, 2026-08-19. Not an edge case: the path that reaches acquire_file comes, in ALL callers, from content
# written by the attacker: /etc/ld.so.preload in the rootkit collector, and /proc/PID/maps in memory forensics. A
# `mkfifo /tmp/x` plus one line in ld.so.preload hung the agent forever in the middle of the capture: it stopped
# collecting and delivering, without dying. That is the silent agent of D-015, caused by the detector itself.
# ------------------------------------------------------------------------------
LINUX = hasattr(os, "mkfifo")


def _com_prazo(segundos, funcao, *args, **kwargs):
    """
    Runs `funcao` in a thread and requires it to FINISH within the deadline.

    Exists because the defect these tests guard neither raises nor returns a wrong value: it simply NEVER RETURNS.
    Without
    a deadline, a hanging test is indistinguishable from a slow one, and the whole suite hangs instead of reporting.
    """
    resultado = {}

    def alvo():
        try:
            resultado["valor"] = funcao(*args, **kwargs)
        except Exception as exc:            # pragma: no cover - so em falha
            resultado["erro"] = exc

    t = threading.Thread(target=alvo)
    t.daemon = True  # does not hold the interpreter
    t.start()
    t.join(segundos)
    assert not t.is_alive(), (
        "acquire_file NAO retornou em %ss: o agente ficaria pendurado aqui, "
        "que e exatamente o defeito que este teste guarda" % segundos)
    if "erro" in resultado:
        raise resultado["erro"]
    return resultado["valor"]


@pytest.mark.skipif(not LINUX, reason="os.mkfifo nao existe no Windows")
def test_fifo_no_lugar_do_artefato_nao_pendura_o_agente(tmpdir):
    """
    The central test of the defect. A FIFO WITHOUT A WRITER makes open() block indefinitely; here the acquisition must
    return, and return with the right reason.
    """
    fifo = os.path.join(str(tmpdir), "armadilha.so")
    os.mkfifo(fifo)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))

    r = _com_prazo(10, a.acquire_file, fifo)

    assert r["acquired"] is False
    assert r["reason"] == NAO_E_ARQUIVO_COMUM
    assert r["level"] == CUSTODY_NONE


@pytest.mark.skipif(not LINUX, reason="os.mkfifo nao existe no Windows")
def test_o_motivo_do_fifo_nao_se_confunde_com_falha_de_leitura(tmpdir):
    """
    D-020 applied to the `reason` field: "not a regular file" says there was NO sample to preserve; "could not read"
    says
    there was one and the read failed. Reusing ILEGIVEL would make the report confuse the two.
    """
    fifo = os.path.join(str(tmpdir), "f.so")
    os.mkfifo(fifo)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))

    r = _com_prazo(10, a.acquire_file, fifo)
    inexistente = a.acquire_file(os.path.join(str(tmpdir), "nunca-existiu"))

    assert r["reason"] != inexistente["reason"]
    assert inexistente["reason"] == ILEGIVEL


def test_diretorio_no_lugar_do_artefato_e_recusado(tmpdir):
    """A directory exists and is not a sample. Holds on both platforms."""
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    r = a.acquire_file(str(tmpdir))
    assert r["acquired"] is False
    assert r["reason"] == NAO_E_ARQUIVO_COMUM


@pytest.mark.skipif(not os.path.exists("/dev/null"),
                    reason="exige /dev/null (Linux)")
def test_dispositivo_no_lugar_do_artefato_e_recusado():
    """
    /dev/null is readable and would return the hash of empty content, which would enter the report as if it were the
    sample. Refusing is more honest than preserving nothing and calling it custody.
    """
    a = Acquirer(_cfg(dir="/tmp/sys-inspector-test-acq"))
    r = a.acquire_file("/dev/null")
    assert r["acquired"] is False
    assert r["reason"] == NAO_E_ARQUIVO_COMUM


@pytest.mark.skipif(not LINUX, reason="os.mkfifo nao existe no Windows")
def test_fifo_pelo_caminho_do_coletor_de_rootkit(tmpdir):
    """
    Proves the WHOLE chain, not just the isolated function: the rootkit collector reads /etc/ld.so.preload, and that
    file's
    content is written by the attacker. With the synthetic tree pointing to a FIFO, collect_rootkit must finish.
    """
    from src.collectors.rootkit import collect_rootkit

    fifo = os.path.join(str(tmpdir), "rootkit.so")
    os.mkfifo(fifo)
    raiz = str(tmpdir.mkdir("host"))
    for sub in ("proc", "etc"):
        os.makedirs(os.path.join(raiz, sub))
    with io.open(os.path.join(raiz, "proc", "stat"), "w") as fh:
        fh.write(u"btime 1700000000\n")
    with io.open(os.path.join(raiz, "proc", "modules"), "w") as fh:
        fh.write(u"")
    with io.open(os.path.join(raiz, "etc", "ld.so.preload"), "w") as fh:
        fh.write(u"%s\n" % fifo)

    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq")))
    achados = _com_prazo(15, collect_rootkit, raiz, 1700000100, a)

    assert any(f.technique == "T1574.006" for f in achados), (
        "o achado do preload tem que continuar aparecendo: a guarda protege o "
        "agente, nao esconde a deteccao")


# ------------------------------------------------------------------------------
# REGRESSION: A REGULAR FILE MUST NOT HAVE CHANGED AT ALL
# ------------------------------------------------------------------------------
def test_arquivo_comum_continua_adquirindo_exatamente_igual(tmpdir):
    """The guard must have cost the normal case nothing: same hash, same scope, same excerpt, same copy."""
    conteudo = b"\x7fELF" + os.urandom(3000)
    alvo = _arquivo(tmpdir, "amostra.bin", conteudo)
    a = Acquirer(_cfg(dir=os.path.join(str(tmpdir), "acq"), excerpt_bytes=256,
                      copy_max_bytes=8192))

    r = a.acquire_file(alvo)

    assert r["acquired"] is True
    assert r["level"] == CUSTODY_FULL
    assert r["sha256"] == hashlib.sha256(conteudo).hexdigest()
    assert r["hash_scope"] == "full"
    assert r["excerpt_bytes"] == 256
    assert r["truncated"] is True
    assert r["size"] == len(conteudo)
    with io.open(r["copy_path"], "rb") as fh:
        assert fh.read() == conteudo
