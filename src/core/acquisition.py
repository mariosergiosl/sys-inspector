# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/acquisition.py
# DESCRIPTION: DIRECTED evidence acquisition (C-043): the minimum that keeps the
#              evidence from evaporating between the moment the hosts list points to the
#              host and the moment the examiner gets to it.
#
# WHY:         Before this module the tool wrote, in the writable-and-executable memory
#              finding: "capture the process memory BEFORE any
#              action: ending it erases exactly the content that would prove the
#              injection". And it did nothing. The finding came out with custody "nothing
#              preserved". When the examiner arrived, the process was dead, the binary
#              gone, and all that was left was the report STATING there was something there.
#
# BOUNDARY:    D-032 sets what this module may and may not do, and the rule
#              is not "as much as fits": mass collection is not the job of this
#              tool. Neither gigabytes of memory, nor gigabytes of traffic,
#              nor a full copy of a large artifact. It collects the maximum
#              needed for TWO purposes, and nothing beyond them:
#
#                1. IDENTIFY: recognize that there is a pattern, and which one;
#                2. DIRECT: say what the object is and which analysis concludes it.
#
#              Proof is bench work (mass collection, decryption,
#              manual or assisted analysis), and excellent tools already exist
#              for it. Competing for that space would take this tool away from the
#              work only it does, which is looking at every host.
#
# THREE PARTS: For every acquired object, in this order of priority:
#              - HASH of the whole object: identity without carrying the content;
#              - METADATA: where it was, whose it was, since when;
#              - a small EXCERPT, with a ceiling: supports reading the PATTERN (is it an
#                ELF? is it shellcode? does it have a command-and-control string?).
#
# NEVER LIE:   Every ceiling reached becomes a declared field, never silent truncation.
#              An excerpt cut without warning is worse than a missing excerpt: the reader
#              assumes they saw the whole artifact (D-020). That is why every return
#              carries what was done AND what was not done.
#
# OFF BY DEF:  Off by default. Turning it on changes the behavior of an agent in
#              use (it starts writing on the measured host), and that is a decision of
#              the operator, not a side effect of updating the tool.
#
# NOTES:       Compatible with Python 3.6. No collector dependency: a
#              path or a (pid, region) pair comes in and a custody dict comes out.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import errno
import os
import stat
import time
import base64
import hashlib
import logging

from src.core.findings import (CUSTODY_NONE, CUSTODY_HASH, CUSTODY_FULL)

LOG = logging.getLogger("Acquisition")

# Default ceilings. Chosen to fit store-and-forward without negotiation: a
# whole capture with several findings is still an ordinary network payload.
PADRAO = {
    "enabled": False,
    # Excerpt per artifact. 4 KB comfortably take the ELF header, the start of a
    # shellcode and the first strings, which is what answers "what pattern is this".
    "excerpt_bytes": 4096,
    # Above this, the hash becomes that of the EXCERPT and not of the whole object. It exists
    # because a hash is cheap in space but not in READING: scanning a huge object
    # on the measured host costs I/O nobody asked for.
    "hash_max_bytes": 16 * 1024 * 1024,
    # Full copy only for a small artifact (the CUSTODY_FULL case of D-032).
    "copy_max_bytes": 262144,
    # Budget of the whole CAPTURE. Without it, a host with 200 findings acquires 200
    # times the individual ceiling, and the individual ceiling loses its purpose.
    "capture_max_bytes": 4 * 1024 * 1024,
    # [F-657] Bytes READ in the whole capture to compute the hashes. Past it the hash covers
    # only the excerpt, and the custody says so.
    "read_max_bytes": 256 * 1024 * 1024,
    "dir": "/var/lib/sys-inspector/acquired",
}

# [F-649] Of each budget, one common user takes at most a quarter and all of them together
# three quarters: the rest is kept for what belongs to root.
PARTE_DE_UM_USUARIO = 0.25
PARTE_DOS_COMUNS = 0.75

# Reasons for not acquiring. They are report data, not error messages: each
# one answers "why there is no preserved evidence here".
NAO_LIGADA = "aquisicao desligada na configuracao deste agente"
SEM_ORCAMENTO = "orcamento de aquisicao da captura esgotado"
ILEGIVEL = "objeto nao pode ser lido pelo agente"
# A reason OF ITS OWN, not ILEGIVEL: "the target is not a regular file" is an answer
# different from "could not read it". The first says there was no sample to
# preserve; the second says there was and the read failed. The report needs to
# tell the two apart (D-020).
NAO_E_ARQUIVO_COMUM = "o alvo existe mas nao e um arquivo comum"
# [REV-009] The path comes from a process of the user, and the agent reads as root:
# a symbolic link put there after the process started would make the agent copy
# a file the user cannot read (/etc/shadow) into the capture.
LINK_SIMBOLICO = "o alvo e um link simbolico; o agente nao o segue"
OBJETO_TROCADO = "o arquivo no caminho nao e mais o objeto que o detector viu"

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

# O_NONBLOCK does not exist on Windows. If missing, it is zero and the type guard
# still holds: it is the main defense; the flag is the second one.
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class ObjetoNaoRegular(OSError):
    """The target exists, was opened, and is not a regular file."""


class ObjetoTrocado(OSError):
    """The opened file is not the inode the detector saw (REV-009)."""


def _abre_regular(caminho, seguir=False, inode=None):
    """
    Opens a REGULAR file for reading, with no risk of hanging the agent.

    [REV-009] Without seguir, a symbolic link in the last component is refused
    (O_NOFOLLOW). seguir=True is only for the /proc links (/proc/PID/exe,
    /proc/PID/map_files/...), which the kernel resolves to the object mapped by
    the process and not to the name on disk. inode, when given, must be the inode
    of the opened descriptor.

    Two guards, needed for different reasons:

    - S_ISREG: FIFO, socket and device are not a sample of anything, and
      opening a FIFO with no writer BLOCKS INDEFINITELY. The path gets here,
      in every caller, from content written by the ATTACKER: the rootkit
      collector reads /etc/ld.so.preload (whose hostile content is the premise of the
      finding itself) and memory forensics reads paths from /proc/PID/maps.
      Without this guard, a `mkfifo /tmp/x` plus one line in ld.so.preload
      turn the agent off: it hangs in the middle of the capture, stops collecting and stops
      delivering. It is the agent that goes silent of D-015, caused by the detector itself,
      which is the worst possible outcome: the tool becomes the vector.

    - O_NONBLOCK: closes the race between checking and opening. Between stat and open
      the attacker can swap the regular file for a FIFO; with the flag the
      open returns at once instead of hanging.

    The type check is redone on the DESCRIPTOR already opened (fstat), and not only
    on the path, because the descriptor is what will be read: checking the path and reading
    something else is exactly the gap the race above exploits.
    """
    fd = os.open(caminho, os.O_RDONLY | _O_NONBLOCK | (0 if seguir else _O_NOFOLLOW))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ObjetoNaoRegular(caminho)
        if inode is not None and st.st_ino != int(inode):
            raise ObjetoTrocado(caminho)
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb"), st


def _config_de(config):
    """Reads the forensics.acquisition section of the configuration, with the defaults."""
    valores = dict(PADRAO)
    try:
        secao = (config or {}).get("forensics", {}).get("acquisition", {}) or {}
    except AttributeError:
        secao = {}
    for chave in PADRAO:
        if chave in secao and secao[chave] is not None:
            valores[chave] = secao[chave]
    return valores


class Acquirer(object):
    """
    Runs the directed acquisition within the declared ceilings.

    One instance per CAPTURE: the total budget is per capture, and a long-lived
    object would accumulate spending across captures and turn acquisition off on its own
    after a few hours, silently. That is exactly the kind of failure
    this project has already paid for once (the agent that goes silent, D-015).
    """

    def __init__(self, config=None):
        self.cfg = _config_de(config)
        self.enabled = bool(self.cfg.get("enabled"))
        self.gasto = 0
        self._por_dono = {}
        self._dir_pronto = False

    # --------------------------------------------------------------------------
    # ESTADO
    # --------------------------------------------------------------------------
    def _sem_aquisicao(self, motivo, extra=None):
        """
        Custody of an object that was NOT acquired, with the declared reason.

        Returns a dict instead of None on purpose: the report must be able to say
        "not collected" with the reason, which is different from "there was nothing" (D-020).
        """
        base = {"level": CUSTODY_NONE, "acquired": False, "reason": motivo}
        if extra:
            base.update(extra)
        return base

    def _dono(self, uid):
        """Account that answers for the uid (ranges of user namespaces)."""
        from src.collectors.process_tree import tetos
        return tetos().dono(uid)

    def _resta(self, chave, uid):
        """Bytes of the budget of this key (capture_max_bytes, read_max_bytes) the owner may still use."""
        teto = int(self.cfg[chave])
        gasto = self._por_dono.setdefault(chave, {})
        resta = teto - sum(gasto.values())
        dono = self._dono(uid)
        if dono != 0:
            comuns = sum(v for d, v in gasto.items() if d != 0)
            resta = min(resta, int(teto * PARTE_DE_UM_USUARIO) - gasto.get(dono, 0),
                        int(teto * PARTE_DOS_COMUNS) - comuns)
        return max(0, resta)

    def _gastar(self, chave, uid, quantos):
        gasto, dono = self._por_dono.setdefault(chave, {}), self._dono(uid)
        gasto[dono] = gasto.get(dono, 0) + quantos
        if chave == "capture_max_bytes":
            self.gasto += quantos

    def _garante_dir(self):
        if self._dir_pronto:
            return True
        try:
            if not os.path.isdir(self.cfg["dir"]):
                os.makedirs(self.cfg["dir"], 0o700)
            self._dir_pronto = True
        except OSError as exc:
            LOG.error("[ACQ] Diretorio de aquisicao indisponivel (%s): %s",
                      self.cfg["dir"], exc)
            self._dir_pronto = False
        return self._dir_pronto

    # --------------------------------------------------------------------------
    # NUCLEO: HASH DO INTEIRO + RECORTE
    # --------------------------------------------------------------------------
    def _digere(self, leitor, tamanho, uid=0):
        """
        Hash of the object and an excerpt of its start, in a single pass.

        PARAMETER leitor: function(n) -> bytes, already positioned at the start of the object.
        PARAMETER tamanho: known size of the object, or 0 when unknown.

        Returns (sha256, escopo_do_hash, recorte, lidos). Scope "full" means
        the hash covers the whole object and therefore identifies it; "excerpt"
        means it covers only the excerpt, and the report MUST say so,
        otherwise a partial hash is read as if it identified the whole object.
        """
        teto_hash = min(int(self.cfg["hash_max_bytes"]), self._resta("read_max_bytes", uid))
        teto_recorte = int(self.cfg["excerpt_bytes"])
        escopo = "full"
        if tamanho and tamanho > teto_hash:
            escopo = "excerpt"

        h = hashlib.sha256()
        recorte = b""
        lidos = 0
        limite = teto_recorte if escopo == "excerpt" else max(teto_hash, teto_recorte)
        while lidos < limite:
            pedaco = leitor(min(65536, limite - lidos))
            if not pedaco:
                break
            h.update(pedaco)
            if len(recorte) < teto_recorte:
                recorte += pedaco[:teto_recorte - len(recorte)]
            lidos += len(pedaco)
        # Unknown size (0, as in /proc) and the read stopped at the ceiling: the
        # hash covers only the start of the object. Until 2026-11-20 the scope stayed
        # "full" and the report said "whole object" about a truncated hash.
        if escopo == "full" and not tamanho and lidos >= limite and leitor(1):
            escopo = "prefix"
        self._gastar("read_max_bytes", uid, lidos)
        return h.hexdigest(), escopo, recorte, lidos

    # --------------------------------------------------------------------------
    # FILE
    # --------------------------------------------------------------------------
    def acquire_file(self, caminho, copiar=True, abrir=None, inode=None):
        """
        Acquires a suspicious file: hash of the whole, metadata and excerpt.

        The full copy only happens when the file fits the copy ceiling. A
        small binary fits and becomes CUSTODY_FULL, which is the case where the examiner
        receives the sample and does not need to go back to the host (which may no longer exist).

        [REV-009] caminho is what the custody records. abrir is the /proc link
        that reaches the mapped object (map_files); without it the path is opened
        without following a symbolic link. inode is the inode the detector saw;
        a different file at the path is refused.
        """
        if not self.enabled:
            return self._sem_aquisicao(NAO_LIGADA)
        alvo = abrir or caminho
        seguir = abrir is not None
        try:
            st = os.stat(alvo) if seguir else os.lstat(alvo)
        except OSError as exc:
            return self._sem_aquisicao(ILEGIVEL, {"error": str(exc),
                                                  "path": caminho})
        if stat.S_ISLNK(st.st_mode):
            LOG.warning("[ACQ] %s is a symbolic link; not followed", caminho)
            return self._sem_aquisicao(LINK_SIMBOLICO, {"path": caminho})

        # TYPE guard before any open. See _abre_regular: the
        # path comes from content written by the attacker, and a FIFO here hangs
        # the agent forever. Refusing early even avoids the cost of opening.
        if not stat.S_ISREG(st.st_mode):
            return self._sem_aquisicao(NAO_E_ARQUIVO_COMUM,
                                       {"path": caminho,
                                        "mode": oct(st.st_mode & 0o170000)})

        disponivel = self._resta("capture_max_bytes", st.st_uid)
        if disponivel <= 0:
            return self._sem_aquisicao(SEM_ORCAMENTO, {"path": caminho, "uid": st.st_uid})

        try:
            fh, st = _abre_regular(alvo, seguir, inode)
            try:
                sha, escopo, recorte, lidos = self._digere(fh.read, st.st_size, st.st_uid)
            finally:
                fh.close()
        except ObjetoTrocado:
            return self._sem_aquisicao(OBJETO_TROCADO, {"path": caminho})
        except ObjetoNaoRegular:
            # The target changed type between stat and open: the race exists,
            # and the descriptor already opened is what told the truth.
            return self._sem_aquisicao(NAO_E_ARQUIVO_COMUM, {"path": caminho})
        except (IOError, OSError) as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                return self._sem_aquisicao(LINK_SIMBOLICO, {"path": caminho})
            return self._sem_aquisicao(ILEGIVEL, {"error": str(exc),
                                                  "path": caminho})

        self._gastar("capture_max_bytes", st.st_uid, len(recorte))
        custodia = {
            "level": CUSTODY_HASH,
            "acquired": True,
            "path": caminho,
            "size": st.st_size,
            "sha256": sha,
            "hash_scope": escopo,
            "hash_bytes": lidos,
            "mtime": int(st.st_mtime),
            "ctime": int(st.st_ctime),
            "uid": st.st_uid,
            "mode": oct(st.st_mode & 0o7777),
            "excerpt_b64": base64.b64encode(recorte).decode("ascii"),
            "excerpt_bytes": len(recorte),
            "truncated": bool(st.st_size > len(recorte)),
            "acquired_at": int(time.time()),
        }

        cabe_na_copia = (copiar
                         and st.st_size <= int(self.cfg["copy_max_bytes"])
                         and st.st_size <= disponivel)
        if cabe_na_copia and self._garante_dir():
            destino = os.path.join(
                self.cfg["dir"], "%s-%s" % (sha[:16],
                                            os.path.basename(caminho) or "obj"))
            try:
                # The copy reopens the target, so it repeats the guard: between reading
                # the hash and this line the attacker had another window to swap
                # the file for a FIFO.
                origem, _st_copia = _abre_regular(alvo, seguir)
                # Hash of the bytes that actually go into the copy, computed while
                # writing. Until 2026-11-20 the copy had no hash of its own: if the
                # file changed between the hash read and this reopening, the
                # stored copy was not the object of the recorded sha256, and nothing
                # said so (reference: the EscritorComHash of HexisForensics).
                h_copia = hashlib.sha256()
                try:
                    with open(destino, "wb") as saida:
                        bloco = origem.read(int(self.cfg["copy_max_bytes"]))
                        h_copia.update(bloco)
                        saida.write(bloco)
                        copiados = len(bloco)
                finally:
                    origem.close()
                os.chmod(destino, 0o400)
                custodia["level"] = CUSTODY_FULL
                custodia["copy_path"] = destino
                custodia["copy_sha256"] = h_copia.hexdigest()
                if escopo == "full" and custodia["copy_sha256"] != sha:
                    custodia["copy_mismatch"] = True
                    LOG.warning("[ACQ] A copia de %s difere do objeto do hash: "
                                "o arquivo mudou entre a leitura e a copia",
                                caminho)
                # The excerpt was already counted above and is inside the copy: adding
                # the whole size again counted the excerpt twice.
                # Counts what was WRITTEN to the copy, not the size read in the
                # first stat: the file may have changed between the two.
                self._gastar("capture_max_bytes", st.st_uid, max(0, copiados - len(recorte)))
            except (IOError, OSError) as exc:
                # ObjetoNaoRegular inherits from OSError and lands here on purpose: a
                # failed copy does NOT invalidate the acquisition, because the hash and the
                # excerpt are already in hand. But it cannot go silently,
                # otherwise the report promises a copy that does not exist.
                LOG.error("[ACQ] Copia de %s falhou: %s", caminho, exc)
                custodia["copy_error"] = str(exc)

        return custodia

    # --------------------------------------------------------------------------
    # REGIAO DE MEMORIA
    # --------------------------------------------------------------------------
    @staticmethod
    def _uid_do_processo(pid):
        """Owner of the process; no account in particular (-1) when it already ended."""
        try:
            return os.stat("/proc/%d" % pid).st_uid
        except OSError:
            return -1

    def acquire_memory_region(self, pid, inicio, fim):
        """
        Acquires the memory region the tool ALREADY flagged.

        This is exactly where D-027 replaced LiME with directed acquisition:
        it does not acquire "the process memory", it acquires THE REGION a
        detector pointed to (today, the writable-and-executable region). No kernel
        module, no gcc, without stopping the process: only a read of /proc/PID/mem, the
        same principle of not interfering with the object under analysis that the memory
        forensics module already follows.

        PARAMETER inicio, fim: in hexadecimal, as they appear in /proc/PID/maps.
        """
        if not self.enabled:
            return self._sem_aquisicao(NAO_LIGADA)
        regiao = "%s-%s" % (inicio, fim)
        try:
            ini = int(str(inicio), 16)
            f = int(str(fim), 16)
            # Converted once: the except below called int(pid) again and,
            # with an invalid pid, raised inside the error handling.
            pid = int(pid)
        except (TypeError, ValueError):
            return self._sem_aquisicao(ILEGIVEL, {"region": regiao})
        tamanho = max(0, f - ini)
        if not tamanho:
            return self._sem_aquisicao(ILEGIVEL, {"region": regiao})

        uid = self._uid_do_processo(pid)
        if self._resta("capture_max_bytes", uid) <= 0:
            return self._sem_aquisicao(SEM_ORCAMENTO, {"region": regiao, "uid": uid})

        try:
            with open("/proc/%d/mem" % int(pid), "rb", 0) as fh:
                fh.seek(ini)
                sha, escopo, recorte, lidos = self._digere(fh.read, tamanho, uid)
        except (IOError, OSError, ValueError) as exc:
            # A process that ended, an unmapped region, or permission denied.
            # None of the three is evidence of anything, but all of them must
            # show in the report: "could not read" is not "there was nothing".
            return self._sem_aquisicao(ILEGIVEL,
                                       {"error": str(exc), "pid": int(pid),
                                        "region": regiao})

        self._gastar("capture_max_bytes", uid, len(recorte))
        return {
            "level": CUSTODY_HASH,
            "acquired": True,
            "pid": int(pid),
            "region": regiao,
            "size": tamanho,
            "sha256": sha,
            "hash_scope": escopo,
            "hash_bytes": lidos,
            "excerpt_b64": base64.b64encode(recorte).decode("ascii"),
            "excerpt_bytes": len(recorte),
            "truncated": bool(tamanho > len(recorte)),
            "acquired_at": int(time.time()),
        }
