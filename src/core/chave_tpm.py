# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/chave_tpm.py
# DESCRIPTION: Signing key of the agent created inside the TPM 2.0 of the host,
#              through the tpm2-tools package of the distribution.
#
#              The private part is created by the TPM and never leaves it in
#              clear. What stays on disk are two blobs that only the TPM that
#              created them can load ("fixedtpm" and "fixedparent"): a copy
#              taken to another machine does not sign.
#
#              P-256 with ECDSA, and not RSA: measured on 2026-12-23, the TPM
#              signs RSA-PSS with a 32 byte salt, which a server running
#              python3-cryptography 3.3 refuses; and there are TPMs without
#              RSA 3072.
#
#              No PCR policy: a firmware update does not disable the key. TPM
#              clear does, and then a new key is needed (--new-agent-key).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import os
import shutil
import subprocess
import tempfile

DISPOSITIVO = "/dev/tpmrm0"
FERRAMENTAS = ("tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_readpublic", "tpm2_sign")
CAMINHO_DO_SISTEMA = "/usr/bin:/bin:/usr/sbin:/sbin"
PRAZO = 30
# Written in full: the default of the tool may change between versions, and a
# different parent makes the saved key impossible to load.
ATRIBUTOS_DA_MAE = "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"
ATRIBUTOS_DA_CHAVE = "sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"


class ErroDoTPM(Exception):
    """The TPM or its tools did not do what was asked. The text says which."""


def falta_para_usar():
    """List of what is missing on this host to use the TPM (empty: nothing)."""
    faltas = []
    if not os.path.exists(DISPOSITIVO):
        faltas.append("no TPM 2.0 on this host (%s does not exist)" % DISPOSITIVO)
    elif not os.access(DISPOSITIVO, os.R_OK | os.W_OK):
        faltas.append("no permission to use %s" % DISPOSITIVO)
    ausentes = [f for f in FERRAMENTAS if not shutil.which(f, path=CAMINHO_DO_SISTEMA)]
    if ausentes:
        faltas.append("package tpm2-tools (tpm2.0-tools on SUSE) not installed: %s not found"
                      % ", ".join(ausentes))
    return faltas


def _rodar(pasta, *comando):
    """Runs a tool inside the work folder; ErroDoTPM with the reason when it fails."""
    ambiente = {"PATH": CAMINHO_DO_SISTEMA, "LC_ALL": "C", "TPM2TOOLS_TCTI": "device:" + DISPOSITIVO}
    programa = shutil.which(comando[0], path=CAMINHO_DO_SISTEMA)
    if not programa:
        raise ErroDoTPM("%s not found (package tpm2-tools)" % comando[0])
    try:
        proc = subprocess.run([programa] + list(comando[1:]), cwd=pasta, env=ambiente,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=PRAZO)
    except subprocess.TimeoutExpired:
        raise ErroDoTPM("%s did not answer in %d s" % (comando[0], PRAZO))
    except OSError as exc:
        raise ErroDoTPM("%s: %s" % (comando[0], exc))
    if proc.returncode != 0:
        texto = " ".join(proc.stdout.decode("utf-8", "replace").split())
        raise ErroDoTPM("%s failed: %s" % (comando[0], texto[:300] or "no message"))


class _Pasta(object):
    """Work folder (0700), removed at the end."""

    def __enter__(self):
        self.nome = tempfile.mkdtemp(prefix="si-tpm-")
        return self.nome

    def __exit__(self, *_erro):
        shutil.rmtree(self.nome, ignore_errors=True)


def _mae(pasta):
    # Deterministic: the same template gives the same parent while the TPM is not cleared.
    _rodar(pasta, "tpm2_createprimary", "-Q", "-C", "o", "-g", "sha256",
           "-G", "ecc256:aes128cfb", "-a", ATRIBUTOS_DA_MAE, "-c", "mae.ctx")


def _ler(caminho):
    with io.open(caminho, "rb") as arq:
        return arq.read()


def _gravar(caminho, dados):
    with io.open(caminho, "wb") as arq:
        arq.write(dados)


def criar():
    """Creates a key in the TPM. Returns (public blob, private blob, public PEM)."""
    faltas = falta_para_usar()
    if faltas:
        raise ErroDoTPM("; ".join(faltas))
    with _Pasta() as pasta:
        _mae(pasta)
        _rodar(pasta, "tpm2_create", "-Q", "-C", "mae.ctx", "-g", "sha256",
               "-G", "ecc256", "-a", ATRIBUTOS_DA_CHAVE, "-u", "chave.pub", "-r", "chave.priv")
        _rodar(pasta, "tpm2_load", "-Q", "-C", "mae.ctx", "-u", "chave.pub",
               "-r", "chave.priv", "-c", "chave.ctx")
        _rodar(pasta, "tpm2_readpublic", "-Q", "-c", "chave.ctx", "-f", "pem",
               "-o", "chave.pem")
        return (_ler(os.path.join(pasta, "chave.pub")), _ler(os.path.join(pasta, "chave.priv")),
                _ler(os.path.join(pasta, "chave.pem")).decode("ascii"))


def assinar(dados, publico, privado, pem):
    """
    ECDSA P-256 signature (DER) of the bytes, made by the TPM.

    The answer is checked with the public key before it is used: a signature
    that does not verify would only show on the server, after the capture.
    """
    from src.core.crypto import carregar_publica, verify_bytes
    faltas = falta_para_usar()
    if faltas:
        raise ErroDoTPM("; ".join(faltas))
    with _Pasta() as pasta:
        _gravar(os.path.join(pasta, "chave.pub"), publico)
        _gravar(os.path.join(pasta, "chave.priv"), privado)
        _gravar(os.path.join(pasta, "resumo"), hashlib.sha256(dados).digest())
        _mae(pasta)
        try:
            _rodar(pasta, "tpm2_load", "-Q", "-C", "mae.ctx", "-u", "chave.pub",
                   "-r", "chave.priv", "-c", "chave.ctx")
        except ErroDoTPM as exc:
            raise ErroDoTPM("the TPM of this host does not load the signing key (key made by "
                            "another TPM, or TPM cleared): %s" % exc)
        _rodar(pasta, "tpm2_sign", "-Q", "-c", "chave.ctx", "-g", "sha256",
               "-s", "ecdsa", "-f", "plain", "-o", "assinatura", "-d", "resumo")
        assinatura = _ler(os.path.join(pasta, "assinatura"))
    if not verify_bytes(dados, assinatura, carregar_publica(pem)):
        raise ErroDoTPM("the signature returned by the TPM does not verify with the public key")
    return assinatura
