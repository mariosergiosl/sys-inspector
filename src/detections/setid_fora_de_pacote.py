# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/setid_fora_de_pacote.py
# DESCRIPTION: Files with the setuid or setgid bit already present on the host that
#              belong to no package (rule AM-001-L3, C-203).
#
# WHY: bit_setid only sees the bit being turned on during a capture. A setuid copy
#      of a shell planted before the agent came up, or between two windows, stays
#      invisible. Measured on 2026-12-22 on .161: the whole disk took 62 seconds
#      right after boot and gave 308 files, most of them in container layers
#      (/var/lib/containers), which are not the host programs and stay out.
#
# COST AND FREQUENCY (decided here, the open point of the design): the scan walks
#      only the folders where programs live or can be planted, never other file
#      systems, stops at TETO_S seconds (the result says it is partial, and a
#      partial scan is retried after NOVA_TENTATIVA_S), and runs at most once every
#      INTERVALO_S per host; measured on .161 on 2026-12-22: 25 seconds with a cold
#      disk cache and 2.6 seconds after, 90 files with the bit; the files found are kept in the
#      module state and reported again in every capture until the next scan, with
#      the date of the scan, so a finding does not vanish between scans.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import stat
import time

from src.core.findings import Finding, SEV_HIGH, SEV_MEDIUM, SRC_INTEGRITY, CONF_CONFIRMED, make_referral
from src.detections._comum import caminho, ler_estado, gravar_estado

META = {
    "nome": "setid_fora_de_pacote",
    "versao": "1.0",
    "descricao": "Arquivo com setuid ou setgid ja presente no host e fora de qualquer pacote",
    "custo": "captura",
    "precisa": ["estado"],
    "motor_minimo": "2.0.0",
    "emite": ["T1548.001"],
}

PASTAS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/srv", "/home", "/root", "/tmp", "/var/tmp",
          "/dev/shm", "/var/lib", "/var/local", "/var/opt", "/var/spool", "/var/www")
# Container images and layers: not programs of the host.
FORA = ("/var/lib/containers", "/var/lib/docker", "/var/lib/containerd", "/var/lib/lxc", "/var/lib/lxd",
        "/var/lib/snapd/snaps", "/var/lib/machines", "/var/lib/kubelet", "/home/.snapshots", "/.snapshots")
FORA_COM_BARRA = tuple(p + "/" for p in FORA)
INSEGURAS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/")
TETO_S = 45.0
INTERVALO_S = 24 * 3600
NOVA_TENTATIVA_S = 600    # a partial scan (cold disk cache) is retried sooner
MAX_ACHADOS = 50


def _dono_de_pacote(caminho_no_host):
    from src.collectors.integrity import package_owner
    return package_owner(caminho_no_host)


def varrer(contexto, teto=TETO_S, relogio=time.time):
    """(files with setuid or setgid, complete) under PASTAS, without crossing file systems."""
    inicio = relogio()
    achados, completa = [], True
    raiz = caminho(contexto)
    for pasta in PASTAS:
        base = caminho(contexto, pasta)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        try:
            dispositivo = os.lstat(base).st_dev
        except OSError:
            continue
        for atual, dirs, arquivos in os.walk(base):
            if relogio() - inicio > teto:
                return achados, False
            rel = os.path.relpath(atual, raiz)
            rel_atual = "/" if rel == "." else "/" + rel.replace(os.sep, "/")
            guardar = []
            for d in dirs:
                rel_d = rel_atual.rstrip("/") + "/" + d
                cheio = os.path.join(atual, d)
                try:
                    st = os.lstat(cheio)
                except OSError:
                    continue
                if rel_d in FORA or rel_d.startswith(FORA_COM_BARRA) or st.st_dev != dispositivo or stat.S_ISLNK(st.st_mode):
                    continue
                guardar.append(d)
            dirs[:] = guardar
            for nome in arquivos:
                cheio = os.path.join(atual, nome)
                try:
                    st = os.lstat(cheio)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or not (st.st_mode & (stat.S_ISUID | stat.S_ISGID)):
                    continue
                achados.append({"arquivo": rel_atual.rstrip("/") + "/" + nome, "modo": oct(st.st_mode & 0o7777),
                                "uid": st.st_uid, "gid": st.st_gid, "setuid": bool(st.st_mode & stat.S_ISUID),
                                "mtime": st.st_mtime})
    return achados, completa


def detectar(contexto):
    agora = contexto.agora or time.time()
    estado = ler_estado(contexto, "setid_fora_de_pacote", {})
    cfg = ((contexto.config or {}).get("detections") or {})
    intervalo = float(cfg.get("setid_scan_interval_s") or INTERVALO_S)
    if "quando" not in estado or agora - float(estado.get("quando") or 0) >= intervalo:
        arquivos, completa = varrer(contexto, float(cfg.get("setid_scan_timeout_s") or TETO_S))
        fora = [a for a in arquivos if not _dono_de_pacote(a["arquivo"])]
        quando = agora if completa else agora - intervalo + NOVA_TENTATIVA_S
        estado = {"quando": quando, "visto_em": agora, "completa": completa, "total_com_bit": len(arquivos), "fora": fora[:500]}
        gravar_estado(contexto, "setid_fora_de_pacote", estado)
    achados = []
    for item in (estado.get("fora") or [])[:MAX_ACHADOS]:
        if not os.path.exists(caminho(contexto, item["arquivo"])):
            continue      # removed since the scan
        grave = item["arquivo"].startswith(INSEGURAS)
        tipo = "Setuid" if item.get("setuid") else "Setgid"
        achados.append(Finding(
            title="%s file outside any package: %s" % (tipo, item["arquivo"]),
            severity=SEV_HIGH if grave else SEV_MEDIUM, source=SRC_INTEGRITY, category="file",
            target=item["arquivo"], description=DESCRICAO,
            evidence=dict(item, varredura=estado.get("visto_em"), varredura_completa=estado.get("completa"),
                          total_com_bit=estado.get("total_com_bit")),
            technique="T1548.001", confidence=CONF_CONFIRMED, recommendation=RECOMENDACAO,
            referral=make_referral("Copia e hash de cada arquivo com o bit, antes de qualquer correcao",
                                   "o arquivo e a prova; remover o bit ou apagar perde o estado encontrado",
                                   item["arquivo"]) if grave else None))
    return achados


DESCRICAO = (
    "This file carries the setuid or setgid bit and belongs to no installed package. Whoever runs it gets the "
    "identity of its owner or group, so a setuid copy of a shell or of an interpreter outside the packages is "
    "a ready way back to root. Software installed by hand (in /opt, for example) may need it; then it is "
    "known to the administrator.")
RECOMENDACAO = (
    "Confirm who installed the file and why it needs the bit (ls -l, the file hash, the package manager); "
    "without a reason, remove the bit with chmod u-s,g-s.")
