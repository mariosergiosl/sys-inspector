# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/arquivo_frio.py
# DESCRIPTION: Cold archiving of captures: the encrypted content leaves the database
#              for a .tar.gz file (0600) and the database keeps the tombstone, which already
#              preserves the custody record (digest, previous digest,
#              signature), plus the file name and the SHA-256 of the archived
#              content. The chain stays checkable end to end in the database,
#              and the file is checkable against it: the SHA-256 of the whole file
#              is recorded, that of each capture too, and the full check
#              decrypts each capture and compares it with the chain digest.
#              The database only changes after the file is reread, checked and forced
#              to the disk with its folder. One capture is in memory at a time. The
#              way back to the database (restore) goes through the same check.
#              Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import json
import os
import tarfile
import time
from contextlib import closing

from src.core import sqldb
from src.exporters.estilo_comum import primeiros
from src.core.custody import compute_digest, conferir_serie, registros_na_ordem
from src.core.database import HAS_PAYLOAD, TOMBSTONE, apagar_detalhe_do_indice
from src.core.tar_seguro import TETO_DO_MANIFESTO, ErroDeTar, conferir_membros, ler_membro

MANIFESTO = "MANIFESTO.json"
FORMATO = 1
PREFIXO = "sys-inspector-arquivo-frio"


class ErroDeArquivo(Exception):
    """Failure that prevents archiving, checking or restoring; the message says why."""


def _sha(dado):
    if isinstance(dado, str):
        dado = dado.encode("utf-8")
    return hashlib.sha256(dado).hexdigest()


def _sha_do_arquivo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def preparar(conn):
    """Archiving columns and table (idempotent)."""
    sqldb.adicionar_coluna(conn, "snapshots", "purged_at", "REAL")
    sqldb.adicionar_coluna(conn, "snapshots", "loss", "TEXT")
    sqldb.adicionar_coluna(conn, "snapshots", "archive_file", "TEXT")
    sqldb.adicionar_coluna(conn, "snapshots", "archive_sha256", "TEXT")
    conn.execute(sqldb.ddl("""
        CREATE TABLE IF NOT EXISTS archive_files (
            nome TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            capturas INTEGER NOT NULL,
            primeira REAL,
            ultima REAL,
            criado REAL,
            criado_por TEXT
        )"""))


def _json(bruto):
    try:
        return json.loads(bruto) if bruto else None
    except (TypeError, ValueError):
        return None


def candidatas(conn, antes_de, agent_uuid=None, limite=None):
    """Captures stored before antes_de (epoch) that still have content, in order; without it."""
    sql = ("SELECT id, agent_uuid, timestamp, capture_type, custody, custody_check FROM snapshots WHERE " + HAS_PAYLOAD + " AND timestamp < ?")
    params = [float(antes_de)]
    if agent_uuid:
        sql += " AND agent_uuid = ?"
        params.append(agent_uuid)
    sql += " ORDER BY id ASC"
    if limite:
        sql += " LIMIT %d" % int(limite)
    return conn.execute(sql, params).fetchall()


def _conteudo(conn, ident):
    """Stored content of one capture, as text."""
    bruto = conn.execute("SELECT json_blob FROM snapshots WHERE id = ?", (ident,)).fetchone()[0]
    return bruto if isinstance(bruto, str) else json.dumps(bruto)


def _acrescentar(tar, nome, bruto, agora):
    info = tarfile.TarInfo(nome)
    info.size, info.mtime, info.mode = len(bruto), int(agora), 0o600
    tar.addfile(info, io.BytesIO(bruto))


def arquivar(destino_banco, pasta, antes_de, agent_uuid=None, quem="cli", limite=None,
             agora=None, versao=""):
    """
    Archives the captures before antes_de. Returns the summary, or None when
    there is nothing to archive.
    """
    agora = time.time() if agora is None else agora
    with closing(sqldb.conectar(destino_banco)) as conn:
        preparar(conn)
        conn.commit()
        linhas = candidatas(conn, antes_de, agent_uuid, limite)
        if not linhas:
            return None
        itens = []
        for r in linhas:
            itens.append({"id": int(r[0]), "agent_uuid": r[1], "timestamp": float(r[2]),
                          "capture_type": r[3], "custody": _json(r[4]),
                          "custody_check": _json(r[5]), "blob_sha256": _sha(_conteudo(conn, r[0])),
                          "membro": "capturas/%d.json" % int(r[0])})
        os.makedirs(pasta, exist_ok=True)
        nome = "%s-%s-%d.tar.gz" % (PREFIXO, time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(agora)),
                                    itens[0]["id"])
        final = os.path.join(pasta, nome)
        if os.path.exists(final):
            raise ErroDeArquivo("Ja existe: %s" % final)
        manifesto = {"formato": FORMATO, "criado": agora, "criado_por": str(quem)[:64],
                     "versao": versao, "antes_de": float(antes_de), "agente": agent_uuid,
                     "capturas": itens}
        parcial = final + ".parcial"
        antigo = os.umask(0o077)
        pronto = False
        try:
            # The manifest goes first, as in every file already written, and it carries the
            # SHA-256 of each content: each capture is read twice instead of kept.
            with tarfile.open(parcial, "w:gz") as tar:
                _acrescentar(tar, MANIFESTO, json.dumps(manifesto, indent=1, sort_keys=True).encode("utf-8"),
                             agora)
                for it in itens:
                    _acrescentar(tar, it["membro"], _conteudo(conn, it["id"]).encode("utf-8"), agora)
            os.chmod(parcial, 0o600)
            # Reread and checked, and on the disk, before the database changes: a content that
            # changed between the two reads is refused here.
            for _it, _blob in percorrer(parcial):
                pass
            sqldb.gravar_no_disco(parcial)
            os.rename(parcial, final)
            sqldb.gravar_no_disco(pasta)
            pronto = True
        finally:
            os.umask(antigo)
            if not pronto and os.path.lexists(parcial):
                os.remove(parcial)
        sha_arquivo = _sha_do_arquivo(final)
        lapides = []
        for it in itens:
            # It only becomes a tombstone if the content is still what was archived.
            blob = _conteudo(conn, it["id"])
            if _sha(blob) == it["blob_sha256"] and conn.execute(
                    "UPDATE snapshots SET json_blob = ?, purged_at = ?, archive_file = ?, "
                    "archive_sha256 = ? WHERE id = ? AND json_blob = ?",
                    (TOMBSTONE, agora, nome, it["blob_sha256"], it["id"], blob)).rowcount:
                lapides.append(it["id"])
        apagar_detalhe_do_indice(conn, lapides)
        conn.execute("INSERT INTO archive_files (nome, sha256, capturas, primeira, ultima, "
                     "criado, criado_por) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (nome, sha_arquivo, len(itens), itens[0]["timestamp"],
                      itens[-1]["timestamp"], agora, str(quem)[:64]))
        conn.commit()
    # A capture changed between the read and the tombstone keeps its content in the
    # database; the file check points out the mismatch.
    return {"arquivo": final, "sha256": sha_arquivo, "capturas": len(itens),
            "primeira": itens[0]["id"], "ultima": itens[-1]["id"],
            "viraram_lapide": len(lapides)}


def percorrer(caminho):
    """
    (manifest entry, content) of each capture of the file, one at a time, with its
    SHA-256 checked. Raises on the first one that does not match.
    """
    try:
        tar = tarfile.open(caminho, "r:gz")
    except (OSError, tarfile.TarError) as exc:
        raise ErroDeArquivo("Arquivo ilegivel: %s" % exc)
    with tar:
        try:
            conferir_membros(tar)
            manifesto = json.loads(ler_membro(tar, MANIFESTO, TETO_DO_MANIFESTO).decode("utf-8"))
        except ErroDeTar as exc:
            raise ErroDeArquivo("Arquivo recusado: %s" % exc)
        except ValueError:
            raise ErroDeArquivo("Arquivo sem MANIFESTO.json legivel.")
        if manifesto.get("formato") != FORMATO:
            raise ErroDeArquivo("Formato desconhecido: %s" % manifesto.get("formato"))
        for it in manifesto.get("capturas") or []:
            try:
                blob = ler_membro(tar, it["membro"]).decode("utf-8")
            except (KeyError, ErroDeTar, UnicodeDecodeError):
                raise ErroDeArquivo("Captura %s ausente ou invalida no arquivo." % it.get("id"))
            if _sha(blob) != it.get("blob_sha256"):
                raise ErroDeArquivo("SHA-256 da captura %s diferente do manifesto: arquivo "
                                    "alterado ou corrompido." % it.get("id"))
            yield it, blob


def conferir(destino_banco, caminho, decifrar=None):
    """
    Checks the file against the database. decifrar (function from the stored blob to the
    content) turns on the check of the content against the chain digest.
    Returns {"ok": bool, "problemas": [...], "problemas_do_arquivo": [...],
    "problemas_da_cadeia": [...], ...}. Those of the file say it is not what
    the database recorded; those of the chain are breaks of the series in the database, which may
    predate the archiving and do not prevent the content from coming back.
    """
    nome = os.path.basename(caminho)
    capturas = 0
    problemas = []
    with closing(sqldb.conectar(destino_banco)) as conn:
        preparar(conn)
        conn.commit()
        reg = conn.execute("SELECT sha256, capturas FROM archive_files WHERE nome = ?",
                           (nome,)).fetchone()
        if reg is None:
            problemas.append("arquivo %s nao registrado neste banco" % nome)
        elif reg[0] != _sha_do_arquivo(caminho):
            problemas.append("SHA-256 do arquivo diferente do registrado no banco")
        agentes = set()
        for it, blob in percorrer(caminho):
            capturas += 1
            linha = conn.execute("SELECT archive_file, archive_sha256, custody FROM snapshots "
                                 "WHERE id = ?", (it["id"],)).fetchone()
            if linha is None:
                problemas.append("captura %s nao existe no banco" % it["id"])
                continue
            agentes.add(it["agent_uuid"])
            if linha[0] not in (nome, None) or (linha[0] == nome
                                                and linha[1] != it["blob_sha256"]):
                problemas.append("captura %s: banco aponta outro arquivo ou outro SHA-256"
                                 % it["id"])
            custodia = _json(linha[2])
            if custodia != it.get("custody"):
                problemas.append("captura %s: registro de custodia do arquivo difere do "
                                 "banco" % it["id"])
            if decifrar is not None and custodia:
                try:
                    conteudo = decifrar(json.loads(blob))
                except Exception as exc:
                    conteudo = None
                    problemas.append("captura %s: nao decifrou (%s)" % (it["id"], exc))
                if conteudo is not None and compute_digest(conteudo) != custodia.get("digest"):
                    problemas.append("captura %s: conteudo nao bate com o digest da cadeia"
                                     % it["id"])
        series, da_cadeia = {}, []
        for agente in sorted(agentes):
            registros = registros_na_ordem(
                [{"custody": _json(r[0]), "loss": r[1], "check": _json(r[2])} for r in conn.execute(
                    "SELECT custody, loss, custody_check FROM snapshots WHERE agent_uuid = ? ORDER BY id ASC",
                    (agente,)) if r[0]])
            ok, falhas = conferir_serie([r for r in registros if r])
            # [REV-039] Starting outside this database is said, not failed.
            from src.core.custody import inicio_da_serie
            series[agente] = {"ok": ok, "registros": len(registros)}
            inicio = inicio_da_serie([r for r in registros if r])
            if inicio:
                series[agente]["inicio"] = inicio
            da_cadeia.extend("cadeia de %s: %s" % (agente, f) for f in falhas)
    return {"ok": not (problemas or da_cadeia), "problemas": problemas + da_cadeia,
            "problemas_do_arquivo": problemas, "problemas_da_cadeia": da_cadeia,
            "capturas": capturas, "conteudo_conferido": decifrar is not None,
            "series": series}


def restaurar(destino_banco, caminho, decifrar=None):
    """
    Returns to the database the content of the captures in the file (only those that are
    tombstones of this file), after the check. Returns (how many came back,
    chain breaks in the database). Only a problem of the file itself prevents the return.
    """
    resultado = conferir(destino_banco, caminho, decifrar)
    if resultado["problemas_do_arquivo"]:
        raise ErroDeArquivo("Conferencia do arquivo reprovou; nada foi restaurado: %s"
                            % primeiros(resultado["problemas_do_arquivo"], 5, "; "))
    nome = os.path.basename(caminho)
    voltaram = 0
    with closing(sqldb.conectar(destino_banco)) as conn:
        for it, blob in percorrer(caminho):
            cursor = conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = NULL "
                                  "WHERE id = ? AND archive_file = ? AND json_blob = ?",
                                  (blob, int(it["id"]), nome, TOMBSTONE))
            voltaram += max(0, cursor.rowcount or 0)
        conn.commit()
    return voltaram, resultado["problemas_da_cadeia"]
