# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/arquivo_frio.py
# DESCRIPTION: Arquivamento frio das capturas: o conteudo cifrado sai do banco
#              para um arquivo .tar.gz (0600) e o banco guarda a lapide, que ja
#              preserva o registro de custodia (digest, digest anterior,
#              assinatura), mais o nome do arquivo e o SHA-256 do conteudo
#              arquivado. A cadeia continua conferivel ponta a ponta no banco,
#              e o arquivo e conferivel contra ele: o SHA-256 do arquivo inteiro
#              fica registrado, o de cada captura tambem, e a conferencia
#              completa decifra cada captura e compara com o digest da cadeia.
#              O banco so muda depois de o arquivo ser relido e conferido. A
#              volta ao banco (restauracao) passa pela mesma conferencia.
#              Compativel com Python 3.6.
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
from src.core.custody import compute_digest, conferir_serie
from src.core.database import HAS_PAYLOAD, TOMBSTONE, apagar_detalhe_do_indice
from src.core.tar_seguro import TETO_DO_MANIFESTO, ErroDeTar, conferir_membros, ler_membro

MANIFESTO = "MANIFESTO.json"
FORMATO = 1
PREFIXO = "sys-inspector-arquivo-frio"
LOTE = 500


class ErroDeArquivo(Exception):
    """Falha que impede arquivar, conferir ou restaurar; a mensagem diz o motivo."""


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
    """Colunas e tabela do arquivamento (idempotente)."""
    sqldb.adicionar_coluna(conn, "snapshots", "purged_at", "REAL")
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
    """Capturas com conteudo, gravadas antes de antes_de (epoch), em ordem."""
    sql = ("SELECT id, agent_uuid, timestamp, capture_type, json_blob, custody, "
           "custody_check FROM snapshots WHERE " + HAS_PAYLOAD + " AND timestamp < ?")
    params = [float(antes_de)]
    if agent_uuid:
        sql += " AND agent_uuid = ?"
        params.append(agent_uuid)
    sql += " ORDER BY id ASC"
    if limite:
        sql += " LIMIT %d" % int(limite)
    return conn.execute(sql, params).fetchall()


def arquivar(destino_banco, pasta, antes_de, agent_uuid=None, quem="cli", limite=None,
             agora=None, versao=""):
    """
    Arquiva as capturas anteriores a antes_de. Devolve o resumo, ou None quando
    nao ha o que arquivar.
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
        blob = r[4] if isinstance(r[4], str) else json.dumps(r[4])
        itens.append({"id": int(r[0]), "agent_uuid": r[1], "timestamp": float(r[2]),
                      "capture_type": r[3], "custody": _json(r[5]),
                      "custody_check": _json(r[6]), "blob_sha256": _sha(blob),
                      "membro": "capturas/%d.json" % int(r[0]), "_blob": blob})
    os.makedirs(pasta, exist_ok=True)
    nome = "%s-%s-%d.tar.gz" % (PREFIXO, time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(agora)),
                                itens[0]["id"])
    final = os.path.join(pasta, nome)
    if os.path.exists(final):
        raise ErroDeArquivo("Ja existe: %s" % final)
    manifesto = {"formato": FORMATO, "criado": agora, "criado_por": str(quem)[:64],
                 "versao": versao, "antes_de": float(antes_de), "agente": agent_uuid,
                 "capturas": [dict((k, v) for k, v in it.items() if k != "_blob")
                              for it in itens]}
    parcial = final + ".parcial"
    antigo = os.umask(0o077)
    try:
        with tarfile.open(parcial, "w:gz") as tar:
            for nome_membro, dado in ([(MANIFESTO, json.dumps(manifesto, indent=1,
                                                              sort_keys=True))]
                                      + [(it["membro"], it["_blob"]) for it in itens]):
                bruto = dado.encode("utf-8")
                info = tarfile.TarInfo(nome_membro)
                info.size, info.mtime, info.mode = len(bruto), int(agora), 0o600
                tar.addfile(info, io.BytesIO(bruto))
    finally:
        os.umask(antigo)
    os.chmod(parcial, 0o600)
    # Relido e conferido antes de o banco mudar.
    _ler(parcial)
    os.rename(parcial, final)
    sha_arquivo = _sha_do_arquivo(final)
    viraram = 0
    lapides = []
    with closing(sqldb.conectar(destino_banco)) as conn:
        for i in range(0, len(itens), LOTE):
            for it in itens[i:i + LOTE]:
                # So vira lapide se o conteudo ainda e o que foi arquivado.
                antes = viraram
                viraram += conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = ?, "
                                        "archive_file = ?, archive_sha256 = ? WHERE id = ? AND "
                                        "json_blob = ?", (TOMBSTONE, agora, nome, it["blob_sha256"],
                                                          it["id"], it["_blob"])).rowcount
                if viraram > antes:
                    lapides.append(it["id"])
        apagar_detalhe_do_indice(conn, lapides)
        conn.execute("INSERT INTO archive_files (nome, sha256, capturas, primeira, ultima, "
                     "criado, criado_por) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (nome, sha_arquivo, len(itens), itens[0]["timestamp"],
                      itens[-1]["timestamp"], agora, str(quem)[:64]))
        conn.commit()
    # Captura alterada entre a leitura e a lapide continua com o conteudo no
    # banco; a conferencia do arquivo aponta o desencontro.
    return {"arquivo": final, "sha256": sha_arquivo, "capturas": len(itens),
            "primeira": itens[0]["id"], "ultima": itens[-1]["id"],
            "viraram_lapide": viraram}


def _ler(caminho):
    """Manifesto e conteudos, com o SHA-256 de cada captura conferido."""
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
        blobs = {}
        for it in manifesto.get("capturas") or []:
            try:
                blob = ler_membro(tar, it["membro"]).decode("utf-8")
            except (KeyError, ErroDeTar, UnicodeDecodeError):
                raise ErroDeArquivo("Captura %s ausente ou invalida no arquivo." % it.get("id"))
            if _sha(blob) != it.get("blob_sha256"):
                raise ErroDeArquivo("SHA-256 da captura %s diferente do manifesto: arquivo "
                                    "alterado ou corrompido." % it.get("id"))
            blobs[int(it["id"])] = blob
    return manifesto, blobs


def conferir(destino_banco, caminho, decifrar=None):
    """
    Confere o arquivo contra o banco. decifrar (funcao do blob gravado para o
    conteudo) liga a conferencia do conteudo contra o digest da cadeia.
    Devolve {"ok": bool, "problemas": [...], "problemas_do_arquivo": [...],
    "problemas_da_cadeia": [...], ...}. Os do arquivo dizem que ele nao e o que
    o banco registrou; os da cadeia sao rupturas da serie no banco, que podem
    ser anteriores ao arquivamento e nao impedem a volta do conteudo.
    """
    manifesto, blobs = _ler(caminho)
    nome = os.path.basename(caminho)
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
        for it in manifesto["capturas"]:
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
                    conteudo = decifrar(json.loads(blobs[it["id"]]))
                except Exception as exc:
                    conteudo = None
                    problemas.append("captura %s: nao decifrou (%s)" % (it["id"], exc))
                if conteudo is not None and compute_digest(conteudo) != custodia.get("digest"):
                    problemas.append("captura %s: conteudo nao bate com o digest da cadeia"
                                     % it["id"])
        series, da_cadeia = {}, []
        for agente in sorted(agentes):
            registros = [_json(r[0]) for r in conn.execute(
                "SELECT custody FROM snapshots WHERE agent_uuid = ? ORDER BY id ASC",
                (agente,)) if r[0]]
            ok, falhas = conferir_serie([r for r in registros if r])
            series[agente] = {"ok": ok, "registros": len(registros)}
            da_cadeia.extend("cadeia de %s: %s" % (agente, f) for f in falhas)
    return {"ok": not (problemas or da_cadeia), "problemas": problemas + da_cadeia,
            "problemas_do_arquivo": problemas, "problemas_da_cadeia": da_cadeia,
            "capturas": len(blobs), "conteudo_conferido": decifrar is not None,
            "series": series}


def restaurar(destino_banco, caminho, decifrar=None):
    """
    Devolve ao banco o conteudo das capturas do arquivo (so as que estao como
    lapide deste arquivo), depois da conferencia. Devolve (quantas voltaram,
    rupturas da cadeia no banco). So problema do proprio arquivo impede a volta.
    """
    resultado = conferir(destino_banco, caminho, decifrar)
    if resultado["problemas_do_arquivo"]:
        raise ErroDeArquivo("Conferencia do arquivo reprovou; nada foi restaurado: %s"
                            % "; ".join(resultado["problemas_do_arquivo"][:5]))
    _manifesto, blobs = _ler(caminho)
    nome = os.path.basename(caminho)
    voltaram = 0
    with closing(sqldb.conectar(destino_banco)) as conn:
        for ident, blob in sorted(blobs.items()):
            cursor = conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = NULL "
                                  "WHERE id = ? AND archive_file = ? AND json_blob = ?",
                                  (blob, ident, nome, TOMBSTONE))
            voltaram += max(0, cursor.rowcount or 0)
        conn.commit()
    return voltaram, resultado["problemas_da_cadeia"]
