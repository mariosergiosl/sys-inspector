# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/taxii.py
# DESCRIPTION: [C-100] Read-only TAXII 2.1 collection with the findings in STIX 2.1.
#
# HOW:         It is one more destination of the send queue (type taxii), whose "delivery" is
#              writing the STIX objects in this database; who wants them comes to fetch.
#              A finding seen again after the repeat window becomes a new version of the same
#              object, and only the last version is kept.
#
# WHAT IS IN:  Title, severity, technique, CVE, host name and capture address. Path, command
#              line and description stay encrypted in the capture.
#
# SOURCE:      docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import calendar
import json
import re
import time
import uuid
from contextlib import closing

from src.core import ocsf, sqldb
from src.core.destinos import TIPOS, Destino
from src.core.entrada_do_agente import inteiro_do_texto
from src.exporters.stix import ESPACO, RE_TECNICA, _cves, _id

ROTA = "/taxii2/"
RAIZ = ROTA + "findings/"
COLECAO = str(uuid.uuid5(ESPACO, "taxii|collection"))
MIDIA = "application/taxii+json;version=2.1"
MIDIA_STIX = "application/stix+json;version=2.1"
LIMITE = 100
LIMITE_MAXIMO = 1000
DIAS = 90
_FILTROS = ("id", "type", "version", "spec_version")
_CARIMBO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)\Z", re.IGNORECASE)


def carimbo(instante):
    """Timestamp with microseconds; fixed width, so text order is time order."""
    micros = int(round(instante * 1000000))
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(micros // 1000000)) + ".%06dZ" % (micros % 1000000)


def _micros(texto):
    """The opposite of carimbo(), in microseconds; RFC 3339 with Z or a numeric offset. None when invalid."""
    m = _CARIMBO.match(texto)
    if not m:
        return None
    try:
        segundos = calendar.timegm(time.strptime(m.group(1).upper(), "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    fuso = m.group(3)
    if fuso.upper() != "Z":
        horas, minutos = int(fuso[1:3]), int(fuso[4:6])
        if horas > 23 or minutos > 59:
            return None
        segundos -= (1 if fuso[0] == "+" else -1) * (horas * 3600 + minutos * 60)
    return segundos * 1000000 + int((m.group(2) or "").ljust(6, "0")[:6])


def objetos_do_achado(evento, achado):
    """STIX objects of one finding: producer, host, technique, CVEs and the note that joins them."""
    agora = carimbo(evento["ts"])[:-4] + "Z"

    def base(tipo, chave, criado):
        return {"type": tipo, "spec_version": "2.1", "id": _id(tipo, chave), "created": criado, "modified": criado}
    fixo = "2026-01-01T00:00:00.000Z"
    produtor = dict(base("identity", "produtor", fixo), name="Sys-Inspector", identity_class="system")
    # The name of the host may change, and the id may not: the object is versioned by time.
    alvo = dict(base("identity", "host|%s" % evento["agent_uuid"], agora), name=evento["host"],
                identity_class="system", created_by_ref=produtor["id"])
    saida, refs = [produtor, alvo], [alvo["id"]]
    tecnica = str(achado.get("technique") or "").strip()
    if RE_TECNICA.match(tecnica):
        saida.append(dict(base("attack-pattern", tecnica, fixo), name=ocsf.nome_da_tecnica(tecnica) or tecnica,
                          created_by_ref=produtor["id"], external_references=[{
                              "source_name": "mitre-attack", "external_id": tecnica,
                              "url": "https://attack.mitre.org/techniques/%s/" % tecnica.replace(".", "/")}]))
        refs.append(saida[-1]["id"])
    for cve in _cves({"title": achado.get("title"), "references": achado.get("references")}):
        saida.append(dict(base("vulnerability", cve, fixo), name=cve, created_by_ref=produtor["id"],
                          external_references=[{"source_name": "cve", "external_id": cve}]))
        refs.append(saida[-1]["id"])
    severidade = achado.get("severity") or "Info"
    titulo = achado.get("title") or "finding"
    saida.append(dict(base("note", "taxii|%s|%s" % (evento["agent_uuid"], achado.get("fingerprint")), agora),
                      abstract="[%s] %s" % (severidade, titulo), content="%s\n%s" % (titulo, evento["url"]),
                      authors=["Sys-Inspector"], object_refs=refs, created_by_ref=produtor["id"],
                      labels=["severity:%s" % severidade.lower()],
                      external_references=[{"source_name": "sys-inspector",
                                            "external_id": str(achado.get("fingerprint") or "")}]))
    return saida


class Colecao(Destino):
    """The collection: written by the queue, read by the TAXII clients."""
    lote = 50

    def __init__(self, cfg, versao=""):
        Destino.__init__(self, cfg, versao)
        self.titulo = str(cfg.get("title") or "Sys-Inspector findings")
        self.dias = float(cfg.get("keep_days", DIAS))
        if self.dias <= 0:
            raise ValueError("keep_days deve ser maior que zero")
        self.banco = None

    def endereco(self):
        return ROTA

    def abrir_banco(self, banco):
        self.banco = banco
        with closing(sqldb.conectar(banco)) as conn:
            conn.execute(sqldb.ddl("CREATE TABLE IF NOT EXISTS taxii_objects (id {ID_AUTO}, added TEXT NOT NULL, "
                                   "stix_id TEXT NOT NULL UNIQUE, stix_type TEXT NOT NULL, version TEXT NOT NULL, "
                                   "content TEXT NOT NULL)"))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_taxii_added ON taxii_objects(added)")
            conn.commit()

    def enviar(self, eventos):
        # The last version of each object in the batch; the order of arrival is kept.
        novos = {}
        for e in eventos:
            for a in e["achados"]:
                for obj in objetos_do_achado(e, a):
                    novos.pop(obj["id"], None)
                    novos[obj["id"]] = obj
        with closing(sqldb.conectar(self.banco)) as conn:
            ultimo = conn.execute("SELECT MAX(added) FROM taxii_objects").fetchone()[0] or ""
            # [AUD-274] Always after the last one stored, in one step, even when the clock went back.
            instante = max(int(time.time() * 1000000), (_micros(ultimo) or 0) + 1)
            for chave, obj in novos.items():
                antes = conn.execute("SELECT version FROM taxii_objects WHERE stix_id = ?", (chave,)).fetchone()
                if antes and antes[0] >= obj["modified"]:
                    continue
                # Each object has its own time of arrival, always later than the previous one:
                # it is what added_after compares.
                ultimo = carimbo(instante / 1000000.0)
                instante += 1
                conn.execute("DELETE FROM taxii_objects WHERE stix_id = ?", (chave,))
                conn.execute("INSERT INTO taxii_objects (added, stix_id, stix_type, version, content) "
                             "VALUES (?, ?, ?, ?, ?)", (ultimo, chave, obj["type"], obj["modified"], json.dumps(obj)))
            # Technique, CVE and producer do not age: a recent note may point to them.
            conn.execute("DELETE FROM taxii_objects WHERE stix_type = 'note' AND added < ?",
                         (carimbo(time.time() - self.dias * 86400),))
            conn.commit()
        return 0

    def ler(self, filtros, limite, depois="", stix_id=None):
        """(rows, whether there are more), in order of arrival."""
        onde, valores = ["added > ?"], [depois]
        for campo, coluna in (("id", "stix_id"), ("type", "stix_type")):
            if filtros.get(campo):
                onde.append("%s IN (%s)" % (coluna, ", ".join("?" * len(filtros[campo]))))
                valores += filtros[campo]
        versoes = filtros.get("version") or []
        if versoes and not set(versoes) & {"last", "first", "all"}:
            onde.append("version IN (%s)" % ", ".join("?" * len(versoes)))
            valores += versoes
        if stix_id:
            onde.append("stix_id = ?")
            valores.append(stix_id)
        if filtros.get("spec_version") and "2.1" not in filtros["spec_version"]:
            return [], False
        with closing(sqldb.conectar(self.banco)) as conn:
            linhas = conn.execute("SELECT added, stix_id, stix_type, version, content FROM taxii_objects WHERE %s "
                                  "ORDER BY added LIMIT ?" % " AND ".join(onde), valores + [limite + 1]).fetchall()
        return linhas[:limite], len(linhas) > limite


TIPOS["taxii"] = Colecao


# ------------------------------------------------------------------------------
# HTTP: always GET, token already checked by the gatekeeper
# ------------------------------------------------------------------------------
class _Erro(Exception):
    def __init__(self, status, titulo):
        Exception.__init__(self, titulo)
        self.status = status


def corpo_do_erro(status, titulo):
    return json.dumps({"title": titulo, "http_status": str(status)}).encode("utf-8")


def aceita(cabecalho):
    """Whether the Accept header admits TAXII 2.1."""
    for parte in (cabecalho or "*/*").split(","):
        tipo, _, resto = parte.strip().partition(";")
        # [AUD-279] The name of a parameter has no case, and the value may come in quotes.
        pares = (p.split("=", 1) for p in resto.split(";") if "=" in p)
        parametros = dict((n.strip().lower(), v.strip().strip('"').strip()) for n, v in pares)
        if tipo.strip().lower() in ("*/*", "application/*"):
            return True
        if tipo.strip().lower() == "application/taxii+json" and parametros.get("version", "2.1") == "2.1":
            return True
    return False


def _parametros(consulta):
    filtros = {}
    for chave, valores in consulta.items():
        if chave.startswith("match[") and chave.endswith("]") and chave[6:-1] in _FILTROS:
            lista = [v for texto in valores for v in texto.split(",") if v]
            if len(lista) > 100:
                # [F-784] Answering for the first 100 would look like the whole answer.
                raise _Erro(400, "%s takes at most 100 values" % chave)
            filtros[chave[6:-1]] = lista
    limite = (consulta.get("limit") or [str(LIMITE)])[0]
    if not inteiro_do_texto(limite):
        raise _Erro(400, "limit must be a positive integer")
    # "next" is the time of arrival of the last object served; it already includes added_after.
    depois = (consulta.get("next") or consulta.get("added_after") or [""])[0]
    if depois:
        # A "+" not encoded in the query arrives as a space.
        micros = _micros(depois.replace(" ", "+"))
        if micros is None:
            raise _Erro(400, "invalid timestamp")
        depois = carimbo(micros / 1000000.0)
    return filtros, min(int(limite), LIMITE_MAXIMO), depois


def responder(colecao, rota, consulta):
    """(status, resource, extra headers) of a GET. colecao: None when it is off."""
    if colecao is None:
        raise _Erro(404, "TAXII is off in this server")
    if not rota.endswith("/"):
        rota += "/"
    if rota == ROTA:
        return 200, {"title": "Sys-Inspector", "default": RAIZ, "api_roots": [RAIZ]}, {}
    if rota == RAIZ:
        return 200, {"title": colecao.titulo, "versions": [MIDIA], "max_content_length": 1}, {}
    ficha = {"id": COLECAO, "title": colecao.titulo, "can_read": True, "can_write": False, "media_types": [MIDIA_STIX]}
    base = RAIZ + "collections/"
    if rota == base:
        return 200, {"collections": [ficha]}, {}
    base += COLECAO + "/"
    if rota == base:
        return 200, ficha, {}
    partes = rota[len(base):].strip("/").split("/") if rota.startswith(base) else []
    lista = partes in (["manifest"], ["objects"])
    um = len(partes) in (2, 3) and partes[0] == "objects" and (len(partes) == 2 or partes[2] == "versions")
    if not lista and not um:
        raise _Erro(404, "not found")
    filtros, limite, depois = _parametros(consulta)
    linhas, mais = colecao.ler(filtros, limite, depois, partes[1] if um else None)
    if um and not linhas and not colecao.ler({}, 1, "", partes[1])[0]:
        raise _Erro(404, "object not found")
    corpo = {}
    if partes[-1] == "manifest":
        itens = [{"id": x["stix_id"], "date_added": x["added"], "version": x["version"], "media_type": MIDIA_STIX}
                 for x in linhas]
    elif partes[-1] == "versions" and um:
        itens = [x["version"] for x in linhas]
    else:
        itens = [json.loads(x["content"]) for x in linhas]
    if itens:
        corpo["versions" if partes[-1] == "versions" and um else "objects"] = itens
    if mais:
        corpo["more"] = True
        if lista:
            corpo["next"] = linhas[-1]["added"]
    cab = {"X-TAXII-Date-Added-First": linhas[0]["added"],
           "X-TAXII-Date-Added-Last": linhas[-1]["added"]} if linhas else {}
    return 200, corpo, cab


def atender(h, colecao, consulta):
    """Answers a GET under /taxii2/."""
    cab = {}
    try:
        if not aceita(h.headers.get("Accept")):
            raise _Erro(406, "only %s" % MIDIA)
        status, recurso, cab = responder(colecao, h.path.split("?")[0], consulta)
        corpo = json.dumps(recurso).encode("utf-8")
    except _Erro as exc:
        status, corpo = exc.status, corpo_do_erro(exc.status, str(exc))
    h.send_response(status)
    h.send_header("Content-Type", MIDIA)
    h.send_header("Content-Length", str(len(corpo)))
    for nome, valor in cab.items():
        h.send_header(nome, valor)
    h.end_headers()
    h.wfile.write(corpo)
    return status
