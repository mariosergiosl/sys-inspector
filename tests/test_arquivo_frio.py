# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_arquivo_frio.py
# DESCRIPTION: Arquivamento frio (rodada H, 2026-12-04): capturas antigas saem
#              para o arquivo e viram lapide com o registro de custodia, a
#              cadeia continua conferida no banco, o arquivo confere contra o
#              banco (SHA-256 do arquivo e de cada captura) e o conteudo
#              decifrado confere contra o digest da cadeia; arquivo alterado ou
#              de outro banco reprova e nao restaura; restauracao devolve o
#              conteudo; tela de custodia diz o que foi arquivado; linha de
#              comando.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import os
import subprocess
import sys
import tarfile

import pytest
import yaml

from src.core import arquivo_frio as frio
from src.core.crypto import decrypt_data, encrypt_data, generate_key_pair, load_private_key
from src.core.crypto import load_public_key
from src.core.custody import build_record
from src.core.database import TOMBSTONE, DatabaseManager

AGENTE = "11111111-2222-3333-4444-555555555555"


def _ambiente(tmp_path, n=5):
    """Banco com n capturas cifradas e encadeadas, nos instantes 1000, 2000, ..."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    priv, pub = str(tmp_path / "priv.pem"), str(tmp_path / "pub.pem")
    generate_key_pair(priv, pub)
    chave_pub = load_public_key(pub)
    db = DatabaseManager(str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    anterior = None
    for i in range(n):
        payload = {"timestamp": 1000.0 * (i + 1), "findings": [{"title": "f%d" % i}]}
        registro = build_record(payload, AGENTE, "2.0.0", previous_digest=anterior)
        anterior = registro["digest"]
        db.insert_snapshot(encrypt_data(payload, chave_pub), agent_uuid=AGENTE,
                           custody=registro)
    conn = db._get_conn()
    for i, (ident,) in enumerate(conn.execute("SELECT id FROM snapshots ORDER BY id")):
        conn.execute("UPDATE snapshots SET timestamp = ? WHERE id = ?", (1000.0 * (i + 1), ident))
    conn.commit()
    conn.close()
    chave = load_private_key(priv)
    return db, (lambda blob: decrypt_data(blob, chave)), priv, pub


def _estado(db):
    conn = db._get_conn()
    try:
        return [tuple(r) for r in conn.execute(
            "SELECT id, json_blob = ?, archive_file IS NOT NULL FROM snapshots ORDER BY id",
            (TOMBSTONE,))]
    finally:
        conn.close()


def test_arquiva_confere_e_restaura(tmp_path):
    db, decifrar, _p, _u = _ambiente(tmp_path)
    r = frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=3500, quem="ana",
                      agora=1796000000)
    assert r["capturas"] == 3 and (r["primeira"], r["ultima"]) == (1, 3)
    assert os.path.basename(r["arquivo"]) == "sys-inspector-arquivo-frio-20261130-005320Z-1.tar.gz"
    if os.name == "posix":
        assert os.stat(r["arquivo"]).st_mode & 0o777 == 0o600
    assert _estado(db) == [(1, 1, 1), (2, 1, 1), (3, 1, 1), (4, 0, 0), (5, 0, 0)]
    # A tela de custodia continua conferindo a serie (lapide guarda o elo).
    linhas = db.get_custody_rows(AGENTE)
    assert [l["archive_file"] is not None for l in linhas] == [True, True, True, False, False]

    c = frio.conferir(db.db_path, r["arquivo"], decifrar)
    assert c["ok"] and c["conteudo_conferido"] and c["capturas"] == 3, c["problemas"]
    assert c["series"][AGENTE] == {"ok": True, "registros": 5}
    # Nada novo para arquivar no mesmo corte.
    assert frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=3500) is None

    assert frio.restaurar(db.db_path, r["arquivo"], decifrar) == (3, [])
    assert [e[1] for e in _estado(db)] == [0, 0, 0, 0, 0]
    assert db.get_snapshot_details(1) is not None


def _alterado(origem, membro, troca):
    saida = origem + ".alterado.tar.gz"
    with tarfile.open(origem, "r:gz") as a, tarfile.open(saida, "w:gz") as b:
        for m in a.getmembers():
            dado = a.extractfile(m).read()
            if m.name == membro:
                dado = troca(dado)
            m.size = len(dado)
            b.addfile(m, io.BytesIO(dado))
    return saida


def test_arquivo_alterado_reprova_e_nao_restaura(tmp_path):
    db, decifrar, _p, _u = _ambiente(tmp_path)
    r = frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=3500)
    alterado = _alterado(r["arquivo"], "capturas/2.json", lambda d: d.replace(b'"', b"'", 1))
    with pytest.raises(frio.ErroDeArquivo, match="SHA-256 da captura 2"):
        frio.conferir(db.db_path, alterado, decifrar)
    with pytest.raises(frio.ErroDeArquivo):
        frio.restaurar(db.db_path, alterado, decifrar)
    assert [e[1] for e in _estado(db)][:3] == [1, 1, 1]


def test_manifesto_e_conteudo_coerentes_mas_digest_errado(tmp_path):
    """Captura trocada com manifesto recalculado: so a conferencia do conteudo acusa."""
    db, decifrar, _p, pub = _ambiente(tmp_path)
    r = frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=1500)
    falso = json.dumps(encrypt_data({"timestamp": 1000.0, "findings": []}, load_public_key(pub)))
    novo_sha = frio._sha(falso)

    def troca_manifesto(dado):
        m = json.loads(dado.decode("utf-8"))
        m["capturas"][0]["blob_sha256"] = novo_sha
        return json.dumps(m).encode("utf-8")
    passo = _alterado(r["arquivo"], "capturas/1.json", lambda d: falso.encode("utf-8"))
    alterado = _alterado(passo, frio.MANIFESTO, troca_manifesto)
    os.replace(alterado, r["arquivo"])
    c = frio.conferir(db.db_path, r["arquivo"], decifrar)
    assert not c["ok"]
    assert any("SHA-256 do arquivo diferente" in p for p in c["problemas"])
    assert any("banco aponta outro arquivo ou outro SHA-256" in p for p in c["problemas"])
    assert any("nao bate com o digest da cadeia" in p for p in c["problemas"])
    # Sem a chave, o conteudo nao e conferido, mas o resto acusa igual.
    assert not frio.conferir(db.db_path, r["arquivo"])["ok"]


def test_ruptura_antiga_da_cadeia_nao_impede_a_volta(tmp_path):
    """
    Em 2026-12-04, no banco do laboratorio, a restauracao recusava o arquivo por
    rupturas da cadeia anteriores ao arquivamento, com todas as capturas
    conferidas: o conteudo nao voltava nunca.
    """
    db, decifrar, _p, _u = _ambiente(tmp_path)
    conn = db._get_conn()
    conn.execute("DELETE FROM snapshots WHERE id = 4")
    conn.commit()
    conn.close()
    r = frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=2500)
    c = frio.conferir(db.db_path, r["arquivo"], decifrar)
    assert not c["ok"] and c["problemas_do_arquivo"] == []
    assert len(c["problemas_da_cadeia"]) == 1 and "record 3" in c["problemas_da_cadeia"][0]
    voltaram, rupturas = frio.restaurar(db.db_path, r["arquivo"], decifrar)
    assert voltaram == 2 and rupturas == c["problemas_da_cadeia"]


def test_arquivo_de_outro_banco(tmp_path):
    db, decifrar, _p, _u = _ambiente(tmp_path / "a")
    outro, _d, _p2, _u2 = _ambiente(tmp_path / "b", n=1)
    r = frio.arquivar(db.db_path, str(tmp_path / "frio"), antes_de=3500)
    c = frio.conferir(outro.db_path, r["arquivo"])
    assert not c["ok"] and any("nao registrado" in p for p in c["problemas"])


def test_tela_de_custodia_diz_o_que_foi_arquivado():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert "em arquivo frio: %s), " in codigo
    assert 'arquivadas = sum(1 for l in linhas if l.get("archive_file")' in codigo


def test_linha_de_comando(tmp_path):
    db, _d, priv, pub = _ambiente(tmp_path, n=3)
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({"general": {"mode": "server"},
                                   "storage": {"sqlite_path": db.db_path},
                                   "security": {"public_key_path": pub,
                                                "private_key_path": priv}}))
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ambiente = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [raiz] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]))

    def rodar(*args):
        return subprocess.run([sys.executable, os.path.join(raiz, "main.py"), "--config",
                               str(cfg)] + list(args), cwd=str(tmp_path), env=ambiente,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, timeout=120)
    assert rodar("--archive-cold", str(tmp_path / "frio")).returncode == 2
    r = rodar("--archive-cold", str(tmp_path / "frio"), "--archive-older-than", "1")
    assert r.returncode == 0 and "3 captura(s), ids 1 a 3" in r.stdout, r.stdout
    arquivo = str(next((tmp_path / "frio").iterdir()))
    r = rodar("--archive-check", arquivo)
    assert r.returncode == 0 and "CONFERE: 3 captura(s)" in r.stdout
    assert "Arquivo contra o banco: confere" in r.stdout
    assert "Cadeia de custodia no banco: integra" in r.stdout
    assert "conteudo contra o digest da cadeia: conferido" in r.stdout
    r = rodar("--archive-restore", arquivo)
    assert r.returncode == 0 and "3 captura(s) voltaram ao banco." in r.stdout
