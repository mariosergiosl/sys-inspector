# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_setid_fora_de_pacote.py
# DESCRIPTION: [C-203] Setuid or setgid files already on the host and outside any
#              package: the scan skips container layers and other file systems,
#              stops at the time ceiling, runs once per interval and the findings
#              stay between scans.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import stat

import pytest

from src.detections import Contexto
from src.detections import setid_fora_de_pacote as M

pytestmark = pytest.mark.skipif(os.name == "nt", reason="setuid bit needs a POSIX file system")


def _arquivo(raiz, rel, modo):
    caminho = os.path.join(str(raiz), rel.lstrip("/"))
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "w") as arq:
        arq.write("x")
    os.chmod(caminho, modo)
    return caminho


@pytest.fixture
def host(tmp_path, monkeypatch):
    raiz = tmp_path / "raiz"
    _arquivo(raiz, "/usr/bin/passwd", 0o4755)
    _arquivo(raiz, "/tmp/.x/sh", 0o4755)
    _arquivo(raiz, "/opt/app/bin/tool", 0o2755)
    _arquivo(raiz, "/var/lib/containers/storage/overlay/l1/diff/usr/bin/su", 0o4755)
    _arquivo(raiz, "/usr/bin/ls", 0o755)
    monkeypatch.setattr(M, "_dono_de_pacote", lambda p: "shadow" if p == "/usr/bin/passwd" else None)
    estado = tmp_path / "estado"
    estado.mkdir()
    return str(raiz), str(estado)


def test_varredura_ignora_camadas_de_conteiner(host):
    achados, completa = M.varrer(Contexto(raiz=host[0]))
    nomes = sorted(a["arquivo"] for a in achados)
    assert completa and nomes == ["/opt/app/bin/tool", "/tmp/.x/sh", "/usr/bin/passwd"]


def test_fora_de_pacote_vira_achado_e_o_do_pacote_nao(host):
    achados = M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0))
    por = dict((a.target, a) for a in achados)
    assert set(por) == {"/tmp/.x/sh", "/opt/app/bin/tool"}
    assert por["/tmp/.x/sh"].severity == "High" and por["/tmp/.x/sh"].technique == "T1548.001"
    assert por["/opt/app/bin/tool"].severity == "Medium"
    assert por["/tmp/.x/sh"].evidence["varredura_completa"] is True


def test_achado_continua_entre_varreduras_e_some_se_o_arquivo_sair(host, monkeypatch):
    M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0))
    chamadas = []
    monkeypatch.setattr(M, "varrer", lambda *a, **k: chamadas.append(1) or ([], True))
    seguintes = M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0 + 3600))
    assert not chamadas and len(seguintes) == 2
    os.remove(os.path.join(host[0], "tmp/.x/sh"))
    assert [a.target for a in M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=5000.0))] == \
        ["/opt/app/bin/tool"]
    M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0 + M.INTERVALO_S))
    assert chamadas == [1]


def test_teto_de_tempo_marca_varredura_parcial(host):
    tempos = iter([0.0] + [100.0] * 1000)
    achados, completa = M.varrer(Contexto(raiz=host[0]), teto=20.0, relogio=lambda: next(tempos))
    assert completa is False and achados == []


def test_link_simbolico_e_arquivo_sem_bit_ficam_de_fora(host):
    os.symlink("/usr/bin/passwd", os.path.join(host[0], "tmp/link"))
    achados, _c = M.varrer(Contexto(raiz=host[0]))
    assert "/tmp/link" not in [a["arquivo"] for a in achados]
    assert all(stat.S_IMODE(int(a["modo"], 8)) & 0o6000 for a in achados)


def test_setuid_de_root_em_pasta_do_sistema_e_medio(host, monkeypatch):
    _arquivo(host[0], "/opt/VBoxGuestAdditions/bin/VBoxDRMClient", 0o4755)
    por = dict((a.target, a) for a in M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1.0)))
    assert por["/opt/VBoxGuestAdditions/bin/VBoxDRMClient"].severity == "Medium"


def test_varredura_parcial_tenta_de_novo_antes_do_intervalo(host, monkeypatch):
    chamadas = []
    monkeypatch.setattr(M, "varrer", lambda *a, **k: chamadas.append(1) or ([], False))
    M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0))
    M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0 + 60))
    M.detectar(Contexto(raiz=host[0], estado_dir=host[1], agora=1000.0 + M.NOVA_TENTATIVA_S))
    assert chamadas == [1, 1]


def test_pasta_vizinha_de_mesmo_prefixo_e_varrida(host):
    """[AUD-263] /var/lib/docker-tmp is not /var/lib/docker: a setuid file there was skipped."""
    _arquivo(host[0], "/var/lib/docker-tmp/sh", 0o4755)
    _arquivo(host[0], "/var/lib/docker/overlay2/l1/su", 0o4755)
    nomes = [a["arquivo"] for a in M.varrer(Contexto(raiz=host[0]))[0]]
    assert "/var/lib/docker-tmp/sh" in nomes
    assert not [n for n in nomes if n.startswith(("/var/lib/docker/", "/var/lib/containers/"))]
