# -*- coding: utf-8 -*-
"""
/fontes screen, OVAL products of the hosts, base timer and migration from 1.4.1.

Round 38 (2026-12-09): the screen told users to run "main.py --mode server", which only exists in the source code; it
did
not say the agents need nothing; and it did not say which OVAL products to download. AUD-211: whoever came from 1.4.1
had
the old config.yaml ignored without notice.
"""

import io
import os

from src.controllers import server_controller as srv
from src.core import vulndb
from src.core.database import DatabaseManager

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NAO = "N" + chr(0xE3) + "o"  # no escape in the source: the writing tool would convert it

HOSTS = [
    {"hostname": "leap", "os_id": "opensuse-leap", "os_version_id": "15.6"},
    {"hostname": "rocky", "os_id": "rocky", "os_version_id": "9.9"},
    {"hostname": "alma", "os_id": "almalinux", "os_version_id": "9.4"},
    {"hostname": "al2", "os_id": "amzn", "os_version_id": "2"},
    {"hostname": "void", "os_id": "void", "os_version_id": "1"},
    {"hostname": "alma10", "os_id": "almalinux", "os_version_id": "10.3"},
    {"hostname": "antigo"},
]


def _ler(rel):
    """Read a repository file."""
    return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()


def test_produtos_dos_hosts_agrupa_e_separa_os_sem_fonte():
    """Rocky and Alma 9 fall on the same OVAL; Amazon Linux 2 and Void have no source."""
    por, sem_fonte, sem_dado = vulndb.produtos_dos_hosts(HOSTS)
    # RHEL 10 has no OVAL v2 (RHEL10/ with 404 on 2026-12-09); it comes from CSAF VEX (F-476).
    assert por == {"opensuse.leap.15.6": ["leap"], "rhel-9": ["rocky", "alma"], "rhel-10": ["alma10"]}
    assert [h for h, _ in sem_fonte] == ["al2", "void"]
    assert sem_dado == ["antigo"]


def test_produtos_a_baixar_expande_hosts_e_os_ja_guardados():
    """'hosts' becomes the products of the hosts plus the stored OVAL files, without repeating."""
    manifesto = {"oval-debian-13": {"tipo": "oval", "produto": "debian-13"},
                 "oval-rhel-9": {"tipo": "oval", "produto": "rhel-9"}, "kev": {"tipo": "kev"}}
    assert vulndb.produtos_a_baixar(["hosts"], HOSTS, manifesto) == [
        "opensuse.leap.15.6", "rhel-10", "rhel-9", "debian-13"]
    assert vulndb.produtos_a_baixar(["ol9", "hosts", "ol9"], HOSTS, {}) == [
        "ol9", "opensuse.leap.15.6", "rhel-10", "rhel-9"]
    assert vulndb.produtos_a_baixar([], HOSTS, manifesto) == []


def test_tela_mostra_o_comando_do_pacote_e_o_aviso_dos_agentes(tmp_path):
    """The command is the installed package's; the screen says the agents need nothing."""
    fv = vulndb.Fontes(str(tmp_path / "vuln"))
    html = srv.corpo_da_tela_das_fontes(fv, None, hosts=HOSTS)
    assert "main.py --mode server" not in html
    cmd = "sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml"
    assert (cmd + " --vuln-baixar &lt;produto&gt;") in html
    assert (cmd + " --controles-baixar") in html
    assert "os agentes n" + chr(0xE3) + "o precisam de instala" in html
    assert NAO + " guardada(s):" in html and "Nao guardada" not in html
    assert "n" + chr(0xE3) + "o avaliado" in html


def test_tela_diz_que_o_timer_atualiza_todo_dia_e_os_comandos_para_ja(tmp_path):
    """Notice of the daily schedule and of the two commands, in pt-BR and in EN."""
    from src.core import i18n
    fv = vulndb.Fontes(str(tmp_path / "vuln"))
    cmd = "sudo sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml"
    html = srv.corpo_da_tela_das_fontes(fv, None, hosts=HOSTS, estado_timer="enabled")
    assert "atualiza" + chr(0xE7) + chr(0xE3) + "o di" + chr(0xE1) + "ria agendada" in html
    assert "sys-inspector-feeds.timer" in html
    assert "<code>" + cmd + " --vuln-baixar hosts --controles-baixar</code>" in html
    assert "<code>" + cmd + " --controles-baixar</code>" in html
    anterior = i18n.atual()
    i18n.definir(i18n.EN)
    try:
        en = srv.corpo_da_tela_das_fontes(fv, None, hosts=HOSTS, estado_timer="enabled")
    finally:
        i18n.definir(anterior)
    assert "The server already has a daily update scheduled through sys-inspector-feeds.timer" in en
    assert "To update now, vulnerabilities and controls:" in en and "Controls only:" in en
    assert "<code>" + cmd + " --vuln-baixar hosts --controles-baixar</code>" in en


def test_tela_lista_os_produtos_que_faltam_e_os_sem_fonte():
    """Products of the hosts, the state of each one and the command with the missing ones."""
    class _Fontes(object):
        """Manifest with the rhel-9 OVAL stored."""

        def manifesto(self):
            return {vulndb.Fontes.chave("oval", "rhel-9"): {"tipo": "oval", "produto": "rhel-9"}}

    fv = _Fontes()
    html = srv.corpo_da_tela_das_fontes(fv, None, hosts=HOSTS)
    assert "<code>rhel-9</code></td><td>alma, rocky</td>" in html
    assert "--vuln-baixar opensuse.leap.15.6 rhel-10</code>" in html
    assert "al2 (amzn 2)" in html and "void (void 1)" in html
    assert "antigo" in html


def test_registro_do_agente_guarda_os_id(tmp_path):
    """update_agent_status stores os_id and os_version_id; the hosts list returns both."""
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    import sqlite3
    con = sqlite3.connect(db.db_path)
    con.execute("INSERT OR IGNORE INTO agents (uuid, hostname) VALUES ('u1', 'h1')")
    con.commit()
    con.close()
    db.update_agent_status("u1", "ONLINE", os_id="rocky", os_version_id="9.9")
    item = [a for a in db.get_fleet_status() if a["uuid"] == "u1"][0]
    assert (item["os_id"], item["os_version_id"]) == ("rocky", "9.9")


def test_agente_manda_os_id_no_registro():
    """The outbox reads ID and VERSION_ID from os-release and sends them with the host."""
    fonte = _ler("src/core/outbox.py")
    assert '"os_id": os_id, "os_version_id": os_version_id,' in fonte
    assert 'elif chave == "VERSION_ID":' in fonte
    for rel in ("src/core/ingest.py", "src/controllers/server_controller.py"):
        assert 'os_version_id=host.get("os_version_id")' in _ler(rel)


def test_timer_das_bases_e_diario_e_ligado_na_instalacao_nova():
    """The server subpackage timer runs every day and the package enables it only on a new install."""
    servico = _ler("systemd/sys-inspector-feeds.service")
    assert ("ExecStart=/usr/bin/sys-inspector --mode server --config /etc/sys-inspector/config-server.yaml "
            "--vuln-baixar hosts --controles-baixar") in servico
    assert "Type=oneshot" in servico
    timer = _ler("systemd/sys-inspector-feeds.timer")
    assert "OnCalendar=daily" in timer and "WantedBy=timers.target" in timer
    assert "RandomizedDelaySec=2h" in timer and "Persistent=true" in timer
    spec = _ler("sys-inspector.spec")
    servidor = spec.split("%files server")[1].split("%files scenarios")[0]
    assert "%{_unitdir}/sys-inspector-feeds.timer" in servidor
    assert "%{_unitdir}/sys-inspector-feeds.service" in servidor
    # Enabled explicitly (the SUSE preset disables a new unit), only on a new install ($1 = 1): an upgrade respects the
    # disable.
    # The server subpackage only exists on SUSE, so there is a single %post server.
    scriptlets = spec.split("%install")[1].split("%files")[0]
    posts = scriptlets.split("%post server")[1:]
    assert len(posts) == 1
    for post in posts:
        corpo = post.split("%preun server")[0]
        assert '[ "$1" -eq 1 ]' in corpo
        assert "systemctl enable sys-inspector-feeds.timer" in corpo
    assert "setup.py" not in servico and "sys-inspector-feeds" not in _ler("setup.py")


def test_migracao_da_1_4_1_avisa_no_post():
    """AUD-211: %post and postinst warn when they find the old config.yaml."""
    spec = _ler("sys-inspector.spec")
    laco = "for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave"
    assert spec.count(laco) == 3
    # The server subpackage only exists on SUSE: a single %post server, in the SUSE branch.
    blocos = [b.split("%preun server")[0] for b in spec.split("%post server")[1:]]
    assert len(blocos) == 1 and laco in blocos[0] and "config-server.yaml" in blocos[0]


def test_scriptlets_do_server_so_onde_o_subpacote_existe():
    """
    On 2026-12-09 an %else branch with %post server for the distributions outside SUSE, where the subpackage does not
    exist,
    stopped rpmbuild on OBS (Fedora, AlmaLinux 10, Amazon Linux 2023): "error: line 369: %post server".
    """
    import re
    import shutil
    import subprocess
    import pytest
    spec = _ler("sys-inspector.spec")
    linhas = spec.splitlines()
    pilha = []
    for i, linha in enumerate(linhas):
        if linha.startswith("%if"):
            pilha.append([linha, False])
        elif linha.startswith("%else"):
            pilha[-1][1] = True
        elif linha.startswith("%endif"):
            pilha.pop()
        elif re.match(r"^%(package|post|preun|postun|files) server\b", linha):
            # Only inside %if 0%{?suse_version}, and outside its %else.
            assert any(c == "%if 0%{?suse_version}" and not senao for c, senao in pilha), (i + 1, linha)
    if not shutil.which("rpmspec"):
        pytest.skip("rpmspec ausente: so a conferencia estatica rodou")
    for definicao in ("suse_version 0", "suse_version 1560"):
        r = subprocess.run(["rpmspec", "-P", "--define", definicao, os.path.join(RAIZ, "sys-inspector.spec")],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        assert r.returncode == 0, (definicao, r.stderr[:300])
    assert "/etc/sys-inspector/config-server.yaml (server.db)" in spec
    post = _ler("packaging/obs/debian.sys-inspector-agent.postinst")
    assert "/etc/sys-inspector/config.yaml.dpkg-old" in post
    assert post.index("is no longer read") < post.index("#DEBHELPER#")
