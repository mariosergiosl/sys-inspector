# -*- coding: utf-8 -*-
"""Tela /fontes, produtos OVAL dos hosts, timer das bases e migracao da 1.4.1.

Rodada 38 (2026-12-09): a tela mandava rodar "main.py --mode server", que so
existe no codigo-fonte; nao dizia que os agentes nao precisam de nada; e nao
dizia quais produtos OVAL baixar. AUD-211: quem vinha da 1.4.1 ficava com o
config.yaml antigo ignorado sem aviso.
"""

import io
import os

from src.controllers import server_controller as srv
from src.core import vulndb
from src.core.database import DatabaseManager

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NAO = "N" + chr(0xE3) + "o"   # sem escape no fonte: a ferramenta de escrita o converteria

HOSTS = [
    {"hostname": "leap", "os_id": "opensuse-leap", "os_version_id": "15.6"},
    {"hostname": "rocky", "os_id": "rocky", "os_version_id": "9.9"},
    {"hostname": "alma", "os_id": "almalinux", "os_version_id": "9.4"},
    {"hostname": "fedora", "os_id": "fedora", "os_version_id": "45"},
    {"hostname": "al2023", "os_id": "amzn", "os_version_id": "2023"},
    {"hostname": "alma10", "os_id": "almalinux", "os_version_id": "10.3"},
    {"hostname": "antigo"},
]


def _ler(rel):
    """Read a repository file."""
    return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()


def test_produtos_dos_hosts_agrupa_e_separa_os_sem_fonte():
    """Rocky e Alma caem no mesmo OVAL; Fedora e Amazon Linux ficam sem fonte."""
    por, sem_fonte, sem_dado = vulndb.produtos_dos_hosts(HOSTS)
    assert por == {"opensuse.leap.15.6": ["leap"], "rhel-9": ["rocky", "alma"]}
    # RHEL 10: a Red Hat nao publica OVAL v2 (RHEL10/ com 404 em 2026-12-09).
    assert [h for h, _ in sem_fonte] == ["fedora", "al2023", "alma10"]
    assert sem_dado == ["antigo"]


def test_produtos_a_baixar_expande_hosts_e_os_ja_guardados():
    """'hosts' vira os produtos dos hosts mais os OVAL guardados, sem repetir."""
    manifesto = {"oval-debian-13": {"tipo": "oval", "produto": "debian-13"},
                 "oval-rhel-9": {"tipo": "oval", "produto": "rhel-9"}, "kev": {"tipo": "kev"}}
    assert vulndb.produtos_a_baixar(["hosts"], HOSTS, manifesto) == [
        "opensuse.leap.15.6", "rhel-9", "debian-13"]
    assert vulndb.produtos_a_baixar(["ol9", "hosts", "ol9"], HOSTS, {}) == [
        "ol9", "opensuse.leap.15.6", "rhel-9"]
    assert vulndb.produtos_a_baixar([], HOSTS, manifesto) == []


def test_tela_mostra_o_comando_do_pacote_e_o_aviso_dos_agentes(tmp_path):
    """O comando e o do pacote instalado; a tela diz que os agentes nao precisam de nada."""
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
    """Aviso do agendamento diario e dos dois comandos, em pt-BR e em EN."""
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
    """Produtos dos hosts, situacao de cada um e o comando com os que faltam."""
    class _Fontes(object):
        """Manifesto com o OVAL do rhel-9 guardado."""

        def manifesto(self):
            return {vulndb.Fontes.chave("oval", "rhel-9"): {"tipo": "oval", "produto": "rhel-9"}}

    fv = _Fontes()
    html = srv.corpo_da_tela_das_fontes(fv, None, hosts=HOSTS)
    assert "<code>rhel-9</code></td><td>alma, rocky</td>" in html
    assert "--vuln-baixar opensuse.leap.15.6</code>" in html
    assert "fedora (fedora 45)" in html and "al2023 (amzn 2023)" in html
    assert "antigo" in html


def test_registro_do_agente_guarda_os_id(tmp_path):
    """update_agent_status grava os_id e os_version_id; a lista de hosts devolve os dois."""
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
    """O outbox le ID e VERSION_ID do os-release e os envia com o host."""
    fonte = _ler("src/core/outbox.py")
    assert '"os_id": os_id, "os_version_id": os_version_id,' in fonte
    assert 'elif chave == "VERSION_ID":' in fonte
    for rel in ("src/core/ingest.py", "src/controllers/server_controller.py"):
        assert 'os_version_id=host.get("os_version_id")' in _ler(rel)


def test_timer_das_bases_e_diario_e_ligado_na_instalacao_nova():
    """O timer do subpacote server roda todo dia e o pacote o liga so na instalacao nova."""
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
    # Ligado explicitamente (o preset do SUSE desliga unit nova), so na
    # instalacao nova ($1 = 1): atualizacao respeita o disable. O subpacote
    # server so existe na SUSE, entao ha um %post server so.
    scriptlets = spec.split("%install")[1].split("%files")[0]
    posts = scriptlets.split("%post server")[1:]
    assert len(posts) == 1
    for post in posts:
        corpo = post.split("%preun server")[0]
        assert '[ "$1" -eq 1 ]' in corpo
        assert "systemctl enable sys-inspector-feeds.timer" in corpo
    assert "setup.py" not in servico and "sys-inspector-feeds" not in _ler("setup.py")


def test_migracao_da_1_4_1_avisa_no_post():
    """AUD-211: %post e postinst avisam quando acham o config.yaml antigo."""
    spec = _ler("sys-inspector.spec")
    laco = "for antigo in /etc/sys-inspector/config.yaml /etc/sys-inspector/config.yaml.rpmsave"
    assert spec.count(laco) == 3
    # O subpacote server so existe na SUSE: um %post server so, no ramo SUSE.
    blocos = [b.split("%preun server")[0] for b in spec.split("%post server")[1:]]
    assert len(blocos) == 1 and laco in blocos[0] and "config-server.yaml" in blocos[0]


def test_scriptlets_do_server_so_onde_o_subpacote_existe():
    """
    Em 2026-12-09 um ramo %else com %post server para as distribuicoes fora da
    SUSE, onde o subpacote nao existe, parou o rpmbuild no OBS (Fedora,
    AlmaLinux 10, Amazon Linux 2023): "error: line 369: %post server".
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
            # So dentro de %if 0%{?suse_version}, e fora do %else dele.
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
