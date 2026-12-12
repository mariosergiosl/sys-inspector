# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_persistencia_sudo_shell_e_desfecho.py
# DESCRIPTION: sudo/doas e shell de usuario lidos; unit so pelo que executa;
#              desfecho de cada coletor na captura.
#
# WHY:         2026-11-20:
#              - sudoers, sudoers.d, doas.conf e os arquivos de inicializacao de
#                shell de cada conta nao eram lidos (C-169; /etc/profile e
#                profile.d ja eram, pelo coletor de scripts de inicializacao);
#              - a klog.service do pacote (bootmsg.service) era acusada de
#                "executes from an unsafe path" porque LE /dev/shm/initrd.msg
#                (F-310, visto na tela do Mario na gwlocal);
#              - coletor que falhava e coletor que nao achava nada eram a mesma
#                ausencia de achado (F-282).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.collectors import persistence as P

# Conteudo da klog.service do openSUSE Leap 15.6, lido da .161 em 2026-11-20.
KLOG = """[Service]
Type=oneshot
ExecStart=/bin/sh -c "test -s /var/log/boot.msg && /bin/mv -f /var/log/boot.msg /var/log/boot.omsg || :"
ExecStart=/bin/sh -c "/bin/dmesg -r > /var/log/boot.msg"
ExecStart=/bin/sh -c "test -s /dev/shm/initrd.msg && /bin/cat /dev/shm/initrd.msg >> /var/log/boot.msg || :"
ExecStart=/bin/sh -c "test -c /dev/tty$KLOG_CONSOLE && /usr/bin/setlogcons $KLOG_CONSOLE || :"
"""


# ------------------------------------------------------------------------------
# UNIT: SO O QUE EXECUTA
# ------------------------------------------------------------------------------
def test_klog_que_so_le_o_dev_shm_nao_e_execucao_insegura():
    """REPROVA a busca no texto inteiro: a unit so le /dev/shm/initrd.msg."""
    assert P._has_unsafe_path(KLOG) == "/dev/shm/initrd.msg"   # o defeito
    assert P.unit_executa_de_caminho_inseguro(KLOG) is None


@pytest.mark.parametrize("unit, esperado", [
    ("ExecStart=/tmp/evil", "/tmp/evil"),
    ("ExecStart=-/dev/shm/x --flag", "/dev/shm/x"),
    ("ExecStartPre=/bin/bash /var/tmp/run.sh", "/var/tmp/run.sh"),
    ("ExecStart=/usr/bin/python3 /tmp/a.py", "/tmp/a.py"),
    ('ExecStart=/bin/sh -c "cd /; /tmp/b"', "/tmp/b"),
    ('ExecStart=/bin/sh -c "X=1 /dev/shm/c arg"', "/dev/shm/c"),
    ('ExecStart=/bin/sh -c "if true; then /tmp/d; fi"', "/tmp/d"),
    ('ExecStart=/bin/sh -c "sh /tmp/e.sh"', "/tmp/e.sh"),
    ("ExecStart=/usr/bin/rsync /tmp/a /srv/b", None),
    ('ExecStart=/bin/sh -c "cat /tmp/x > /var/log/y"', None),
    ("ExecStart=/usr/sbin/sshd -D", None),
])
def test_unit_executa_de_caminho_inseguro(unit, esperado):
    assert P.unit_executa_de_caminho_inseguro(unit) == esperado


# ------------------------------------------------------------------------------
# SUDO E DOAS
# ------------------------------------------------------------------------------
def _arquivos(monkeypatch, tmp_path, conteudos):
    """Faz os caminhos absolutos dados apontarem para arquivos em tmp_path."""
    mapa = {}
    for caminho, texto in conteudos.items():
        local = tmp_path / caminho.strip("/").replace("/", "_")
        local.write_text(texto)
        mapa[caminho] = str(local)
    real_isfile = os.path.isfile
    monkeypatch.setattr(P.os.path, "isfile",
                        lambda c: c in mapa or (real_isfile(c) and False))
    monkeypatch.setattr(P, "_read_text",
                        lambda c, limit=8192: io.open(mapa[c]).read())
    monkeypatch.setattr(P, "_stat_info", lambda c: {"path": c})
    monkeypatch.setattr(P, "_apply_provenance", lambda f, c: f)
    return mapa


def test_regra_sudo_que_executa_de_tmp_e_acusada(monkeypatch, tmp_path):
    _arquivos(monkeypatch, tmp_path, {
        "/etc/sudoers": "Defaults env_reset\nroot ALL=(ALL) ALL\n",
        "/etc/sudoers.d/x": "joao ALL=(root) NOPASSWD: /tmp/manut.sh\n"})
    monkeypatch.setattr(P.glob, "glob", lambda p: ["/etc/sudoers.d/x"])
    achados = P._collect_sudoers()
    titulos = [a.title for a in achados]
    assert "Regra de sudo/doas executa comando de caminho inseguro" in titulos
    alvo = [a for a in achados if "caminho inseguro" in a.title][0]
    assert alvo.target == "/etc/sudoers.d/x"
    assert alvo.technique == "T1548.003"


def test_nopasswd_all_e_dito_e_comentario_nao_conta(monkeypatch, tmp_path):
    _arquivos(monkeypatch, tmp_path, {
        "/etc/sudoers": "# testmec3 ALL=(ALL) NOPASSWD: ALL\n",
        "/etc/sudoers.d/lab": "testmec3 ALL=(ALL) NOPASSWD: ALL\n"})
    monkeypatch.setattr(P.glob, "glob", lambda p: ["/etc/sudoers.d/lab"])
    livres = [a for a in P._collect_sudoers() if "sem senha" in a.title]
    assert [a.target for a in livres] == ["/etc/sudoers.d/lab"]
    assert livres[0].severity == "Low"


def test_doas_permit_nopass_sem_cmd_e_dito(monkeypatch, tmp_path):
    _arquivos(monkeypatch, tmp_path, {
        "/etc/doas.conf": "permit nopass maria\npermit nopass ana cmd reboot\n"})
    monkeypatch.setattr(P.glob, "glob", lambda p: [])
    livres = [a for a in P._collect_sudoers() if "sem senha" in a.title]
    assert livres and livres[0].evidence["rules"] == ["permit nopass maria"]


# ------------------------------------------------------------------------------
# INICIALIZACAO DE SHELL POR USUARIO
# ------------------------------------------------------------------------------
def test_bashrc_de_usuario_que_roda_de_dev_shm_e_acusado(monkeypatch, tmp_path):
    home = tmp_path / "home" / "ana"
    home.mkdir(parents=True)
    (home / ".bashrc").write_text("export PATH=$HOME/bin:$PATH\n"
                                  "/dev/shm/.x &\n")
    (home / ".profile").write_text("# /tmp/comentario\nPATH=/home/ana/bin\n")
    monkeypatch.setattr(P, "_iter_user_homes",
                        lambda: [("ana", str(home), "/bin/bash")])
    monkeypatch.setattr(P, "ARQUIVOS_SHELL_SISTEMA", ())
    achados = P._collect_user_shell_init()
    inseguros = [a for a in achados if "caminho inseguro" in a.title]
    assert [a.target for a in inseguros] == [str(home / ".bashrc")]
    assert inseguros[0].technique == "T1546.004"
    assert "de ana" in inseguros[0].title


def test_home_do_proprio_usuario_nao_e_caminho_inseguro(monkeypatch, tmp_path):
    """/home esta nos prefixos de sistema, mas num .bashrc e a casa da pessoa."""
    home = tmp_path / "home" / "bia"
    home.mkdir(parents=True)
    (home / ".bashrc").write_text("source /home/bia/.aliases\n")
    monkeypatch.setattr(P, "_iter_user_homes",
                        lambda: [("bia", str(home), "/bin/bash")])
    monkeypatch.setattr(P, "ARQUIVOS_SHELL_SISTEMA", ())
    assert not [a for a in P._collect_user_shell_init() if "caminho inseguro" in a.title]


def test_os_coletores_novos_estao_na_lista():
    import inspect
    fonte = inspect.getsource(P.collect_persistence)
    assert '("sudoers", _collect_sudoers)' in fonte
    assert '("user shell init", _collect_user_shell_init)' in fonte


# ------------------------------------------------------------------------------
# DESFECHO DOS COLETORES
# ------------------------------------------------------------------------------
def test_coletor_que_falha_fica_registrado_com_o_motivo(monkeypatch):
    nomes = ("_collect_ld_preload", "_collect_immutable_files",
             "_collect_systemd_units", "_collect_cron",
             "_collect_startup_scripts", "_collect_kernel_modules",
             "_collect_udev_rules", "_collect_pam_modules",
             "_collect_authorized_keys", "_collect_sudoers",
             "_collect_user_shell_init")
    for nome in nomes:
        monkeypatch.setattr(P, nome, lambda: [])

    def quebra():
        raise PermissionError("sem leitura em /etc/pam.d")
    monkeypatch.setattr(P, "_collect_pam_modules", quebra)
    desfecho = []
    P.collect_persistence(desfecho)
    falhas = [d for d in desfecho if d["situacao"] == "falhou"]
    assert len(desfecho) == len(nomes)
    assert [d["coletor"] for d in falhas] == ["persistence: pam"]
    assert "pam.d" in falhas[0]["motivo"]


def test_o_relatorio_diz_quando_um_coletor_nao_concluiu():
    from src.exporters.html_report import render_desfecho_coletores
    ok = render_desfecho_coletores([{"coletor": "rootkit",
                                     "situacao": "concluido"}])
    assert "nenhuma falha" in ok
    ruim = render_desfecho_coletores([
        {"coletor": "rootkit", "situacao": "concluido"},
        {"coletor": "memory forensics", "situacao": "nao executado",
         "motivo": "captura sem arvore de processos"}])
    assert "NAO significa nada encontrado" in ruim
    assert "memory forensics" in ruim
    assert "nao registrado" in render_desfecho_coletores(None)


def test_o_agente_grava_o_desfecho_na_captura():
    fonte = io.open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "src", "controllers",
        "daemon_controller.py"), encoding="utf-8").read()
    assert "full_data['collector_outcome'] = desfecho" in fonte
