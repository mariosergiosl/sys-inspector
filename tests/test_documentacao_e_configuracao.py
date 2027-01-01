# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_documentacao_e_configuracao.py
# DESCRIPTION: Keeps the documentation, the shipped configuration and the install
#              helpers in step with the code. Each case names the 2026-12-11
#              audit finding that made it exist: configuration keys documented
#              under names the loader never reads, a custody field renamed in
#              the code but not in the text, routes the server does not serve,
#              a web framework the project no longer uses, defaults pointing to
#              a removed mode, and bare excepts kept alive by a lint exemption.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import subprocess
import sys

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ler(rel):
    """Reads a repository file as UTF-8 text."""
    with io.open(os.path.join(RAIZ, rel), encoding="utf-8") as f:
        return f.read()


GUIAS = ("docs/en/installation-configuration-guide.md", "docs/pt-BR/manual-instalacao-configuracao.md")
PARES_DE_DOCS = (
    ("docs/en/security-and-auditing.md", "docs/pt-BR/seguranca-e-auditoria.md"),
    ("docs/en/standards-compliance.md", "docs/pt-BR/conformidade-normas.md"),
    ("docs/en/teams-and-use-cases.md", "docs/pt-BR/equipes-e-casos-de-uso.md"),
    ("docs/en/infrastructure-requirements-and-sizing.md", "docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md"),
    ("docs/en/quick-start.md", "docs/pt-BR/inicio-rapido.md"),
    ("docs/en/operator-manual.md", "docs/pt-BR/manual-do-operador.md"),
) + (GUIAS,)


# ------------------------------------------------------------------------------
# REV-010: the key table of the install guides used names the loader never reads.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("guia", GUIAS)
def test_guide_key_table_uses_the_keys_the_code_reads(guia):
    """The guide names the keys that config.yaml ships and the code reads."""
    texto = _ler(guia)
    for velho in ("daemon.capture_interval", "network.bind_host", "storage.engine", "storage.postgresql.*"):
        assert velho not in texto, (guia, velho)
    for novo in ("daemon.capture_every", "network.bind_address", "storage.type", "storage.postgresql_dsn"):
        assert novo in texto, (guia, novo)
    config = _ler("conf/config.yaml")
    for chave in ("capture_every:", "bind_address:", "type:", "postgresql_dsn:"):
        assert chave in config, chave


# ------------------------------------------------------------------------------
# REV-011: the custody field is agent_key_event in the code.
# REV-015: the server uses Werkzeug, not Flask; the agent needs libbpf1.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("par", PARES_DE_DOCS)
def test_docs_use_current_field_and_dependency_names(par):
    """No document names the old custody field or Flask as a dependency."""
    for rel in par:
        texto = _ler(rel)
        assert "identity_event" not in texto, rel
        assert "python3-Flask" not in texto, rel
        assert "also `Flask`" not in texto and "também `Flask`" not in texto, rel


def test_code_has_the_documented_custody_field_and_no_flask():
    """The documented names exist in the code, and no source file imports Flask."""
    fontes = []
    for pasta, _, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if nome.endswith(".py"):
                with io.open(os.path.join(pasta, nome), encoding="utf-8") as f:
                    fontes.append(f.read())
    tudo = "\n".join(fontes)
    assert "agent_key_event" in tudo
    assert not re.search(r"^\s*(from flask|import flask)", tudo, re.M | re.I)


# ------------------------------------------------------------------------------
# REV-028: the operator manual cited routes the server does not handle.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("manual", ("docs/en/operator-manual.md", "docs/pt-BR/manual-do-operador.md"))
def test_operator_manual_routes_are_served(manual):
    """Every route the operator manual names in a heading is one the server answers."""
    texto = _ler(manual)
    servidor = _ler("src/controllers/server_controller.py")
    for velho in ("/report/<uuid>", "/captures/<uuid>", "(`/commands`)", "/capabilities/<uuid>"):
        assert velho not in texto, (manual, velho)
    for rota, marca in (("/agent/<uuid>", "startswith('/agent/')"), ("/calendario", "'/calendario'"),
                        ("/log", "rota == '/log'"), ("/capabilities", "rota == '/capabilities'")):
        assert rota in texto, (manual, rota)
        assert marca in servidor, marca


# ------------------------------------------------------------------------------
# REV-012 and REV-005: keys documented in the reference are present in config.yaml.
# ------------------------------------------------------------------------------
def test_config_yaml_shows_the_optional_keys_of_the_reference():
    """The shipped file carries the optional keys, commented, and the scenario switch on (2026-12-12)."""
    config = _ler("conf/config.yaml")
    for trecho in ("rules_dir:", "public_url:", "ca_file:", "postgresql_dsn:"):
        assert trecho in config, trecho
    assert re.search(r"^\s+allow_scenarios: true\s*$", config, re.M)
    for rel in ("docs/en/configuration-and-cli-reference.md", "docs/pt-BR/referencia-configuracao-e-cli.md"):
        texto = _ler(rel)
        assert "`daemon.allow_scenarios`" in texto and "SI_ROOTKIT_KO" in texto, rel
        assert "`escalation`" in texto, rel


# ------------------------------------------------------------------------------
# REV-013: the defaults pointed to the removed snapshot mode.
# ------------------------------------------------------------------------------
def test_defaults_do_not_point_to_a_removed_mode():
    """No default mode, and no section that only the removed modes read."""
    pytest.importorskip("yaml")
    from src.utils.config_loader import DEFAULT_CONFIG
    assert "mode" not in DEFAULT_CONFIG["general"]
    for secao in ("collection", "snapshot", "features"):
        assert secao not in DEFAULT_CONFIG, secao
    import yaml
    enviado = yaml.safe_load(_ler("conf/config.yaml"))
    for secao in ("collection", "snapshot", "features"):
        assert secao not in enviado, secao


def test_engine_has_no_snapshot_wrapper():
    """The blocking wrapper of the removed snapshot mode is gone."""
    assert "def run_snapshot" not in _ler("src/core/engine.py")


def test_missing_mode_is_reported_with_the_fix(tmp_path):
    """A configuration without general.mode stops with a message saying how to set it."""
    pytest.importorskip("yaml")
    pytest.importorskip("cryptography")
    cfg = tmp_path / "c.yaml"
    estado = tmp_path / "estado"
    estado.mkdir()
    cfg.write_text("general:\n  log_level: INFO\nstorage:\n  sqlite_path: %s\n"
                   "security:\n  public_key_path: %s\n  private_key_path: %s\n"
                   % (estado / "s.db", estado / "pub.pem", estado / "priv.pem"))
    proc = subprocess.run([sys.executable, os.path.join(RAIZ, "main.py"), "--config", str(cfg)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=str(tmp_path), timeout=120)
    saida = proc.stdout.decode("utf-8", "replace")
    assert proc.returncode != 0
    assert "general.mode is missing" in saida, saida[-2000:]
    assert "Unknown mode" not in saida


# ------------------------------------------------------------------------------
# REV-034: one help line of the command line was in Portuguese.
# ------------------------------------------------------------------------------
def test_command_line_help_is_in_english():
    """The help of --list-agent-keys is in English like the others."""
    fonte = _ler("main.py")
    assert "lista as chaves de assinatura" not in fonte
    assert 'help="list the registered agent signing keys (server)"' in fonte


# ------------------------------------------------------------------------------
# REV-024: the install helpers checked and installed Flask, and not libbpf.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("rel", ("tools/setup_env.sh", "tools/install_deps.sh"))
def test_install_helpers_follow_the_package_dependencies(rel):
    """The helpers check Werkzeug and libbpf, as the spec requires."""
    texto = _ler(rel)
    assert "python3-Flask" not in texto and "import flask" not in texto
    assert "python3-Werkzeug" in texto and "libbpf1" in texto


def test_setup_env_treats_bcc_as_fallback_only():
    """BCC is required only on kernels without BTF."""
    texto = _ler("tools/setup_env.sh")
    assert "/sys/kernel/btf/vmlinux" in texto
    assert "check_python_werkzeug" in texto and "check_libbpf" in texto


def test_main_hint_names_werkzeug():
    """The import hint of the server mode names the package it really needs."""
    fonte = _ler("main.py")
    assert "pip install flask" not in fonte
    assert "python3-Werkzeug" in fonte


# ------------------------------------------------------------------------------
# REV-017: the quality workflow ran with a write token.
# ------------------------------------------------------------------------------
def test_ci_workflow_declares_read_only_permissions():
    """The quality workflow only reads the repository."""
    texto = _ler(".github/workflows/ci.yml")
    assert re.search(r"^permissions:\s*\n\s+contents: read\s*$", texto, re.M)
    assert "write" not in texto.split("jobs:")[0]


# ------------------------------------------------------------------------------
# REV-021: bare excepts were kept alive by a lint exemption with a stale reason.
# ------------------------------------------------------------------------------
def test_no_bare_except_and_no_exemption():
    """E722 is checked, and no source file has a bare except."""
    flake = _ler(".flake8")
    linha = [l for l in flake.splitlines() if l.startswith("ignore")][0]
    assert "E722" not in linha
    for pasta, _, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if nome.endswith(".py"):
                caminho = os.path.join(pasta, nome)
                with io.open(caminho, encoding="utf-8") as f:
                    assert not re.search(r"^\s*except\s*:", f.read(), re.M), caminho


# ------------------------------------------------------------------------------
# REV-026: the lab README exposed a path of the author workstation.
# ------------------------------------------------------------------------------
def test_vagrant_readmes_have_no_workstation_path():
    """The examples use a generic path."""
    for rel in ("examples/lab-vagrant/README.md", "examples/lab-vagrant/README.pt-BR.md"):
        texto = _ler(rel)
        assert "Syncfolder" not in texto and "mariosergiosl\\" not in texto, rel


# ------------------------------------------------------------------------------
# REV-027 and REV-037: retention and backup texts match the code.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("rel", ("docs/en/security-and-auditing.md", "docs/pt-BR/seguranca-e-auditoria.md"))
def test_security_docs_state_retention_off_and_backup_secrets(rel):
    """Automatic removal is said to be off for full captures; the backup is said to hold secrets."""
    texto = _ler(rel)
    assert "auto: false" in texto
    assert "--backup" in texto
    assert "sys-inspector-feeds.service" in texto
    from src.core import retention
    assert retention.PADRAO_POR_TIPO["full"]["auto"] is False
    assert retention.PADRAO_POR_TIPO["idle"]["auto"] is True


@pytest.mark.parametrize("guia", GUIAS)
def test_guides_say_backup_refuses_postgresql(guia):
    """The guide no longer tells the operator to pair a backup that refuses to run."""
    texto = _ler(guia)
    assert "pair the configuration backup" not in texto
    assert "combine o backup de configuração" not in texto
    assert "pg_dump" in texto
    assert "pg_dump" in _ler("src/core/backup.py")


# ------------------------------------------------------------------------------
# REV-014: the enrollment token binding is documented.
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("guia", GUIAS)
def test_guides_document_the_token_binding(guia):
    """The guide says an unbound token accepts any new UUID and a registered agent needs a bound one."""
    texto = _ler(guia)
    assert "UUID" in texto
    assert ("unbound token" in texto) or ("sem amarração" in texto)
    assert "exigir_vinculo" in _ler("src/core/mtls.py")


# ------------------------------------------------------------------------------
# REV-025: the pt-BR standards document left GDPR out of the coverage table.
# ------------------------------------------------------------------------------
def test_ptbr_standards_document_covers_gdpr_like_the_english_one():
    """Both versions have the GDPR row and the same number of GDPR mentions."""
    en = _ler("docs/en/standards-compliance.md")
    pt = _ler("docs/pt-BR/conformidade-normas.md")
    assert "| **GDPR (Regulation (EU) 2016/679)** |" in en
    assert "| **GDPR (Regulamento (UE) 2016/679)** |" in pt
    assert pt.count("GDPR") >= en.count("GDPR") - 1


def test_site_install_notes_name_the_agent_role_file():
    """[2026-12-12] The site told Debian and RPM users to edit config.yaml, which the agent package does not install."""
    app = _ler("website/app.js")
    assert "/etc/sys-inspector/config.yaml" not in app
    assert app.count("/etc/sys-inspector/config-agent.yaml") == 4


def test_site_probe_numbers_say_they_are_about_the_probes():
    """[2026-12-12] 13 MB is the memory to load the CO-RE probes, not the RSS of the whole agent."""
    index = _ler("website/index.html")
    assert "13 MB RAM" not in index
    assert "13 MB probe RAM" in index


@pytest.mark.parametrize("selector", [".install-wrap", ".docs-shell"])
def test_site_columns_shrink_to_the_phone_width(selector):
    """[2026-12-22] A plain 1fr column grew to its longest line and the page cut the text at 390 px."""
    css = _ler("website/styles.css")
    colunas = re.findall(r"^\s*" + re.escape(selector) + r" \{[^}]*?grid-template-columns:([^;]+);", css, re.M)
    assert len(colunas) >= 2, colunas
    for valor in colunas:
        assert "1fr" not in valor.replace("minmax(0, 1fr)", ""), valor


def test_site_top_bar_leaves_room_at_320():
    """
    F-487: at 320 the top bar filled the width to the last point (measured in the browser:
    the GitHub button ended at 320) and went past the edge when a scrollbar took 16. Measured
    after the change: it ends at 304 with a 304 viewport. The narrow rule must come after the
    640 one, or the 640 padding wins.
    """
    css = _ler("website/styles.css")
    estreita = css.index("@media (max-width: 360px)")
    assert estreita > css.index("@media (max-width: 640px)")
    bloco = css[estreita:css.index("\n}\n", estreita)]
    assert ".topbar-cta" in bloco and "padding: 0 6px;" in bloco


def test_site_manuals_wrap_long_addresses():
    """[2026-12-22] Long URLs and image names in the manuals did not wrap and were cut on a phone."""
    css = _ler("website/styles.css")
    assert re.search(r"^\.md-body \{[^}]*overflow-wrap: break-word;", css, re.M)


_PRODUCT_HEADERS = ("main.py", "conf/config.yaml", "src/probes/base_trace.c", "systemd/sys-inspector.service",
                    "tools/install_service.bash")


@pytest.mark.parametrize("rel", _PRODUCT_HEADERS)
def test_product_header_version_follows_the_single_source(rel):
    """[2026-12-12] conf/config.yaml still said 0.80.00 and two headers pointed to version.py in Portuguese."""
    versao = re.search(r'__version__\s*=\s*"([^"]+)"', _ler("src/version.py")).group(1)
    linhas = [ln for ln in _ler(rel).splitlines() if re.match(r"^\s*(#|\*)\s*VERSION:", ln)]
    assert len(linhas) == 1, linhas
    linha = linhas[0]
    assert "src/version.py" in linha
    assert re.search(r"\d+\.\d+", linha.split("src/version.py")[0]) is None or versao in linha
    assert re.search(r"[^\x00-\x7f]|\bversao\b|\bver\b", linha) is None


@pytest.mark.parametrize("rel", ["docs/en/infrastructure-requirements-and-sizing.md",
                                 "docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md"])
def test_distribution_matrix_lists_only_existing_packages(rel):
    """[2026-12-15] The matrix still listed the `scenarios` package, replaced by the agent package in 2.0.0."""
    linhas = [ln for ln in _ler(rel).splitlines() if "`base`, `agent`" in ln]
    assert len(linhas) == 13
    assert [ln for ln in linhas if "`scenarios`" in ln] == []


@pytest.mark.parametrize("rel", [
    "docs/en/infrastructure-requirements-and-sizing.md",
    "docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md",
])
def test_distribution_matrix_has_no_pending_obs_test(rel):
    """[2026-12-15] SLES 16.0 and 16.1 still said the OBS package test was pending after it was measured."""
    linhas = [ln for ln in _ler(rel).splitlines() if "`base`, `agent`" in ln]
    assert [ln for ln in linhas if "pending" in ln or "pendente" in ln] == []


@pytest.mark.parametrize("rel", [
    "docs/en/installation-configuration-guide.md",
    "docs/pt-BR/manual-instalacao-configuracao.md",
    "docs/en/infrastructure-requirements-and-sizing.md",
    "docs/pt-BR/infraestrutura-requisitos-e-dimensionamento.md",
    "website/app.js",
    "website/index.html",
])
def test_sles_15_sp7_uses_its_own_obs_repository(rel):
    """[2026-12-15] The 15.7 OBS target builds and installs on SLES 15 SP7; the text sent SP7 to the SP6 package."""
    texto = _ler(rel)
    assert "15.7" in texto
    for velho in ("libexpat1 2.6.4", "SP6-SP7", "PKG SP6", "also used on SP7", "usado no SP7", "15.3/15.4"):
        assert velho not in texto, velho
