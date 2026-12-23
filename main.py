# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: main.py
# USAGE: python3 main.py --mode [daemon|server] [OPTIONS]
#        If no options provided, settings are loaded from conf/config.yaml
#
# DESCRIPTION: Master Entry Point for Sys-Inspector.
#              Orchestrates the two modes that remain: daemon (the agent that
#              collects) and server (the one that receives and renders).
#
#              [2026-08-19, C-134] The snapshot, live and local-live modes
#              were REMOVED. They were three parallel implementations of the
#              same act of collecting, and they diverged silently (see C-132).
#              Local use is now agent and server on the SAME machine, and a
#              one-off run still fits in one line, with --once.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# VERSION: 2.1.0 (single source in src/version.py; this header only mirrors it)
# ==============================================================================

import sys
import signal
import argparse
import threading
import logging
import os
import subprocess
import time

# Global Shutdown Event for Threaded Modes
SHUTDOWN_EVENT = threading.Event()
# [REV-046] Seconds the agent waits, under systemd, before exiting when the local
# database cannot be opened.
ESPERA_APOS_FALHA_DO_BANCO = 60


# ------------------------------------------------------------------------------
# BOOTSTRAP: DEPENDENCY CHECK
# ------------------------------------------------------------------------------
def ensure_environment():
    """
    Checks for critical dependencies (PyYAML, Cryptography).
    Triggers setup_env.sh if ANY dependency is missing.
    This ensures SLES environments are auto-configured on first run.
    """
    # Werkzeug is only needed by the server; requiring it everywhere would force
    # a pure collector to carry an unused web stack.
    required_modules = ['yaml', 'cryptography']
    missing_modules = []

    for mod in required_modules:
        try:
            __import__(mod)
        except ImportError:
            missing_modules.append(mod)

    if missing_modules:
        print(f"[!] Missing critical modules: {', '.join(missing_modules)}")
        print("[*] Triggering auto-setup...")

        # [SEC] Resolve setup_env.sh only from trusted, fixed locations.
        # Do not use shutil.which(): searching $PATH as root would let a
        # malicious 'setup_env.sh', placed earlier in PATH, be executed.
        base_dir = os.path.dirname(os.path.abspath(__file__))
        candidate_paths = [
            os.path.join(base_dir, "tools", "setup_env.sh"),  # dev / source tree
            "/usr/bin/setup_env.sh",                          # RPM / pip install
        ]

        script_path = None
        for candidate in candidate_paths:
            if os.path.exists(candidate):
                script_path = candidate
                break

        if not script_path:
            print("[ERROR] Setup script not found in trusted locations. Aborting.")
            sys.exit(1)

        # Call the shell script with --install flag
        print(f"[*] Executing: {script_path} --install")
        try:
            ret_code = subprocess.call(["/bin/bash", script_path, "--install"])
        except Exception as e:
            print(f"[CRITICAL] Failed to execute setup script: {e}")
            sys.exit(1)

        if ret_code != 0:
            print("[CRITICAL] Setup failed. Please install requirements manually.")
            sys.exit(1)

        print("[*] Environment fixed. Resuming execution...")

        # Invalidate import caches to find the newly installed modules
        import importlib
        importlib.invalidate_caches()


# ------------------------------------------------------------------------------
# SIGNAL HANDLING
# ------------------------------------------------------------------------------
def signal_handler(sig, frame):
    """Handles SIGINT (Ctrl+C) and SIGTERM (systemctl stop) for graceful shutdown."""
    print("\n[!] Shutdown Signal Received. Stopping threads...")
    SHUTDOWN_EVENT.set()


def executar_comando_de_vulnerabilidade(args, db):
    """
    --vuln-baixar, --vuln-importar and --vuln-situacao. Returns the exit
    code: 0 when everything worked, 1 when some source failed, 2 when the
    command is incomplete.
    """
    import datetime
    import os as _os
    from src.core import vulndb
    fontes = vulndb.Fontes(_os.path.join(db.estado_dir, "vuln"))
    codigo = 0
    if args.vuln_importar:
        if not args.vuln_tipo:
            print("--vuln-importar pede --vuln-tipo (oval, epss ou kev)")
            return 2
        if args.vuln_tipo == "oval" and not args.vuln_produto:
            print("OVAL importado pede --vuln-produto (ex.: opensuse.leap.15.6)")
            return 2
        try:
            e = fontes.importar(args.vuln_tipo, args.vuln_importar, args.vuln_produto)
            print("[OK] %s importado: %s itens, SHA-256 %s"
                  % (args.vuln_tipo, e["itens"], e["sha256"]))
        except Exception as exc:
            print("[FALHA] importacao de %s: %s" % (args.vuln_importar, exc))
            codigo = 1
    if args.vuln_baixar is not None:
        # "hosts": the products of the registered hosts and the OVAL already
        # stored.
        produtos = vulndb.produtos_a_baixar(
            args.vuln_baixar, db.get_fleet_status() if "hosts" in args.vuln_baixar else [],
            fontes.manifesto())
        pedidos = [("epss", None), ("kev", None)] + [("oval", p) for p in produtos]
        for tipo, produto in pedidos:
            try:
                e = fontes.baixar(tipo, produto)
                print("[OK] %s%s: %s itens, conteudo de %s, SHA-256 %s"
                      % (tipo, " " + produto if produto else "", e["itens"],
                         e["conteudo_de"], e["sha256"]))
            except Exception as exc:
                print("[FALHA] %s%s: %s" % (tipo, " " + produto if produto else "", exc))
                codigo = 1
    if args.vuln_situacao or codigo == 0:
        manifesto = fontes.manifesto()
        if not manifesto:
            print("Nenhuma fonte de vulnerabilidade guardada em %s" % fontes.pasta)
        for chave in sorted(manifesto):
            e = manifesto[chave]
            print("%-45s %8s itens  conteudo de %-26s obtido %s  %s" % (
                chave, e.get("itens"), e.get("conteudo_de"),
                datetime.datetime.fromtimestamp(e.get("obtido_em") or 0).strftime(
                    "%Y-%m-%d %H:%M"), e.get("origem")))
    return codigo


def executar_comando_de_controles(args, db):
    """
    [C-183] --controles-baixar, --controles-importar and --controles-situacao,
    with the same exit codes as the vulnerability command.
    """
    import datetime
    import os as _os
    from src.core import controls
    fontes = controls.FontesDeControles(_os.path.join(db.estado_dir, "controles"))
    codigo = 0
    if args.controles_importar:
        if not args.controles_tipo:
            print("--controles-importar pede --controles-tipo (%s)" % ", ".join(controls.TIPOS))
            return 2
        try:
            e = fontes.importar(args.controles_tipo, args.controles_importar)
            print("[OK] %s importado: %s itens, SHA-256 %s"
                  % (args.controles_tipo, e["itens"], e["sha256"]))
        except Exception as exc:
            print("[FALHA] importacao de %s: %s" % (args.controles_importar, exc))
            codigo = 1
    if args.controles_baixar:
        for tipo in controls.TIPOS:
            try:
                e = fontes.baixar(tipo)
                print("[OK] %s: %s itens, conteudo de %s, SHA-256 %s"
                      % (tipo, e["itens"], e["conteudo_de"], e["sha256"]))
            except Exception as exc:
                print("[FALHA] %s: %s" % (tipo, exc))
                codigo = 1
    if args.controles_situacao or codigo == 0:
        manifesto = fontes.manifesto()
        if not manifesto:
            print("Nenhuma base de controles guardada em %s" % fontes.pasta)
        for chave in sorted(manifesto):
            e = manifesto[chave]
            print("%-12s %8s itens  conteudo de %-12s obtido %s  %s" % (
                chave, e.get("itens"), e.get("conteudo_de"),
                datetime.datetime.fromtimestamp(e.get("obtido_em") or 0).strftime(
                    "%Y-%m-%d %H:%M"), e.get("origem")))
    return codigo


def regerar_par_tls(config):
    """
    [AUD-102] --regen-tls-cert: generates a new self-signed pair at the
    configured paths, keeping the previous one with a date suffix. Returns 0
    or 1.
    """
    from src.controllers.server_controller import caminhos_tls, nomes_extras_tls
    from src.core.tls import regerar_certificado
    cert, key = caminhos_tls(config)
    try:
        guardados, nomes, impressao = regerar_certificado(cert, key,
                                                          extras=nomes_extras_tls(config))
    except Exception as exc:
        print("[FALHA] certificado nao gerado: %s" % exc)
        return 1
    for g in guardados:
        print("[OK] par anterior guardado em %s" % g)
    print("[OK] certificado novo em %s" % cert)
    print("     nomes: %s" % ", ".join(nomes))
    print("     SHA-256: %s" % impressao)
    print("     Reinicie o servidor para usar o par novo. Agente que confere o "
          "certificado (daemon.verify_tls) precisa confiar no novo.")
    return 0


# ------------------------------------------------------------------------------
# MAIN EXECUTION
# ------------------------------------------------------------------------------
def registrar_acesso_da_linha_de_comando(config, capture_id):
    """
    [AUD-114] Decrypting from the command line goes into the same access log
    as the panel, with the system user and the origin "linha de comando".
    """
    try:
        import getpass
        from src.core import sqldb
        from src.core.acessos import RegistroDeAcessos
        try:
            usuario = getpass.getuser()
        except Exception:
            usuario = "uid %s" % os.getuid()
        RegistroDeAcessos(sqldb.destino_da_config(config['storage'])).registrar(
            "%s (linha de comando)" % usuario, "linha de comando",
            "--decrypt-snapshot %s" % capture_id, "decifrou pela linha de comando",
            "", capture_id)
    except Exception as exc:
        logging.error("[C-184] Acesso pela linha de comando NAO registrado: %s", exc)


def _controlador_de_relatorio(config, db):
    """
    [F-464] The same sources the panel uses, opened on the server database,
    for the reports and the index from the command line.
    """
    from src.core import sqldb

    class Controlador(object):
        """Subset of the ServerController that the reports read."""
        pass

    destino = sqldb.destino_da_config(config['storage'])
    ctl = Controlador()
    ctl.config, ctl.db, ctl.priv_key = config, db, None
    for nome, modulo, classe in (("scap", "src.core.scap", "ScapStore"),
                                 ("acessos", "src.core.acessos", "RegistroDeAcessos"),
                                 ("commands", "src.core.commands", "CommandQueue"),
                                 ("events", "src.core.events", "EventStore")):
        try:
            setattr(ctl, nome, getattr(__import__(modulo, fromlist=[classe]), classe)(destino))
        except Exception as exc:
            setattr(ctl, nome, None)
            logging.warning("[RELATORIO] %s indisponivel: %s", nome, exc)
    caminho = (config.get('security') or {}).get('private_key_path')
    if caminho and os.path.exists(caminho):
        try:
            from src.core.crypto import load_private_key
            ctl.priv_key = load_private_key(caminho)
        except Exception as exc:
            logging.warning("[RELATORIO] Chave privada ilegivel: %s", exc)

    def decrypt(bundle):
        from src.core.crypto import decrypt_data
        if not ctl.priv_key or not bundle:
            return None
        try:
            return decrypt_data(bundle, ctl.priv_key)
        except Exception as exc:
            logging.error("[RELATORIO] Decifragem falhou: %s", exc)
            return None
    ctl.decrypt = decrypt
    return ctl


def _registro_da_linha_de_comando(ctl, rotulo):
    """function(agent_uuid, capture_id, acao) that writes to the access log (C-184)."""
    import getpass
    try:
        usuario = getpass.getuser()
    except Exception:
        usuario = "uid %s" % os.getuid()

    def registrar(agent_uuid, capture_id, acao=None):
        if ctl.acessos is None:
            raise RuntimeError("registro de acessos indisponivel: nada sera decifrado")
        ctl.acessos.registrar("%s (linha de comando)" % usuario, "linha de comando", rotulo,
                              acao or rotulo, agent_uuid or "", capture_id)
    return registrar


def executar_relatorio(args, config, db):
    """
    --report, --report-list and --report-index [F-464, F-465]: generates a
    catalog report on the server, without the panel, with the same filters
    as the screen, or fills the vulnerability index. Returns the exit code.
    Standard output when --report-output is not given.
    """
    from src.reports import catalogo, saidas
    from src.reports.fontes import FontesDoServidor
    from src.reports.modelo import FILTROS_COMUNS, ler_filtros
    from src.version import __version__
    if args.report_list:
        for it in catalogo.CATALOGO:
            onde = ("pagina do host: %s" % (it.rota_do_host % "<uuid>")) if it.rota_do_host else ""
            print("%-18s %s %s" % (it.chave, it.titulo, onde))
        return 0
    ctl = _controlador_de_relatorio(config, db)
    if args.report_index:
        return executar_indice(ctl)
    it = catalogo.item(args.report)
    if it is None or it.funcao is None:
        print("Relatorio desconhecido ou so na pagina do host: %s. Use --report-list."
              % args.report)
        return 2
    pares = {}
    for item in args.report_filter or []:
        campo, sep, valor = item.partition("=")
        if not sep or campo not in FILTROS_COMUNS:
            print("Filtro invalido: %r. Use CAMPO=VALOR com CAMPO entre %s."
                  % (item, ", ".join(FILTROS_COMUNS)))
            return 2
        pares[campo] = valor
    filtros = ler_filtros(pares)
    for campo in ("desde", "ate"):
        if campo in pares and campo not in filtros:
            print("Data invalida em %s: %r. Use AAAA-MM-DD ou epoch." % (campo, pares[campo]))
            return 2
    formato = args.report_format
    if formato not in saidas.FORMATOS and formato != it.anexo:
        print("Formato %s nao vale para %s." % (formato, it.chave))
        return 2
    fontes = FontesDoServidor(ctl, registrar=_registro_da_linha_de_comando(
        ctl, "--report %s" % it.chave), versao=__version__)
    dados, _ = saidas.gerar(catalogo.gerar_relatorio(it.chave, fontes, filtros), formato,
                            versao=__version__)
    if args.report_output:
        descritor = os.open(args.report_output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descritor, "wb") as arquivo:
            arquivo.write(dados)
        os.chmod(args.report_output, 0o600)
        logging.info("[RELATORIO] %s gravado em %s", it.chave, args.report_output)
    else:
        sys.stdout.buffer.write(dados)
        sys.stdout.flush()
    return 0


def executar_indice(ctl):
    """--report-index [F-465]: indexes the captures not yet in the index (all of them)."""
    from src.core import sqldb
    from src.core.crypto import load_public_key
    from src.reports.indice import IndiceDeVulnerabilidades, cifrador, preencher
    if not ctl.priv_key:
        print("Sem a chave privada do analista neste servidor: nada pode ser indexado.")
        return 1
    try:
        from src.controllers.server_controller import vulnerabilidades_da_captura
    except Exception as exc:
        print("Cruzamento de vulnerabilidades indisponivel: %s" % exc)
        return 1
    indice = IndiceDeVulnerabilidades(sqldb.destino_da_config(ctl.config['storage']))
    try:
        publica = load_public_key(ctl.config['security']['public_key_path'])
    except (KeyError, TypeError, OSError, ValueError) as exc:
        print("Chave publica do analista ilegivel (security.public_key_path): %s" % exc)
        return 1
    registrar = _registro_da_linha_de_comando(ctl, "--report-index")
    ok, ruins = preencher(
        ctl.db, indice, ctl.decrypt,
        lambda cid, dados: vulnerabilidades_da_captura(ctl, cid, dados.get("packages") or {}),
        cifrador(publica), lambda u, c: registrar(u, c, "indexou vulnerabilidades"))
    print("Indice de vulnerabilidades: %d capturas indexadas, %d ilegiveis." % (ok, ruins))
    return 0


def executar_copia_de_seguranca(args, config, config_path):
    """--backup, --backup-check and --restore. Returns the exit code."""
    import time
    from src.core import backup
    from src.version import __version__
    try:
        if args.backup:
            arquivo, manifesto = backup.criar(config, config_path, args.backup,
                                              versao=__version__)
            print("Copia gravada: %s (%d arquivo(s), modo 0600)"
                  % (arquivo, len(manifesto["itens"])))
            for it in manifesto["itens"]:
                print("  %s  %s" % (it["sha256"], it["origem"]))
            print("A copia contem a chave privada do analista: guarde-a fora deste "
                  "servidor e com o mesmo cuidado da chave.")
            return 0
        if args.backup_check:
            manifesto = backup.conferir(args.backup_check)
            print("Copia integra: %d arquivo(s), SHA-256 conferidos, criada em %s"
                  % (len(manifesto["itens"]),
                     time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(manifesto["criado"]))))
            return 0
        resultado = backup.restaurar(args.restore, raiz=args.restore_root, forcar=args.force,
                                     config=config, caminho_config=config_path)
        for caminho in resultado["gravados"]:
            print("restaurado: %s" % caminho)
        for caminho in resultado["guardados"]:
            print("versao anterior guardada: %s" % caminho)
        if resultado["banco"]:
            print("banco: integrity_check=%s, %s captura(s)"
                  % (resultado["banco"]["integrity_check"], resultado["banco"]["capturas"]))
        return 0
    except (backup.ErroDeBackup, OSError, ValueError) as exc:
        logging.critical("[BACKUP] %s", exc)
        return 1


def _decifrador_do_servidor(config):
    """Function that decrypts a stored blob, or None without the private key."""
    from src.core.crypto import decrypt_data, load_private_key
    caminho = ((config.get("security") or {}).get("private_key_path") or "")
    if not caminho or not os.path.isfile(caminho):
        return None
    chave = load_private_key(caminho)
    return lambda blob: decrypt_data(blob, chave)


def executar_chaves_dos_agentes(args, config):
    """
    --register-agent-key, --approve-agent-key, --refuse-agent-key and --list-agent-keys: the
    public signing key of each agent, used by the server to verify the
    signature of the custody record. Returns the exit code.
    """
    from src.core import sqldb
    from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave
    chaves = ChavesDosAgentes(sqldb.destino_da_config(config.get("storage") or {}))
    try:
        if args.register_agent_key:
            uuid, arquivo = args.register_agent_key
            with open(arquivo, "r") as arq:
                pem = arq.read(16 * 1024 + 1)
            if len(pem) > 16 * 1024:
                raise ErroDeChave("arquivo de chave maior que 16 KB")
            impressao = chaves.cadastrar(uuid, pem, "linha de comando", substituir=args.force)
            print("Chave cadastrada para %s: %s" % (uuid, impressao))
            return 0
        if args.approve_agent_key:
            impressao = chaves.aprovar_pendente(args.approve_agent_key, "linha de comando")
            print("Troca aprovada para %s: %s" % (args.approve_agent_key, impressao))
            return 0
        if args.refuse_agent_key:
            impressao = chaves.recusar_pendente(args.refuse_agent_key, "linha de comando")
            print("Troca recusada para %s: %s" % (args.refuse_agent_key, impressao))
            return 0
        for c in chaves.listar():
            print("%s %s %s%s" % (c["agent_uuid"], c["impressao"], c["origem"],
                                  (" (troca pendente: %s)" % c["pendente_impressao"])
                                  if c["pendente_impressao"] else ""))
        return 0
    except (ErroDeChave, OSError) as exc:
        logging.critical("[KEYS] %s", exc)
        return 2


def conferir_chave_do_agente(args, config, db):
    """
    [C-190] Signing key of the agent, before the first capture. With
    --new-agent-key, creates another one. An agent told to keep the key in the
    TPM does not start without it: the alternative would be captures with no
    signature, or signed by a file key nobody chose. Returns None to go on, or
    the exit code.
    """
    from src.core import identidade_agente
    from src.core.requisitos import SAIDA_HOST_SEM_SUPORTE
    try:
        if args.new_agent_key:
            nova = identidade_agente.nova_chave(db, config)
            print("New signing key: %s (%s)" % (nova.impressao, nova.guarda))
            troca = nova.troca or {}
            if troca:
                print("Change signed by the previous key.")
            if not troca or troca.get("from_store") == identidade_agente.GUARDA_TPM:
                # From a TPM the server waits even for a signed change.
                print("The server waits for the approval of this key: --approve-agent-key %s"
                      % getattr(db, "agent_id", ""))
            return 0
        if identidade_agente.em_uso_fora_do_padrao(db, config):
            identidade_agente.abrir(db, config).assinar(b"sys-inspector")
        return None
    except Exception as exc:
        texto = "Agent signing key: %s" % exc
        print(texto)
        logging.critical("[KEYS] %s", texto)
        return SAIDA_HOST_SEM_SUPORTE


def executar_arquivo_frio(args, config):
    """--archive-cold, --archive-check and --archive-restore. Returns the exit code."""
    import time
    from src.core import arquivo_frio, sqldb
    from src.version import __version__
    destino = sqldb.destino_da_config(config.get("storage") or {})
    try:
        if args.archive_cold:
            if not args.archive_older_than or args.archive_older_than < 1:
                logging.critical("[ARCHIVE] --archive-older-than DIAS (1 ou mais) e obrigatorio")
                return 2
            antes = time.time() - args.archive_older_than * 86400
            r = arquivo_frio.arquivar(destino, args.archive_cold, antes,
                                      agent_uuid=args.archive_agent, quem="linha de comando",
                                      versao=__version__)
            if r is None:
                print("Nenhuma captura com conteudo anterior a %d dia(s)."
                      % args.archive_older_than)
                return 0
            print("Arquivo gravado: %s (%d captura(s), ids %d a %d)\nSHA-256: %s"
                  % (r["arquivo"], r["capturas"], r["primeira"], r["ultima"], r["sha256"]))
            return 0
        decifrar = _decifrador_do_servidor(config)
        if args.archive_check:
            r = arquivo_frio.conferir(destino, args.archive_check, decifrar)
            print("%s: %d captura(s), conteudo contra o digest da cadeia: %s"
                  % ("CONFERE" if r["ok"] else "NAO CONFERE", r["capturas"],
                     "conferido" if r["conteudo_conferido"] else "nao conferido (sem chave "
                     "privada)"))
            print("Arquivo contra o banco: %s" % ("confere" if not r["problemas_do_arquivo"]
                                                  else "NAO CONFERE"))
            for problema in r["problemas_do_arquivo"]:
                print("  - %s" % problema)
            print("Cadeia de custodia no banco: %s" % ("integra" if not r["problemas_da_cadeia"]
                                                       else "com ruptura"))
            for problema in r["problemas_da_cadeia"]:
                print("  - %s" % problema)
            return 0 if r["ok"] else 1
        n, rupturas = arquivo_frio.restaurar(destino, args.archive_restore, decifrar)
        print("%d captura(s) voltaram ao banco." % n)
        if rupturas:
            print("A cadeia de custodia no banco tem ruptura(s), sem relacao com este "
                  "arquivo:")
            for problema in rupturas:
                print("  - %s" % problema)
        return 0
    except (arquivo_frio.ErroDeArquivo, OSError, ValueError) as exc:
        logging.critical("[ARCHIVE] %s", exc)
        return 1


def main():

    # [Audit item 6.7] Provisioning by role: sys-inspector init-server and
    # init-agent, before anything else (they read neither config nor database).
    if len(sys.argv) > 1 and sys.argv[1] in ("init-server", "init-agent"):
        from src.core.provisionamento import principal
        sys.exit(principal(sys.argv[1:]))

    # 2026-12-15: --version answers before the dependency check, so it works on
    # a host where the dependencies are still missing. The flag is also declared
    # in the parser below, so it shows in --help and works after other options.
    if len(sys.argv) == 2 and sys.argv[1] in ("--version", "-V"):
        from src.version import __version__ as versao_cli
        print("sys-inspector %s" % versao_cli)
        sys.exit(0)

    # 1. Pre-flight Check (Bootstrap)
    ensure_environment()

    # 2. Delayed Imports (To prevent ModuleNotFoundError before Setup)
    # Only what EVERY mode uses. The controllers are imported on demand,
    # since each mode has different needs: collecting needs eBPF (bcc, kernel
    # headers), receiving and analyzing do not. Importing all of them here
    # forced a server to have the eBPF build toolchain installed without ever
    # using it, which prevented running the server on hosts without it.
    try:
        from src.utils.config_loader import load_config
        from src.core.database import DatabaseManager
        from src.core import sqldb
        from src.core.crypto import load_private_key, decrypt_data
        from src.version import __version__
    except ImportError as e:
        print(f"[CRITICAL] Failed to import core modules after setup: {e}")
        sys.exit(1)

    def load_controller(mode_name):
        """
        Imports the controller of the chosen mode, and only that one.

        A missing dependency is reported with the reason and the action,
        instead of a bare ModuleNotFoundError that does not tell the
        operator what to install.
        """
        controllers = {
            'daemon': ('src.controllers.daemon_controller', 'DaemonController'),
            'server': ('src.controllers.server_controller', 'ServerController'),
        }
        module_path, class_name = controllers[mode_name]
        try:
            module = __import__(module_path, fromlist=[class_name])
            return getattr(module, class_name)
        except ImportError as exc:
            missing = str(exc).lower()
            print(f"[CRITICAL] Mode '{mode_name}' cannot start: {exc}")
            if "bcc" in missing:
                print("HINT: this mode collects with eBPF and needs 'python3-bcc' "
                      "plus the kernel headers. Modes that only receive or "
                      "analyse data (server) do not.")
            elif "werkzeug" in missing:
                print("HINT: 'werkzeug' is missing. Install 'python3-Werkzeug' or "
                      "run './tools/setup_env.sh --install'")
            sys.exit(1)

    # 3. Argument Parsing
    # The description uses the version from the single source.
    from src.version import __version__ as versao_atual
    parser = argparse.ArgumentParser(
        description="Sys-Inspector %s (agent and server)" % versao_atual)

    parser.add_argument("-V", "--version", action="version",
                        version="sys-inspector %s" % versao_atual,
                        help="Show the version and exit")

    # NOTE: default=None ensures we don't override config.yaml if flag is missing
    parser.add_argument("--mode", choices=['daemon', 'server'],
                        default=None, help="Execution mode (Overrules config.yaml)")

    parser.add_argument("--config", default="conf/config.yaml",
                        help="Path to configuration file")

    # [C-134] Keeps the first use in ONE LINE, which is what the snapshot
    # mode offered. It is not a new mode: it is the same agent, stopping after
    # one cycle. Without server_ip and token, the Outbox is already off by
    # itself and the capture stays stored locally.
    parser.add_argument("--once", action="store_true",
                        help="Run a single collection cycle and exit "
                             "(daemon mode only)")

    parser.add_argument("--interval", type=int, default=None,
                        help="Collection duration/interval override (seconds)")

    parser.add_argument("--decrypt-snapshot", type=int, metavar="ID",
                        help="Utility: Decrypt and view a specific snapshot ID")
    # [C-068, D-041] Server vulnerability data: download on command or import
    # from a file, stored in <state>/vuln.
    parser.add_argument("--vuln-baixar", nargs="*", metavar="PRODUTO",
                        help="Server: download EPSS, KEV and the OVAL of each "
                             "product given (e.g. opensuse.leap.15.6, "
                             "suse.linux.enterprise.15-sp6, rhel-9); 'hosts' means the "
                             "products of the registered hosts plus the OVAL already stored")
    parser.add_argument("--vuln-importar", metavar="ARQUIVO",
                        help="Server: import a vulnerability file (with --vuln-tipo)")
    parser.add_argument("--vuln-tipo", choices=["oval", "epss", "kev"],
                        help="Type of the file given to --vuln-importar")
    parser.add_argument("--vuln-produto", metavar="PRODUTO",
                        help="Product of an OVAL file given to --vuln-importar")
    parser.add_argument("--vuln-situacao", action="store_true",
                        help="Server: list the vulnerability sources stored")
    # [C-183] Control databases (CTID, NIST OLIR, D3FEND), stored in
    # <state>/controles the same way.
    parser.add_argument("--controles-baixar", action="store_true",
                        help="Server: download the control mappings (CTID ATT&CK to "
                             "NIST SP 800-53 and CIS Controls, NIST CSF 2.0 informative "
                             "references, MITRE D3FEND)")
    parser.add_argument("--controles-importar", metavar="ARQUIVO",
                        help="Server: import a control mapping file (with --controles-tipo)")
    parser.add_argument("--controles-tipo", choices=["ctid_80053", "ctid_cis", "olir", "d3fend"],
                        help="Type of the file given to --controles-importar")
    parser.add_argument("--controles-situacao", action="store_true",
                        help="Server: list the control mappings stored")
    # [AUD-102] New TLS pair, with the name and addresses of the machine.
    parser.add_argument("--register-agent-key", nargs=2, metavar=("UUID", "PEM"),
                        help="cadastra a chave publica de assinatura do agente (servidor); "
                             "com outra chave ja cadastrada, so com --force")
    parser.add_argument("--approve-agent-key", metavar="UUID",
                        help="aprova a troca de chave pendente do agente (servidor)")
    parser.add_argument("--refuse-agent-key", metavar="UUID",
                        help="recusa a troca de chave pendente do agente (servidor); a chave "
                             "recusada nao volta a ficar pendente")
    parser.add_argument("--new-agent-key", action="store_true",
                        help="Agent: create another signing key, in the place given by "
                             "security.agent_key_store. Use it after a TPM clear or a copied "
                             "virtual machine")
    parser.add_argument("--list-agent-keys", action="store_true",
                        help="list the registered agent signing keys (server)")
    parser.add_argument("--regen-tls-cert", action="store_true",
                        help="Server: generate a new self-signed TLS pair with the host "
                             "names and addresses; the previous pair is kept with a "
                             "date suffix")

    parser.add_argument("--backup", metavar="PASTA",
                        help="Server: write a backup (.tar.gz, mode 0600) of the database, "
                             "keys, certificates, secret files and configuration to PASTA")
    parser.add_argument("--backup-check", metavar="ARQUIVO",
                        help="Server: verify every SHA-256 of a backup without writing")
    parser.add_argument("--restore", metavar="ARQUIVO",
                        help="Server: restore a backup to the original paths (stop the "
                             "server first); existing files need --force")
    parser.add_argument("--restore-root", metavar="PASTA",
                        help="With --restore: write everything under PASTA instead of the "
                             "original paths (restore test that leaves the server untouched)")
    parser.add_argument("--force", action="store_true",
                        help="With --restore: replace existing files, keeping each current "
                             "one beside it with a date suffix")

    parser.add_argument("--archive-cold", metavar="PASTA",
                        help="Server: move the encrypted content of captures older than "
                             "--archive-older-than days to an archive in PASTA; the database "
                             "keeps the custody record (tombstone) and the archive SHA-256")
    parser.add_argument("--archive-older-than", type=int, metavar="DIAS", default=None,
                        help="With --archive-cold: age in days (required)")
    parser.add_argument("--archive-agent", metavar="UUID",
                        help="With --archive-cold: only this agent")
    parser.add_argument("--archive-check", metavar="ARQUIVO",
                        help="Server: verify a cold archive against the database and the "
                             "custody chain (content checked when the private key is present)")
    parser.add_argument("--archive-restore", metavar="ARQUIVO",
                        help="Server: put the content of a verified cold archive back into "
                             "the database")

    parser.add_argument("--report", metavar="CHAVE",
                        help="Server: generate a report from the catalog (see --report-list)")
    parser.add_argument("--report-list", action="store_true",
                        help="Server: list the report catalog")
    parser.add_argument("--report-format", default="html",
                        choices=("html", "csv", "json", "stix", "ocsf", "case_uco"),
                        help="Server: report output format (default html)")
    parser.add_argument("--report-index", action="store_true",
                        help="Server: index the vulnerability counts of every capture not yet "
                             "indexed (decrypts each one once, recorded in the access log)")
    parser.add_argument("--report-output", metavar="ARQUIVO",
                        help="Server: write the report to this file instead of stdout")
    parser.add_argument("--report-filter", metavar="CAMPO=VALOR", action="append",
                        help="Server: report filter (agente, ambiente, criticidade, dono, "
                             "perfil, desde, ate as YYYY-MM-DD or epoch); repeat for more "
                             "than one")
    args = parser.parse_args()

    # 4. Initialization
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%H:%M:%S'
    )

    # Load Config: Handle FHS fallback if running globally
    config_path = args.config

    # If the path is the relative default and does not exist here, try the
    # global one.
    # Packages: one file per role (config-agent.yaml, config-server.yaml);
    # pip: the single config.yaml, as it always was.
    if config_path == "conf/config.yaml" and not os.path.exists(config_path):
        papel = "config-server.yaml" if args.mode == "server" else "config-agent.yaml"
        for candidato in ("/etc/sys-inspector/" + papel, "/etc/sys-inspector/config.yaml"):
            if os.path.exists(candidato):
                config_path = candidato
                break

    if not os.path.exists(config_path):
        logging.critical("Config file not found. Tried local 'conf/config.yaml' and global "
                         "'/etc/sys-inspector/config-agent.yaml', 'config-server.yaml' and 'config.yaml'. "
                         "An installation by pip brings no configuration: give the file with --config")
        sys.exit(1)

    config = load_config(config_path)

    # Apply the configured log level (overrides the INFO bootstrap default).
    # Safe fallback to INFO if the value is missing or invalid.
    log_level_name = config.get('general', {}).get('log_level', 'INFO').upper()
    logging.getLogger().setLevel(getattr(logging, log_level_name, logging.INFO))

    # Backup and restore: before generating a key or opening the database, so
    # that a restore on a new server does not find a freshly created pair or
    # database in place of the ones it is about to write.
    if args.backup or args.backup_check or args.restore:
        sys.exit(executar_copia_de_seguranca(args, config, config_path))
    if args.archive_cold or args.archive_check or args.archive_restore:
        sys.exit(executar_arquivo_frio(args, config))
    if args.register_agent_key or args.approve_agent_key or args.refuse_agent_key or args.list_agent_keys:
        sys.exit(executar_chaves_dos_agentes(args, config))

    # [F-263] The agent checks the host BEFORE generating a key or database:
    # on a host where it cannot capture, it refuses to start, naming each
    # requirement, without leaving anything written. Server commands do not
    # go through here.
    # [AUD-108] The utilities (decrypt, vulnerability and control databases,
    # regenerate the certificate) do not capture: they skip the agent host
    # check, even with mode: daemon in config.yaml.
    utilitario = bool(args.decrypt_snapshot or args.regen_tls_cert
                      or args.vuln_baixar is not None or args.vuln_importar
                      or args.vuln_situacao or args.controles_baixar
                      or args.controles_importar or args.controles_situacao
                      or args.new_agent_key or args.report or args.report_list or args.report_index)
    if (not utilitario
            and (args.mode or (config.get('general') or {}).get('mode')) == 'daemon'):
        from src.core.requisitos import (SAIDA_HOST_SEM_SUPORTE, conferir_host,
                                         texto_da_recusa)
        from src.probes.selecao import modo_do_motor
        recusas, avisos = conferir_host(motor=modo_do_motor(config))
        if recusas:
            texto = texto_da_recusa(recusas, avisos)
            print(texto)
            logging.critical(texto.replace("\n", " | "))
            sys.exit(SAIDA_HOST_SEM_SUPORTE)
        for aviso in avisos:
            logging.warning("[HOST] %s: %s, %s", aviso["requisito"],
                            aviso["encontrado"], aviso["acao"])

    # --------------------------------------------------------------------------
    # AUTO-PROVISION CRYPTOGRAPHIC IDENTITY
    # --------------------------------------------------------------------------
    try:
        from src.core.crypto import ensure_crypto_environment
        seguranca = config.get('security', {}) or {}
        caminho_publica = seguranca['public_key_path']
        # The analyst PRIVATE key is optional, and on an agent it must indeed
        # be absent: the agent encrypts what it collects and cannot reopen it.
        #
        # Until 2026-09-18 this was read with direct access and raised
        # KeyError, so the CORRECT configuration of an agent was refused at
        # startup. In practice it forced every agent to declare a path for a
        # key it cannot have, which is what the lab showed: a config pointing
        # to a file that never existed.
        #
        # The destination is only used when the PUBLIC key is missing and the
        # pair must be created; then the private key is created next to it,
        # which is where someone would look for it.
        caminho_privada = seguranca.get('private_key_path') or os.path.join(
            os.path.dirname(caminho_publica) or ".", "private_key.pem")
        ensure_crypto_environment(caminho_publica, caminho_privada)
    except Exception as e:
        logging.critical(f"Failed to provision cryptographic keys: {e}")
        sys.exit(1)

    # Override Mode logic: CLI Args > Config File
    if args.mode:
        config['general']['mode'] = args.mode

    # Override Interval if provided in CLI. [REV-013] The value goes to the
    # snapshot section, which the snapshot mode read before it was removed in
    # C-134; no mode reads it now. Kept so an old command line does not fail.
    if args.interval:
        config.setdefault('snapshot', {})['duration'] = args.interval
        # Note: For daemon, CLI interval usually overrides the sleep interval,
        # but config.yaml is preferred for complex duty cycles.
        if 'daemon' not in config: config['daemon'] = {}
        config['daemon']['interval'] = args.interval

    # Initialize Database (SQLite + Retention + Encryption Support)
    try:
        # On the server the RetentionPolicy limits the store (age, size, quota
        # per agent, always by tombstone). The DatabaseManager count ceiling
        # sat on top of it and cut each agent at max_snapshots, below the
        # configured quota. It stays only on the agent.
        teto = config['storage'].get('max_snapshots', 100)
        if config['general'].get('mode') == 'server':
            teto = 0
        # On the server the RetentionPolicy limits the store (age, size, quota
        # per agent, always by tombstone). The DatabaseManager count ceiling
        # sat on top of it and cut each agent at max_snapshots, below the
        # storage.type chooses the engine: sqlite (default) or postgresql, the
        # latter only on the server. The local state (.agent_id) stays in the
        # sqlite_path folder in both cases.
        destino = sqldb.destino_da_config(config['storage'])
        if (sqldb.motor_do_destino(destino) != sqldb.MOTOR_SQLITE
                and config['general'].get('mode') != 'server'):
            raise sqldb.MotorIndisponivel(
                "storage.type postgresql vale so no modo server; o agente "
                "guarda a fila local em SQLite")
        db = DatabaseManager(
            db_path=destino,
            max_snapshots=teto,
            estado_dir=os.path.dirname(
                config['storage'].get('sqlite_path') or '') or None
        )
        if db.motor != sqldb.MOTOR_SQLITE:
            logging.info("[DB] PostgreSQL em %s",
                         sqldb.destino_sem_senha(destino))
    except Exception as e:
        logging.critical(f"Failed to initialize Database: {e}")
        # [REV-046] Under systemd (INVOCATION_ID set) the agent waits before
        # exiting: with a read-only disk it restarted every 19 s, 1,493 times,
        # and the journal rotated away the first, useful entries.
        if (config.get('general') or {}).get('mode') == 'daemon' and os.environ.get("INVOCATION_ID"):
            logging.critical("[DB] Waiting %d s before exiting, to space out the restarts",
                             ESPERA_APOS_FALHA_DO_BANCO)
            time.sleep(ESPERA_APOS_FALHA_DO_BANCO)
        sys.exit(1)

    # Register Signal Handler
    # SIGTERM is what systemd sends on stop. With only SIGINT registered, the
    # process died without the clean shutdown of the threads.
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    if args.report or args.report_list or args.report_index:
        sys.exit(executar_relatorio(args, config, db))

    if args.new_agent_key or (not utilitario and config['general'].get('mode') == 'daemon'):
        saida = conferir_chave_do_agente(args, config, db)
        if saida is not None:
            sys.exit(saida)

    # --------------------------------------------------------------------------
    # UTILITY: DECRYPTION CLI
    # --------------------------------------------------------------------------
    # --vuln-* and --controles-* together run both (before, the second was
    # ignored).
    codigos = []
    if (args.vuln_baixar is not None or args.vuln_importar
            or args.vuln_situacao):
        codigos.append(executar_comando_de_vulnerabilidade(args, db))
    if args.controles_baixar or args.controles_importar or args.controles_situacao:
        codigos.append(executar_comando_de_controles(args, db))
    if codigos:
        sys.exit(max(codigos))
    if args.regen_tls_cert:
        sys.exit(regerar_par_tls(config))

    if args.decrypt_snapshot:
        logging.info(f"[*] Attempting to decrypt Snapshot ID: {args.decrypt_snapshot}")

        # Load Private Key
        priv_path = (config.get('security', {}) or {}).get('private_key_path')
        if not priv_path:
            logging.error("No private_key_path configured. Decryption needs "
                          "the analyst private key, which lives on the server "
                          "and never on an agent.")
            sys.exit(1)
        if not os.path.exists(priv_path):
            logging.error(f"Private Key not found at {priv_path}")
            sys.exit(1)

        priv_key = load_private_key(priv_path)

        # Read through the DatabaseManager already opened above, not through a
        # separate sqlite3.connect on storage.sqlite_path: with storage.type
        # postgresql the command read a SQLite file that is not the server
        # database and always failed (AUD-081); the connection was not closed
        # either.
        try:
            import json
            blob_dict = db.get_snapshot_details(args.decrypt_snapshot)
            if blob_dict:
                logging.info("Decrypting data...")
                decrypted_json = decrypt_data(blob_dict, priv_key)

                if decrypted_json:
                    registrar_acesso_da_linha_de_comando(config, args.decrypt_snapshot)
                    print("\n--- DECRYPTED DATA START ---")
                    print(json.dumps(decrypted_json, indent=2))
                    print("--- DECRYPTED DATA END ---\n")
                else:
                    logging.error("Decryption failed (Check key or data integrity).")
            else:
                logging.error(f"Snapshot ID {args.decrypt_snapshot} not found "
                              "(or its content was removed by retention).")
        except Exception as e:
            logging.error(f"Decryption Utility Error: {e}")

        sys.exit(0)

    # --------------------------------------------------------------------------
    # CONTROLLER DISPATCH
    # --------------------------------------------------------------------------
    # Real exit code. The finally block always forced exit code zero, and
    # systemd (Restart=on-failure) read a fatal exception as a normal stop.
    codigo_saida = 0
    try:
        mode = config['general'].get('mode')

        if mode == 'daemon':
            # The agent. Collects, encrypts, stores and delivers to the server.
            if args.once:
                logging.info("[START] Starting Daemon Mode (single cycle)...")
            else:
                logging.info("[START] Starting Daemon Mode (Background Collector)...")
            ctrl = load_controller('daemon')(config, db, SHUTDOWN_EVENT,
                                             run_once=args.once)
            ctrl.run()  # Loops until shutdown, or returns after one cycle

        elif mode == 'server':
            if args.once:
                logging.warning("[ARGS] --once so vale no modo daemon; ignorado.")
            # [F-251] Until 2026-10-09 a "[BETA] Server Mode logic is being
            # refactored" warning was printed at every start of a 1.3.x
            # server. The server mode has been the only path since 1.1.0 and
            # the warning was no longer true. The real version is printed
            # instead.
            logging.info("[SERVER] Sys-Inspector v%s", __version__)
            ctrl = load_controller('server')(config, db, SHUTDOWN_EVENT)
            ctrl.run()

        elif not mode:
            # [REV-013] No default mode any more: the file or the command line says it.
            logging.error("general.mode is missing: set it in the configuration file "
                          "or use --mode daemon|server")
            sys.exit(1)
        else:
            logging.error(f"Unknown mode: {mode}")
            print("Usage: python3 main.py --mode [daemon|server]")
            sys.exit(1)

    except Exception as e:
        logging.critical(f"Unhandled Exception in Main: {e}")
        import traceback
        traceback.print_exc()
        codigo_saida = 1
    except SystemExit as e:
        # sys.exit(1) inside this block ("unknown mode", for example) was also
        # swallowed by the forced zero exit of the finally block.
        codigo_saida = e.code if isinstance(e.code, int) else 1
    finally:
        logging.info("[EXIT] Application terminated.")
        # Force kill all threads (Flask) to ensure port 8080 is released immediately
        # Standard sys.exit() is not enough for threaded Flask.
        os._exit(codigo_saida)


if __name__ == "__main__":
    main()
