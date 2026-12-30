#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/simulate_agents.py
# DESCRIPTION: Load test of the server: simulated agents that speak the protocol of
#              the agent (queue request, delivery, back off) with synthetic captures,
#              encrypted and with signed custody (F-073, C-094).
#
# USAGE: simulate_agents.py --host SERVER --token-file FILE --public-key FILE
#                           --agents 100 [--cycle 37] [--duration 60]
#                           [--processes 130] [--idle] [--ca FILE | --insecure]
#
# NOTES: Only against a TEST server. Every simulated agent becomes a host of that
#        server (identifiers 00000000-0000-4000-8000-..., names load-NNNN, addresses
#        of RFC 5737) and its captures stay in the database.
#        --public-key is the public key the agents use to encrypt; the token is read
#        from a file so it does not show in the process list.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
"""Load test of the server with simulated agents."""

import argparse
import collections
import contextlib
import http.client
import json
import multiprocessing
import os
import random
import shutil
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

VERSAO = "1.0"
LOTE_DO_AGENTE = 10          # captures the agent offers per cycle
LIMITE_S = 15                # time limit of each request, as in the agent
UUID_BASE = "00000000-0000-4000-8000-%012d"
PROGRAMAS = ("systemd", "sshd", "bash", "python3", "nginx", "postgres", "cron", "agetty", "kworker/0:1", "rsyslogd")


def _processo(pid, sorteio, agora):
    """One process of the tree: about 2.4 KB of JSON, as measured in the lab on 2026-12-22."""
    nome = PROGRAMAS[pid % len(PROGRAMAS)]
    exe = "/usr/bin/" + nome.split("/")[0]
    no = {
        "pid": pid, "ppid": 1 if pid < 50 else sorteio.randrange(1, 50), "cmd": "%s --worker %d" % (exe, pid),
        "uid": 0 if pid % 3 else 1000, "prio": 120, "nice": 0, "username": "root" if pid % 3 else "user1",
        "loginuid": 4294967295, "loginuser": "unset", "state": "S", "vsz": sorteio.randrange(10 ** 5, 10 ** 7),
        "rss": sorteio.randrange(10 ** 3, 10 ** 5), "cpu_usage_pct": round(sorteio.random(), 2),
        "start_time": agora - sorteio.randrange(60, 10 ** 6), "duration_str": "01:02:03",
        "container_id": None, "container_type": "host",
        "cgroups": ["0::/system.slice/%s-%d.service" % (nome, pid)], "security_context": "unconfined",
        "seguranca": {"cap_eff": "0000000000000000", "cap_bnd": "000001ffffffffff", "seccomp": 0,
                      "no_new_privs": 0, "ruid": 0, "euid": 0, "suid": 0},
        "ns_ids": dict((n, 4026531834 + i) for i, n in enumerate(("mnt", "net", "pid", "user", "uts", "ipc"))),
        "md5": "%032x" % sorteio.getrandbits(128), "exe_path": exe, "exe_size": sorteio.randrange(10 ** 4, 10 ** 7),
        "exe_mtime": agora - 10 ** 6, "exe_ctime": agora - 10 ** 6, "exe_atime": agora,
        "libs": ["/usr/lib64/libc.so.6", "/usr/lib64/libpthread.so.0"], "context_tags": [], "detection_reasons": [],
        "open_files": ["/var/log/%s/%d.log" % (nome, pid)], "is_new": False, "exited": False, "exit_code": 0,
    }
    for campo in ("file_metadata", "env_risco"):
        no[campo] = {}
    for campo in ("connections", "listening", "accepted", "dns_queries", "tls_sni", "mount_ops", "pivot_roots",
                  "deleted_names", "renamed_names", "time_changes", "truncations", "special_files", "mem_access",
                  "execveat_calls", "setid_changes", "kernel_primitives", "memfd_names", "module_args", "ns_children", "ns_diff",
                  "ns_lidos", "cred_changes", "network_drops_details"):
        no[campo] = []
    for campo in ("read_bytes_delta", "write_bytes_delta", "net_tx_bytes", "net_rx_bytes", "tcp_retrans", "tcp_drops",
                  "io_latency_tot", "io_ops_count", "tree_read", "tree_write", "tree_read_delta", "tree_write_delta",
                  "tree_net_tx", "tree_net_rx", "tree_io_latency", "tree_tcp_drops", "tree_tcp_retrans",
                  "tree_max_score", "anomaly_score", "kernel_module_loads", "memfd_created", "exec_mem_grants",
                  "bpf_calls", "files_deleted", "files_renamed", "ns_changes", "kexec_calls"):
        no[campo] = 0
    return no


def captura(agente, ordem, processos, agora=None):
    """Synthetic capture in clear: processes, packages, findings and host logs."""
    agora = agora or time.time()
    sorteio = random.Random(agente * 1000 + ordem)
    pacotes = ["package-%04d 1.%d.%d-%d.x86_64 %016x" % (i, i % 9, i % 7, i % 5, sorteio.getrandbits(64))
               for i in range(1100)]
    achados = [{"title": "Synthetic finding %d" % i, "severity": "Low", "source": "heuristic", "category": "load",
                "target": "/usr/bin/item-%d" % i, "description": "Finding written by the load test. " * 8,
                "evidence": {"value": "%040x" % sorteio.getrandbits(160)}, "technique": "",
                "confidence": "confirmed", "recommendation": "None: synthetic data."} for i in range(60)]
    return {
        "os": {"hostname": "load-%04d" % agente, "os": "load test", "kernel": "0.0.0"}, "hw": {"cpu": "synthetic"},
        "net": {}, "storage": {"mounts": {}}, "generated": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(agora)),
        "timestamp": agora, "processes": dict((str(p), _processo(p, sorteio, agora))
                                              for p in range(1, processos + 1)),
        "packages": {"list": pacotes, "listening": {}}, "logs_do_host": {}, "mode": "daemon",
        "agent_uuid": UUID_BASE % agente, "cycle": ordem, "capture_type": "full", "findings": achados,
        "findings_summary": {"Low": len(achados)}}


def _prepara_parte(tarefa):
    """Bodies ready to send of one group of agents, written to a file, one per line."""
    from src.core.crypto import agent_key_fingerprint, encrypt_data, generate_key_pair, load_private_key
    from src.core.crypto import load_public_key, sign_bytes
    from src.core.custody import build_record
    agentes, por_agente, processos, publica, pasta, parte = tarefa
    chave = os.path.join(pasta, "agent%d.pem" % parte)
    with contextlib.redirect_stdout(sys.stderr):      # stdout carries only the result
        generate_key_pair(chave, chave + ".pub")
    privada, servidor = load_private_key(chave), load_public_key(publica)
    with open(chave + ".pub") as arq:
        pem = arq.read()
    impressao = agent_key_fingerprint(chave + ".pub")
    destino = os.path.join(pasta, "captures%d.jsonl" % parte)
    with open(destino, "w") as saida:
        for agente in agentes:
            anterior = None
            for ordem in range(por_agente):
                dados = captura(agente, ordem, processos)
                registro = build_record(dados, UUID_BASE % agente, "load-test", anterior,
                                        signer=lambda b: sign_bytes(b, privada), key_fingerprint=impressao,
                                        key_event="existing")
                anterior = registro["digest"]
                corpo = json.dumps({
                    "agent_uuid": UUID_BASE % agente, "host": anfitriao(agente, 0),
                    "bundle": encrypt_data(dados, servidor), "custody": registro, "capture_type": "full",
                    "metrics": {"cpu_avg": 1.0, "mem_used_mb": 512, "pids_count": processos},
                    "findings_summary": dados["findings_summary"], "agent_public_key": pem})
                saida.write("%d\t%s\n" % (agente, corpo))
    return destino


def prepara(agentes, por_agente, processos, publica, pasta, nucleos=None):
    """{agent: [body, ...]} of every capture of the test, built before it starts."""
    nucleos = max(1, min(nucleos or multiprocessing.cpu_count(), agentes))
    tarefas = [(list(range(p, agentes, nucleos)), por_agente, processos, publica, pasta, p) for p in range(nucleos)]
    if nucleos == 1:
        arquivos = [_prepara_parte(tarefas[0])]
    else:
        with multiprocessing.Pool(nucleos) as grupo:
            arquivos = grupo.map(_prepara_parte, tarefas)
    corpos = collections.defaultdict(list)
    for nome in arquivos:
        with open(nome) as arq:
            for linha in arq:
                agente, _, corpo = linha.partition("\t")
                corpos[int(agente)].append(corpo.strip().encode("ascii"))
    return corpos


def anfitriao(agente, ciclo):
    """Host block that travels in clear with every request."""
    return {"hostname": "load-%04d" % agente, "ip_address": "192.0.2.%d" % (agente % 250 + 1),
            "os_info": "load test", "cycle_seconds": ciclo}


def percentil(valores, parte):
    """Value at the given part (0 to 1) of the sorted list; None without values."""
    ordenados = sorted(valores)
    return round(ordenados[min(len(ordenados) - 1, int(len(ordenados) * parte))], 3) if ordenados else None


class Simulador(object):
    """Runs the agents and keeps what was measured."""

    def __init__(self, opcoes, token, corpos, contexto):
        self.o = opcoes
        self.token = token
        self.corpos = corpos
        self.contexto = contexto
        self.trava = threading.Lock()
        self.tempos = collections.defaultdict(list)
        self.erros = collections.Counter()
        self.entregues = 0
        self.produzidas = 0
        self.presas = {}
        self.fim = 0

    def envia(self, caminho, corpo):
        """One request with its own TLS connection, as the agent does."""
        inicio, conexao = time.time(), None
        try:
            conexao = http.client.HTTPSConnection(self.o.host, self.o.port, timeout=LIMITE_S, context=self.contexto)
            conexao.request("POST", caminho, corpo, {"Content-Type": "application/json",
                                                     "Authorization": "Bearer " + self.token})
            resposta = conexao.getresponse()
            dados = resposta.read()
            if resposta.status >= 400:
                raise RuntimeError("HTTP %d" % resposta.status)
            return json.loads(dados.decode("utf-8") or "{}")
        except Exception as exc:
            with self.trava:
                self.erros["%s %s" % (caminho, exc if isinstance(exc, RuntimeError) else type(exc).__name__)] += 1
            raise
        finally:
            if conexao:
                conexao.close()
            with self.trava:
                self.tempos[caminho].append(time.time() - inicio)

    def _ciclo(self, agente, pendentes):
        pedido = {"agent_uuid": UUID_BASE % agente, "pending": min(LOTE_DO_AGENTE, len(pendentes)),
                  "host": anfitriao(agente, self.o.cycle), "confirm_digests": []}
        if self.o.idle:
            pedido["heartbeat"] = {"load": 0.1}
        resposta = self.envia("/api/v1/queue/request", json.dumps(pedido).encode("ascii"))
        if not resposta.get("granted", True):
            return float(resposta.get("retry_after") or 5)
        for _ in range(min(int(resposta.get("slots") or 0), len(pendentes))):
            self.envia("/api/v1/ingest", pendentes[0])
            pendentes.pop(0)
            with self.trava:
                self.entregues += 1
        return 0

    def agente(self, numero):
        """Life of one agent: a capture per cycle, delivery and back off after a failure."""
        guardadas, pendentes, falhas, proxima = list(self.corpos.get(numero) or []), [], 0, 0
        time.sleep(random.random() * min(self.o.cycle, self.o.duration))
        while time.time() < self.fim:
            if guardadas:
                pendentes.append(guardadas.pop(0))
                with self.trava:
                    self.produzidas += 1
            if time.time() >= proxima:
                try:
                    proxima = time.time() + self._ciclo(numero, pendentes)
                    falhas = 0
                except Exception:
                    falhas += 1
                    proxima = time.time() + min(5 * 2 ** (falhas - 1), 300)
            with self.trava:
                self.presas[numero] = len(pendentes)
            time.sleep(max(0.05, min(self.o.cycle, self.fim - time.time() + 0.05)))

    def roda(self):
        """Starts every agent, waits for the end and returns the result."""
        threading.stack_size(256 * 1024)
        self.fim = time.time() + self.o.duration
        linhas = [threading.Thread(target=self.agente, args=(i,)) for i in range(self.o.agents)]
        for linha in linhas:
            linha.daemon = True
            linha.start()
        for linha in linhas:
            linha.join(max(0.0, self.fim + LIMITE_S + 1 - time.time()))
        with self.trava:
            return {"agents": self.o.agents, "cycle_s": self.o.cycle, "duration_s": self.o.duration,
                    "processes": self.o.processes, "produced": self.produzidas, "delivered": self.entregues,
                    "delivered_per_min": round(self.entregues * 60.0 / self.o.duration, 1),
                    "waiting_on_agents": sum(self.presas.values()), "errors": dict(self.erros),
                    "requests": dict((c, {"count": len(v), "median_s": percentil(v, .5), "p95_s": percentil(v, .95),
                                          "max_s": percentil(v, 1)}) for c, v in self.tempos.items())}


def opcoes(argumentos=None):
    """Command line."""
    par = argparse.ArgumentParser(description="Load test of a sys-inspector TEST server with simulated agents.")
    par.add_argument("--version", action="version", version=VERSAO)
    par.add_argument("--host", required=True, help="address of the test server")
    par.add_argument("--port", type=int, default=8080)
    par.add_argument("--token-file", required=True, help="file with the agent token")
    par.add_argument("--public-key", help="public key that encrypts the captures (not needed with --idle)")
    par.add_argument("--agents", type=int, default=50)
    par.add_argument("--cycle", type=float, default=37, help="seconds between two captures of an agent")
    par.add_argument("--duration", type=float, default=60, help="seconds of load")
    par.add_argument("--processes", type=int, default=130, help="processes in each capture")
    par.add_argument("--idle", action="store_true", help="heartbeats only, without captures")
    tls = par.add_mutually_exclusive_group()
    tls.add_argument("--ca", help="certificate authority of the server")
    tls.add_argument("--insecure", action="store_true", help="accept any certificate (isolated test server)")
    lidas = par.parse_args(argumentos)
    if not lidas.idle and not lidas.public_key:
        par.error("--public-key is required without --idle")
    if min(lidas.agents, lidas.processes) < 1 or min(lidas.cycle, lidas.duration) <= 0:
        par.error("--agents, --processes, --cycle and --duration must be positive")
    return lidas


def main(argumentos=None):
    """Prepares the captures, runs the load and prints the result as JSON."""
    lidas = opcoes(argumentos)
    with open(lidas.token_file) as arq:
        token = arq.read().strip()
    contexto = ssl.create_default_context(cafile=lidas.ca)
    if lidas.insecure:
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
    corpos, pasta = {}, tempfile.mkdtemp(prefix="si-load-")
    try:
        if not lidas.idle:
            por_agente = int(lidas.duration / lidas.cycle) + 1
            corpos = prepara(lidas.agents, por_agente, lidas.processes, lidas.public_key, pasta)
            tamanho = max(len(c) for lista in corpos.values() for c in lista)
            print("prepared %d captures, up to %d KB each" % (sum(len(v) for v in corpos.values()), tamanho // 1024),
                  file=sys.stderr)
        resultado = Simulador(lidas, token, corpos, contexto).roda()
    finally:
        shutil.rmtree(pasta, ignore_errors=True)
    print(json.dumps(resultado, sort_keys=True))
    return 1 if resultado["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
