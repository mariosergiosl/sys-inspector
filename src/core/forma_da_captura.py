# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/forma_da_captura.py
# DESCRIPTION: Type and size of what a capture carries, checked in one place when the
#              server opens it, before a screen, a report or an export reads it.
#
#              A compromised host signs and delivers whatever it wants. Each screen used to
#              trust the shape of the capture, and one field of another type stopped the
#              whole report of that host (F-745 to F-749, F-764, F-773, F-790, F-791).
#
#              Rules:
#              - what is stored stays as it came: it is the evidence, and the digest of the
#                custody is of that content. Only the copy given to the screens is checked,
#                so a capture stored by an earlier version goes through the same check;
#              - a field of the wrong type leaves the copy and its name is said. It is never
#                replaced by a value: a uid that is not a number must not become 0;
#              - a field this version does not know stays, inside the limits of size.
#
#              The shape comes from 79 captures of nine distributions, versions 1.4 to 2.1.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.attack import tecnica_valida
from src.core.entrada_do_agente import numero_finito, pid_da_chave

MAX_TEXTO = 1024 * 1024     # a longer text is cut, and the field is said
MAX_PROFUNDIDADE = 24
MAX_CHAVE = 4096
MAX_NOMES = 100             # names of refused fields listed; the total is always said
CHAVE = "invalid_in_capture"
# Dates a calendar can show: from year 1 to year 9999, one day inside each end.
DATA_MINIMA, DATA_MAXIMA = -62135510400, 253402214400


def _texto(valor):
    return isinstance(valor, str)


def _numero(valor):
    return numero_finito(valor) is not None


def _data(valor):
    numero = numero_finito(valor)
    return numero is not None and DATA_MINIMA <= numero <= DATA_MAXIMA


def _escalar(valor):
    return isinstance(valor, str) or numero_finito(valor) is not None


def _livre(_valor):
    return True


def _tecnica(valor):
    return valor == "" or tecnica_valida(valor)


T, N, D, E, V = _texto, _numero, _data, _escalar, _livre
# Blocks of a process in which None is an answer of its own: "not read".
NAO_LIDOS = ("env_risco", "inspector_data", "ns_diff", "ns_lidos", "seguranca")


def _campos(tipo, nomes):
    return dict((nome, tipo) for nome in nomes.split())


def _junta(*partes):
    saida = {}
    for parte in partes:
        saida.update(parte)
    return saida


# A row of the package table: the position of each value is what says its column.
LINHA = ("epoch", "installtime")
# {"*": shape} is a dict whose keys are data (path, PID, package). [shape] is a list.
MOTIVO = _junta(_campos(T, "coletor situacao motivo motivo_molde nome versao"),
                {"motivo_partes": [V], "achados": N})
REGISTRO = _junta(_campos(T, "args arquivo comm descricao gatilho procedencia programa tipo"),
                  _campos(N, "cortados euid_novo exe_dev exe_ger exe_ino marcas pid ppid uid uid_novo pid_alvo"), {"ts": D})
_META = _junta(_campos(T, "path mode link_target"), _campos(N, "uid gid size"),
               _campos(D, "atime mtime ctime"))
EVIDENCIA = _junta(
    _campos(T, "arquivo path cmd cmdline comando content matched_line reference user exe executavel library "
               "package module sha256 processo programa mode modo container_id container_type"),
    _campos(N, "pid ppid uid gid total count size tamanho total_kb total_processes total_libraries "
               "total_regions total_occurrences key_count"),
    _campos(D, "boot_time loaded_at mtime varredura"),
    dict((nome, [E]) for nome in "pids arquivos files conexoes sockets executaveis key_comments rules lsm "
                                 "caps_do_host inspetores ultimos unreadable processos_da_cadeia".split()),
    {"meta": _META, "intervalo": [D], "descritores": {"*": T}, "variables": {"*": T}, "sinais": {"*": V},
     "libraries": [{"path": T, "uid": N}], "regions": [_junta(_campos(T, "start end perms path"),
                                                              _campos(N, "inode size"))],
     "taint_bits": [{"bit": N, "flag": T, "meaning": T}],
     "provenance": {"package": T, "issues": [V]}, "other_occurrences": [{}]})
ACHADO = _junta(
    _campos(T, "title severity source category target description recommendation fingerprint confidence coletor"),
    {"technique": _tecnica, "rank": N, "references": [T], "related_pids": [N], "evidence": EVIDENCIA,
     "referral": _campos(T, "analysis object reason"),
     "custody": _junta(_campos(T, "level reason sha256 path copy_path copy_error error mode hash_scope"),
                       _campos(N, "size hash_bytes excerpt_bytes uid"), _campos(D, "mtime ctime")),
     "textos": {"*": [V]}})
PROCESSO = _junta(
    _campos(T, "cmd temp_program temp_program_via programa_da_troca programa_provado root_por orfao_de_setuid container_id container_type duration_str "
               "exe_path exec_args exec_path loginuser md5 security_context start_ts_abs state username"),
    _campos(N, "anomaly_score bpf_calls cpu_start_ticks cpu_usage_pct established_total exe_size exec_mem_grants "
               "exit_code files_deleted files_renamed io_latency_tot io_ops_count kernel_module_loads kexec_calls "
               "loginuid loginuid_at_change memfd_created net_rx_bytes net_tx_bytes nice ns_changes pid ppid prio "
               "read_bytes_delta rss start_ticks tcp_drops tcp_retrans uid vsz write_bytes_delta tree_io_latency "
               "tree_max_score tree_net_rx tree_net_tx tree_read tree_read_delta tree_tcp_drops tree_tcp_retrans "
               "tree_write tree_write_delta first_seen start_time exe_deleted exe_memfd exited args_unread gpu_usage "
               "is_inspected is_inspector is_new nasceu_na_captura tree_has_alert foi_root virou_root root_sem_oficio"),
    _campos(D, "exe_atime exe_ctime exe_mtime start_epoch"),
    dict((nome, [T]) for nome in
         "accepted cgroups connections context_tags cred_changes deleted_names detection_reasons dns_queries "
         "established execveat_calls kernel_primitives libs listening mem_access memfd_names module_args modules_loaded "
         "mount_ops network_drops_details ns_children ns_diff ns_lidos open_files pivot_roots refused_calls refused_execs renamed_names setid_changes special_files "
         "time_changes tls_sni truncations".split()),
    {"cmd_cut": {"tamanho": N, "sha256": T}, "cut_counts": {"*": N}, "env_risco": {"*": T},
     "file_metadata": {"*": T}, "md5_motivo": {"*": E}, "ns_ids": {"*": E},
     "inspector_data": _campos(T, "mode flags"),
     "seguranca": _junta(_campos(T, "cap_eff cap_bnd"), _campos(N, "seccomp no_new_privs uid_efetivo uid_real"),
                         {"caps_altas": [T]}),
     "pid_history": [_junta(_campos(T, "cmd exe_path"), _campos(N, "uid ppid total_connections"),
                            {"connections": [T]})]})
_VOLUME = _campos(T, "fstype hctl kname model mountpoint name pkname serial size type uuid")
_VOLUME["children"] = [_VOLUME]
CAPTURA = _junta(
    _campos(T, "agent_uuid capture_type generated mode"), _campos(E, "cycle collection_plan"),
    _campos(N, "capture_duration eventos_perdidos scenario_observed"),
    {"timestamp": D,
     "processes": {"*": PROCESSO}, "findings": [ACHADO], "findings_summary": {"*": N},
     "chaos_check": {"duracao": N, "ps": T,
                     "log": {"erros": {"*": T}, "modulos": [T], "pulados": {"*": E}, "versao_script": T}},
     "collector_outcome": [MOTIVO], "detections": {"versao": T, "modulos": [MOTIVO]},
     "disk_times": [_junta(_campos(T, "disco grupo lun modelo nome wwid"),
                           _campos(N, "gravacoes leituras ms_gravacao ms_leitura tamanho"), {"abaixo": [T]})],
     "escalation": _junta(_campos(N, "achados_novos cadeia capturas duracao intervalo_minimo max_cadeia"),
                          {"receita": T, "gatilho": {
                              "achado": _campos(T, "severity title"), "descricao": T, "regra": T, "novos": N,
                              "registro": REGISTRO, "outros_gatilhos": [T]}}),
     "estado_do_host": {"contas": [_junta(_campos(T, "home nome shell"), _campos(N, "uid gid"))],
                        "fontes_de_tarefa": [T], "servicos_habilitados": [T],
                        "tarefas": [_campos(T, "arquivo sha256")], "erro": T},
     "eventos_entre_capturas": {"desde": D, "ate": D, "descartados": N, "modo": T,
                                "temporarios_do_servidor": N, "execucoes_recusadas": N, "linhas_em_parte": N, "execucoes_sem_resposta": N,
                                "execucoes_sem_argumentos": N, "argumentos_perdidos": N,
                                "somados_descartados": N, "somados_descartados_por": [{"uid": N, "quantos": N}],
                                "cortados": N, "perdidos_por_canal": {"*": N}, "medidas_perdidas": {"*": N},
                                "retornos_no_limite": [T], "passagens_puladas": {"*": N}, "puladas_sem_contagem": N,
                                "cortados_por_usuario": [{"tipo": T, "uid": N, "quantos": N}], "registros": [REGISTRO]},
     "hw": {"cpu": T, "mem_mb": N},
     "inspection_waits": _junta(
         _campos(N, "leituras leituras_com_espera leituras_incompletas total_esperando"),
         {"inspetores": [N], "esperando": [_junta(_campos(N, "fios leituras pid seguidas"), {"programa": T})]}),
     "logs_do_host": {"desde": D, "ate": D, "erro": T, "fontes": {"*": {"estado": T, "motivo": T, "lidas": N}},
                      "entradas": [_junta(_campos(T, "fonte ident mensagem unidade"), _campos(E, "pid uid"),
                                          _campos(N, "prioridade serie"),
                                          {"campos": {"*": E}, "tipos": [T], "ts": D})]},
     "net": {"arp": [_junta(_campos(T, "iface ip mac"), {"complete": N})], "dns": [T], "gateway": T,
             "interfaces": [{"name": T, "ip": T, "addresses": [T]}], "promiscuous": [T],
             "promiscuous_virtual": [T], "phy_errors": {"*": V},
             "routes": [_junta(_campos(T, "destination gateway iface mask"), {"metric": N})],
             "routes6": [_campos(T, "destination iface next_hop")]},
     "os": _junta(_campos(T, "fqdn hostname kernel os_pretty_name uptime"), {"hostnames": [T]}),
     "packages": {"collected_at": D, "count": N, "duration_s": N, "enabled": N, "error": T, "fields": [T],
                  "in_use": {"*": {"n": N, "pids": [N], "escuta": [T], "exe": N, "apagado": N}},
                  "items": [LINHA], "listening": {"*": [T]}, "listening_max": N, "manager": T,
                  "os": _campos(T, "cpe_name id id_like pretty_name version_id")},
     "probe_engine": _junta(_campos(T, "modo motivo motor"), {"tentativas": [_campos(T, "erro motor")]}),
     "reconciliacao": _junta(_campos(T, "situacao motivo"), _campos(D, "desde ate"),
                             _campos(N, "avaliados perdidos total_sem_registro"),
                             {"sem_registro": [_junta(_campos(T, "cmd exe_path"),
                                                      {"inicio": D, "pid": E, "ppid": N})]}),
     "scenario_window": {"origem": T, "visto_de": D, "visto_ate": D, "encerrado_ha": N, "ativo_agora": N},
     "scap": {"situacao": T, "perfil": _campos(T, "id pedido titulo"), "datastream": {"caminho": T, "sha256": T},
              "contagem": {"*": N}, "pontuacao": N, "pedido_em": D, "inicio": E, "fim": E,
              "regras": [_campos(T, "id resultado titulo severidade")],
              "cruzamentos": [{"regra": T, "pids": [E], "total": N}],
              "correcoes": {"*": {"texto": T}}},
     "storage": {"mounts": {"*": _VOLUME}, "roots": [_VOLUME]}})


# What the server keeps of a compliance run (scap.resumo_para_guardar).
RESUMO_SCAP = _junta(_campos(T, "perfil perfil_pedido datastream"), _campos(N, "cruzamentos pontuacao"),
                     {"contagem": {"*": N}, "regras": {"*": T}, "detalhes": {"*": {"t": T, "s": T}}, "vistas": [T]})


class _Conferencia(object):
    """One pass over a capture, with the names of what left it."""

    def __init__(self):
        self.fora = {}

    def recusa(self, caminho):
        self.fora[caminho] = self.fora.get(caminho, 0) + 1

    def texto(self, valor, caminho):
        if len(valor) > MAX_TEXTO:
            self.recusa(caminho)
            return valor[:MAX_TEXTO] + "... (%d)" % len(valor)
        return valor

    def serve(self, valor, forma):
        """True when the value is of the type of the shape (None is an answer for a single value)."""
        if isinstance(forma, dict):
            return isinstance(valor, dict)
        if isinstance(forma, (list, tuple)):
            return isinstance(valor, list)
        return valor is None or forma(valor)

    def passa(self, valor, forma, caminho, nivel):
        """The value, already of the right type, with what it carries inside checked too."""
        if isinstance(valor, str):
            return self.texto(valor, caminho) if len(valor) > MAX_TEXTO else valor
        if isinstance(valor, dict):
            livre = forma.get("*") if isinstance(forma, dict) else None
            for chave in list(valor):
                item = valor[chave]
                if len(chave) > MAX_CHAVE:
                    del valor[chave]
                    self.recusa(caminho + ".(long key)")
                    continue
                forma_do_item = livre or (forma.get(chave, V) if isinstance(forma, dict) else V)
                nome = caminho + (".*" if livre else "." + chave[:60] if caminho else chave[:60])
                if item is None and forma is PROCESSO and chave in NAO_LIDOS:
                    continue
                valor[chave] = self.confere(item, forma_do_item, nome, nivel + 1, de_lista=False)
                if valor[chave] is _FORA:
                    del valor[chave]
            return valor
        if isinstance(valor, list):
            if forma is LINHA:
                return valor        # see _pacotes
            forma_do_item = forma[0] if isinstance(forma, list) else V
            saida = [self.confere(item, forma_do_item, caminho + "[]", nivel + 1) for item in valor]
            valor[:] = [item for item in saida if item is not _FORA]
            return valor
        if valor is not None and isinstance(valor, (int, float)) and numero_finito(valor) is None:
            self.recusa(caminho)
            return _FORA
        return valor

    def confere(self, valor, forma, caminho, nivel, de_lista=True):
        if nivel > MAX_PROFUNDIDADE or not self.serve(valor, forma):
            self.recusa(caminho)
            return _FORA
        if valor is None and de_lista and forma is not V:
            # An empty item of a list of values says nothing, and the readers expect the type.
            return _FORA
        return self.passa(valor, forma, caminho, nivel)


_FORA = object()


def sanear_bloco(bloco, forma):
    """One block already stored (a compliance run) in the types of its shape; {} when it is not a dict."""
    return _Conferencia().passa(bloco, forma, "", 0) if isinstance(bloco, dict) else {}


def _pacotes(conferencia, bloco):
    """
    Package rows with one value per column. A wrong value becomes empty in its place: taking it
    out would move the next ones to the column of another. Numbers only in the columns of LINHA.
    [F-879] A text of a cell has the limit of the others, and what is beyond the last column leaves.
    """
    campos = bloco.get("fields") or []
    for linha in bloco.get("items") or []:
        for n, nome in enumerate(campos[:len(linha)]):
            valor = linha[n]
            if isinstance(valor, str):
                linha[n] = conferencia.texto(valor, "packages.items[]." + nome[:60])
                continue
            if valor is None or (nome in LINHA and numero_finito(valor) is not None):
                continue
            linha[n] = None
            conferencia.recusa("packages.items[]." + nome[:60])
        if len(linha) < len(campos):
            conferencia.recusa("packages.items[]")
            linha.extend([None] * (len(campos) - len(linha)))
        elif campos and len(linha) > len(campos):
            conferencia.recusa("packages.items[]")
            del linha[len(campos):]


def _processos(conferencia, processos):
    """Each process keeps the names of its own refused fields, shown in its detail."""
    for chave in list(processos):
        dados = processos[chave]
        if not isinstance(dados, dict) or pid_da_chave(chave) is None:
            conferencia.recusa("processes.*")
            del processos[chave]
            continue
        dados.pop("invalid_fields", None)
        propria = _Conferencia()
        propria.passa(dados, PROCESSO, "", 2)
        if propria.fora:
            dados["invalid_fields"] = sorted(propria.fora)[:MAX_NOMES]
            for nome, quantos in propria.fora.items():
                caminho = "processes.*." + nome
                conferencia.fora[caminho] = conferencia.fora.get(caminho, 0) + quantos


def sanear_captura(dados):
    """
    The capture with each known field in its type, changed in place; None when it is not a dict.

    What was refused goes to dados["invalid_in_capture"]: {"fields": names, "total": how many
    values}. Without anything refused, the key does not exist.
    """
    if not isinstance(dados, dict):
        return None
    dados.pop(CHAVE, None)
    conferencia = _Conferencia()
    processos = dados.pop("processes", None)
    conferencia.passa(dados, CAPTURA, "", 0)
    _pacotes(conferencia, dados.get("packages") or {})
    if isinstance(processos, dict):
        _processos(conferencia, processos)
        dados["processes"] = processos
    elif processos is not None:
        conferencia.recusa("processes")
    if conferencia.fora:
        dados[CHAVE] = {"fields": sorted(conferencia.fora)[:MAX_NOMES], "total": sum(conferencia.fora.values())}
    return dados
