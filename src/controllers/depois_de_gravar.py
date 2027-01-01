# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/depois_de_gravar.py
# DESCRIPTION: What the server does with a capture right after storing it, in
#              separate steps: custody check, alerts, SIEM, export queue, timeline
#              events and SCAP run.
#
# WHY:         Until 2026-12-29 it was one function. A failure in the middle, or a
#              server stopped there, ended with the entry marked as done and without
#              the alerts. The ingestion (ingest.process_batch) records each step and
#              repeats only the missing one, so a step raises when it did not do its
#              work, and doing it again does not repeat what the user sees.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.carimbo_tempo import C_DESLIGADO, C_PENDENTE
from src.core.custody import conferir_assinatura, conferir_na_ingestao, refazer_elo
from src.core.events import events_from_capture
from src.core.ingest import MAXIMO_DE_TENTATIVAS, sanear_perda

# Custody problem of a delivery whose plain fields had the wrong type.
ENVELOPE_INVALIDO = "a entrega trouxe campos com tipo invalido, que foram ignorados"


class DepoisDeGravar(object):
    """Steps after the write, in the order they run. Passed to drenar as on_stored."""

    def __init__(self, controller):
        self.c = controller
        self.log = controller.logger
        self._aberta = (None, None)

    @property
    def etapas(self):
        """[(name recorded in the queue, function)]. A name never changes meaning."""
        return [("custody", self.conferir_custodia), ("alerts", self.avisar),
                ("siem", self.enviar_ao_siem), ("exports", self.por_nas_saidas),
                ("events", self.registrar_eventos), ("scap", self.guardar_scap)]

    def _dados(self, snap_id, payload):
        """Decrypted capture, or None. Kept for the other steps of the same capture."""
        if self._aberta[0] != snap_id:
            self._aberta = (snap_id, self.c.decrypt(payload.get("bundle")))
        return self._aberta[1]

    def _achados(self, snap_id, payload):
        from src.controllers.server_controller import itens_para_alerta
        dados = self._dados(snap_id, payload)
        return itens_para_alerta(dados)

    @staticmethod
    def _nome(agent_uuid, payload):
        return (payload.get("host") or {}).get("hostname") or agent_uuid

    def conferir_custodia(self, snap_id, agent_uuid, payload):
        """
        [C-171] Content against the digest, link with the previous one of the same
        agent and key continuity. It runs even without the analyst key (the content
        stays "not checked").
        """
        from src.controllers.server_controller import captura_ja_encadeada, custodia_anterior
        c = self.c
        # The digest is of the content as it came. The other steps read the checked copy.
        dados = c.decrypt_original(payload.get("bundle"))
        falhou = bool(dados is None and c.priv_key and payload.get("bundle"))
        registro = payload.get("custody") or {}
        assinatura = erro = None
        try:
            if payload.get("agent_public_key"):
                estado = c.chaves.primeiro_uso(agent_uuid, payload["agent_public_key"], registro,
                                               payload.get("agent_key_change"))
                if estado == "trocada":
                    self.log.warning("[CUSTODY] Signing key of %s replaced by %s, change signed by "
                                     "the previous key", agent_uuid, registro.get("agent_key_fingerprint"))
            chave = c.chaves.chave(agent_uuid)
            assinatura = conferir_assinatura(
                registro, chave, encadeada=captura_ja_encadeada(c.db, agent_uuid, registro, chave))
        except Exception as exc:
            # The rest of the check is stored all the same, and the step is repeated.
            self.log.error("[CUSTODY] Signature check failed for %s: %s", snap_id, exc)
            erro = exc
        perda = sanear_perda(payload.get("loss"))
        # [F-484] A loss may be declared after later captures arrived: the link is
        # checked against the capture it points to.
        anterior = custodia_anterior(c.db, agent_uuid, snap_id, payload, perda)
        resultado = conferir_na_ingestao(payload.get("custody"), dados, anterior,
                                         falha_decifragem=falhou, assinatura=assinatura, perda=perda)
        for campo in ("perda_anterior", "gravada_depois"):
            if payload.get(campo):
                resultado[campo] = payload[campo]
        if payload.get("envelope_invalido"):
            resultado["problemas"].append(ENVELOPE_INVALIDO)
        resultado["carimbo"] = {"estado": C_PENDENTE if c.carimbos else C_DESLIGADO}
        if not c.db.set_custody_check(snap_id, resultado):
            raise RuntimeError("the result of the custody check was not stored")
        if payload.get("gravada_depois") and registro.get("digest"):
            c.db.refazer_elo_seguinte(agent_uuid, registro["digest"], refazer_elo)
        if resultado.get("problemas"):
            self.log.warning("[CUSTODY] Capture %s of %s: %s", snap_id, agent_uuid,
                             "; ".join(resultado["problemas"]))
        if erro is not None:
            raise erro
        if c.carimbos and registro.get("digest"):
            c.carimbos.pedir(snap_id)

    def avisar(self, snap_id, agent_uuid, payload):
        """Telegram and webhook. [F-026] Own queue: a dead destination does not hold up ingestion."""
        from src.controllers.server_controller import origem_da_escalada
        itens = self._achados(snap_id, payload)
        if itens:
            self.c.notifier.enfileirar(
                self._nome(agent_uuid, payload), itens, url="%s/agent/%s" % (self.c.public_url, agent_uuid),
                origem=origem_da_escalada(self._dados(snap_id, payload)), agente=agent_uuid)

    def enviar_ao_siem(self, snap_id, agent_uuid, payload):
        """Own queue too: a slow or down receiver does not hold up ingestion."""
        if self.c.siem.enabled and self._dados(snap_id, payload):
            self.c.siem.enfileirar(
                self._nome(agent_uuid, payload), agent_uuid, snap_id, self._achados(snap_id, payload),
                url="%s/agent/%s?capture=%s" % (self.c.public_url, agent_uuid, snap_id))

    def por_nas_saidas(self, snap_id, agent_uuid, payload):
        """Row in the export queue, which does not repeat a finding inside its window."""
        if self._dados(snap_id, payload):
            self.c.saidas.acrescentar(agent_uuid, self._nome(agent_uuid, payload), snap_id,
                                      self._achados(snap_id, payload))

    def registrar_eventos(self, snap_id, agent_uuid, payload):
        """
        Timeline of the capture. Here because it is the only moment in which the
        server has the key and the data together; on demand, each opening of the
        screen would decrypt everything again.
        """
        dados = self._dados(snap_id, payload)
        if not dados:
            return
        desvio = float((payload.get("host") or {}).get("clock_offset") or 0.0)
        eventos = events_from_capture(dados, agent_uuid, snap_id, desvio)
        if not payload.get("gravada_depois"):
            # A capture stored late is older than the last one: comparing the two would
            # invent processes that started and ended.
            try:
                eventos.extend(self.c.serie.eventos(agent_uuid, snap_id, dados, desvio))
            except Exception as exc:
                self.log.error("[EVENTS] Series inference of capture %s failed: %s", snap_id, exc)
        n = self.c.events.add(eventos, exigir=True)
        if n:
            self.log.debug("[EVENTS] %d event(s) from capture %s", n, snap_id)

    def guardar_scap(self, snap_id, agent_uuid, payload):
        """Compliance run that came inside the capture."""
        dados = self._dados(snap_id, payload)
        if dados and isinstance(dados.get("scap"), dict):
            self.c.scap.add(agent_uuid, snap_id, dados["scap"])

    def esgotou(self, agent_uuid, payload, erro, etapas=None):
        """
        Alert of an entry that used all its attempts. One per host in the window of
        the notifier: a full disk exhausts many entries at the same time.
        PARAMETER etapas: steps still missing of a capture that IS stored, or None.
        """
        if etapas is None:
            severidade, marca = "Critical", "ingest-exhausted"
            titulo = "Capture received and not stored by the server after %d attempts" % MAXIMO_DE_TENTATIVAS
        else:
            severidade, marca = "High", "ingest-incomplete"
            titulo = "Capture stored, with steps not done after %d attempts: %s" % (
                MAXIMO_DE_TENTATIVAS, ", ".join(etapas))
        self.c.notifier.enfileirar(
            self._nome(agent_uuid, payload),
            [{"severity": severidade, "fingerprint": "%s:%s" % (marca, agent_uuid), "title": titulo}],
            url="%s/saude" % self.c.public_url, agente=agent_uuid)
