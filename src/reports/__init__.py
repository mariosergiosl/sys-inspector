# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/__init__.py
# DESCRIPTION: Modulo de relatorios (F-464, D-052 a D-058).
#
#              Catalogo de relatorios gerados no servidor a partir do que ele
#              ja guarda (hosts, rodadas do OpenSCAP, registro de acessos,
#              fila de comandos). Cada relatorio devolve um modelo generico
#              (titulo, colunas, linhas, notas, filtros aplicados), e as saidas
#              (HTML para impressao, CSV, JSON) sao comuns a todos. O PDF sai
#              da impressao do navegador (D-053). Nada muda no agente.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
