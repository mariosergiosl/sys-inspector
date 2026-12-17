# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/__init__.py
# DESCRIPTION: Reports module (F-464, D-052 to D-058).
#
#              Catalogue of reports generated on the server from what it
#              already keeps (hosts, OpenSCAP runs, access record,
#              command queue). Each report returns a generic model
#              (title, columns, rows, notes, applied filters), and the outputs
#              (HTML for printing, CSV, JSON) are common to all. The PDF comes
#              from the browser print (D-053). Nothing changes on the agent.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
