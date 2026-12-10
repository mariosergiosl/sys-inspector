# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/version.py
# DESCRIPTION: The product version, in a single place.
#
# WHY:         The version was repeated in setup.py, in the .spec file and in
#              the header of each module, and had already diverged into five different
#              values at the same time. It is the same class of defect that made a
#              detected signal vanish in rendering: two representations of the same
#              fact, kept in separate places, that drift apart with nothing
#              exposing it.
#
#              In a forensic tool the version is not a showcase detail. The
#              report carries it, and whoever reproduces an analysis months later
#              needs to know exactly which code produced it. A wrong version in the
#              report compromises the reproduction of the examination.
#
# NOTES:       Deliberately without imports. It is read by setup.py during
#              packaging, when the project dependencies are not yet available,
#              and any import here would break the package
#              build.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

__version__ = "2.0.0"

# Installation roles. The same source code serves all three; what changes is what
# each machine needs installed alongside.
ROLE_AGENT = "agent"      # collects on the inspected host: needs eBPF
ROLE_SERVER = "server"    # receives and presents: needs web, never eBPF
ROLE_COMMON = "common"    # data model, cryptography, custody
