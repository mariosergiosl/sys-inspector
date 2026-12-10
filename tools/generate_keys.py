#!/usr/bin/python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/generate_keys.py
# DESCRIPTION: Utility helper to generate RSA Key Pairs for Sys-Inspector.
#              Wraps the src.core.crypto logic.
#
# USAGE: python3 tools/generate_keys.py [--output-dir DIR] [--force]
# ==============================================================================

import argparse
import os
import sys

# Fix imports to allow running from root directory or tools directory
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))
sys.path.insert(0, project_root)

# Default folder when the script comes from the package
# (/usr/bin/generate_keys.py): the same as the installed config.yaml. On
# 2026-12-08 the installed script wrote to /usr/conf, because it computed the
# folder from its own path.
INSTALLED_DIR = "/etc/sys-inspector"


def default_output_dir(root=None):
    """Return conf/ inside a source tree (main.py present), else /etc/sys-inspector."""
    root = project_root if root is None else root
    if os.path.isfile(os.path.join(root, "main.py")):
        return os.path.join(root, "conf")
    return INSTALLED_DIR


def parse_args(argv=None):
    """Parse the command line."""
    parser = argparse.ArgumentParser(description="Generate the analyst RSA-4096 key pair.")
    parser.add_argument("--output-dir", default=None,
                        help="destination folder (default: conf/ in a source tree, "
                             "%s when installed)" % INSTALLED_DIR)
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing keys without asking")
    parser.add_argument("--version", action="version", version="generate_keys.py 1.1")
    return parser.parse_args(argv)


def prepare_dir(conf_dir):
    """Create the destination folder with mode 0750 when it does not exist."""
    if not os.path.isdir(conf_dir):
        os.makedirs(conf_dir, 0o750)
        os.chmod(conf_dir, 0o750)
        print(f"[*] Created directory: {conf_dir}")


def main(argv=None):
    """Generate the key pair in the chosen folder."""
    args = parse_args(argv)
    try:
        from src.core.crypto import generate_key_pair
    except ImportError as e:
        print(f"[ERROR] Could not import src.core.crypto: {e}")
        print("       Run this script from the project root: python3 tools/generate_keys.py")
        return 1

    print("--- Sys-Inspector Key Generator ---")
    conf_dir = os.path.abspath(args.output_dir or default_output_dir())
    prepare_dir(conf_dir)

    priv_path = os.path.join(conf_dir, "private_key.pem")
    pub_path = os.path.join(conf_dir, "public_key.pem")

    # Check overwrite
    if not args.force and (os.path.exists(priv_path) or os.path.exists(pub_path)):
        resp = input(f"[!] Keys already exist in {conf_dir}. Overwrite? (y/N): ")
        if resp.lower() != 'y':
            print("[*] Aborted by user.")
            return 0

    try:
        generate_key_pair(priv_path, pub_path)
        os.chmod(priv_path, 0o600)
        print("\n[SUCCESS] Keys generated successfully:")
        print(f"   Private: {priv_path} (KEEP SECRET!)")
        print(f"   Public:  {pub_path}  (Distribute to Agents)")
    except Exception as e:
        print(f"\n[ERROR] Failed to generate keys: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
