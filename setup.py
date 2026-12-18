#!/usr/bin/python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: setup.py
# USAGE: python3 setup.py bdist_wheel (or python3 setup.py install)
# DESCRIPTION: Installation and packaging script for sys-inspector.
#              Configures the package for PyPi and local deployments.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# VERSION: 2.0.3 (single source in src/version.py; this header only mirrors it)
# ==============================================================================

"""
Setup script for sys-inspector.
"""

from setuptools import setup, find_packages

# ------------------------------------------------------------------------------
# READ LONG DESCRIPTION
# ------------------------------------------------------------------------------
with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# The version comes from a single place. Reading the file instead of
# importing it avoids depending on the package while it is being built.
_version = {}
with open("src/version.py", "r", encoding="utf-8") as fh:
    exec(fh.read(), _version)

# ------------------------------------------------------------------------------
# PACKAGE SETUP CONFIGURATION
# ------------------------------------------------------------------------------
setup(
    name='sys-inspector',
    version=_version['__version__'],
    license='AGPL-3.0-only',
    author='Mario Luz',
    author_email='mario.mssl[at]gmail.com',
    description='eBPF-based System Inspector and Forensic Tool (Multi-Agent/Web)',
    long_description=long_description,
    long_description_content_type="text/markdown",
    url='https://github.com/mariosergiosl/sys-inspector',

    # Source Layout Configuration
    packages=find_packages(),
    py_modules=['main'],
    # chaos_maker.sh (the test scenario) is installed with the program; the
    # packages put it in the agent package.
    scripts=[
        'tools/chaos_maker.sh',
        'tools/setup_env.sh',
        'tools/install_deps.sh',
        'tools/install_service.bash',
        'tools/generate_keys.py'
    ],
    include_package_data=True,
    data_files=[
        ('/etc/sys-inspector', [
            'conf/config.yaml'
        ]),
        ('/etc/systemd/system', ['systemd/sys-inspector.service',
                                 'systemd/sys-inspector-server.service'])
    ],
    # Entry Point (Creates the 'sys-inspector' command in /usr/bin)
    entry_points={
        'console_scripts': [
            'sys-inspector=main:main',
        ],
    },

    # Dependencies
    #
    # The core carries only what EVERY role needs: cryptography for the
    # evidence and configuration reading. A web server and kernel probes are
    # needs of different roles; installing them always would put a web server
    # inside the host under investigation and kernel probes inside the
    # server. Each of those is attack surface added where no function
    # justifies it.
    install_requires=[
        'cryptography',
        'pyyaml',
    ],

    extras_require={
        # Capture on the inspected host. bcc is deliberately NOT here: it
        # comes from the distribution package manager, because it depends on
        # native libraries and on the headers of the running kernel.
        'agent': [],
        # Receives, stores and presents. Never needs eBPF: the server mode
        # runs without bcc installed.
        'server': ['werkzeug'],
        # Convenience for a single machine playing both roles, such as a lab
        # or a small installation.
        'all': ['werkzeug'],
    },

    classifiers=[
        "Programming Language :: Python :: 3",
        # PyPI accepts only classifiers from its official list; this is the
        # AGPL v3 entry (the "(AGPLv3)" suffix exists only for "or later").
        "License :: OSI Approved :: GNU Affero General Public License v3",
        "Operating System :: POSIX :: Linux",
        "Topic :: System :: Systems Administration",
    ],
    python_requires='>=3.6',
)
