#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Penthertz (Sébastien Dudek)
"""
ATK Grimoire - a defensive, READ-ONLY reference library with one offline search.

A fork of Penthertz Grimoire for the Analyst Toolkit (ATK). It downloads the
reference documents listed in sources.yaml (incident response and forensics,
hardening guidance, RF/SDR/DSP education), indexes their text into a single
full-text search index, and serves that search through a local web page and a
read-only MCP server. It cannot run commands, install software or probe a
host or network: that code was removed from this fork, not switched off.

Subcommands:
  fetch   git clone/pull the document files of every source in sources.yaml
  index   (re)build the unified SQLite FTS5 search index
  serve   start the web search page (http://127.0.0.1:8000 by default)
  all     fetch + index   (the usual one-shot)
  mcp     read-only Model Context Protocol server for a local model

Your own docs: drop markdown into ./custom/ (auto-indexed), or add a
`type: local` entry to sources.yaml pointing at a path.

This file is a thin launcher; the implementation lives in the grimoire_app
package, split into config / model / view / controller (MVC).
"""
import os
import sys

# Make the package importable whether run as ./grimoire.py or python grimoire.py
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from grimoire_app.controller import main

if __name__ == "__main__":
    main()
