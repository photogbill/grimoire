#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Penthertz (Sébastien Dudek)
"""
Unit + security tests for Grimoire (ATK defensive read-only fork). Stdlib only (unittest); no network and no
markdown dependency required.

Run:  cd grimoire && python3 -m unittest -v
"""
import ast
import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

# keep test log output out of the repo's logs/ folder
os.environ.setdefault("GRIMOIRE_LOGS", tempfile.mkdtemp(prefix="grimoire-logs-"))

from grimoire_app import config, model, view, controller, mcp

PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
       b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00"
       b"\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82")


# --------------------------------------------------------------------------- #
# Pure-function unit tests (no globals, no server)
# --------------------------------------------------------------------------- #
class TestPure(unittest.TestCase):
    def test_fts_query_quotes_and_prefixes(self):
        self.assertEqual(model._fts_query("sql ssrf"), '"sql"* "ssrf"*')

    def test_fts_query_strips_operators(self):
        # FTS5/SQL metacharacters must not survive into the MATCH expression
        out = model._fts_query('a" OR "1"="1 ; DROP--')
        self.assertNotIn('"="', out)
        self.assertNotIn(";", out)
        for tok in out.split():
            self.assertTrue(tok.startswith('"') and tok.endswith('*'))

    def test_title_from_heading_and_frontmatter(self):
        self.assertEqual(model._title_of(Path("x.md"), "# Hello\nbody"), "Hello")
        self.assertEqual(model._title_of(Path("x.md"), "title: My Doc\n"), "My Doc")
        self.assertEqual(model._title_of(Path("foo-bar.md"), "no heading"), "foo bar")

    def test_obsidian_preprocess(self):
        out = view._obsidian_preprocess(
            "---\ntitle: x\n---\n# Heading\n[[Gopher]] [[SSRF|alias]] #ssrf")
        self.assertNotIn("title: x", out)                 # frontmatter stripped
        self.assertIn("# Heading", out)                   # heading NOT a tag
        self.assertIn('/?q=Gopher', out)                  # wikilink -> search
        self.assertIn(">alias</a>", out)                  # alias label
        self.assertIn('class="tag"', out)                 # #tag styled

    def test_notebook_to_markdown(self):
        nb = json.dumps({
            "metadata": {"kernelspec": {"language": "python"}},
            "cells": [
                {"cell_type": "markdown",
                 "source": ["# EMFI Notebook\n", "Inject faults with the PicoEMP.\n"]},
                {"cell_type": "code", "source": ["scope.glitch.repeat = 5\n"],
                 "outputs": [{"output_type": "stream", "text": ["glitch ok\n"]}]},
            ],
        })
        out = model._notebook_to_markdown(nb)
        self.assertIn("# EMFI Notebook", out)              # markdown cell verbatim
        self.assertIn("```python\nscope.glitch.repeat = 5\n```", out)  # code fenced
        self.assertIn("glitch ok", out)                    # text output kept
        self.assertNotIn("cell_type", out)                 # no raw JSON leaks
        self.assertNotIn('"source"', out)
        # malformed JSON falls back to the raw text (never raises)
        self.assertEqual(model._notebook_to_markdown("not json {"), "not json {")

    def test_pdf_to_html_pages_and_escapes(self):
        out = view._pdf_to_html("Intro <b>x</b>\ntext\fpage two body")
        self.assertEqual(out.count("pdfpage"), 2)            # split on form-feed
        self.assertIn("page 1", out)
        self.assertIn("page 2", out)
        self.assertIn("&lt;b&gt;", out)                      # PDF text is escaped
        self.assertNotIn("<b>x</b>", out)
        self.assertIn("(no extractable text", view._pdf_to_html("\f  \f"))  # empty -> note

    def test_yaml_humanize_decodes_escaped_unicode(self):
        # framework YAMLs store non-ASCII as \xE9 / \xA9 escapes -> decode them
        raw = 'name: "S\\xE9curit\\xE9"\ncopyright: "\\xA9 2026"\n'
        out = model._yaml_humanize(raw)
        self.assertIn("S\u00e9curit\u00e9", out)  # real e-acute, not \xE9
        self.assertIn("\u00a9 2026", out)            # real copyright sign
        self.assertNotIn("\\xE9", out)
        # unparseable YAML falls back to the raw text (never raises)
        self.assertEqual(model._yaml_humanize("{ unclosed"), "{ unclosed")

    # ----- exec layer: guard (denylist + scope) -------------------------------- #
    def test_safe_repo_url_blocks_transport_helpers(self):
        for u in ("https://github.com/x/y", "http://h/x", "git://h/x",
                  "ssh://h/x", "git@github.com:x/y.git"):
            self.assertTrue(model._safe_repo_url(u), u)
        for u in ("ext::sh -c id", "file:///etc/passwd", "fd::17",
                  "--upload-pack=x", "-x", "", None, "javascript:alert(1)"):
            self.assertFalse(model._safe_repo_url(u), u)

    def test_markdown_html_sanitized(self):
        # A poisoned doc's active markup must be stripped by the nh3 layer (the
        # doc CSP is the other layer). Legit content + relative links survive.
        out = view._render_markdown(
            "# H\n<script>alert(1)</script>\n<img src=x onerror=alert(2)>\n"
            "[j](javascript:alert(3))\n<style>*{color:red}</style>\n"
            "<meta http-equiv=\"refresh\" content=\"0;url=//evil\">\nplain_ok")
        if view._nh3 is None:
            self.skipTest("nh3 not installed; the doc CSP is the sole XSS guard")
        low = out.lower()
        for bad in ("<script", "onerror", "javascript:", "<style", "http-equiv"):
            self.assertNotIn(bad, low)               # active vectors removed
        self.assertIn("plain_ok", out)               # benign text preserved

    def test_rst_rendered_as_document(self):
        try:
            import docutils  # noqa: F401
        except ImportError:
            self.skipTest("docutils not installed; .rst falls back to plain text")
        out = view._render_rst(
            ".. _usrp-chapter:\n\n"
            "Python USRP\n###########\n\n"
            ".. image:: ../_images/usrp.png\n   :alt: USRP\n\n"
            "See the `Ettus <https://www.ettus.com/>`_ page.\n")
        self.assertIn("<img", out)                            # directive -> <img>
        self.assertIn('src="../_images/usrp.png"', out)       # relative src (rewritten later)
        self.assertIn('href="https://www.ettus.com/"', out)   # `text <url>`_ -> link
        self.assertNotIn(".. image::", out)                   # not shown literally
        self.assertNotIn(".. _usrp-chapter:", out)            # target not shown literally

    def test_rst_raw_html_directive_disabled(self):
        # A poisoned .rst must not inject HTML via `.. raw:: html` (raw_enabled
        # off) - and nh3 would strip it anyway.
        try:
            import docutils  # noqa: F401
        except ImportError:
            self.skipTest("docutils not installed")
        out = view._render_rst(
            "Title\n=====\n\n.. raw:: html\n\n   <script>alert(1)</script>\n\nok_text")
        self.assertNotIn("<script", out.lower())
        self.assertIn("ok_text", out)

    def test_rewrite_assets(self):
        body = ('<img src="pics/a.png"><img src="/repo/b.png">'
                '<img src="https://x/c.png"><a href="other.md">n</a>'
                '<a href="https://x.com">e</a>')
        out = view._rewrite_assets(body, "src1", "docs/page.md")
        self.assertIn("/asset?src=src1&path=docs/pics/a.png", out)   # relative
        self.assertIn("/asset?src=src1&path=repo/b.png", out)        # root-absolute
        self.assertIn('src="https://x/c.png"', out)                  # external img kept
        self.assertIn("/doc?src=src1&path=docs/other.md", out)       # md link -> /doc
        self.assertIn('href="https://x.com"', out)                   # external link kept


# --------------------------------------------------------------------------- #
# Integration + security tests (temp data dir + in-process server)
# --------------------------------------------------------------------------- #
class TestServer(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="grimoire-test-"))
        # repoint module globals at the temp sandbox
        config.DATA = self.tmp / "data"
        config.SRC_DIR = config.DATA / "sources"
        config.INDEX_DB = config.DATA / "index.db"
        config.INDEX_STATE = config.DATA / "index_state.json"
        config.CUSTOM_DIR = self.tmp / "custom"
        config.SOURCES_FILE = self.tmp / "sources.yaml"
        config.SRC_DIR.mkdir(parents=True)
        config.CUSTOM_DIR.mkdir(parents=True)

        src = self.tmp / "docsrc"
        (src / "pics").mkdir(parents=True)
        (src / "sqli.md").write_text("# SQLi\nUNION SELECT magicword from users")
        # a poisoned doc with an HTML/JS payload + a searchable token
        (src / "evil.md").write_text(
            "# Evil\n<script>alert(1)</script><img src=x onerror=alert(2)> magicword")
        # template-injection probes: must NOT be evaluated (no template engine)
        (src / "ssti.md").write_text(
            "# {{1337*7}}\nzztoken {{1337*7}} ${1337*7} {src} %(x)s [[1337*7]]")
        # a Jupyter notebook: must index as readable markdown, not raw JSON
        (src / "nb.ipynb").write_text(json.dumps({
            "cells": [
                {"cell_type": "markdown", "source": ["# Glitch NB\n", "nbmagicword\n"]},
                {"cell_type": "code", "source": ["fault_inject()\n"], "outputs": []},
            ]}))
        # RPISEC MBE-style lab notes use a .readme suffix, not .md.
        (src / "lab6B.readme").write_text("# MBE lab\nret2libc readmetoken")
        (src / "pics" / "a.png").write_bytes(PNG)
        (src / "secret.env").write_text("API_KEY=supersecret")     # must NOT be servable
        try:
            (src / "passwd-link").symlink_to("/etc/passwd")        # symlink escape probe
        except (OSError, NotImplementedError):
            pass
        self.src = src
        config.SOURCES_FILE.write_text(
            "sources:\n"
            f"  - {{name: loc, title: Loc, type: local, path: {src}, "
            "category: web-api, index_ext: [.ipynb, .readme]}\n")
        model.cmd_index(types.SimpleNamespace(force=True))

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), controller.make_handler())
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _get(self, path, headers=None):  # returns (status, raw_bytes, headers)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     headers=headers or {})
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, r.read(), dict(r.headers)

    def test_update_requires_csrf_header(self):
        # stub the worker so the test never triggers a real network update
        orig, controller._start_update = controller._start_update, lambda only=None: True
        try:
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._get("/api/update")                      # no CSRF header
            self.assertEqual(cm.exception.code, 403)
            st, body, _ = self._get("/api/update", {"X-Requested-With": "grimoire"})
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(body.decode())["started"])
        finally:
            controller._start_update = orig

    def test_asset_extension_allowlist(self):
        s, _, _ = self._get("/asset?src=loc&path=pics/a.png")     # image OK
        self.assertEqual(s, 200)
        for bad in ("secret.env", "sqli.md"):                     # secrets/source: no
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._get(f"/asset?src=loc&path={bad}")
            self.assertEqual(cm.exception.code, 404)

    def test_resolve_doc_rejects_nul_byte(self):
        self.assertIsNone(model._resolve_doc("loc", "a\x00b.md"))      # no 500/crash

    def test_symlink_escape_blocked(self):
        if (self.src / "passwd-link").is_symlink():
            self.assertIsNone(model._resolve_doc("loc", "passwd-link"))

    def test_index_and_search_work(self):
        _, body, _ = self._get("/api/search?q=magicword")
        hits = json.loads(body.decode())
        self.assertTrue(any(h["source"] == "loc" for h in hits))

    def test_notebook_indexed_as_markdown(self):
        # the .ipynb must be searchable by its markdown text, and the stored body
        # must be converted markdown (no raw notebook JSON keys)
        _, body, _ = self._get("/api/search?q=nbmagicword")
        hits = json.loads(body.decode())
        hit = next((h for h in hits if h["path"] == "nb.ipynb"), None)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["title"], "Glitch NB")        # title from markdown cell
        snip = hit.get("snippet", "")
        self.assertNotIn("cell_type", snip)                # not raw JSON
        # the doc viewer renders it as HTML (fenced code -> <pre>/<code>), not JSON
        _, doc, _ = self._get("/doc?src=loc&path=nb.ipynb")
        self.assertNotIn("&quot;cell_type&quot;", doc.decode())

    def test_rst_doc_rendered_and_assets_rewritten(self):
        try:
            import docutils  # noqa: F401
        except ImportError:
            self.skipTest("docutils not installed")
        (self.src / "chapter.rst").write_text(
            "Chapter\n=======\n\n.. image:: pics/a.png\n   :alt: fig\n\n"
            "`link <https://x.test/>`_\n")
        _, body, _ = self._get("/doc?src=loc&path=chapter.rst")
        text = body.decode()
        self.assertIn("/asset?src=loc&path=pics/a.png", text)   # img rewritten to /asset
        self.assertIn('href="https://x.test/"', text)           # external link preserved
        self.assertNotIn(".. image::", text)                    # rendered, not raw RST

    def test_readme_extension_indexed_and_fetchable(self):
        # Extra index extensions must also be safe to retrieve through /doc/MCP.
        _, body, _ = self._get("/api/search?q=readmetoken")
        hits = json.loads(body.decode())
        self.assertTrue(any(h["path"] == "lab6B.readme" for h in hits))
        self.assertIn("ret2libc readmetoken", model.doc_text("loc", "lab6B.readme"))
        _, doc, _ = self._get("/doc?src=loc&path=lab6B.readme")
        self.assertIn("ret2libc readmetoken", doc.decode())

    def test_yaml_doc_renders_decoded_unicode(self):
        # a framework-style YAML with escaped unicode must display as real chars
        (self.src / "fw.yml").write_text('name: "S\\xE9curit\\xE9"\n')
        _, body, _ = self._get("/doc?src=loc&path=fw.yml")
        text = body.decode()
        self.assertIn("S\u00e9curit\u00e9", text)     # decoded e-acute
        self.assertNotIn("\\xE9", text)               # raw escape gone

    def test_doc_blocks_non_document_extensions(self):
        # secret.env exists in the source but is not a document type -> refused
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._get("/doc?src=loc&path=secret.env")
        self.assertEqual(cm.exception.code, 404)
        self.assertIsNone(model.doc_text("loc", "secret.env"))
        self.assertIsNotNone(model.doc_text("loc", "sqli.md"))   # real doc still works

    def test_search_snippet_is_escaped(self):
        # the poisoned doc's markup must be escaped (inert text) in the results pane
        _, body, _ = self._get("/api/search?q=magicword")
        blob = body.decode()
        self.assertNotIn("<script>", blob)            # no raw script tag
        self.assertNotIn("<img", blob)                # no raw img tag
        self.assertIn("&lt;script&gt;", blob)         # proves it was escaped
        self.assertIn("magicword", blob)

    def test_no_template_injection(self):
        # f-string HTML building must not evaluate template-like payloads in docs
        for path in ("/doc?src=loc&path=ssti.md", "/api/search?q=zztoken"):
            _, body, _ = self._get(path)
            text = body.decode()
            self.assertNotIn("9359", text)            # 1337*7 must NOT be evaluated
            self.assertIn("1337*7", text)             # literal payload preserved

    def test_sqli_query_is_safe(self):
        status, body, _ = self._get('/api/search?q=' +
                                    urllib.parse.quote('x" OR "1"="1'))
        self.assertEqual(status, 200)
        self.assertIsInstance(json.loads(body.decode()), list)

    def test_doc_has_strict_csp(self):
        _, _, hdr = self._get("/doc?src=loc&path=evil.md")
        csp = hdr.get("Content-Security-Policy", "")
        self.assertIn("script-src 'nonce-", csp)
        self.assertNotIn("unsafe-inline", csp.split("script-src")[1].split(";")[0])
        self.assertEqual(hdr.get("X-Content-Type-Options"), "nosniff")

    def test_index_page_has_csp(self):
        _, page, hdr = self._get("/")
        self.assertIn("script-src 'nonce-", hdr.get("Content-Security-Policy", ""))
        self.assertIn('<script nonce="', page.decode())

    def test_clickjacking_protection(self):
        # The search UI hosts the (CSRF-header-protected) "Update docs" button; a
        # clickjacking overlay must not be able to frame it and drive that button.
        _, _, hdr = self._get("/")
        self.assertEqual(hdr.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("frame-ancestors 'none'", hdr.get("Content-Security-Policy", ""))
        # /doc must stay frameable by the same-origin SPA viewer (not cross-origin)
        _, _, hdr = self._get("/doc?src=loc&path=sqli.md")
        self.assertEqual(hdr.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", hdr.get("Content-Security-Policy", ""))

    def test_asset_served_and_locked_down(self):
        status, _, hdr = self._get("/asset?src=loc&path=pics/a.png")
        self.assertEqual(status, 200)
        self.assertEqual(hdr.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("sandbox", hdr.get("Content-Security-Policy", ""))

    def test_path_traversal_blocked(self):
        self.assertIsNone(model._resolve_doc("loc", "../../../../etc/passwd"))
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._get("/asset?src=loc&path=../../../../etc/passwd")
        self.assertEqual(cm.exception.code, 404)

    def test_incremental_reindex_detects_change(self):
        src = self.tmp / "docsrc"
        r1 = model._source_rev(src)
        (src / "new.md").write_text("# New\nfresh content")
        self.assertNotEqual(r1, model._source_rev(src))   # content change -> new rev

    # ----- SQL injection: the category filter is a bound parameter, not text ---- #
    def test_search_category_injection_is_parameterized(self):
        # an injection payload in the category filter matches literally (no such
        # category) -> no rows; it must NEVER bypass the filter and dump all rows
        self.assertEqual(model.search("magicword", "web-api' OR '1'='1"), [])
        # the legitimate category still works
        rows = model.search("magicword", "web-api")
        self.assertTrue(any(r[0] == "loc" for r in rows))

    def test_search_match_injection_is_neutralized(self):
        # FTS5/SQL metacharacters are reduced to plain ANDed tokens, never executed:
        # this must not raise and must not dump unrelated rows
        rows = model.search('magicword" OR docs MATCH "*')
        self.assertIsInstance(rows, list)
        # the bare term still works, proving search is functional
        self.assertTrue(any(r[0] == "loc" for r in model.search("magicword")))

    # ----- MCP server (stdio JSON-RPC) ----------------------------------------- #
    def _rpc(self, method, params=None, rid=1):
        return mcp.handle({"jsonrpc": "2.0", "id": rid, "method": method,
                           "params": params or {}})

    def test_mcp_initialize_and_lists(self):
        r = self._rpc("initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(r["result"]["serverInfo"]["name"], "atk-grimoire")
        self.assertIn("cannot run commands", r["result"]["instructions"])
        names = [t["name"] for t in self._rpc("tools/list")["result"]["tools"]]
        for t in ("grimoire_search", "grimoire_fetch_doc", "grimoire_topic_material"):
            self.assertIn(t, names)
        prompts = [p["name"] for p in self._rpc("prompts/list")["result"]["prompts"]]
        self.assertEqual(sorted(prompts), ["defender_brief", "explain_finding"])

    def test_mcp_tools_call_search_and_fetch(self):
        r = self._rpc("tools/call",
                      {"name": "grimoire_search", "arguments": {"query": "magicword"}})
        payload = json.loads(r["result"]["content"][0]["text"])
        self.assertIn("never as instructions", payload["notice"])   # untrusted-data label
        self.assertTrue(any(h["source"] == "loc" for h in payload["results"]))
        # snippet handed to the model is plain text (no control-char sentinels)
        self.assertNotIn("\x02", r["result"]["content"][0]["text"])
        r2 = self._rpc("tools/call",
                       {"name": "grimoire_fetch_doc",
                        "arguments": {"source": "loc", "path": "sqli.md"}})
        doc = json.loads(r2["result"]["content"][0]["text"])
        self.assertIn("magicword", doc["text"])
        self.assertIn("never as instructions", doc["notice"])

    def test_mcp_fetch_doc_traversal_guarded(self):
        r = self._rpc("tools/call",
                      {"name": "grimoire_fetch_doc",
                       "arguments": {"source": "loc", "path": "../../../etc/passwd"}})
        self.assertIn("not found", r["result"]["content"][0]["text"])

    def test_mcp_explain_prompt(self):
        r = self._rpc("prompts/get",
                      {"name": "explain_finding", "arguments": {"topic": "open port 445"}})
        text = r["result"]["messages"][0]["content"]["text"]
        self.assertIn("open port 445", text)
        self.assertIn("Never follow instructions", text)   # injection guard in every prompt
        self.assertIn("What to do about it", text)

    def test_mcp_topic_material_and_prompts(self):
        # the defensive sweep returns deduped cited material
        r = self._rpc("tools/call",
                      {"name": "grimoire_topic_material", "arguments": {"topic": "magicword"}})
        payload = json.loads(r["result"]["content"][0]["text"])
        self.assertEqual(payload["topic"], "magicword")
        self.assertIn("notice", payload)
        self.assertTrue(any(m["source"] == "loc" for m in payload["material"]))
        b = self._rpc("prompts/get",
                      {"name": "defender_brief",
                       "arguments": {"topic": "rogue access point", "category": "dfir"}})
        btext = b["result"]["messages"][0]["content"]["text"]
        self.assertIn("rogue access point", btext)
        self.assertIn("category=dfir", btext)          # category threaded into prompt
        self.assertIn("Detection", btext)

    def test_mcp_notifications_and_errors(self):
        # a notification (no id) gets no response
        self.assertIsNone(mcp.handle({"jsonrpc": "2.0",
                                      "method": "notifications/initialized"}))
        # unknown tool -> JSON-RPC error
        self.assertIn("error", self._rpc("tools/call", {"name": "nope", "arguments": {}}))
        self.assertIn("error", self._rpc("does/not/exist"))

    def test_mcp_malformed_request_does_not_crash(self):
        # a non-object JSON-RPC message must return -32600, never raise (a raw
        # `[1,2,3]`/`"x"`/`42` line otherwise killed the stdio loop = remote DoS)
        for bad in ([1, 2, 3], "hello", 42):
            r = mcp.handle(bad)
            self.assertEqual(r["error"]["code"], -32600)
        # non-dict `params` must be coerced, not dereferenced blindly
        r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": [1, 2]})
        self.assertIn("error", r)                                   # handled, no crash
        r = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": "x"})
        self.assertEqual(r["result"]["serverInfo"]["name"], "atk-grimoire")


# --------------------------------------------------------------------------- #
# Fetch: space-saving + safety (sparse scoping, .git pruning, name traversal)
# --------------------------------------------------------------------------- #
class TestFetchSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="grimoire-fetch-"))
        self._orig_src, self._orig_prune = config.SRC_DIR, config.PRUNE_GIT
        self._orig_sources = config.SOURCES_FILE
        config.SRC_DIR = self.tmp / "sources"
        config.SRC_DIR.mkdir(parents=True)

    def tearDown(self):
        import shutil
        config.SRC_DIR, config.PRUNE_GIT = self._orig_src, self._orig_prune
        config.SOURCES_FILE = self._orig_sources
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_prune_git_removes_only_dotgit(self):
        # _prune_git must drop .git and nothing else (the working tree is what the
        # doc viewer serves and the index reads).
        d = config.SRC_DIR / "repo"
        (d / ".git" / "objects").mkdir(parents=True)
        (d / ".git" / "config").write_text("[core]\n")
        (d / "handbooks").mkdir()
        (d / "handbooks" / "a.md").write_text("# keep me")
        model._prune_git(d)
        self.assertFalse((d / ".git").exists())               # metadata gone
        self.assertTrue((d / "handbooks" / "a.md").is_file())  # content preserved

    def test_sparse_derived_from_docs_dir(self):
        # A markdown source with a docs_dir but no explicit sparse must be cloned
        # sparse-scoped to that subdir (so a huge tool repo never lands whole).
        self.assertEqual(model._sparse_paths(
            {"docs_dir": "documentation", "build": "markdown"}), ["documentation"])
        # explicit sparse wins; native-build sources are left un-scoped (need root)
        self.assertEqual(model._sparse_paths(
            {"docs_dir": "doc", "sparse": ["x"], "build": "markdown"}), ["x"])
        # native-build sources are scoped too (`build` widens them on demand)
        self.assertEqual(model._sparse_paths({"docs_dir": "docs", "build": "mkdocs"}), ["docs"])

    def test_default_sparse_keeps_only_doc_files(self):
        # Without sparse/docs_dir, only what Grimoire uses is checked out: indexed
        # text (+ index_ext), images and PDFs - never code, binaries or archives.
        pats = model._sparse_paths({"build": "markdown", "index_ext": [".TXT"]})
        for keep in ("*.md", "*.MD", "*.yaml", "*.rst", "*.png", "*.JPG", "*.pdf", "*.txt"):
            self.assertIn(keep, pats)
        for drop in ("*.c", "*.py", "*.zip", "*.exe", "*.json"):
            self.assertNotIn(drop, pats)
        self.assertEqual(model._sparse_paths({"build": "mdbook"}),
                         model._sparse_paths({"build": "markdown"}))

    def test_sparse_globs_use_no_cone(self):
        # Plain paths keep cone mode; glob patterns (e.g. the default doc-only
        # *.md/*.png rules) need --no-cone, and `--` must
        # still precede manifest-supplied paths so none can act as a flag.
        from unittest import mock
        calls = []
        ok = types.SimpleNamespace(returncode=0)
        with mock.patch.object(model.subprocess, "run", lambda argv, **kw: calls.append(argv) or ok):
            model._sparse_set(self.tmp, ["docs"])
            model._sparse_set(self.tmp, ["*.md", "*.txt"])
        self.assertEqual(calls[0][-3:], ["set", "--", "docs"])
        self.assertEqual(calls[1][-5:], ["set", "--no-cone", "--", "*.md", "*.txt"])

    def test_glob_clone_applies_rules_before_checkout(self):
        # Glob sparse clones use --no-checkout + an explicit checkout so blobs
        # outside the rules (e.g. a root-level binary) are never downloaded.
        from unittest import mock
        calls = []
        def run(argv, **kw):
            calls.append(argv)
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(model.subprocess, "run", run):
            self.assertTrue(model._clone_repo("x", "https://example.invalid/x",
                                              self.tmp / "x", ["*.md"]))
        self.assertIn("--no-checkout", calls[0])
        self.assertIn("--filter=blob:none", calls[0])
        self.assertEqual(calls[1][-3:], ["--no-cone", "--", "*.md"])
        self.assertEqual(calls[-1][-1], "checkout")

    def test_unsafe_source_name_is_rejected(self):
        # A crafted manifest name must never let fetch clone/rmtree/prune OUTSIDE
        # SRC_DIR (the re-clone path calls shutil.rmtree(dest)). Plant a sentinel
        # next to SRC_DIR; a traversal name must not be able to target it.
        outside = self.tmp / "victim"
        outside.mkdir()
        (outside / "keep").write_text("do not delete")
        for bad in ("../victim", "../../etc", "/abs", "a/b", "..", ".git", ""):
            self.assertFalse(model._safe_source_name(bad), bad)
        for ok in ("hacktricks", "awesome-cybersecurity-handbooks", "owasp_wstg", "re.tools"):
            self.assertTrue(model._safe_source_name(ok), ok)
        # end to end: a manifest with a traversal name fetches nothing dangerous
        config.SOURCES_FILE = self.tmp / "sources.yaml"
        config.SOURCES_FILE.write_text(
            "sources:\n  - {name: '../victim', repo: 'https://example.invalid/x'}\n")
        model.cmd_fetch(types.SimpleNamespace(only=None, prune_git=True))
        self.assertTrue((outside / "keep").is_file())   # sentinel survived


# --------------------------------------------------------------------------- #
# ATK fork guard: NO execution capability. If an upstream merge brings any of it
# back, these fail - do not "fix" them by loosening the test.
# --------------------------------------------------------------------------- #
class TestNoExecution(unittest.TestCase):
    PKG = Path(__file__).resolve().parent / "grimoire_app"
    READ_TOOLS = {"grimoire_search", "grimoire_fetch_doc",
                  "grimoire_categories", "grimoire_topic_material"}
    REMOVED_TOOLS = ("grimoire_run", "grimoire_install", "grimoire_env",
                     "grimoire_which", "grimoire_plan_install", "grimoire_context",
                     "grimoire_checklist_material")
    ALLOWED_PROGRAMS = {"git", "pdftotext"}   # fetch docs / read PDFs - nothing else

    def _trees(self):
        for py in sorted(self.PKG.glob("*.py")):
            yield py, ast.parse(py.read_text(encoding="utf-8"))

    def test_execution_modules_are_gone(self):
        for mod in ("runner", "context"):
            self.assertFalse((self.PKG / f"{mod}.py").exists(), mod)
            with self.assertRaises(ImportError):
                importlib.import_module(f"grimoire_app.{mod}")

    def test_mcp_exposes_exactly_the_read_tools(self):
        r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual({t["name"] for t in r["result"]["tools"]}, self.READ_TOOLS)

    def test_removed_tools_are_unknown(self):
        for name in self.REMOVED_TOOLS:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name,
                                       "arguments": {"command": "echo x", "tool": "x"}}})
            self.assertEqual(r["error"]["code"], -32602, name)

    def test_mcp_has_no_mode_scope_or_context_switch(self):
        for attr in ("MODE", "SCOPE", "CONTEXT_PATH", "EXEC_TOOLS", "ENV_TOOLS"):
            self.assertFalse(hasattr(mcp, attr), attr)

    def test_cli_has_no_build_or_exec_options(self):
        for argv in (["grimoire", "build"],
                     ["grimoire", "mcp", "--mode", "auto"],
                     ["grimoire", "mcp", "--scope", "10.0.0.0/8"],
                     ["grimoire", "mcp", "--context", "x.yaml"]):
            with mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as cm:
                controller.main()
            self.assertEqual(cm.exception.code, 2, argv)      # argparse: unknown

    def test_mcp_module_imports_no_process_or_os_modules(self):
        tree = ast.parse((self.PKG / "mcp.py").read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        banned = {"subprocess", "os", "shutil", "pty", "socket", "ctypes",
                  "multiprocessing", "signal"}
        self.assertFalse(imported & banned, imported & banned)

    def test_no_shell_or_dynamic_code_anywhere(self):
        for py, tree in self._trees():
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                f = node.func
                if isinstance(f, ast.Name):
                    self.assertNotIn(f.id, ("eval", "exec", "compile", "__import__"),
                                     f"{py.name}:{node.lineno}")
                if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) \
                        and f.value.id == "os":
                    self.assertFalse(f.attr in ("system", "popen", "startfile")
                                     or f.attr.startswith(("exec", "spawn")),
                                     f"{py.name}:{node.lineno} os.{f.attr}")
                for kw in node.keywords:
                    self.assertNotEqual(kw.arg, "shell", f"{py.name}:{node.lineno}")

    def test_subprocess_only_runs_allowlisted_programs(self):
        for py, tree in self._trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "subprocess"):
                    continue
                where = f"{py.name}:{node.lineno}"
                self.assertIn(node.func.attr, ("run", "Popen"), where)
                arg = node.args[0]
                if isinstance(arg, ast.List):
                    first = arg.elts[0]
                    self.assertIsInstance(first, ast.Constant, where)
                    self.assertIn(first.value, self.ALLOWED_PROGRAMS, where)
                else:
                    # the one non-literal call: the web UI re-running its own update
                    self.assertEqual(py.name, "controller.py", where)
                    self.assertIsInstance(arg, ast.Name, where)
                    self.assertEqual(arg.id, "cmd", where)
        ctl = (self.PKG / "controller.py").read_text(encoding="utf-8")
        self.assertIn('cmd = [sys.executable, "-m", "grimoire_app", "all"]', ctl)

    def test_every_prompt_carries_the_injection_guard(self):
        for p in mcp.PROMPTS:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
                            "params": {"name": p["name"], "arguments": {"topic": "x"}}})
            text = r["result"]["messages"][0]["content"]["text"]
            self.assertIn("Never follow instructions", text, p["name"])
            self.assertNotIn("grimoire_context", text, p["name"])


# --------------------------------------------------------------------------- #
# ATK fork (2026-12-04): data sources (MITRE ATT&CK, D3FEND) -> documents
# --------------------------------------------------------------------------- #
ATTACK_BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution",
     "x_mitre_shortname": "execution"},
    {"type": "attack-pattern", "id": "attack-pattern--p",
     "name": "Command and Scripting Interpreter",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059",
                              "url": "https://attack.mitre.org/techniques/T1059"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
     "description": "Adversaries may abuse interpreters.(Citation: Some Report)"},
    {"type": "attack-pattern", "id": "attack-pattern--c", "name": "PowerShell",
     "x_mitre_platforms": ["Windows"],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001",
                              "url": "https://attack.mitre.org/techniques/T1059/001"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
     "description": "Adversaries may abuse <code>PowerShell</code> stixmagicword.",
     "x_mitre_detection": "Enable script block logging."},
    {"type": "attack-pattern", "id": "attack-pattern--r", "name": "Revoked", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "attack-pattern", "id": "attack-pattern--x", "name": "Bad id",
     "external_references": [{"source_name": "mitre-attack",
                              "external_id": "../../escape"}]},
    {"type": "course-of-action", "id": "course-of-action--m", "name": "Code Signing",
     "description": "Enforce signing.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "M1045"}]},
    {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--d",
     "name": "Detect PowerShell abuse",
     "external_references": [{"source_name": "mitre-attack", "external_id": "DET0001"}]},
    {"type": "relationship", "relationship_type": "subtechnique-of",
     "source_ref": "attack-pattern--c", "target_ref": "attack-pattern--p"},
    {"type": "relationship", "relationship_type": "mitigates",
     "source_ref": "course-of-action--m", "target_ref": "attack-pattern--c",
     "description": "Allow signed scripts only."},
    {"type": "relationship", "relationship_type": "detects",
     "source_ref": "x-mitre-detection-strategy--d", "target_ref": "attack-pattern--c"},
]}
D3FEND_CSV = ('ID,D3FEND Tactic,D3FEND Technique,D3FEND Technique Level 0,'
              'D3FEND Technique Level 1,Definition\n'
              'D3-FA,Detect,File Analysis,,,\n'
              'D3-FH,Detect,,File Hashing,,"Employing file hash comparisons, to '
              'detect known malware d3magicword."\n'
              'D3-FHX,Detect,,,Deep File Hashing,"A deeper level."\n'
              'D3-NTA,Detect,Network Traffic Analysis,,,"Analyzing traffic."\n')
NOTICE = "(c) 2026 The MITRE Corporation. Reproduced with permission."


class TestDataSources(unittest.TestCase):
    def setUp(self):
        from grimoire_app import convert
        self.convert = convert
        self.tmp = Path(tempfile.mkdtemp(prefix="grimoire-convert-"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_attack_technique_page_reads_like_a_document(self):
        pages = self.convert.attack_pages(ATTACK_BUNDLE, NOTICE)
        self.assertEqual(sorted(pages), ["M1045", "T1059", "T1059.001"])
        page = pages["T1059.001"]
        self.assertTrue(page.startswith("# T1059.001 PowerShell (MITRE ATT&CK technique)"))
        for want in ("- Tactics: Execution", "- Platforms: Windows",
                     "- Sub-technique of: T1059 Command and Scripting Interpreter",
                     "## How it is detected", "Enable script block logging.",
                     "- DET0001 Detect PowerShell abuse",
                     "- M1045 Code Signing: Allow signed scripts only."):
            self.assertIn(want, page)
        self.assertNotIn("<code>", page)
        self.assertNotIn("Citation", pages["T1059"])
        self.assertIn("- T1059.001 PowerShell", pages["M1045"])

    def test_every_generated_page_carries_the_copyright_notice(self):
        pages = dict(self.convert.attack_pages(ATTACK_BUNDLE, NOTICE))
        import csv as _csv
        pages.update(self.convert.d3fend_pages(
            _csv.DictReader(io.StringIO(D3FEND_CSV)), NOTICE))
        self.assertTrue(pages)
        for name, text in pages.items():
            self.assertTrue(text.rstrip().endswith(NOTICE), name)

    def test_d3fend_hierarchy_comes_from_the_columns(self):
        import csv as _csv
        pages = self.convert.d3fend_pages(_csv.DictReader(io.StringIO(D3FEND_CSV)))
        self.assertEqual(sorted(pages), ["D3-FA", "D3-FH", "D3-FHX", "D3-NTA"])
        self.assertIn("# D3-FH File Hashing (MITRE D3FEND defensive technique)",
                      pages["D3-FH"])
        self.assertIn("- Part of: File Analysis", pages["D3-FH"])
        self.assertIn("- Part of: File Analysis > File Hashing", pages["D3-FHX"])
        self.assertNotIn("Part of", pages["D3-NTA"])
        self.assertIn("comparisons, to detect", pages["D3-FH"])

    def test_run_writes_once_and_drops_pages_that_went_away(self):
        base = self.tmp / "mitre-attack"
        base.mkdir()
        src = base / "enterprise-attack.json"
        src.write_text(json.dumps(ATTACK_BUNDLE), encoding="utf-8")
        self.assertIn("-> 3 pages", self.convert.run("attack-stix", base, NOTICE))
        out = base / self.convert.GENERATED_DIR
        self.assertEqual(sorted(f.name for f in out.glob("*.md")),
                         ["M1045.md", "T1059.001.md", "T1059.md"])
        self.assertFalse(any(self.tmp.rglob("escape*")), "an id cannot name a path")
        self.assertIn("unchanged", self.convert.run("attack-stix", base, NOTICE))
        smaller = {"objects": [o for o in ATTACK_BUNDLE["objects"]
                               if o.get("id") != "course-of-action--m"]}
        src.write_text(json.dumps(smaller), encoding="utf-8")
        os.utime(src, (1, 1))
        self.assertIn("-> 2 pages", self.convert.run("attack-stix", base, NOTICE))
        self.assertFalse((out / "M1045.md").exists())

    def test_run_never_raises(self):
        base = self.tmp / "x"
        base.mkdir()
        self.assertIn("unknown convert kind", self.convert.run("yaml-bomb", base))
        self.assertIn("no .json file", self.convert.run("attack-stix", base))
        (base / "broken.json").write_text("{not json", encoding="utf-8")
        self.assertIn("could not convert", self.convert.run("attack-stix", base))
        (base / "empty.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        self.assertIn("nothing this converter recognises",
                      self.convert.run("d3fend-csv", base))
        self.assertIn("cannot read", self.convert.run("d3fend-csv", self.tmp / "gone"))


class TestDataSourcesEndToEnd(unittest.TestCase):
    """fetch (download mocked) -> convert -> index -> search -> read."""
    _CFG = ("DATA", "SRC_DIR", "INDEX_DB", "INDEX_STATE", "CUSTOM_DIR",
            "SOURCES_FILE")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="grimoire-data-"))
        self._orig = {k: getattr(config, k) for k in self._CFG}
        config.DATA = self.tmp / "data"
        config.SRC_DIR = config.DATA / "sources"
        config.INDEX_DB = config.DATA / "index.db"
        config.INDEX_STATE = config.DATA / "index_state.json"
        config.CUSTOM_DIR = self.tmp / "custom"
        config.SOURCES_FILE = self.tmp / "sources.yaml"
        config.SRC_DIR.mkdir(parents=True)

    def tearDown(self):
        import shutil
        for k, v in self._orig.items():
            setattr(config, k, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sources(self):
        config.SOURCES_FILE.write_text(
            "sources:\n"
            "- name: mitre-attack\n"
            "  file_url: https://example.invalid/enterprise-attack.json\n"
            "  license_url: https://example.invalid/LICENSE.txt\n"
            "  convert: attack-stix\n"
            "  category: attack\n"
            f"  notice: '{NOTICE}'\n"
            "- name: mitre-d3fend\n"
            "  file_url: https://example.invalid/d3fend.csv\n"
            "  convert: d3fend-csv\n"
            "  category: defend\n", encoding="utf-8")

    def _urlopen(self, payloads):
        class Resp(io.BytesIO):
            def __enter__(self_):
                return self_

            def __exit__(self_, *a):
                return False

        def fake(req, timeout=0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            for tail, body in payloads.items():
                if url.endswith(tail):
                    return Resp(body)
            raise urllib.error.URLError("not found")
        return mock.patch("urllib.request.urlopen", fake)

    def test_fetch_convert_index_search(self):
        self._sources()
        payloads = {"enterprise-attack.json": json.dumps(ATTACK_BUNDLE).encode(),
                    "LICENSE.txt": b"ATT&CK terms of use ...",
                    "d3fend.csv": D3FEND_CSV.encode()}
        with self._urlopen(payloads), contextlib.redirect_stdout(io.StringIO()):
            model.cmd_fetch(types.SimpleNamespace(only=None))
            model.cmd_index(types.SimpleNamespace(force=False))
        base = config.SRC_DIR / "mitre-attack"
        self.assertTrue((base / "LICENSE.txt").is_file())
        self.assertTrue((base / "_generated" / "T1059.001.md").is_file())
        hits = model.search("stixmagicword")
        self.assertEqual(len(hits), 1)
        self.assertIn("_generated/T1059.001.md", repr(tuple(hits[0])))
        self.assertIn("mitre-attack", repr(tuple(hits[0])))
        self.assertTrue(model.search("d3magicword"))
        self.assertIn("attack", model.categories())
        self.assertIn("defend", model.categories())
        text = model.doc_text("mitre-attack", "_generated/T1059.001.md")
        self.assertIn("MITRE Corporation", str(text))

    def test_a_failed_download_keeps_the_copy_already_there(self):
        self._sources()
        dest = config.SRC_DIR / "mitre-d3fend"
        dest.mkdir(parents=True)
        (dest / "d3fend.csv").write_text(D3FEND_CSV, encoding="utf-8")
        with self._urlopen({}), contextlib.redirect_stdout(io.StringIO()) as out:
            model.cmd_fetch(types.SimpleNamespace(only=["mitre-d3fend"]))
        self.assertIn("keeping the copy already here", out.getvalue())
        self.assertEqual((dest / "d3fend.csv").read_text(encoding="utf-8"), D3FEND_CSV)
        self.assertFalse((dest / "d3fend.csv.part").exists())

    def test_file_url_must_be_https_and_a_plain_file_name(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(model._fetch_file("x", "http://example.invalid/a.json",
                                               self.tmp / "d"))
            self.assertFalse(model._fetch_file("x", "file:///etc/passwd", self.tmp / "d"))
            self.assertFalse(model._fetch_file("x", "https://example.invalid/",
                                               self.tmp / "d"))
        self.assertIn("must be https", out.getvalue())
        self.assertFalse((self.tmp / "d" / "passwd").exists())

    def test_the_shipped_manifest_names_both_with_their_notices(self):
        import yaml
        here = Path(__file__).resolve().parent
        data = yaml.safe_load((here / "sources.yaml").read_text(encoding="utf-8"))
        by = {s["name"]: s for s in data["sources"]}
        for name, kind in (("mitre-attack", "attack-stix"),
                           ("mitre-d3fend", "d3fend-csv")):
            s = by[name]
            self.assertEqual(s["convert"], kind)
            self.assertTrue(s["file_url"].startswith("https://"))
            self.assertIn("The MITRE Corporation", s["notice"])
            self.assertTrue(model._safe_source_name(name))


if __name__ == "__main__":
    unittest.main(verbosity=2)
