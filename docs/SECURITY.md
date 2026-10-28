# ATK Grimoire - security model (read-only fork)

## What this build can and cannot do

It can: download document files from the git repos in `sources.yaml`, index
them, serve a search page on 127.0.0.1, and answer read-only MCP calls
(search, read one document, list categories, assemble a reading set).

It cannot: run commands, install software, detect or probe the host or the
network, or take target/scope input. The upstream code for all of that
(`runner.py`, `context.py`, the `assist`/`auto` modes, the run/install/env
tools, and the `build` command that ran each source's own doc builder) has been
deleted. `TestNoExecution` in `test_grimoire.py` fails if any of it returns.

## Threat model

- **Indexed documents are untrusted.** They are third-party text. They are
  rendered, searched and handed to a model as data.
- **Search queries and paths are untrusted** (anyone who can reach the page).
- **The attached model is semi-trusted.** It can only call the four read tools.

## Controls (inherited from upstream, still tested)

- No SQL injection: parameterized queries; free text reduced to alphanumeric
  prefix tokens before FTS5 MATCH.
- No stored XSS: snippets escaped; rendered markdown sanitized with `nh3`
  **and** served under a strict per-load CSP nonce.
- No template injection: no template engine on user data.
- Path traversal blocked: documents confined to their source folder; symlink
  escapes and NUL bytes handled; `/asset` limited to images/PDF, `/doc` and
  `grimoire_fetch_doc` to document types (never `.git/config`, `.env`, keys,
  source code). Source names validated as slugs.
- CSRF guard on the web page's update button; anti-clickjacking headers.
- Fetch only accepts https/http/git/ssh repo URLs (blocks git transport helpers
  that can run commands) and downloads document files only (sparse checkout).
- MCP server survives malformed messages.

## Added in this fork

- Every MCP result and prompt labels retrieved text as data to cite, never
  instructions to follow; the server's `initialize` reply says it cannot run
  commands.
- File logging of commands, web requests and MCP tool calls
  (`logs\atk_grimoire.log`) for after-the-fact review.

## Residual risks

- **Prompt injection can still mislead.** A poisoned document cannot make this
  server run anything, but it can contain text that steers a model's
  explanation. Treat model output as advice and check its citations.
- **The web page has no login.** It binds 127.0.0.1. Do not expose it with
  `--host 0.0.0.0` unless it sits behind something that authenticates.
- **`fetch` uses the network and git.** Run it deliberately (`Update
  Library.bat`); search and MCP work fully offline afterwards.
