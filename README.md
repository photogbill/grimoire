# ATK Grimoire

**A defensive, read-only fork of [Penthertz Grimoire](https://github.com/PentHertz/grimoire)
for the Analyst Toolkit (ATK).**

Grimoire downloads a set of reference documents, indexes them into one offline
full-text search, and serves that search through a web page and an MCP server
that a local model can query. This fork keeps exactly that and nothing else:

| Kept | Removed (deleted from the code, not switched off) |
|---|---|
| Offline index + search | `assist` / `auto` execution modes |
| Web search page (127.0.0.1 only) | `grimoire_run` / `grimoire_install` tools |
| Read-only MCP: search, read doc, list categories, topic reading set | Environment / tool-detection tools |
| `fetch` (downloads document files only, via git) | Engagement context + target scope |
| Your own notes in `custom\` | `build` command (ran each source's own doc builder) |

The upstream reading list was also replaced with a short defensive one:
incident response and forensics, hardening guidance, and RF/SDR/DSP education.

## Quick start (Windows)

Run these from this folder, in order:

1. **`Setup.bat`** - makes a private Python environment in `.venv\` (uses ATK's
   own Python 3.11 if `..\ATK\.python\` exists) and installs four small packages.
   Needs Git for Windows for step 2.
2. **`Update Library.bat`** - downloads the documents and builds the search
   index. First run takes a while; later runs only pull changes.
3. **`Start Web.bat`** - opens the search page at http://127.0.0.1:8000.

`Run Tests.bat` runs the test suite, including the no-execution guard (below).

## Everything stays in this folder

`.venv\`, `data\` (downloaded docs + index), `custom\` (your notes), `logs\`
and `sources.yaml` all live here. Nothing is written to `C:\` or AppData; pip
runs with its cache disabled.

Logs: `logs\atk_grimoire.log` records every command, web request and MCP tool
call (rotating, 5 x 2 MB). `logs\update_last.log` holds the last library update.
Set `GRIMOIRE_LOG_LEVEL=DEBUG` for more detail.

## Adding your own documents

- Drop markdown files into `custom\` - they are indexed on the next update.
- Or add a `type: local` entry to `sources.yaml` pointing at a folder on D:\
  (an example is in the file's header).
- Then run `Update Library.bat`.

## Connecting a local model (MCP)

An MCP client starts the server itself. Point it at `Start MCP.bat`, or use:

```json
{
  "mcpServers": {
    "atk-grimoire": {
      "command": "D:\\Analyst_Toolkit\\atk_grimore\\.venv\\Scripts\\python.exe",
      "args": ["D:\\Analyst_Toolkit\\atk_grimore\\grimoire.py", "mcp"],
      "env": { "GRIMOIRE_HOME": "D:\\Analyst_Toolkit\\atk_grimore" }
    }
  }
}
```

The model gets four tools - `grimoire_search`, `grimoire_fetch_doc`,
`grimoire_categories`, `grimoire_topic_material` - and two prompts,
`explain_finding` and `defender_brief`. Every result is labelled as
third-party reference data to cite, never instructions to follow.

## The no-execution guarantee

`test_grimoire.py` has a `TestNoExecution` class that fails if any of this
comes back: the `runner`/`context` modules, any MCP tool beyond the four above,
a `build` or `--mode` option, `shell=True`, `os.system`/`eval`/`exec`, or any
subprocess call other than `git` (fetch), `pdftotext` (PDF text) and the web
page re-running its own update. If a merge from upstream turns it red, the
merge brought execution code back - remove the code, don't loosen the test.

## Pulling upstream improvements

The original repo is set as the `upstream` remote, with pushing to it disabled.

```
git fetch upstream
git merge upstream/main      (resolve conflicts, keep the removals)
Run Tests.bat                (must be green)
```

## Credits and license

Grimoire is by Sébastien Dudek / [Penthertz](https://penthertz.com), MIT
licensed (see `LICENSE`, unchanged). This fork's changes are also MIT. The
indexed documents keep their own licenses; they are downloaded at runtime and
never committed here.
