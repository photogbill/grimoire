# SPDX-License-Identifier: MIT
"""Turn structured reference DATA into readable documents the index can hold.

ATK fork addition (2026-12-04). Two of the most useful defensive references
are not published as documents: MITRE ATT&CK is a STIX 2.1 JSON bundle and
MITRE D3FEND's technique list is a CSV. A source in sources.yaml that says
``convert: attack-stix`` or ``convert: d3fend-csv`` has its downloaded file
rewritten here as one small markdown page per technique, in the source's
``_generated`` folder, and those pages are indexed like any other document.

This is a pure text transformation: it reads one file and writes markdown.
It starts no process, opens no socket and evaluates nothing — the fork's
no-execution guarantee holds (``TestNoExecution`` walks this file too).

LICENCES (read 2026-12-04). ATT&CK and D3FEND are both published by The
MITRE Corporation under terms of use that grant a royalty-free licence for
research, development and commercial purposes, and require every copy to
carry MITRE's copyright designation and the licence. So every generated
page ends with the source's ``notice`` (from sources.yaml), and the licence
text itself is fetched beside the data (``license_url``).

A page is regenerated only when the input file (or this converter) changed.
"""
import csv
import json
import re
from pathlib import Path

GENERATED_DIR = "_generated"
STAMP = ".converted"
VERSION = "1"

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_TAG = re.compile(r"</?(?:code|br|p|b|i|em|strong|span|sub|sup)[^>]*>", re.I)
_SPACES = re.compile(r"[ \t]+")
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,40}$")


def _clean(text) -> str:
    """Third-party prose as plain markdown text: citations and inline HTML
    tags dropped, runs of spaces collapsed, paragraphs kept."""
    s = _TAG.sub("", _CITATION.sub("", str(text or "")))
    lines = [_SPACES.sub(" ", ln).strip() for ln in s.replace("\r", "").split("\n")]
    out, blank = [], False
    for ln in lines:
        if not ln:
            blank = bool(out)
            continue
        if blank:
            out.append("")
        out.append(ln)
        blank = False
    return "\n".join(out).strip()


def _one_line(text, limit=400) -> str:
    s = " ".join(_clean(text).split())
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0] + " ..."


def _footer(notice: str) -> str:
    notice = " ".join(str(notice or "").split())
    return ("\n\n---\n" + notice + "\n") if notice else "\n"


def _stamp_value(src: Path, kind: str, notice: str) -> str:
    st = src.stat()
    return f"{VERSION}|{kind}|{src.name}|{st.st_size}|{int(st.st_mtime)}|{notice}"


def _write_set(out_dir: Path, pages: dict) -> int:
    """Replace the generated set: write every page, then remove pages that
    are no longer produced (a technique that was revoked upstream)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    keep = set()
    for name, text in pages.items():
        if not _SAFE_ID.match(name):
            continue
        f = out_dir / f"{name}.md"
        f.write_text(text, encoding="utf-8", newline="\n")
        keep.add(f.name)
    for old in out_dir.glob("*.md"):
        if old.name not in keep:
            try:
                old.unlink()
            except OSError:
                pass
    return len(keep)


# --------------------------------------------------------------------------- #
# MITRE ATT&CK (STIX 2.1 bundle)
# --------------------------------------------------------------------------- #
def _ext_id(obj) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("source_name", "")).startswith("mitre") \
                and ref.get("external_id"):
            return str(ref["external_id"])
    return ""


def _ext_url(obj) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("source_name", "")).startswith("mitre") \
                and str(ref.get("url", "")).startswith("https://"):
            return str(ref["url"])
    return ""


def _live(obj) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def attack_pages(bundle: dict, notice: str = "") -> dict:
    """{file stem: markdown} for every live technique and mitigation."""
    objects = [o for o in (bundle.get("objects") or []) if isinstance(o, dict)]
    by_id = {o.get("id"): o for o in objects if o.get("id")}
    tactic_name = {o.get("x_mitre_shortname"): o.get("name") for o in objects
                   if o.get("type") == "x-mitre-tactic"}
    mitigates, detects, parent, mitigated_by_m = {}, {}, {}, {}
    for r in objects:
        if r.get("type") != "relationship" or not _live(r):
            continue
        src, dst, kind = r.get("source_ref"), r.get("target_ref"), r.get("relationship_type")
        if kind == "mitigates":
            mitigates.setdefault(dst, []).append((src, r.get("description")))
            mitigated_by_m.setdefault(src, []).append(dst)
        elif kind == "detects":
            detects.setdefault(dst, []).append((src, r.get("description")))
        elif kind == "subtechnique-of":
            parent[src] = dst
    foot = _footer(notice)
    pages = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or not _live(o):
            continue
        tid = _ext_id(o)
        if not _SAFE_ID.match(tid):
            continue
        name = _one_line(o.get("name"), 120)
        lines = [f"# {tid} {name} (MITRE ATT&CK technique)", ""]
        tactics = [tactic_name.get(p.get("phase_name")) or
                   str(p.get("phase_name", "")).replace("-", " ").title()
                   for p in o.get("kill_chain_phases") or [] if isinstance(p, dict)]
        if tactics:
            lines.append("- Tactics: " + ", ".join(t for t in tactics if t))
        plats = [str(p) for p in o.get("x_mitre_platforms") or []]
        if plats:
            lines.append("- Platforms: " + ", ".join(plats))
        par = by_id.get(parent.get(o.get("id")))
        if par:
            lines.append(f"- Sub-technique of: {_ext_id(par)} {_one_line(par.get('name'), 120)}")
        url = _ext_url(o)
        if url:
            lines.append(f"- Source: {url}")
        desc = _clean(o.get("description"))
        if desc:
            lines += ["", "## What it is", "", desc]
        det = []
        if _clean(o.get("x_mitre_detection")):
            det.append(_clean(o.get("x_mitre_detection")))
        for src, rdesc in detects.get(o.get("id"), []):
            d = by_id.get(src) or {}
            if not _live(d):
                continue
            label = " ".join(x for x in (_ext_id(d), _one_line(d.get("name"), 120)) if x)
            text = _one_line(rdesc or d.get("description"), 600)
            if label or text:
                det.append("- " + (f"{label}: {text}" if label and text else label or text))
        if det:
            lines += ["", "## How it is detected", ""] + det
        mit = []
        for src, rdesc in mitigates.get(o.get("id"), []):
            m = by_id.get(src) or {}
            if m.get("type") != "course-of-action" or not _live(m):
                continue
            label = " ".join(x for x in (_ext_id(m), _one_line(m.get("name"), 120)) if x)
            text = _one_line(rdesc or m.get("description"), 600)
            mit.append("- " + (f"{label}: {text}" if text else label))
        if mit:
            lines += ["", "## What to do about it (mitigations)", ""] + sorted(mit)
        pages[tid] = "\n".join(lines) + foot
    for o in objects:
        if o.get("type") != "course-of-action" or not _live(o):
            continue
        mid = _ext_id(o)
        if not _SAFE_ID.match(mid) or mid in pages or not mid.upper().startswith("M"):
            continue
        lines = [f"# {mid} {_one_line(o.get('name'), 120)} (MITRE ATT&CK mitigation)", ""]
        url = _ext_url(o)
        if url:
            lines.append(f"- Source: {url}")
        desc = _clean(o.get("description"))
        if desc:
            lines += ["", "## What it is", "", desc]
        covered = sorted({f"{_ext_id(by_id[t])} {_one_line(by_id[t].get('name'), 120)}"
                          for t in mitigated_by_m.get(o.get("id"), [])
                          if t in by_id and _live(by_id[t]) and _ext_id(by_id[t])})
        if covered:
            lines += ["", "## Techniques it addresses", ""] + [f"- {c}" for c in covered]
        pages[mid] = "\n".join(lines) + foot
    return pages


# --------------------------------------------------------------------------- #
# MITRE D3FEND (the published techniques CSV)
# --------------------------------------------------------------------------- #
_LEVELS = ("D3FEND Technique", "D3FEND Technique Level 0", "D3FEND Technique Level 1")


def d3fend_pages(rows, notice: str = "") -> dict:
    """{file stem: markdown} from the rows of d3fend.csv. The CSV writes the
    hierarchy by column: a technique's name sits in the column of its depth,
    under the last row that named the level above it."""
    foot = _footer(notice)
    pages, trail = {}, [None, None, None]
    for row in rows:
        did = str(row.get("ID") or "").strip()
        depth = next((i for i, col in enumerate(_LEVELS)
                      if str(row.get(col) or "").strip()), None)
        if depth is None or not _SAFE_ID.match(did):
            continue
        name = _one_line(row[_LEVELS[depth]], 120)
        trail[depth] = name
        for deeper in range(depth + 1, len(trail)):
            trail[deeper] = None
        lines = [f"# {did} {name} (MITRE D3FEND defensive technique)", ""]
        tactic = _one_line(row.get("D3FEND Tactic"), 60)
        if tactic:
            lines.append(f"- Defensive tactic: {tactic}")
        above = [t for t in trail[:depth] if t]
        if above:
            lines.append("- Part of: " + " > ".join(above))
        lines.append("- Source: https://d3fend.mitre.org/")
        definition = _clean(row.get("Definition"))
        if definition:
            lines += ["", "## What it is", "", definition]
        pages[did] = "\n".join(lines) + foot
    return pages


# --------------------------------------------------------------------------- #
# the one entry point the indexer calls
# --------------------------------------------------------------------------- #
KINDS = {"attack-stix": ".json", "d3fend-csv": ".csv"}


def run(kind: str, base: Path, notice: str = "") -> str:
    """Convert the newest matching file in `base` into `base/_generated`.
    Returns a line for the log. Never raises: a source that cannot be
    converted is reported and simply has no documents."""
    ext = KINDS.get(kind)
    if ext is None:
        return f"unknown convert kind {kind!r} (known: {', '.join(sorted(KINDS))})"
    try:
        files = sorted((f for f in base.iterdir()
                        if f.is_file() and f.suffix.lower() == ext),
                       key=lambda f: f.stat().st_mtime)
    except OSError as e:
        return f"cannot read {base} ({e})"
    if not files:
        return f"no {ext} file to convert yet (run fetch)"
    src, out_dir = files[-1], base / GENERATED_DIR
    stamp = out_dir / STAMP
    try:
        want = _stamp_value(src, kind, notice)
        if stamp.is_file() and stamp.read_text(encoding="utf-8") == want:
            return f"{src.name} unchanged, pages kept"
        if kind == "attack-stix":
            with src.open("r", encoding="utf-8") as fh:
                pages = attack_pages(json.load(fh), notice)
        else:
            with src.open("r", encoding="utf-8-sig", newline="") as fh:
                pages = d3fend_pages(csv.DictReader(fh), notice)
        if not pages:
            return f"{src.name} held nothing this converter recognises"
        n = _write_set(out_dir, pages)
        stamp.write_text(want, encoding="utf-8")
        return f"{src.name} -> {n} pages"
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return f"could not convert {src.name} ({type(e).__name__}: {e})"
