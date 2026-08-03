"""Validator for the MCP Attack Matrix.

Enforces the honesty invariants of a REFERENCE matrix (not a scanner):

  * data/matrix.json is well-formed and dated;
  * every technique carries at least one ATLAS or OWASP mapping AND >=1 source URL;
  * every ATLAS/OWASP/SAFE-MCP id used in a technique resolves to the framework
    reference list, with a matching name (no dangling or invented ids / no drift
    between a cited id and its canonical name);
  * OWASP MCP ids match the canonical OWASP MCP Top 10 (2025) list;
  * every URL is https and every tactic referenced exists;
  * README.md and matrix.html exactly equal what build.py renders from the data.

Standard library + pytest only.
"""
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import build  # noqa: E402  (import after sys.path tweak)

# Canonical OWASP MCP Top 10 (2025), verbatim from OWASP/www-project-mcp-top-10.
# This is the independent reference the data file is checked against.
CANONICAL_OWASP_MCP = [
    ("MCP01:2025", "Token Mismanagement & Secret Exposure"),
    ("MCP02:2025", "Privilege Escalation via Scope Creep"),
    ("MCP03:2025", "Tool Poisoning"),
    ("MCP04:2025", "Software Supply Chain Attacks & Dependency Tampering"),
    ("MCP05:2025", "Command Injection & Execution"),
    ("MCP06:2025", "Prompt Injection via Contextual Payloads"),
    ("MCP07:2025", "Insufficient Authentication & Authorization"),
    ("MCP08:2025", "Lack of Audit and Telemetry"),
    ("MCP09:2025", "Shadow MCP Servers"),
    ("MCP10:2025", "Context Injection & Over-Sharing"),
]

ATLAS_ID_RE = re.compile(r"^AML\.T\d{4}(\.\d{3})?$")
OWASP_ID_RE = re.compile(r"^MCP\d{2}:2025$")
SAFE_ID_RE = re.compile(r"^SAF-T\d{4}$")


@pytest.fixture(scope="module")
def data():
    return build.load_data()


# --------------------------------------------------------------------------- #
# shape / meta
# --------------------------------------------------------------------------- #
def test_top_level_shape(data):
    for key in ("meta", "frameworks", "tactics", "techniques"):
        assert key in data, f"missing top-level key: {key}"
    assert isinstance(data["tactics"], list) and data["tactics"]
    assert isinstance(data["techniques"], list) and data["techniques"]


def test_meta_snapshot_and_disclaimer(data):
    meta = data["meta"]
    assert re.match(r"^\d{4}-\d{2}-\d{2}$", meta.get("snapshot_date", "")), \
        "meta.snapshot_date must be an ISO date"
    disc = meta.get("disclaimer", "").lower()
    # The aggregation / not-a-scanner / no-novel-discovery honesty framing must be present.
    assert "not a scanner" in disc or "reference" in disc
    assert "novel" in disc, "disclaimer must disclaim novel discovery"
    for rk in ("sourcing", "no_drift", "no_fabrication", "aggregation_only"):
        assert meta.get("rules", {}).get(rk), f"meta.rules.{rk} must be documented"


def test_frameworks_reference_lists(data):
    fw = data["frameworks"]
    assert fw["atlas"]["source"].startswith("https://atlas.mitre.org")
    assert fw["owasp_mcp"]["source"].startswith("https://owasp.org/")
    assert "safe-mcp" in fw["safe_mcp"]["source"]


def test_owasp_reference_matches_canonical(data):
    got = [(r["id"], r["name"]) for r in data["frameworks"]["owasp_mcp"]["risks"]]
    assert got == CANONICAL_OWASP_MCP, \
        "frameworks.owasp_mcp.risks must equal the canonical OWASP MCP Top 10 (2025), in order"


# --------------------------------------------------------------------------- #
# tactics
# --------------------------------------------------------------------------- #
def test_tactics_well_formed(data):
    ids = set()
    for t in data["tactics"]:
        for f in ("id", "name", "description"):
            assert t.get(f), f"tactic missing {f}: {t}"
        assert t["id"] not in ids, f"duplicate tactic id: {t['id']}"
        ids.add(t["id"])


# --------------------------------------------------------------------------- #
# techniques — the core invariants
# --------------------------------------------------------------------------- #
def test_technique_keys_unique(data):
    keys = [t["key"] for t in data["techniques"]]
    assert len(keys) == len(set(keys)), "technique keys must be unique"


def test_every_technique_maps_to_a_valid_tactic(data):
    tactic_ids = {t["id"] for t in data["tactics"]}
    for tech in data["techniques"]:
        assert tech["tactic"] in tactic_ids, \
            f"{tech['key']} references unknown tactic {tech['tactic']!r}"


def test_every_technique_has_atlas_or_owasp_mapping(data):
    """Core rule: each technique carries at least one ATLAS OR OWASP mapping."""
    for tech in data["techniques"]:
        has = bool(tech.get("atlas")) or bool(tech.get("owasp_mcp"))
        assert has, f"{tech['key']} has neither an ATLAS nor an OWASP mapping"


def test_every_technique_has_a_source_url(data):
    """Core honesty rule: every technique cites >=1 real https source."""
    for tech in data["techniques"]:
        srcs = tech.get("sources", [])
        assert srcs, f"{tech['key']} has no sources"
        for s in srcs:
            assert s.get("title") and s.get("org"), f"{tech['key']} source missing title/org"
            assert s["url"].startswith("https://"), \
                f"{tech['key']} source url is not https: {s.get('url')}"


def test_technique_summaries_and_detection(data):
    for tech in data["techniques"]:
        assert tech.get("summary"), f"{tech['key']} missing summary"
        assert tech.get("detection"), f"{tech['key']} missing detection notes"


# --------------------------------------------------------------------------- #
# crosswalk integrity — no dangling / invented / drifted ids
# --------------------------------------------------------------------------- #
def test_atlas_ids_resolve_and_names_match(data):
    ref = {a["id"]: a["name"] for a in data["frameworks"]["atlas"]["techniques"]}
    for tech in data["techniques"]:
        for a in tech.get("atlas", []):
            assert ATLAS_ID_RE.match(a["id"]), f"malformed ATLAS id {a['id']}"
            assert a["id"] in ref, f"{tech['key']} cites ATLAS {a['id']} not in reference list"
            assert a["name"] == ref[a["id"]], \
                f"{tech['key']} ATLAS name drift for {a['id']}: {a['name']!r} vs {ref[a['id']]!r}"
            assert a["url"] == f"https://atlas.mitre.org/techniques/{a['id']}"


def test_owasp_ids_resolve_and_names_match(data):
    ref = dict(CANONICAL_OWASP_MCP)
    for tech in data["techniques"]:
        for o in tech.get("owasp_mcp", []):
            assert OWASP_ID_RE.match(o["id"]), f"malformed OWASP id {o['id']}"
            assert o["id"] in ref, f"{tech['key']} cites OWASP {o['id']} not in canonical list"
            assert o["name"] == ref[o["id"]], \
                f"{tech['key']} OWASP name drift for {o['id']}"


def test_safe_mcp_ids_well_formed(data):
    for tech in data["techniques"]:
        sm = tech.get("safe_mcp")
        if sm is None:
            continue
        assert SAFE_ID_RE.match(sm["id"]), f"{tech['key']} malformed SAFE-MCP id {sm['id']}"
        assert sm["url"].endswith(sm["id"]), f"{tech['key']} SAFE-MCP url/id mismatch"
        assert "github.com/SAFE-MCP/safe-mcp" in sm["url"]


def test_no_atlas_reference_is_unused_or_duplicated(data):
    ids = [a["id"] for a in data["frameworks"]["atlas"]["techniques"]]
    assert len(ids) == len(set(ids)), "duplicate id in ATLAS reference list"
    used = {a["id"] for tech in data["techniques"] for a in tech.get("atlas", [])}
    unused = set(ids) - used
    assert not unused, f"ATLAS reference list has unused ids (remove them): {unused}"


# --------------------------------------------------------------------------- #
# no drift — README.md and matrix.html equal the rendered data
# --------------------------------------------------------------------------- #
def test_readme_matrix_block_matches(data):
    with open(build.README_PATH, "r", encoding="utf-8") as fh:
        readme = fh.read()
    for start, end, fn in (
        (build.MATRIX_START, build.MATRIX_END, build.render_matrix),
        (build.DETAIL_START, build.DETAIL_END, build.render_detail),
    ):
        assert start in readme and end in readme, f"README missing markers {start}"
        embedded = readme.split(start)[1].split(end)[0].strip("\n")
        rendered = fn(data).strip("\n")
        assert embedded == rendered, \
            f"README block {start} is out of sync. Run `python build.py`."


def test_html_matches_rendered(data):
    assert os.path.exists(build.HTML_PATH), "matrix.html has not been generated"
    with open(build.HTML_PATH, "r", encoding="utf-8") as fh:
        current = fh.read()
    assert current == build.render_html(data), \
        "matrix.html is out of sync. Run `python build.py`."


def test_build_check_passes(data):
    """`build.py --check` must report in-sync (exit 0)."""
    assert build.build(check=True) == 0
