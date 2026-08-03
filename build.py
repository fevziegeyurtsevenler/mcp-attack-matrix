#!/usr/bin/env python3
"""Render data/matrix.json into README.md and matrix.html. Standard library only.

The MCP Attack Matrix has ONE source of truth: data/matrix.json. This script
reformats that hand-verified data into:

  * the Markdown matrix + detail tables spliced into README.md (between markers), and
  * matrix.html, a self-contained, offline, theme-aware single-page matrix.

Nothing is guessed here. Run `python build.py` to regenerate; run
`python build.py --check` in CI to fail if either artifact drifted from the data.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(ROOT, "data", "matrix.json")
README_PATH = os.path.join(ROOT, "README.md")
HTML_PATH = os.path.join(ROOT, "matrix.html")

MATRIX_START = "<!-- MATRIX:START -->"
MATRIX_END = "<!-- MATRIX:END -->"
DETAIL_START = "<!-- DETAIL:START -->"
DETAIL_END = "<!-- DETAIL:END -->"


def load_data(path: str = DATA_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _esc_md(text: str) -> str:
    return text.replace("|", "\\|")


def _by_tactic(data: dict):
    """Return ordered list of (tactic_dict, [techniques]) preserving data order."""
    order = {t["id"]: i for i, t in enumerate(data["tactics"])}
    buckets = {t["id"]: [] for t in data["tactics"]}
    for tech in data["techniques"]:
        buckets[tech["tactic"]].append(tech)
    return [(t, buckets[t["id"]]) for t in sorted(data["tactics"], key=lambda t: order[t["id"]])]


def _sources_md(tech: dict) -> str:
    return "<br>".join(
        f"[{_esc_md(s['org'])}]({s['url']})" for s in tech["sources"]
    )


# --------------------------------------------------------------------------- #
# Markdown: matrix grid (tactics as columns)
# --------------------------------------------------------------------------- #
def render_matrix(data: dict) -> str:
    meta = data["meta"]
    grouped = _by_tactic(data)
    lines: list[str] = []
    lines.append(
        f"_Snapshot: **{meta['snapshot_date']}** &nbsp;|&nbsp; "
        f"Frameworks: **{meta['owasp_mcp_version']}**, **MITRE ATLAS** &nbsp;|&nbsp; "
        f"{len(data['techniques'])} techniques across {len(data['tactics'])} tactics._"
    )
    lines.append("")

    header = [t["name"] for t, _ in grouped]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("| " + " | ".join(["---"] * len(header)) + " |")

    depth = max(len(techs) for _, techs in grouped)
    for row in range(depth):
        cells = []
        for _, techs in grouped:
            if row < len(techs):
                tech = techs[row]
                cells.append(f"[{_esc_md(tech['name'])}](#{tech['key']})")
            else:
                cells.append("")
        lines.append("| " + " | ".join(cells) + " |")

    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Markdown: detail (one section per technique)
# --------------------------------------------------------------------------- #
def render_detail(data: dict) -> str:
    tactic_name = {t["id"]: t["name"] for t in data["tactics"]}
    lines: list[str] = []

    lines.append("| # | Technique | Tactic | SAFE-MCP | MITRE ATLAS | OWASP MCP Top 10 | Sources |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for i, tech in enumerate(data["techniques"], 1):
        sm = tech.get("safe_mcp")
        sm_md = f"[{sm['id']}]({sm['url']})" if sm else "—"
        atlas_md = "<br>".join(f"[{a['id']}]({a['url']})" for a in tech["atlas"]) or "—"
        owasp_md = "<br>".join(f"[{o['id']}]({o['url']})" for o in tech["owasp_mcp"]) or "—"
        lines.append(
            f"| {i} | [{_esc_md(tech['name'])}](#{tech['key']}) "
            f"| {tactic_name[tech['tactic']]} | {sm_md} | {atlas_md} | {owasp_md} "
            f"| {_sources_md(tech)} |"
        )
    lines.append("")

    for i, tech in enumerate(data["techniques"], 1):
        sm = tech.get("safe_mcp")
        lines.append(f'<a id="{tech["key"]}"></a>')
        lines.append("")
        lines.append(f"#### {i}. {tech['name']}")
        lines.append("")
        lines.append(f"- **Tactic:** {tactic_name[tech['tactic']]}")
        if sm:
            lines.append(f"- **SAFE-MCP:** [{sm['id']} — {_esc_md(sm['name'])}]({sm['url']})")
        atlas_str = ", ".join(f"[{a['id']} — {_esc_md(a['name'])}]({a['url']})" for a in tech["atlas"])
        if atlas_str:
            lines.append(f"- **MITRE ATLAS:** {atlas_str}")
        owasp_str = ", ".join(f"[{o['id']} — {_esc_md(o['name'])}]({o['url']})" for o in tech["owasp_mcp"])
        if owasp_str:
            lines.append(f"- **OWASP MCP Top 10:** {owasp_str}")
        lines.append("")
        lines.append(tech["summary"])
        lines.append("")
        lines.append("**Detection & mitigation notes**")
        lines.append("")
        for d in tech["detection"]:
            lines.append(f"- {d}")
        lines.append("")
        lines.append("**Sources**")
        lines.append("")
        for s in tech["sources"]:
            date = f" ({s['date']})" if s.get("date") else ""
            lines.append(f"- [{_esc_md(s['title'])}]({s['url']}) — {_esc_md(s['org'])}{date}")
        lines.append("")

    return "\n".join(lines).rstrip("\n")


# --------------------------------------------------------------------------- #
# HTML: self-contained offline single-page matrix
# --------------------------------------------------------------------------- #
def _h(text: str) -> str:
    return html.escape(str(text), quote=True)


def render_html(data: dict) -> str:
    meta = data["meta"]
    grouped = _by_tactic(data)
    tactic_name = {t["id"]: t["name"] for t in data["tactics"]}

    cards = []
    for tactic, techs in grouped:
        items = []
        for tech in techs:
            sm = tech.get("safe_mcp")
            badges = []
            if sm:
                badges.append(f'<a class="badge safe" href="{_h(sm["url"])}">{_h(sm["id"])}</a>')
            for a in tech["atlas"]:
                badges.append(f'<a class="badge atlas" href="{_h(a["url"])}">{_h(a["id"])}</a>')
            for o in tech["owasp_mcp"]:
                badges.append(f'<a class="badge owasp" href="{_h(o["url"])}">{_h(o["id"])}</a>')
            det = "".join(f"<li>{_h(d)}</li>" for d in tech["detection"])
            srcs = "".join(
                f'<li><a href="{_h(s["url"])}">{_h(s["title"])}</a> '
                f'<span class="org">— {_h(s["org"])}'
                f'{(" (" + _h(s["date"]) + ")") if s.get("date") else ""}</span></li>'
                for s in tech["sources"]
            )
            items.append(f"""      <details class="tech" id="{_h(tech['key'])}">
        <summary><span class="tname">{_h(tech['name'])}</span>
          <span class="badges">{''.join(badges)}</span></summary>
        <p class="summary">{_h(tech['summary'])}</p>
        <div class="cols">
          <div><h4>Detection &amp; mitigation</h4><ul>{det}</ul></div>
          <div><h4>Sources</h4><ul class="src">{srcs}</ul></div>
        </div>
      </details>""")
        cards.append(f"""    <section class="tactic">
      <header><h2>{_h(tactic['name'])}</h2><p>{_h(tactic['description'])}</p>
        <span class="count">{len(techs)}</span></header>
{chr(10).join(items)}
    </section>""")

    legend = (
        '<span class="badge safe">SAFE-MCP</span> canonical MCP technique &nbsp; '
        '<span class="badge atlas">AML.T…</span> MITRE ATLAS &nbsp; '
        '<span class="badge owasp">MCP…</span> OWASP MCP Top 10'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_h(meta['title'])} — MCP threat matrix</title>
<meta name="description" content="{_h(meta['tagline'])}">
<style>
  :root {{
    --bg:#f7f7f9; --fg:#16181d; --muted:#5b616e; --card:#ffffff; --line:#e4e6eb;
    --safe:#0b6b4f; --safe-bg:#e2f4ec; --atlas:#7a3ea3; --atlas-bg:#f0e6f7;
    --owasp:#b23b1e; --owasp-bg:#fbe7e0; --link:#1a56db;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg:#0f1115; --fg:#e6e8ec; --muted:#9aa1ad; --card:#171a21; --line:#2a2f39;
      --safe:#5fd3aa; --safe-bg:#0f2e25; --atlas:#c79be6; --atlas-bg:#2a1c36;
      --owasp:#f0967d; --owasp-bg:#37190f; --link:#7aa2f7;
    }}
  }}
  :root[data-theme="light"] {{
    --bg:#f7f7f9; --fg:#16181d; --muted:#5b616e; --card:#ffffff; --line:#e4e6eb;
    --safe:#0b6b4f; --safe-bg:#e2f4ec; --atlas:#7a3ea3; --atlas-bg:#f0e6f7;
    --owasp:#b23b1e; --owasp-bg:#fbe7e0; --link:#1a56db;
  }}
  :root[data-theme="dark"] {{
    --bg:#0f1115; --fg:#e6e8ec; --muted:#9aa1ad; --card:#171a21; --line:#2a2f39;
    --safe:#5fd3aa; --safe-bg:#0f2e25; --atlas:#c79be6; --atlas-bg:#2a1c36;
    --owasp:#f0967d; --owasp-bg:#37190f; --link:#7aa2f7;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--fg);
    font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  a {{ color:var(--link); text-decoration:none; }}
  a:hover {{ text-decoration:underline; }}
  .wrap {{ max-width:1200px; margin:0 auto; padding:28px 20px 64px; }}
  header.top h1 {{ margin:0 0 6px; font-size:1.7rem; }}
  header.top p.tag {{ margin:0 0 10px; color:var(--muted); max-width:70ch; }}
  .meta {{ color:var(--muted); font-size:.85rem; margin:8px 0 4px; }}
  .disclaimer {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--owasp);
    border-radius:8px; padding:12px 14px; margin:14px 0; color:var(--muted); font-size:.86rem; }}
  .legend {{ font-size:.8rem; color:var(--muted); margin:10px 0 18px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:16px; align-items:start; }}
  section.tactic {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 14px 6px; }}
  section.tactic > header {{ position:relative; margin-bottom:8px; }}
  section.tactic h2 {{ margin:0; font-size:1.05rem; }}
  section.tactic > header p {{ margin:2px 0 8px; color:var(--muted); font-size:.82rem; }}
  .count {{ position:absolute; top:0; right:0; background:var(--line); color:var(--fg);
    border-radius:20px; padding:1px 9px; font-size:.75rem; font-weight:600; }}
  details.tech {{ border:1px solid var(--line); border-radius:8px; margin:0 0 8px; padding:2px 10px; background:transparent; }}
  details.tech > summary {{ cursor:pointer; list-style:none; padding:8px 0; display:flex;
    flex-wrap:wrap; gap:6px; align-items:center; }}
  details.tech > summary::-webkit-details-marker {{ display:none; }}
  .tname {{ font-weight:600; }}
  .badges {{ display:flex; flex-wrap:wrap; gap:4px; }}
  .badge {{ font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    padding:1px 6px; border-radius:5px; border:1px solid transparent; white-space:nowrap; }}
  .badge.safe {{ color:var(--safe); background:var(--safe-bg); border-color:var(--safe); }}
  .badge.atlas {{ color:var(--atlas); background:var(--atlas-bg); border-color:var(--atlas); }}
  .badge.owasp {{ color:var(--owasp); background:var(--owasp-bg); border-color:var(--owasp); }}
  p.summary {{ margin:2px 0 10px; font-size:.9rem; }}
  .cols {{ display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:8px; }}
  .cols h4 {{ margin:0 0 6px; font-size:.8rem; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }}
  .cols ul {{ margin:0; padding-left:18px; font-size:.86rem; }}
  .cols li {{ margin-bottom:4px; }}
  ul.src .org {{ color:var(--muted); font-size:.82rem; }}
  @media (max-width:560px) {{ .cols {{ grid-template-columns:1fr; }} }}
  footer {{ margin-top:32px; color:var(--muted); font-size:.8rem; border-top:1px solid var(--line); padding-top:14px; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <h1>{_h(meta['title'])}</h1>
    <p class="tag">{_h(meta['tagline'])}</p>
    <div class="meta">Snapshot <strong>{_h(meta['snapshot_date'])}</strong> &middot;
      {len(data['techniques'])} techniques &middot; {len(data['tactics'])} tactics &middot;
      {_h(meta['owasp_mcp_version'])} &middot; {_h(meta['atlas_version'])}</div>
    <div class="legend">{legend}</div>
    <div class="disclaimer">{_h(meta['disclaimer'])}</div>
  </header>
  <main class="grid">
{chr(10).join(cards)}
  </main>
  <footer>
    Reference aggregation of public research. Generated from <code>data/matrix.json</code> by
    <code>build.py</code> — do not edit this file by hand. Part of the AltaySec open-source
    MCP/agent-security ecosystem (siblings: mcp-poison-scan, redteam-coverage-matrix, prompt-lint).
  </footer>
</div>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# splice + build
# --------------------------------------------------------------------------- #
def splice(text: str, start: str, end: str, block: str) -> str:
    if start not in text or end not in text:
        raise SystemExit(f"README.md is missing the {start} / {end} markers; cannot render.")
    pre = text.split(start)[0]
    post = text.split(end)[1]
    return f"{pre}{start}\n{block}\n{end}{post}"


def render_readme(data: dict, current: str) -> str:
    out = splice(current, MATRIX_START, MATRIX_END, render_matrix(data))
    out = splice(out, DETAIL_START, DETAIL_END, render_detail(data))
    return out


def build(check: bool = False) -> int:
    data = load_data()
    with open(README_PATH, "r", encoding="utf-8") as fh:
        cur_readme = fh.read()
    new_readme = render_readme(data, cur_readme)
    new_html = render_html(data)
    cur_html = ""
    if os.path.exists(HTML_PATH):
        with open(HTML_PATH, "r", encoding="utf-8") as fh:
            cur_html = fh.read()

    drift = []
    if cur_readme != new_readme:
        drift.append("README.md")
    if cur_html != new_html:
        drift.append("matrix.html")

    if check:
        if drift:
            sys.stderr.write(
                "Out of date with data/matrix.json: " + ", ".join(drift) + "\n"
                "Run `python build.py` and commit the result.\n"
            )
            return 1
        print("README.md and matrix.html are in sync with data/matrix.json.")
        return 0

    if "README.md" in drift:
        with open(README_PATH, "w", encoding="utf-8") as fh:
            fh.write(new_readme)
    if "matrix.html" in drift:
        with open(HTML_PATH, "w", encoding="utf-8") as fh:
            fh.write(new_html)
    print("Regenerated: " + (", ".join(drift) if drift else "nothing (already up to date)"))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="Exit non-zero if README.md or matrix.html drifted from the data (CI guard).")
    return build(check=ap.parse_args().check)


if __name__ == "__main__":
    raise SystemExit(main())
