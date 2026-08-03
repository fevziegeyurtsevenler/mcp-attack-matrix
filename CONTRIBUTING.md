# Contributing to MCP Attack Matrix

Thanks for helping keep this MCP threat matrix accurate. This is a **reference
that aggregates public research** — so the bar is *sourcing*, not novelty.

## Golden rules

1. **Edit only `data/matrix.json`.** `README.md` and `matrix.html` are generated
   from it. Never hand-edit the content between the `MATRIX` / `DETAIL` markers.
2. **Every technique needs a mapping and a source.** At minimum one MITRE ATLAS
   *or* one OWASP MCP Top 10 mapping, **and** at least one public source URL
   (https). Unverifiable claims stay out — use `unknown`/omit rather than guess.
3. **No fabrication.** ATLAS ids/names must match
   [`mitre-atlas/atlas-data`](https://github.com/mitre-atlas/atlas-data); OWASP
   ids must match the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/);
   SAFE-MCP ids must exist in the [SAFE-MCP repo](https://github.com/SAFE-MCP/safe-mcp).
   The test suite enforces this.
4. **No exploit code.** This repo documents and cites; it does not ship payloads,
   scanners, or zero-days. For a scanner, see the sibling
   [mcp-poison-scan](https://github.com/fevziegeyurtsevenler/mcp-poison-scan).
5. **Date your sources** and update `meta.snapshot_date` when you refresh a batch.

## Workflow

```bash
# 1. edit data/matrix.json
python build.py            # regenerate README.md tables + matrix.html
python -m pytest -q        # must pass (validates data + no drift)
git add data/matrix.json README.md matrix.html
git commit -s -m "data: <what changed>"   # sign off (DCO)
```

## Adding a technique

Append an object to `techniques` with: `key` (unique slug), `name`, `tactic`
(an existing tactic id), `summary`, optional `safe_mcp {id,name,url}`, `atlas`
(list of `{id,name,url}` — ids must be in `frameworks.atlas.techniques`),
`owasp_mcp` (list — ids must be in the canonical OWASP list), `detection` (list),
and `sources` (list of `{title,org,url,date}`).

If you cite a new ATLAS technique, add it to `frameworks.atlas.techniques` too
(id, official name, `https://atlas.mitre.org/techniques/<id>`). The validator
rejects dangling, duplicated, name-drifted, or unused reference ids.

## Scope

In scope: new documented MCP attack techniques, corrected mappings, better
detection notes, fresher/authoritative sources. Out of scope: speculation,
undisclosed vulnerabilities, marketing claims, and anything you cannot cite.
