# VT template — canonical field schema (fixed)

Two layers. The **CLI-official** layer is what the `vt` Go binary actually parses
(`vt/pkg/template/template.go`) — keep these stable and correctly typed. The
**enrichment** layer is everything else that `templates.json` carries for the
website / detection / docs; the CLI ignores unknown keys, but the redesign site
renders all of it. New templates should populate as much as applies.

## 1. CLI-official (parsed by `vt`, authoritative — do not rename)

| Field | Type | Notes |
|---|---|---|
| `id` | string | `vt-YYYY-NNNNN` |
| `info.name` | string | |
| `info.description` | string | |
| `info.author` | string | package curator (e.g. omarkurt) |
| `info.targets` | []string | |
| `info.type` | string | CVE / Benchmark / Lab / GHSA / GHSL |
| `info.affected_versions` | []string | |
| `info.fixed_version` | string | single string in the struct |
| `info.cvss.score` | string | struct type is **string** |
| `info.cvss.severity` | string | |
| `info.cvss.metrics` | string | vector |
| `info.cve`, `info.difficulty` | string | |
| `info.tags` | []string | |
| `info.references` | []string | |
| `vulnerabilities[]` | list | `id`, `name`, `cwe`, `method`, `endpoint`, `param`, `location`, `auth_required`, `vulnerable`. A value of the wrong type never hides the lab |
| `poc` | map | lists: `nuclei`, `manual`, `semgrep`, `bambda` |
| `remediation` | []string | |
| `providers.<name>.path` | string | compose path |
| `post-install` | []string | |

`vt-templates/.assets/check_templates.py` is the strict check of both layers. It also says which fields a
template type needs. The site still reads the fields of older templates: `info.cwe`, a single finding
without a list, `authentication`, `remedy`, `owasp`, `metadata`.

## 2. Enrichment (site / detection / docs — rendered by the redesign)

Top-level: `category` (dir), `added_date` (git), `technical`, `impact`, `disclosure_timeline`.

`info.*` extras: `patched_versions` ([]),
`simulated` (bool), `cvss_v4.{score,severity,metrics}`, `ghsa`, `ghsl`.

`vulnerabilities[]` item, one per flaw:

- `cwe`: the CWE of this flaw. The lab has no CWE of its own. The site lists each CWE once.
- `location`: where `param` is: `query`, `body`, `header`, `cookie` or `path`.
- `auth_required`: true when the request needs a session.
- `vulnerable: false`: a negative control, a place that is not vulnerable. The page marks it.
- Only for the page: `description`, `precondition`, `headers`, `chain` (the exploitation steps), `request`,
  `response`, `highlight`, `payloads[].{name,value,note}`, `payload_details`,
  `indicators.{success[],failure[]}`, `note`.

## 3. Rendering map (redesign detail page)

- **Spec rail:** type, difficulty, simulated, cve, ghsa, ghsl, cwe, cvss v3.1 (+vector),
  cvss v4 (+vector), affected, fixed, patched, targets, author, added,
  category, lab provider.
- **Sections (in order):** Summary → Technical detail → Impact →
  Exploitation & proof of concept (per vuln: meta, precondition, headers,
  **exploitation steps**, request, response, highlight, payloads, indicators, note;
  then nuclei and the manual steps) → Disclosure timeline → Remediation → Lab setup notes →
  References.

Multi-line `technical`/`impact`/`description` preserve author line structure
(`white-space: pre-wrap`).
