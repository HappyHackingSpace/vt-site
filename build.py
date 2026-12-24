#!/usr/bin/env python3
"""Static site generator for vulnerabletarget.com.

Reads templates.json and writes the whole site to dist/ (wiped on every run):
  dist/index.html                  registry home (search, facets, sort; view state in the URL)
  dist/VT-YYYY-NNNNN/index.html    one pre-rendered page per lab, clean URL
  dist/vt-…/, dist/detail.html     redirects for the URLs the previous site published
  dist/404.html, sitemap.xml, robots.txt, llms.txt, labs.json, icons, OG images

Local:  python3 build.py && python3 -m http.server 8791 -d dist
CI:     .github/workflows/deploy.yml runs this and publishes dist/ to GitHub Pages.
"""
import hashlib, json, os, shutil, html, sys, re

HERE = os.path.dirname(os.path.abspath(__file__))
OG_ERROR = ''
try:  # per-lab share images need Pillow (CI installs it); otherwise every page uses /og-image.png
    sys.path.insert(0, HERE)
    import og
except ImportError as err:   # REQUIRE_OG=1 turns this fallback into a failed build (see main)
    og = None
    OG_ERROR = str(err)
# local: a vt-templates checkout next to vt-site wins (freshest data);
# CI: deploy.yml copies the upstream file to assets/templates.json
CANDIDATES = [
    os.path.join(HERE, '..', 'vt-templates', '.assets', 'templates.json'),
    os.path.join(HERE, 'assets', 'templates.json'),
]
DIST = os.path.join(HERE, 'dist')

def css_version():
    """A short hash of the stylesheet for its URL. The CDN keeps a file for hours,
    so without it a new page can load the stylesheet of the old design."""
    with open(os.path.join(HERE, 'assets', 'app.css'), 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()[:10]
SITE = "https://vulnerabletarget.com"

def e(x):
    return html.escape(str(x if x is not None else ''))

def disp_id(tid):
    return 'VT-' + tid[3:] if tid.lower().startswith('vt-') else tid

def year_of(t):
    cve = t.get('info', {}).get('cve', '') or ''
    parts = (cve or t.get('id', '')).split('-')
    return parts[1] if len(parts) > 1 and parts[1].isdigit() else ''

def sev_of(t):
    """The severity of a lab in lower case, '' when unknown. The declared severity wins.
    Without one, the CVSS score gives it (the CVSS v3.1 rating scale); a score of 0 or outside 0.1-10 gives none."""
    cvss = t.get('info', {}).get('cvss') or {}
    declared = str(cvss.get('severity') or '').lower()
    if declared:
        return declared
    try:
        score = float(cvss.get('score'))
    except (TypeError, ValueError):
        return ''
    if not score <= 10:   # also stops NaN
        return ''
    return next((name for floor, name in ((9, 'critical'), (7, 'high'), (4, 'medium'), (0.1, 'low')) if score >= floor), '')

def refs_of(t):
    return t.get('references') or t.get('info', {}).get('references') or []

def nuclei_of(t):
    poc = t.get('poc') or {}
    return poc.get('nuclei') or []

SEV_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
NEW_DAYS = 30   # "New" badge window, relative to the build date (CI rebuilds on every template update)
BUILD_DATE = __import__('datetime').date.today()
ISSUES = 'https://github.com/HappyHackingSpace/vt-templates/issues/new'

STEP_NO = r'^\s*\d+[.)]\s+'   # the list numbers the steps, so a number in the text is dropped

def findings_of(t):
    """The findings of a lab. Older templates hold a single finding without a list."""
    v = t.get('vulnerabilities')
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]

def cwes_of(t):
    """Each CWE of the lab once. A negative control is not a flaw, so its CWE does not count.
    Older templates have one CWE in info."""
    found = [str(v['cwe']) for v in findings_of(t) if v.get('cwe') and v.get('vulnerable') is not False]
    return list(dict.fromkeys(found)) or ([str(t['info']['cwe'])] if t.get('info', {}).get('cwe') else [])

def newest_first(ts):
    """Newest lab first. Labs added on the same date go by ID, so the order never depends on the input order."""
    return sorted(ts, key=lambda x: (str(x.get('added_date') or ''), str(x.get('id'))), reverse=True)

def is_new(t):
    try:
        added = __import__('datetime').date.fromisoformat(str(t.get('added_date'))[:10])
    except ValueError:
        return False
    return (BUILD_DATE - added).days <= NEW_DAYS

def related_index(ts, k=3):
    """{tid: [up to k related templates]} scored on shared targets, CWE and tags.
    Signals carried by >25% of labs (e.g. a tag every benchmark has) say nothing, so they are dropped."""
    idlike = re.compile(r'^((cve|ghsa|ghsl)(-\d{4}(-\d+)?)?|\d{4})$')   # "cve", "cve-2026", "cve-2026-1234": filing labels, not topics
    def sig(t):
        info = t.get('info', {})
        return {('t', x.lower()) for x in (info.get('targets') or [])} | \
               {('g', x.lower()) for x in (info.get('tags') or []) if not idlike.match(x.lower())} | \
               {('c', x.upper()) for x in cwes_of(t)}
    sigs = {t['id']: sig(t) for t in ts}
    df = {}
    for s in sigs.values():
        for x in s:
            df[x] = df.get(x, 0) + 1
    common = {x for x, n in df.items() if n > len(ts) * 0.25}
    weight = {'t': 3, 'c': 3, 'g': 1}
    rank = {t['id']: i for i, t in enumerate(newest_first(ts))}
    out = {}
    for t in ts:
        mine = sigs[t['id']] - common
        scored = []
        for o in ts:
            if o['id'] == t['id']:
                continue
            s = sum(weight[x[0]] for x in mine & sigs[o['id']])
            if s >= 2:
                scored.append((-s, rank[o['id']], o))
        out[t['id']] = [o for _, _, o in sorted(scored, key=lambda x: x[:2])[:k]]
    return out

# ---------------- SEO / structured data ----------------
BRAND = 'Vulnerable Target'
HOME_DESC = ('Reproducible, intentionally vulnerable labs: CVE reproductions, security benchmarks and app labs. '
             'Run any of them locally with one command: vt start <id>.')
ORG_ID, SITE_ID = SITE + '/#org', SITE + '/#website'
ORG = {'@type': 'Organization', '@id': ORG_ID, 'name': 'HappyHackingSpace',
       'url': 'https://github.com/HappyHackingSpace', 'logo': 'https://github.com/HappyHackingSpace.png'}
WEBSITE = {'@type': 'WebSite', '@id': SITE_ID, 'name': BRAND, 'url': SITE + '/', 'description': HOME_DESC,
           'inLanguage': 'en', 'publisher': {'@id': ORG_ID}}

def meta_desc(s, n=155):
    """One line, cut on a word boundary (search snippets show ~155 chars)."""
    s = ' '.join(str(s or '').split())
    if len(s) <= n:
        return s
    return s[:n].rsplit(' ', 1)[0].rstrip(' ,;:-–—(') + '…'

def ref_id(t):
    info = t.get('info', {})
    return info.get('cve') or info.get('ghsa') or info.get('ghsl') or ''

def lab_heading(t):
    """'VT-2026-88804 (CVE-2026-88804): name'. Our ID leads; the CVE/advisory people search for follows it,
    still inside the part of a title that search results show."""
    info = t.get('info', {}); did = disp_id(t['id']); name = str(info.get('name') or did).strip(); ref = ref_id(t)
    if ref:
        name = re.sub(r'\s*\(' + re.escape(ref) + r'\)\s*$', '', name)   # no "(CVE-x): … (CVE-x)"
        if ref not in name:
            return f'{did} ({ref}): {name}'
    return f'{did}: {name}'

def page_title(t):
    """Lab heading, then what kind of page it is, brand last (what SERPs truncate first)."""
    kind = 'PoC lab' if ref_id(t) else {'Benchmark': 'Benchmark lab', 'Lab': 'App lab'}.get(t.get('info', {}).get('type'), 'Lab')
    return f'{lab_heading(t)} | {kind} on {BRAND}'

def iso_date(v):
    try:
        return __import__('datetime').date.fromisoformat(str(v)[:10]).isoformat()
    except ValueError:
        return ''

def jsonld(*nodes):
    data = json.dumps({'@context': 'https://schema.org', '@graph': list(nodes)}, ensure_ascii=False, separators=(',', ':'))
    return '<script type="application/ld+json">' + data.replace('</', '<\\/') + '</script>\n'

def lab_jsonld(t, url, ogimg, desc):
    info = t.get('info', {}); did = disp_id(t['id'])
    about = []
    if info.get('cve'):
        about.append({'@type': 'Thing', 'name': info['cve'], 'sameAs': f"https://nvd.nist.gov/vuln/detail/{info['cve']}"})
    if info.get('ghsa'):
        about.append({'@type': 'Thing', 'name': info['ghsa'], 'sameAs': f"https://github.com/advisories/{info['ghsa']}"})
    for n in re.findall(r'CWE-(\d+)', ' '.join(cwes_of(t))):
        about.append({'@type': 'Thing', 'name': f'CWE-{n}', 'sameAs': f'https://cwe.mitre.org/data/definitions/{n}.html'})
    author = str(info.get('author') or '')
    art = {'@type': 'TechArticle', '@id': url + '#article', 'headline': str(info.get('name') or did)[:110],
           'description': desc, 'url': url, 'mainEntityOfPage': url, 'image': ogimg, 'inLanguage': 'en',
           'author': {'@id': ORG_ID} if author in ('', 'hhsteam') else {'@type': 'Person', 'name': author},
           'publisher': {'@id': ORG_ID}, 'isPartOf': {'@id': SITE_ID}}
    art['identifier'] = [did] + ([ref_id(t)] if ref_id(t) else [])   # both IDs name the same lab
    if iso_date(t.get('added_date')):
        art['datePublished'] = iso_date(t.get('added_date'))
    if info.get('tags'):
        art['keywords'] = ', '.join(map(str, info['tags']))
    if about:
        art['about'] = about
    crumbs = {'@type': 'BreadcrumbList', 'itemListElement': [
        {'@type': 'ListItem', 'position': 1, 'name': 'Labs', 'item': SITE + '/'},
        {'@type': 'ListItem', 'position': 2, 'name': did, 'item': url}]}
    return jsonld(art, crumbs, ORG, WEBSITE)

TEMPLATES_BLOB = 'https://github.com/HappyHackingSpace/vt-templates/blob/main/'

def lab_dir(t):
    """The folder of the lab in vt-templates, e.g. 'cves/vt-2026-25512'. Empty when the category is unknown."""
    cat = t.get('category')
    if not cat:
        return ''
    # shortcut: category is only the first folder and the xbow benchmarks sit one level deeper;
    # drop this line when templates.json carries the real path of each lab
    if cat == 'benchmarks' and t['id'].startswith('vt-xbow-'):
        cat += '/xbow'
    return f'{cat}/{t["id"]}'

def edit_url(t):
    """Link to the lab's index.yaml in vt-templates, so a reader can propose a fix on GitHub.
    Empty when the category (its folder) is unknown, so the link is left out rather than broken."""
    return f'{TEMPLATES_BLOB}{lab_dir(t)}/index.yaml' if lab_dir(t) else ''

def http_url(s):
    """The value without outer spaces when it is an http(s) URL, else ''. Only such a value may become a link:
    a browser runs 'javascript:' and 'data:' URLs."""
    s = str(s).strip()
    return s if re.match(r'https?://', s, re.I) else ''

# files of a lab named under poc: the label shown for each key (any other key shows its own name)
POC_LABEL = {'nuclei': 'Nuclei detection', 'semgrep': 'Semgrep rule', 'bambda': 'Burp Bambda'}

def poc_files(t, key, value):
    """One line for the files that a poc key names, each linked to the file in the lab's folder.
    A value that is not a plain file name stays text."""
    names = [str(x) for x in (value if isinstance(value, list) else [value])]
    folder = lab_dir(t)
    items = [f'<a href="{e(TEMPLATES_BLOB + folder + "/" + n)}">{e(n)}</a>'
             if folder and re.fullmatch(r'\w[\w.-]*', n) else e(n) for n in names]
    return f'<p class="note">{e(POC_LABEL.get(key, key))}: {", ".join(items)}</p>'


def issue_url(t):
    from urllib.parse import urlencode
    tid = t['id']; did = disp_id(tid); name = t.get('info', {}).get('name', tid)
    body = (f"Lab: {did} ({SITE}/{did}/)\nCommand: vt start {tid}\n\n"
            "**What happened?**\n\n\n**What did you expect?**\n\n\n**vt version and OS**\n")
    return ISSUES + '?' + urlencode({'title': f'[{did}] Problem with lab: {name}', 'body': body})

# ---- lightweight syntax highlighting for HTTP request/response + code ----
def _hl_json(body):
    s = html.escape(body)
    s = re.sub(r'(&quot;[^&]*?&quot;)(\s*:)', r'<span class="c-key">\1</span>\2', s)
    s = re.sub(r'(:\s*)(&quot;[^&]*?&quot;)', r'\1<span class="c-str">\2</span>', s)
    s = re.sub(r'(:\s*)(-?\d+(?:\.\d+)?)', r'\1<span class="c-num">\2</span>', s)
    s = re.sub(r'(:\s*)(true|false|null)\b', r'\1<span class="c-bool">\2</span>', s)
    return s

def _hl_body(body):
    b = body.strip()
    if b[:1] in '{[':
        return _hl_json(body)
    out = []
    for ln in body.split('\n'):
        if ln.startswith('----'):
            out.append(f'<span class="c-comment">{html.escape(ln)}</span>')
        elif '<?php' in ln or '?>' in ln or '$_' in ln:
            out.append(f'<span class="c-php">{html.escape(ln)}</span>')
        elif re.match(r'^[A-Za-z0-9-]+:\s', ln):
            m = re.match(r'^([A-Za-z0-9-]+):\s*(.*)$', ln)
            out.append(f'<span class="c-hname">{html.escape(m.group(1))}</span>: {html.escape(m.group(2))}')
        else:
            out.append(html.escape(ln))
    return '\n'.join(out)

INLINE_CODE = re.compile(r'`([^`]+)`|https?://[^\s"`]+')   # a backtick span, else a bare URL
CLOSERS = {')': '(', ']': '[', '}': '{', '>': '<'}

def split_url(url):
    """(url, tail): the punctuation that ends the sentence, not the URL, moves to the tail.
    A closing bracket stays when the URL opens it: http://a/wiki/Foo_(bar), http://host:<port>/."""
    end = len(url)
    while end:
        c = url[end - 1]
        if c in '.,;:!?\'' or (c in CLOSERS and url.count(c, 0, end) > url.count(CLOSERS[c], 0, end)):
            end -= 1
        else:
            break
    return url[:end], url[end:]

def inline(txt):
    """Escape, render `backtick` spans as inline code, and style bare http(s) URLs as code too,
    so commands and links in prose read as code without needing backticks in the source.
    A URL inside a backtick span is part of that span."""
    s = str(txt); out = []; pos = 0
    for m in INLINE_CODE.finditer(s):
        code, tail = (m.group(1), '') if m.group(1) is not None else split_url(m.group(0))
        out.append(f'{html.escape(s[pos:m.start()])}<code class="ic">{html.escape(code)}</code>{html.escape(tail)}')
        pos = m.end()
    return ''.join(out) + html.escape(s[pos:])

# The mark that starts a list line: "-", "*", "•", "1." or "1)".
LIST_MARK = re.compile(r'^\s*([-*•]|\d+[.)])\s+')

def prose(s):
    """Reflow prose: single newlines -> spaces, blank lines -> paragraphs,
    list-like blocks -> <ul>. Fixes hard-wrapped source text rendering ragged."""
    s = str(s or '').strip()
    if not s:
        return ''
    out = []
    for blk in re.split(r'\n\s*\n', s):
        ne = [ln for ln in blk.split('\n') if ln.strip()]
        if not ne:
            continue
        listish = sum(1 for ln in ne if LIST_MARK.match(ln))
        if len(ne) > 1 and listish >= len(ne) - 1 and listish >= 2:
            items = ''.join(f'<li>{inline(LIST_MARK.sub("", ln))}</li>' for ln in ne)
            out.append(f'<ul class="plain">{items}</ul>')
        else:
            out.append(f'<p>{inline(" ".join(ln.strip() for ln in ne))}</p>')
    return ''.join(out)

def hl_http(text):
    lines = text.rstrip('\n').split('\n')
    out, in_body, body = [], False, []
    for i, ln in enumerate(lines):
        if in_body:
            body.append(ln); continue
        if ln.strip() == '' and i > 0:
            in_body = True; out.append(''); continue
        m = re.match(r'^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+(HTTP/\d(?:\.\d)?)\s*$', ln)
        if m:
            out.append(f'<span class="c-method">{html.escape(m.group(1))}</span> <span class="c-path">{html.escape(m.group(2))}</span> <span class="c-ver">{html.escape(m.group(3))}</span>'); continue
        m = re.match(r'^(HTTP/\d(?:\.\d)?)\s+(\d{3})\s*(.*)$', ln)
        if m:
            cls = 'c-ok' if int(m.group(2)) < 400 else 'c-err'
            out.append(f'<span class="c-ver">{html.escape(m.group(1))}</span> <span class="{cls}">{html.escape(m.group(2))} {html.escape(m.group(3))}</span>'); continue
        m = re.match(r'^([A-Za-z0-9-]+):\s*(.*)$', ln)
        if m:
            out.append(f'<span class="c-hname">{html.escape(m.group(1))}</span>: <span class="c-hval">{html.escape(m.group(2))}</span>'); continue
        out.append(html.escape(ln))
    res = '\n'.join(out)
    if in_body and any(x.strip() for x in body):
        res += '\n' + _hl_body('\n'.join(body))
    return res

HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<link rel="alternate" type="application/rss+xml" title="Vulnerable Target: new labs" href="/feed.xml">
<meta name="theme-color" content="#0F1217">
<meta name="color-scheme" content="dark light">
<title>{title}</title>
<meta name="description" content="{desc}">
<link rel="canonical" href="{canonical}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta property="og:type" content="{ogtype}">
<meta property="og:url" content="{canonical}">
<meta property="og:site_name" content="Vulnerable Target">
<meta property="og:image" content="{ogimg}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{ogalt}">
<meta name="twitter:card" content="summary_large_image">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,600..800&family=Hanken+Grotesk:wght@400..700&family=Inter:wght@400..600&family=JetBrains+Mono:wght@400..600&display=swap">
<link rel="stylesheet" href="{css}?v={css_version}">
<!--prefs-->{extra}</head>
<body>
"""


MARK = ('<svg viewBox="0 0 48 48" fill="none"><circle class="ok-disc" cx="24" cy="24" r="18"/>'
        '<circle class="ok-ring" cx="24" cy="24" r="13.5" stroke-width="2.3"/>'
        '<circle class="ok-ring" cx="24.6" cy="24.6" r="9" stroke-width="2.1"/>'
        '<circle class="ok-ring" cx="25.2" cy="25.2" r="5" stroke-width="1.9"/>'
        '<circle class="ok-core" cx="25.6" cy="25.6" r="3"/></svg>')

def dot_mark():
    """The onion mark drawn in dots, for the home hero: four rings of dots around the red core, each ring
    off-centre like the solid mark's. The rings are separate groups so the stylesheet can turn them."""
    from math import cos, sin, pi
    out = ''
    for k, (c, r, n) in enumerate(((24, 20.6, 28), (24.4, 15.6, 21), (24.8, 10.6, 14), (25.2, 5.8, 8))):
        dots = ''.join(f'<circle cx="{c + r * cos(2 * pi * i / n):.2f}" cy="{c + r * sin(2 * pi * i / n):.2f}" r="1.1"/>'
                       for i in range(n))
        out += f'<g class="dm-ring dm-r{k}" style="transform-origin:{c}px {c}px">{dots}</g>'
    return ('<svg class="dotmark" viewBox="0 0 48 48" aria-hidden="true">' + out
            + '<circle class="dm-core" cx="25.6" cy="25.6" r="2.7" style="transform-origin:25.6px 25.6px"/></svg>')

def typed(text, start=0):
    """Each character in its own span with its place in the typing order (the stylesheet types them in)."""
    return ''.join(c if c == ' ' else f'<span class="ch" style="--i:{start + i}">{e(c)}</span>' for i, c in enumerate(text))

# Runs in <head>, before the stylesheet paints: the saved theme is set on <html>,
# so a returning reader never sees the default flash first. Dark is the default theme.
PREFS_JS = """<script>(function(){var d=document.documentElement;d.classList.add('js');try{var m=localStorage.getItem('vt-mode');
if(m==='light'||m==='dark')d.setAttribute('data-mode',m);}catch(e){}})();</script>
"""

# top bar of every page: brand, the site links written as flags of the vt command and the theme switch
HEADER = """<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="top-in">
  <a class="brand" href="{root}" aria-label="Vulnerable Target, home"><span class="mk" aria-hidden="true">{mark}</span><span aria-hidden="true">vulnerable<span class="brand-2">target</span></span></a>
  <nav class="topnav" aria-label="Site">
    <a class="tl" href="https://github.com/HappyHackingSpace/vt" target="_blank" rel="noopener" aria-label="vt CLI">cli</a>
    <a class="tl" href="https://github.com/HappyHackingSpace/vt-templates" target="_blank" rel="noopener" aria-label="Templates">templates</a>
    <a class="tl" href="/feed.xml" aria-label="RSS">rss</a>
    <details class="navmenu" id="nav-more"><summary class="tl" aria-label="Contribute">contribute</summary><div class="navmenu-list">
      <a href="https://github.com/HappyHackingSpace/vt-templates/issues/new" target="_blank" rel="noopener">Request or report a lab</a>
      <a href="https://github.com/HappyHackingSpace/vt-templates/pulls" target="_blank" rel="noopener">Submit a template</a>
      <a href="https://github.com/HappyHackingSpace" target="_blank" rel="noopener">GitHub</a>
    </div></details>
  </nav>
  <div class="tools">
    <button type="button" class="ibtn needs-js" id="mode-btn" aria-label="Switch to light theme"><svg class="i-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg><svg class="i-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg></button>
  </div>
</div></header>
"""

HOME_OG_ALT = 'Vulnerable Target: spin up a vulnerable target from your terminal'   # what /og-image.png shows

def head(root, **kw):
    """<head> plus the top bar. root is the path back to the site root from the page ('./', '../' or '/').
    ogalt describes the share image (default: the site image). An empty canonical is for a page
    that has no address of its own (404): the canonical and og:url lines are left out."""
    kw.setdefault('ogalt', e(HOME_OG_ALT))
    out = HEAD.format(css_version=css_version(), **kw)
    if not kw['canonical']:
        out = out.replace('<link rel="canonical" href="">\n', '').replace('<meta property="og:url" content="">\n', '')
    return out.replace('<!--prefs-->', PREFS_JS) + HEADER.replace('{root}', root).replace('{mark}', MARK)

UI_JS = """<script>
(function(){
  var d=document.documentElement, mb=document.getElementById('mode-btn'),
      tc=document.querySelector('meta[name="theme-color"]');
  function save(k,v){try{localStorage.setItem(k,v);}catch(e){}}
  function mode(){return d.getAttribute('data-mode')==='light'?'light':'dark';}
  function paint(){
    mb.setAttribute('aria-label','Switch to '+(mode()==='dark'?'light':'dark')+' theme');
    if(tc)tc.content=getComputedStyle(d).getPropertyValue('--bg').trim();
  }
  mb.addEventListener('click',function(){var m=mode()==='dark'?'light':'dark'; d.setAttribute('data-mode',m); save('vt-mode',m); paint();});
  var nm=document.getElementById('nav-more');   // the Contribute menu closes on a click outside it and on Escape
  document.addEventListener('click',function(ev){if(nm.open&&!nm.contains(ev.target))nm.open=false;});
  document.addEventListener('keydown',function(ev){if(ev.key==='Escape'&&nm.open){nm.open=false;nm.firstElementChild.focus();}});
  paint();
})();
</script>
"""

FOOTER = """<footer><div class="wrap">
    <span class="publisher">
      <a class="pub-hhs" href="https://happyhacking.space/" target="_blank" rel="noopener" title="Happy Hacking Space"><span class="sr">Published by Happy Hacking Space</span><span class="hhs"><img src="{root}assets/brand/hhs.svg" alt="" width="42" height="36" loading="lazy"><svg class="hhs-dots" viewBox="0 0 42 36" aria-hidden="true"></svg></span></a>
      <span class="pub-slash" aria-hidden="true"></span>
      <a class="brand" href="{root}" aria-label="Vulnerable Target, home"><span class="mk" aria-hidden="true">{mark}</span><span aria-hidden="true">vulnerable<span class="brand-2">target</span></span></a>
    </span>
</div><div class="legal"><p><span class="legal-badge">Authorised use only</span> These environments are intentionally vulnerable. Run them only on your own machine or on systems you have explicit written permission to test. You are solely responsible for how you use them. Never point VT tooling or payloads at systems you do not own or are not authorised to assess.</p></div>
</footer>
"""

# On hover or focus the Happy Hacking Space mark gives way to Conway's glider, the hacker emblem:
# five dots that move one cell diagonally in four generations. A touch screen sees it once.
PUBLISHER_JS = """<script>
(function(){
  var box=document.querySelector('.publisher .hhs'); if(!box)return;
  var link=box.closest('a'), badge=box.querySelector('img'), dots=box.querySelector('svg');
  var frames=[
    [[-1,-2],[0,-1],[-2,0],[-1,0],[0,0]],
    [[-2,-1],[0,-1],[-1,0],[0,0],[-1,1]],
    [[0,-1],[-2,0],[0,0],[-1,1],[0,1]],
    [[-1,-1],[0,0],[1,0],[-1,1],[0,1]],
    [[0,-1],[1,0],[-1,1],[0,1],[1,1]]
  ], cells={};
  frames.forEach(function(points,index){
    points.forEach(function(p){
      var key=p[0]+','+p[1];
      if(!cells[key]){
        var node=document.createElementNS('http://www.w3.org/2000/svg','circle');
        dots.appendChild(node); cells[key]={x:p[0],y:p[1],node:node,alive:{}};
      }
      cells[key].alive[index]=true;
    });
  });
  function clamp(t){return Math.max(0,Math.min(1,t));}
  function smooth(t){return t*t*(3-2*t);}
  function draw(t){
    var fade=smooth(clamp(t/.26)), step=4*clamp((t-.25)/.71),
        frame=Math.min(3,Math.floor(step)), mix=smooth(clamp((step-frame-.52)/.48)),
        pitch=8+4*smooth(clamp((t-.52)/.48));
    badge.style.opacity=1-fade;
    badge.style.transform='translate('+(2.98*fade)+'%,'+(1.39*fade)+'%) scale('+(1-.25*fade)+')';
    for(var key in cells){
      var c=cells[key], weight=(c.alive[frame]?1-mix:0)+(c.alive[frame+1]?mix:0);
      c.node.setAttribute('cx',21+c.x*pitch);
      c.node.setAttribute('cy',18+c.y*pitch);
      c.node.setAttribute('r',4.25*pitch/12*fade*weight);
    }
  }
  var reduce=matchMedia('(prefers-reduced-motion: reduce)');
  var progress=0, request=0, hovered=false, focused=false, peek=false;
  function play(){
    cancelAnimationFrame(request);
    var to=hovered||focused||peek?1:0, from=progress, start=performance.now(),
        duration=Math.abs(to-from)*(to?980:653);
    function tick(now){
      var p=reduce.matches||!duration?1:clamp((now-start)/duration);
      progress=from+(to-from)*p; draw(progress);
      if(p<1)request=requestAnimationFrame(tick);
    }
    tick(start);
  }
  link.addEventListener('pointerenter',function(ev){if(ev.pointerType!=='touch'){hovered=true;play();}});
  link.addEventListener('pointerleave',function(){if(hovered){hovered=false;play();}});
  link.addEventListener('focus',function(){focused=link.matches(':focus-visible');play();});
  link.addEventListener('blur',function(){focused=false;play();});
  if(matchMedia('(hover: none)').matches&&'IntersectionObserver' in window){
    var seen=new IntersectionObserver(function(entries){
      if(entries[0].intersectionRatio<.85)return;
      seen.disconnect(); if(reduce.matches)return;
      peek=true; play(); setTimeout(function(){peek=false;play();},1700);
    },{threshold:.85});
    seen.observe(box);
  }
})();
</script>"""

# The result of a copy is also said to a screen reader: the status region is in the page before its text changes.
# Without a clipboard (a page opened over http, a refused permission) the browser's own box holds the command, selected.
COPY_JS = """<script>
(function(){
  var say=document.createElement('span'); say.className='sr'; say.setAttribute('role','status'); document.body.appendChild(say);
  document.addEventListener('click',function(ev){
    var b=ev.target.closest('[data-copy]'); if(!b||b.classList.contains('copied'))return;
    var text=b.getAttribute('data-copy');
    function ask(){window.prompt('Copy the command:',text);}
    if(!navigator.clipboard){ask();return;}
    navigator.clipboard.writeText(text).then(function(){
      var t=b.textContent; b.textContent='copied'; b.classList.add('copied'); say.textContent='Command copied';
      setTimeout(function(){b.textContent=t; b.classList.remove('copied'); say.textContent='';},1200);
    },ask);
  });
})();
</script>
"""

def render_run(tid):
    cmd = f"vt start {tid}"
    return f"""<div class="run">
      <div class="prompt"><span class="sigil">$</span><span>{e(cmd)}</span></div>
      <button class="copy" data-copy="{e(cmd)}">copy</button>
    </div>"""

# ---------------- detail page ----------------
def render_detail(t, related=(), newer=None, older=None):
    tid = t['id']; did = disp_id(tid); info = t.get('info', {})
    name = info.get('name', tid)
    cve = info.get('cve', '')
    sev = sev_of(t)
    cvss = info.get('cvss') or {}
    score = cvss.get('score', '')
    desc = (info.get('description') or '').strip()
    title = page_title(t)
    canonical = f"{SITE}/{did}/"   # trailing slash: the URL Pages serves (and the sitemap lists) without a redirect

    chips = []
    if sev:
        chips.append(f'<span class="sev sev-{e(sev)}">{e(sev.upper())}{(" "+e(score)) if score!="" else ""}</span>')
    chips.append(f'<span class="type">{e(info.get("type","LAB"))}</span>')
    diff = info.get('difficulty')
    if diff:
        chips.append(f'<span class="diff diff-{e(diff)}">{e(diff)}</span>')
    for tg in info.get('tags') or []:
        chips.append(f'<span class="tag">{e(tg)}</span>')

    # ---- spec rail: every metadata field present ----
    spec = []
    def srow(k, v, plain=False, wide=False):
        if v in (None, '', [], {}): return
        spec.append(f'<div class="srow{" wide" if wide else ""}"><dt>{e(k)}</dt>'
                    f'<dd class="{"plain" if plain else ""}">{v}</dd></div>')
    def metrics(m): return f'<div class="metrics">{e(m).replace("/", "/<wbr>")}</div>' if m else ''
    def vrow(k, v):
        # a version range holds commas itself (">= 1.0, < 1.4"): several ranges take a line each
        if isinstance(v, list) and len(v) > 1:
            srow(k, ''.join(f'<div>{e(x)}</div>' for x in v), wide=True)
        elif v:
            srow(k, e(v[0] if isinstance(v, list) else v))
    # Type, difficulty, severity and score are chips in the header: the rail does not repeat them.
    if info.get('simulated'): srow('Simulated', 'yes')
    if cve: srow('CVE', f'<a href="https://nvd.nist.gov/vuln/detail/{e(cve)}">{e(cve)}</a>')
    if info.get('ghsa'): srow('GHSA', e(info['ghsa']))
    if info.get('ghsl'): srow('GHSL', e(info['ghsl']))
    srow('CWE', e(', '.join(cwes_of(t))))
    if cvss.get('metrics'):
        vec = str(cvss['metrics'])                       # the vector names its own version: "CVSS:4.0/AV:N/..."
        ver = re.match(r'CVSS:(\d(?:\.\d)?)', vec)
        srow(('CVSS v' + ver.group(1)) if ver else 'CVSS', e(vec).replace('/', '/<wbr>'), wide=True)   # full-width row; break only after each "/"
    c4 = info.get('cvss_v4') or {}
    if c4.get('score') not in (None, ''):
        srow('CVSS v4', e(f"{c4.get('score','')} {c4.get('severity','')}".strip()) + metrics(c4.get('metrics', '')), wide=True)
    vrow('Affected', info.get('affected_versions'))
    if info.get('fixed_version'): srow('Fixed', e(info['fixed_version']))
    vrow('Patched', info.get('patched_versions'))
    if t.get('owasp'):
        ow = t['owasp']; srow('OWASP', e(', '.join(ow) if isinstance(ow, list) else str(ow)))
    tgs = info.get('targets')
    if tgs: srow('Product', e(', '.join(tgs) if isinstance(tgs, list) else tgs), plain=True)   # "target" and "lab" name the page itself
    srow('Author', e(info.get('author', '')), plain=True)
    if t.get('added_date'): srow('Added', e(str(t['added_date'])[:10]))
    if t.get('category'): srow('Category', e(t['category']))
    for pname, pc in (t.get('providers') or {}).items():
        val = e(pname); extra = []
        if isinstance(pc, dict):
            if pc.get('image'): extra.append(e(pc['image']))
            if pc.get('ports'): extra.append('ports ' + e(', '.join(str(x) for x in pc['ports'])))
        val += ''.join(metrics(x) for x in extra)   # one fact per line
        srow('Provider', val)

    # ---- sections ----
    secs = []
    def mll(s):
        # Long text: a block with indented or fenced lines stays as written, every other block is reflowed.
        return ''.join(f'<div class="mll">{e(blk)}</div>' if re.search(r'(?m)^(\s{2,}|\t)\S|```', blk) else prose(blk)
                       for blk in re.split(r'\n\s*\n', str(s).strip()))
    if desc: secs.append(('summary', 'Summary', prose(desc)))
    if t.get('technical'): secs.append(('technical', 'Technical detail', mll(t['technical'])))
    if t.get('impact'): secs.append(('impact', 'Impact', prose(t['impact'])))

    vulns = findings_of(t)
    nuclei = nuclei_of(t); poc = t.get('poc') or {}
    if vulns or nuclei or poc:
        body = ''
        for vb in vulns:
            if vb.get('name'): body += f'<h3 class="vln">{e(vb["name"])}</h3>'
            if vb.get('description'): body += prose(vb['description'])
            mparts = []
            if vb.get('method'): mparts.append(f'<span class="m-method">{e(vb["method"])}</span>')
            if vb.get('endpoint'): mparts.append(f'<span class="m-path">{e(vb["endpoint"])}</span>')
            if vb.get('param'):
                where = f" ({vb['location']})" if vb.get('location') else ''
                mparts.append(f'<span class="m-param">param=<b>{e(str(vb["param"]))}</b>{e(where)}</span>')
            if vb.get('cwe'): mparts.append(f'<span class="m-param">{e(vb["cwe"])}</span>')
            auth = vb.get('authentication') or {}
            authtxt = ''
            if auth:
                authtxt = 'unauthenticated' if (auth.get('required') is False or auth.get('type') == 'none') else 'auth: ' + str(auth.get('type', ''))
            elif vb.get('auth_required') is not None:
                authtxt = 'unauthenticated' if vb['auth_required'] is False else 'auth required'
            if authtxt:
                mparts.append(f'<span class="{"m-unauth" if authtxt == "unauthenticated" else "m-auth"}">{e(authtxt)}</span>')
            if mparts:
                body += '<p class="metaline">' + ''.join(mparts) + '</p>'   # spacing separates the parts
            if vb.get('vulnerable') is False: body += '<p class="note">Negative control: this place is not vulnerable. A tool that reports it is wrong.</p>'
            if vb.get('precondition'): body += f'<p class="note">Precondition: {e(vb["precondition"])}</p>'
            if vb.get('headers'):
                hh = vb['headers']
                if isinstance(hh, dict):
                    hs = '\n'.join(f'{k}: {v}' for k, v in hh.items())
                elif isinstance(hh, list):
                    lines = []
                    for it in hh:
                        if isinstance(it, dict):
                            if 'name' in it or 'value' in it:
                                lines.append(f"{it.get('name', it.get('key',''))}: {it.get('value','')}")
                            else:
                                lines.append('; '.join(f'{k}: {v}' for k, v in it.items()))
                        else:
                            lines.append(str(it))
                    hs = '\n'.join(lines)
                else:
                    hs = str(hh)
                body += f'<div class="io"><span class="lbl">HEADERS</span><pre class="code">{_hl_body(hs)}</pre></div>'
            if vb.get('chain'):
                items = ''.join(f'<li>{e(re.sub(STEP_NO, "", str(s)))}</li>' for s in vb['chain'])
                body += f'<div class="io"><span class="lbl">EXPLOITATION STEPS</span><ol class="steps">{items}</ol></div>'
            if vb.get('request'): body += f'<div class="io"><span class="lbl">REQUEST</span><pre class="code">{hl_http(vb["request"].rstrip())}</pre></div>'
            if vb.get('response'): body += f'<div class="io"><span class="lbl">RESPONSE</span><pre class="code">{hl_http(vb["response"].rstrip())}</pre></div>'
            if vb.get('highlight'):
                hl = vb['highlight']; body += f'<p class="note">Highlight: <code class="ic">{e(", ".join(hl) if isinstance(hl, list) else str(hl))}</code></p>'
            if vb.get('payloads'):
                body += '<div class="io"><span class="lbl">PAYLOADS</span><div class="payloads">'
                for p in vb['payloads']:
                    if isinstance(p, dict):
                        body += (f'<div class="pl"><div class="pl-h">{e(p.get("name",""))}'
                                 + (f': <span class="pl-note">{e(p.get("note",""))}</span>' if p.get('note') else '')
                                 + f'</div><pre class="code">{_hl_body(str(p.get("value","")))}</pre></div>')
                    else:
                        body += f'<div class="pl"><pre class="code">{_hl_body(str(p))}</pre></div>'
                body += '</div></div>'
            if isinstance(vb.get('payload_details'), str): body += mll(vb['payload_details'])
            ind = vb.get('indicators') or {}
            if ind.get('success') or ind.get('failure'):
                def ic(arr, c): return ''.join(f'<code class="ind {c}">{e(x)}</code>' for x in (arr or []))
                body += '<div class="io"><span class="lbl">INDICATORS</span><div class="inds">' + ic(ind.get('success'), 'ok') + ic(ind.get('failure'), 'no') + '</div></div>'
            if vb.get('note'): body += f'<p class="note">{e(vb["note"].strip())}</p>'
        if nuclei: body += poc_files(t, 'nuclei', nuclei)
        for pk, pvv in poc.items():
            if pk == 'nuclei': continue
            if pk == 'manual' and isinstance(pvv, list):
                items = ''.join(f'<li>{e(re.sub(STEP_NO, "", str(s)))}</li>' for s in pvv)
                body += f'<div class="io"><span class="lbl">MANUAL STEPS</span><ol class="steps">{items}</ol></div>'
                continue
            body += poc_files(t, pk, pvv)
        if body: secs.append(('poc', 'Exploitation & proof of concept', body))  # e() escapes it once

    tl = t.get('disclosure_timeline')
    if tl:
        rows = ''.join(f'<li><span class="tl-date">{e(x.get("date",""))}</span><span class="tl-ev">{e(x.get("event",""))}</span></li>' for x in tl if isinstance(x, dict))
        if rows: secs.append(('timeline', 'Disclosure timeline', f'<ul class="timeline">{rows}</ul>'))

    rem = t.get('remediation') or t.get('remedy')
    if rem:
        body = '<ul class="plain">' + ''.join(f'<li>{inline(x)}</li>' for x in rem) + '</ul>' if isinstance(rem, list) else mll(rem)
        secs.append(('remediation', 'Remediation', body))

    pin = t.get('post-install')
    if pin:
        body = '<ul class="plain">' + ''.join(f'<li>{inline(x)}</li>' for x in pin) + '</ul>' if isinstance(pin, list) else mll(pin)
        secs.append(('setup', 'Lab setup notes', body))

    md = t.get('metadata')
    if isinstance(md, dict) and md:
        rows = ''.join(f'<div class="srow"><dt>{e(k)}</dt><dd>{e(v if isinstance(v,(str,int,float)) else json.dumps(v))}</dd></div>' for k, v in md.items())
        secs.append(('metadata', 'Metadata', f'<dl class="spec meta-inline">{rows}</dl>'))

    # a template lists its own page among the references: on that page the link leads nowhere new
    refs = [r for r in refs_of(t) if http_url(r).rstrip('/').lower() != canonical.rstrip('/').lower()]
    if refs:
        items = ''.join(f'<li><a href="{e(http_url(r))}">{e(http_url(r))}</a></li>' if http_url(r) else f'<li>{e(r)}</li>' for r in refs)
        secs.append(('references', 'References', f'<ul class="refs">{items}</ul>'))

    if related:
        items = ''.join(f'<li><a href="../{e(disp_id(o["id"]))}/"><span class="catno">{e(disp_id(o["id"]))}</span> '   # the space parts ID and name in the link's spoken name
                        f'<span class="rel-t">{e(o.get("info", {}).get("name", o["id"]))}</span></a></li>' for o in related)
        secs.append(('related', 'Related labs', f'<ul class="related">{items}</ul>'))

    sections_html = ''
    toc = []
    for anchor, label, body in secs:
        toc.append(f'<li><a href="#{anchor}">{e(label)}</a></li>')
        sections_html += (f'<section class="doc" id="{anchor}">'
                          f'<h2>{e(label)}</h2>{body}</section>')

    ogimg = f"{SITE}/og/{tid}.png" if og else f"{SITE}/og-image.png"
    mdesc = meta_desc(desc) or meta_desc(f'{name}: a reproducible vulnerable lab. Run it locally with vt start {tid}.')
    out = head('../', title=e(title), desc=e(mdesc), canonical=e(canonical),
               ogtype='article', css='../assets/app.css', ogimg=e(ogimg),
               ogalt=e(lab_heading(t) if og else HOME_OG_ALT),   # the lab image shows the ID and the name
               extra=lab_jsonld(t, canonical, ogimg, mdesc))
    out += '<main id="main"><div class="frame">'
    out += ('<header class="dhero dots marks">'
            f'<nav class="crumbs" aria-label="Breadcrumb"><a href="../">Labs</a> / <span aria-current="page">{e(did)}</span></nav>'
            f'<div class="catno">{e(did)}</div>'
            f'<h1>{e(name)}</h1><div class="chips">{"".join(chips)}</div>'
            f'<div class="runblock"><h2>Run this lab</h2>{render_run(tid)}'
            f'<p class="runhelp">Lab not starting or behaving wrong? '
            f'<a href="{e(issue_url(t))}" target="_blank" rel="noopener">Report a problem with this lab</a>'
            + (f' · <a href="{e(edit_url(t))}" target="_blank" rel="noopener">Edit this lab on GitHub</a>' if edit_url(t) else '')
            + '</p></div>'
            '</header>')
    # The contents list starts closed: the reader opens it only to jump to a section.
    contents = (f'<details class="toc"><summary>On this page <span class="toc-n">{len(toc)} sections</span></summary>'
                f'<nav aria-label="On this page"><ol>{"".join(toc)}</ol></nav></details>')
    out += f'<div class="detail"><div class="main">{contents}{sections_html}</div>'
    out += f'<aside><dl class="spec">{"".join(spec)}</dl></aside></div>'
    pager = ''
    for o, rel, cls, key in ((newer, 'prev', 'pg-newer', 'Newer lab'), (older, 'next', 'pg-older', 'Older lab')):
        if o:
            od = disp_id(o['id'])
            pager += (f'<a class="{cls}" rel="{rel}" href="../{e(od)}/"><span class="pg-k">{key}</span> '
                      f'<span class="pg-t"><span class="catno">{e(od)}</span> {e(o.get("info", {}).get("name", o["id"]))}</span></a>')
    if pager:
        out += f'<nav class="pager" aria-label="Browse labs">{pager}</nav>'
    out += '</div></main>'  # frame, main
    out += FOOTER.format(root='../', mark=MARK) + COPY_JS + UI_JS + PUBLISHER_JS + '</body></html>'
    return out

# ---------------- home ----------------
# A GHSA or GHSL lab has no CVE number, but it is the same kind of lab: one filter covers all three.
ADVISORY_TYPES = ('GHSA', 'GHSL')
PILL_LABEL = {'CVE': 'CVE & advisory'}

def render_home(ts):
    counts = {}
    def bump(cat, key):
        counts.setdefault(cat, {}); counts[cat][key] = counts[cat].get(key, 0) + 1

    order = newest_first(ts)
    tag_n = {}
    rows = []
    for i, t in enumerate(order):
        tid = t['id']; did = disp_id(tid); info = t.get('info', {})
        sev = sev_of(t); typ = info.get('type', 'Lab'); diff = info.get('difficulty', '')
        yr = year_of(t)
        kind = 'CVE' if typ in ADVISORY_TYPES else typ   # the filter value; the row still shows the real type
        bump('type', kind)
        if sev: bump('severity', sev)
        if diff: bump('difficulty', diff)
        if yr: bump('year', yr)
        tags = info.get('tags') or []
        for tg in tags: tag_n[tg] = tag_n.get(tg, 0) + 1
        hay = ' '.join([tid, did, info.get('name', ''), info.get('cve', ''), ' '.join(tags), ' '.join(info.get('targets') or []), sev, typ, diff]).lower()
        chips = (f'<span class="sev sev-{e(sev)}">{e(sev.upper())}</span>' if sev else '') \
            + f'<span class="type">{e(typ)}</span>' \
            + (f'<span class="diff diff-{e(diff)}">{e(diff)}</span>' if diff else '')
        taghtml = ''.join(f'<span class="tag">{e(tg)}</span>' for tg in tags[:3])
        new = '<span class="new">New</span>' if is_new(t) else ''
        rows.append(
            f'<a class="lab" href="{e(did)}/" data-type="{e(kind)}" data-diff="{e(diff)}" '
            f'data-sev="{e(sev)}" data-year="{e(yr)}" data-hay="{e(hay)}" '
            f'data-i="{i}" data-rank="{SEV_RANK.get(sev, 0)}" data-id="{e(did.lower())}">'
            f'<span class="lab-id"><span class="catno">{e(did)}</span>{new}</span>'
            f'<span class="lab-main"><span class="lab-title">{e(info.get("name", tid))}</span>'
            f'<span class="lab-tags">{taghtml}</span></span>'
            f'<span class="lab-meta">{chips}</span>'
            '<span class="lab-go" aria-hidden="true">&rarr;</span></a>')

    def pills(cat, order=None):
        d = counts.get(cat, {})
        keys = [k for k in (order or sorted(d.keys(), key=lambda k: (-d[k], k))) if k in d]
        return ''.join(f'<button type="button" class="pill" aria-pressed="false" data-facet="{e(cat)}" data-val="{e(k)}">{e(PILL_LABEL.get(k, k))}<span class="pc"><span class="sr"> (</span>{d[k]}<span class="sr">)</span></span></button>' for k in keys)
    def group(cat, label, order=None):
        gid = f'pl-{cat}'
        return (f'<div class="pgroup" role="group" aria-labelledby="{gid}">'
                f'<span class="plabel" id="{gid}">{label}</span><div class="pset">{pills(cat, order)}</div></div>')

    total = len(ts)
    cve_n = counts.get('type', {}).get('CVE', 0)
    bench_n = counts.get('type', {}).get('Benchmark', 0)
    lab_n = counts.get('type', {}).get('Lab', 0)

    # example searches under the box: the newest CVE, then the two most used tags that still narrow the list
    tries = [c for c in [next((t['info']['cve'] for t in order if t.get('info', {}).get('cve')), '')] if c]
    tries += sorted((tg for tg, n in tag_n.items() if 2 <= n <= total * 0.25), key=lambda tg: (-tag_n[tg], tg))[:2]
    tryhtml = ''.join(f'<button type="button" class="try" data-try="{e(x)}">{e(x)} <span aria-hidden="true">&nearr;</span></button>' for x in tries)

    # newest lab, shown in full under the numbers: what it is, and the command and request that prove it
    feature = ''
    if order:
        t = order[0]; tid = t['id']; did = disp_id(tid); info = t.get('info', {}); sev = sev_of(t)
        score = (info.get('cvss') or {}).get('score', '')
        fchips = (f'<span class="sev sev-{e(sev)}">{e(sev.upper())}{(" " + e(score)) if score != "" else ""}</span>' if sev else '') \
            + f'<span class="type">{e(info.get("type", "Lab"))}</span>' \
            + (f'<span class="diff diff-{e(info["difficulty"])}">{e(info["difficulty"])}</span>' if info.get('difficulty') else '') \
            + (f'<span class="type">{e(ref_id(t))}</span>' if ref_id(t) else '') \
            + ''.join(f'<span class="tag">{e(tg)}</span>' for tg in (info.get('tags') or [])[:3])
        req = next((str(v['request']) for v in findings_of(t) if v.get('request')), '')
        term = f'<span class="sigil">$</span> vt start {e(tid)}'
        if req:
            term += '\n\n' + hl_http('\n'.join(req.rstrip().split('\n')[:10]))
        summary = meta_desc(info.get('description'), 180).replace('`', '')
        ref = ref_id(t); fname = str(info.get('name', tid))
        if ref:
            fname = re.sub(r'\s*\(' + re.escape(ref) + r'\)\s*$', '', fname) or fname   # the ID is in the chips
        feature = ('<section class="feature"><div class="feat-copy"><p class="eyebrow">Newest lab</p>'
                   f'<p class="catno">{e(did)}</p><h2>{e(fname)}</h2>'
                   f'<div class="chips">{fchips}</div>'
                   + (f'<p class="feat-d">{e(summary)}</p>' if summary else '')
                   + f'<a class="btn" href="{e(did)}/">View lab <span aria-hidden="true">&rarr;</span></a></div>'
                   '<div class="term"><div class="term-h"><span>terminal</span>'
                   f'<button class="copy" data-copy="vt start {e(tid)}">copy</button></div>'
                   f'<pre class="code">{term}</pre></div></section>')

    out = head('./', title=f'{BRAND}: vulnerable labs you start with one command',
               desc=e(HOME_DESC), canonical=SITE + '/', ogtype='website', css='assets/app.css',
               ogimg=SITE + '/og-image.png',
               extra='<link rel="alternate" type="application/json" href="/labs.json" title="Lab catalog">\n'
                     + jsonld(WEBSITE, ORG))
    out += '<main id="main"><div class="frame">'
    out += ('<section class="hero dots marks">'
            f'<p class="hero-cmd" aria-hidden="true">{dot_mark()}<span class="cmd">{typed("vt start")} '
            f'<span class="bar">|</span> <span class="flag">{typed(order[0]["id"] if order else "vt-id", 9)}</span></span></p>'
            '<h1>Spin up a vulnerable target from your terminal.</h1>'
            '<p class="lead">Hack and learn on your own machine. Every lab starts with one command.</p>'
            '<div class="searchbox" role="search">'
            '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>'
            '<input type="search" id="q" class="bigsearch" aria-label="Search labs" aria-keyshortcuts="/" '
            'placeholder="Search labs" autocomplete="off">'
            '<kbd class="kbdhint" aria-hidden="true">/</kbd>'
            '<a class="go" href="#labs" aria-label="Go to the results">'
            '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></a></div>'
            + (f'<p class="tries"><span>Try</span>{tryhtml}</p>' if tryhtml else '')
            + '</section>')
    out += ('<section class="stats" aria-label="The registry in numbers">'
            f'<div class="stat"><b>{total}</b><span>labs</span></div>'
            f'<div class="stat"><b>{cve_n}</b><span>CVE repros</span></div>'
            f'<div class="stat"><b>{bench_n}</b><span>benchmarks</span></div>'
            f'<div class="stat"><b>{lab_n}</b><span>app labs</span></div></section>')
    out += feature
    out += '<section class="registry" id="labs">'
    out += (f'<div class="rhead"><h2>Labs</h2><span class="count" role="status" aria-live="polite" aria-atomic="true"><b id="shown">{total}</b> of {total} labs</span>'
            '<button type="button" class="pill clear" id="clear" hidden>Clear</button>'
            '<label class="sortlab" for="sort">Sort</label>'
            '<select id="sort" class="sortsel"><option value="new">Newest</option>'
            '<option value="sev">Severity</option><option value="id">ID</option></select></div>')
    # severity only exists on CVE/advisory labs and level only on benchmarks: say so in the label,
    # otherwise picking one silently hides the other kind
    out += ('<div class="filterbar"><div class="pillrow">'
            + group('type', 'Type')
            + group('severity', 'CVE severity', order=["critical","high","medium","low"])
            + group('difficulty', 'Benchmark level', order=["Easy","Medium","Hard"])
            + '</div></div>')
    out += f'<div class="grid" id="grid">{"".join(rows)}</div>'
    # the list starts short: the script shows the first labs and this button opens the rest
    out += '<button type="button" class="more" id="more" hidden></button>'
    # empty result: say what matched nothing and give the two ways forward (clear, or ask for the lab)
    out += ('<div class="empty" id="empty" hidden><p class="empty-t" id="empty-t">No labs match these filters.</p>'
            '<p class="empty-d">Check the ID, or try a product name, CVE or tag. If the lab does not exist yet, ask for it.</p>'
            '<div id="empty-suggest"></div>'
            '<p class="nf-primary"><button type="button" class="btn" id="empty-clear">Clear search and filters</button></p>'
            f'<ul class="nf-more"><li><a id="empty-request" href="{e(ISSUES)}" target="_blank" rel="noopener">Request a lab</a> '
            '<span class="nf-note">opens GitHub</span></li></ul></div>')
    out += '</section>'
    out += SUGGEST_JS
    out += '<script>var VT_REQ=' + json.dumps({'issues': ISSUES, 'body': SEARCH_REQUEST_BODY}).replace('</', '<\\/') + ';</script>'
    out += '</div></main>'  # frame, main
    out += FOOTER.format(root='./', mark=MARK)
    out += """<script>
(function(){
  var q=document.getElementById('q'), grid=document.getElementById('grid'), sort=document.getElementById('sort'),
      cards=[].slice.call(document.querySelectorAll('.lab')),
      shown=document.getElementById('shown'), pills=[].slice.call(document.querySelectorAll('.pill[data-facet]'));
  var map={type:'type',severity:'sev',difficulty:'diff'};
  // search synonyms: typing any term in a group also finds labs that use the others
  var SYN=[['sqli','sql injection'],['xss','cross site scripting','cross-site scripting'],
    ['rce','remote code execution','command injection','command execution','os command injection'],
    ['lfi','local file inclusion'],['rfi','remote file inclusion'],['path traversal','directory traversal'],
    ['ssrf','server side request forgery','server-side request forgery'],
    ['ssti','server side template injection','server-side template injection'],
    ['xxe','xml external entity'],['idor','insecure direct object reference'],
    ['csrf','cross site request forgery','cross-site request forgery'],['dos','denial of service'],
    ['deserialization','insecure deserialization','object injection'],
    ['auth bypass','authentication bypass'],['info leak','information disclosure','information leak']];
  // every word of an alternative must be in the haystack (AND); the term matches if any alternative does
  function allWords(hay,alt){var w=alt.split(/\s+/);for(var i=0;i<w.length;i++){if(w[i]&&hay.indexOf(w[i])<0)return false;}return true;}
  function termHit(hay,t){
    if(!t)return true;
    var alts=[t];
    SYN.forEach(function(g){if(g.indexOf(t)>=0)g.forEach(function(o){if(o!==t)alts.push(o);});});
    for(var i=0;i<alts.length;i++){if(allWords(hay,alts[i]))return true;}
    return false;
  }
  var more=document.getElementById('more'), limit=5;   // rows on screen until the reader asks for all
  var param={type:'type',severity:'severity',difficulty:'level'};   // URL names: ?q=&type=&severity=&level=&sort=
  function active(){var a={};pills.forEach(function(p){if(p.classList.contains('on'))(a[p.dataset.facet]=a[p.dataset.facet]||[]).push(p.dataset.val);});return a;}
  function setPill(p,on){p.classList.toggle('on',on);p.setAttribute('aria-pressed',on?'true':'false');}
  // keep the view in the URL so it can be shared and survives Back (replaceState: no history entry per keystroke)
  function sync(){
    var u=new URLSearchParams(), f=active(), t=q.value.trim();
    if(t)u.set('q',t);
    for(var k in f)u.set(param[k],f[k].join(','));
    if(sort.value!=='new')u.set('sort',sort.value);
    var s=u.toString(); history.replaceState(null,'',s?'?'+s:location.pathname);
  }
  function reorder(){
    var list=cards.slice(), by=sort.value;
    if(by==='sev')list.sort(function(a,b){return (b.dataset.rank-a.dataset.rank)||(a.dataset.i-b.dataset.i);});
    else if(by==='id')list.sort(function(a,b){return a.dataset.id.localeCompare(b.dataset.id,'en',{numeric:true});});
    else list.sort(function(a,b){return a.dataset.i-b.dataset.i;});
    list.forEach(function(c){grid.appendChild(c);});
  }
  function apply(){
    var term=(q.value||'').trim().toLowerCase(), f=active(), n=0, tm=0;
    [].forEach.call(grid.children,function(c){   // in the order on screen, so the limit keeps the top rows
      var hit=termHit(c.dataset.hay,term);
      if(hit)tm++;                               // matches the term alone, before facet filters
      var ok=hit;
      if(ok) for(var k in f){ if(f[k].indexOf(c.dataset[map[k]])<0){ok=false;break;} }
      c.style.display=ok&&n<limit?'':'none'; if(ok)n++;
    });
    more.hidden=n<=limit; more.textContent='Show all '+n+' labs';
    shown.textContent=n; showEmpty(n,tm); sync();
    document.getElementById('clear').hidden=!term&&!Object.keys(f).length;   // nothing to clear: no button
    document.body.classList.toggle('searching',!!term);   // results move up under the search box
  }
  var em=document.getElementById('empty'), et=document.getElementById('empty-t'), er=document.getElementById('empty-request'),
      ed=document.querySelector('.empty-d'), ereq=er.closest('li'), ec=document.getElementById('empty-clear');
  function showEmpty(n,tm){
    em.hidden=n>0; if(n>0)return;
    var t=q.value.trim(), quoted='\u201c'+t+'\u201d';
    var box=document.getElementById('empty-suggest'); box.textContent='';
    if(t&&tm>0){   // the term does match labs; active filters hide them, so the lab is not missing
      et.textContent=tm+(tm===1?' lab matches ':' labs match ')+quoted+', but your filters hide '+(tm===1?'it':'them')+'.';
      ed.textContent='Clear the filters to see '+(tm===1?'it':'them')+'.';
      if(ereq)ereq.hidden=true;                 // do not offer to request a lab that exists
      ec.textContent='Clear filters'; ec.dataset.mode='filters';
      return;
    }
    if(ereq)ereq.hidden=false;
    ec.textContent='Clear search and filters'; ec.dataset.mode='';
    ed.textContent='Check the ID, or try a product name, CVE or tag. If the lab does not exist yet, ask for it.';
    et.textContent=t?'No labs match '+quoted+'.':'No labs match these filters.';
    er.href=VT_REQ.issues+'?'+new URLSearchParams({title:'[Lab request] '+t, body:VT_REQ.body.replace('{q}', t?' for '+quoted:'')});
    er.textContent=t?'Request '+quoted+' as a lab':'Request a lab';
    if(t) vtSuggest(t,function(x){ if(x&&!em.hidden&&q.value.trim()===t) box.appendChild(vtSuggestCard(x)); });
  }
  ec.addEventListener('click',function(){
    if(ec.dataset.mode==='filters'){ pills.forEach(function(p){setPill(p,false);}); apply(); }   // keep the term
    else { document.getElementById('clear').click(); }
    q.focus();
  });
  // restore a shared / returning view
  var u=new URLSearchParams(location.search);
  if(u.get('q'))q.value=u.get('q');
  var asked={}; for(var k in param)asked[k]=(u.get(param[k])||'').split(',');
  if(asked.type.indexOf('GHSA')>=0||asked.type.indexOf('GHSL')>=0)asked.type.push('CVE');   // links made before the three types shared one filter
  pills.forEach(function(p){if(asked[p.dataset.facet].indexOf(p.dataset.val)>=0)setPill(p,true);});
  if(u.get('sort')==='sev'||u.get('sort')==='id')sort.value=u.get('sort');
  reorder(); apply();
  q.addEventListener('input',apply);
  sort.addEventListener('change',function(){reorder();apply();});
  more.addEventListener('click',function(){limit=Infinity;apply();});
  pills.forEach(function(p){p.addEventListener('click',function(){setPill(p,!p.classList.contains('on'));apply();});});
  var cl=document.getElementById('clear'); if(cl)cl.addEventListener('click',function(){q.value='';pills.forEach(function(p){setPill(p,false);});apply();});
  // example searches and the arrow in the search box: run the search, then bring the list into view
  var labs=document.getElementById('labs');
  function toLabs(){labs.scrollIntoView({block:'start'});}
  [].forEach.call(document.querySelectorAll('.try'),function(b){b.addEventListener('click',function(){q.value=b.getAttribute('data-try');apply();});});
  q.addEventListener('keydown',function(ev){if(ev.key==='Enter'){ev.preventDefault();toLabs();}});
  // "/" jumps to search from anywhere except a text field
  document.addEventListener('keydown',function(ev){
    var a=document.activeElement;
    if(ev.key!=='/'||ev.metaKey||ev.ctrlKey||ev.altKey||(a&&(/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)||a.isContentEditable)))return;
    ev.preventDefault(); q.focus(); q.select();
  });
})();
</script>"""
    out += COPY_JS + UI_JS + PUBLISHER_JS + '</body></html>'
    return out

# ---------------- 404 + legacy URL redirects ----------------
def render_404():
    out = head('/', title=f'Not found | {BRAND}', desc='This page does not exist.',
               canonical='', ogtype='website', css='/assets/app.css',   # served for every missing path: no address of its own
               ogimg=SITE + '/og-image.png', extra='<meta name="robots" content="noindex">\n')
    from urllib.parse import urlencode
    request = ISSUES + '?' + urlencode({'title': '[Lab request] ', 'body': LAB_REQUEST_BODY.format(url='')})
    out += ('<main id="main"><div class="frame"><div class="notfound dots"><p class="catno">404</p>'
            '<h1>This target is not in the registry.</h1>'
            '<p class="lead" id="nf-lead">The link may be old or mistyped. Search the registry by ID, CVE or product, '
            'or ask for the lab to be added.</p>'
            '<div id="nf-suggest"></div>'
            '<p class="nf-primary"><a class="btn" href="/">Go to the registry</a></p>'
            '<ul class="nf-more"><li id="nf-search-li" hidden><a id="nf-search" href="/">Search the registry</a></li>'
            f'<li><a id="nf-request" href="{e(request)}" target="_blank" rel="noopener">Request a lab</a> '
            '<span class="nf-note">opens GitHub</span></li></ul>'
            '</div></div></main>')
    out += FOOTER.format(root='/', mark=MARK) + SUGGEST_JS + NOTFOUND_JS + UI_JS + PUBLISHER_JS + '</body></html>'
    return out

SEARCH_REQUEST_BODY = ('Requested from a registry search with no results{q}.\n\n'
                       '**What should this lab cover?** (CVE / advisory ID, product and affected version)\n\n\n'
                       '**References**\n')

LAB_REQUEST_BODY = ('Requested from a link that does not exist yet{url}.\n\n'
                    '**What should this lab cover?** (CVE / advisory ID, product and affected version)\n\n\n'
                    '**References**\n')

# 404 is one static file served for every missing path: read the path and, when its last segment looks
# like an ID, offer a search for it and prefill the request with it. Without JS the generic links stay.
SUGGEST_JS = """<script>
// "Did you mean ...?": the lab whose ID / CVE / GHSA is closest to a mistyped term (edit distance over /labs.json)
function vtSuggest(term,done){
  var t=String(term||'').toLowerCase(); if(t.length<4){done(null);return;}
  function lev(a,b){var n=b.length,p=[],i,j,prev,tmp;for(j=0;j<=n;j++)p[j]=j;
    for(i=1;i<=a.length;i++){prev=p[0];p[0]=i;for(j=1;j<=n;j++){tmp=p[j];p[j]=Math.min(p[j]+1,p[j-1]+1,prev+(a[i-1]===b[j-1]?0:1));prev=tmp;}}
    return p[n];}
  fetch('/labs.json').then(function(r){return r.json();}).then(function(L){
    var best=null,bd=1e9;
    L.forEach(function(x){[x.vt_id,x.id,x.cve,x.ghsa].forEach(function(k){if(!k)return;var d=lev(t,String(k).toLowerCase());if(d<bd){bd=d;best=x;}});});
    done(bd>0&&bd<=Math.min(3,Math.floor(t.length/4))?best:null);   // close enough to be a typo, not a different ID
  }).catch(function(){done(null);});
}
function vtSuggestCard(x){
  var a=document.createElement('a'); a.className='nf-suggest'; a.href='/'+x.vt_id+'/';
  [['nf-k','Did you mean'],['catno',x.vt_id],['nf-n',x.name]].forEach(function(p){
    var s=document.createElement('span'); s.className=p[0]; s.textContent=p[1]; a.appendChild(s);});
  return a;
}
</script>
"""

# The last segment of a path, decoded. A path with a malformed % sequence ("/VT-2025-1%") makes
# decodeURIComponent throw: then each valid sequence is decoded on its own and the rest is dropped.
PATH_SEGMENT_JS = """function vtPathSegment(path){
  var p;
  try{p=decodeURIComponent(path);}
  catch(err){p=path.replace(/(%[0-9A-Fa-f]{2})+/g,function(m){try{return decodeURIComponent(m);}catch(err){return '';}}).replace(/%/g,'');}
  return p.split('/').filter(Boolean).pop()||'';
}"""

NOTFOUND_JS = """<script>
""" + PATH_SEGMENT_JS + """
(function(){
  var seg=vtPathSegment(location.pathname);
  if(!/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/.test(seg)||/\\.(html?|php|png|jpe?g|svg|css|js|xml|txt|json)$/i.test(seg))return;
  var s=document.getElementById('nf-search'), r=document.getElementById('nf-request'), l=document.getElementById('nf-lead'),
      quoted='\\u201c'+seg+'\\u201d';
  s.href='/?q='+encodeURIComponent(seg); s.textContent='Search the registry for '+quoted;
  document.getElementById('nf-search-li').hidden=false;
  var u=new URL(r.href); u.searchParams.set('title','[Lab request] '+seg);
  u.searchParams.set('body',u.searchParams.get('body').replace('yet.','yet: '+location.origin+location.pathname+'.'));
  r.href=u.toString(); r.textContent='Request '+quoted+' as a lab';
  l.textContent='There is no lab at '+quoted+' yet. It may have a different ID, or it may not exist.';
  vtSuggest(seg,function(x){ if(!x)return;
    l.textContent='There is no lab at '+quoted+', but one has a very similar ID.';
    document.getElementById('nf-suggest').appendChild(vtSuggestCard(x)); });
})();
</script>
"""

def redirect_page(to, canonical):
    """Static redirect for a URL the old site published (keeps shared links alive)."""
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
            '<meta name="robots" content="noindex">'
            f'<meta http-equiv="refresh" content="0;url={e(to)}">'
            f'<link rel="canonical" href="{e(canonical)}"><title>Redirecting…</title></head>'
            f'<body><p>Moved to <a href="{e(to)}">{e(to)}</a>.</p></body></html>')

# old site: /detail.html?id=<tid>  ->  /VT-YYYY-NNNNN/
LEGACY_DETAIL = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="robots" content="noindex">
<title>Redirecting…</title>
<script>(function(){var id=new URLSearchParams(location.search).get('id')||'';
if(/^[A-Za-z0-9._-]+$/.test(id)){location.replace('/'+(id.toLowerCase().indexOf('vt-')===0?'VT-'+id.slice(3):id)+'/'+location.hash);}
else{location.replace('/');}})();</script></head>
<body><p>Moved to the <a href="/">registry</a>.</p></body></html>"""

# ---------------- GEO: machine-readable catalog for AI answer engines ----------------
def lab_catalog(order):
    """/labs.json: one record per lab, the facts an answer engine needs to cite a lab correctly."""
    out = []
    for t in order:
        info = t.get('info', {}); tid = t['id']; did = disp_id(tid); cvss = info.get('cvss') or {}
        rec = {'id': tid, 'vt_id': did, 'url': f'{SITE}/{did}/', 'name': info.get('name', tid),
               'type': info.get('type', 'Lab'), 'cve': info.get('cve') or None, 'ghsa': info.get('ghsa') or None,
               'cwe': ', '.join(cwes_of(t)) or None, 'severity': sev_of(t) or None, 'cvss': cvss.get('score'),
               'difficulty': info.get('difficulty') or None, 'targets': info.get('targets') or [],
               'tags': info.get('tags') or [], 'added': iso_date(t.get('added_date')) or None,
               'summary': meta_desc(info.get('description'), 300), 'run': f'vt start {tid}'}
        out.append({k: v for k, v in rec.items() if v not in (None, '')})
    return out

def llms_txt(order):
    """/llms.txt (llmstxt.org): what the site is, then every lab as a cited link, grouped by kind."""
    groups = [('CVE reproductions', lambda t: t['info'].get('type') == 'CVE'),
              ('Security advisories (GHSA / GHSL)', lambda t: t['info'].get('type') in ('GHSA', 'GHSL')),
              ('App labs', lambda t: t['info'].get('type') == 'Lab'),
              ('Benchmarks', lambda t: t['info'].get('type') == 'Benchmark')]
    lines = [f'# {BRAND}', '', f'> {HOME_DESC} Maintained by HappyHackingSpace.', '',
             'Every lab page has a summary, references and the command that starts the lab. '
             'Where the template documents them, the page also shows the root cause, the impact, '
             'the exploitation steps with the HTTP requests involved and the remediation. '
             'Labs are intentionally vulnerable: run them only on your own machine or systems you are authorised to test.', '',
             '## Catalog', '',
             f'- [Full catalog (text)]({SITE}/llms-full.txt): every lab in one document — facts, summary, root cause, impact, exploitation steps and references',
             f'- [Lab catalog (JSON)]({SITE}/labs.json): every lab with ID, CVE, CWE, severity, summary, run command and URL',
             f'- [New labs (RSS)]({SITE}/feed.xml): the {FEED_SIZE} most recently added labs',
             f'- [Sitemap]({SITE}/sitemap.xml)', '']
    for title, keep in groups:
        labs = [t for t in order if keep(t)]
        if not labs:
            continue
        lines += [f'## {title}', '']
        for t in labs:
            info = t['info']; did = disp_id(t['id'])
            label = lab_heading(t)
            lines.append(f'- [{label}]({SITE}/{did}/): {meta_desc(info.get("description"), 140)}')
        lines.append('')
    lines += ['## Optional', '',
              '- [vt CLI](https://github.com/HappyHackingSpace/vt): the command-line tool that starts the labs',
              '- [Lab templates](https://github.com/HappyHackingSpace/vt-templates): source of every lab', '']
    return '\n'.join(lines)

def llms_full_txt(order):
    """/llms-full.txt (llmstxt.org optional): the whole catalog as one plaintext document, so a model can
    ingest every lab in a single fetch. Each lab carries its facts, summary, root cause, impact, exploitation
    steps (the index.yaml chain and the raw request) and references, in Markdown. No HTML, no truncation."""
    def para(s):
        return ' '.join(str(s or '').split())
    def block(label, text):
        t = para(text)
        return [f'### {label}', '', t, ''] if t else []
    out = [f'# {BRAND} — full catalog', '',
           f'> {HOME_DESC} Maintained by HappyHackingSpace.', '',
           'Every lab is intentionally vulnerable; run each only on your own machine or systems you are '
           'authorised to test. Canonical pages and metadata: '
           f'{SITE}/llms.txt · {SITE}/labs.json · {SITE}/sitemap.xml.', '', '---', '']
    for t in order:
        info = t.get('info', {}); tid = t['id']; did = disp_id(tid); url = f'{SITE}/{did}/'
        out += [f'## {lab_heading(t)}', '', f'URL: {url}', '']
        facts = [f'Type: {info.get("type", "Lab")}']
        sev = sev_of(t); score = (info.get('cvss') or {}).get('score')
        if sev: facts.append('Severity: ' + sev + (f' (CVSS {score})' if score not in (None, '') else ''))
        if info.get('cve'): facts.append('CVE: ' + str(info['cve']))
        if info.get('ghsa'): facts.append('GHSA: ' + str(info['ghsa']))
        if cwes_of(t): facts.append('CWE: ' + ', '.join(cwes_of(t)))
        aff = info.get('affected_versions') or []
        if aff: facts.append('Affected: ' + ', '.join(str(a) for a in aff))
        if info.get('fixed_version'): facts.append('Fixed: ' + str(info['fixed_version']))
        if iso_date(t.get('added_date')): facts.append('Added: ' + iso_date(t.get('added_date')))
        out += ['- ' + '\n- '.join(facts), '', f'Run it locally: `vt start {tid}`', '']
        out += block('Summary', info.get('description'))
        out += block('Root cause', t.get('technical'))
        out += block('Impact', t.get('impact'))
        for vb in findings_of(t):
            if vb.get('vulnerable') is False:
                continue
            head = para(vb.get('name') or vb.get('id') or 'Finding')
            meth = ' '.join(x for x in (vb.get('method'), vb.get('endpoint')) if x)
            out += [f'### Exploitation — {head}' + (f' ({meth})' if meth else ''), '']
            if vb.get('description'): out += [para(vb['description']), '']
            if vb.get('chain'):
                out += [f'{i}. {para(re.sub(STEP_NO, "", str(s)))}' for i, s in enumerate(vb['chain'], 1)] + ['']
            if vb.get('request'):
                out += ['Request:', '', '```http', str(vb['request']).rstrip(), '```', '']
        rem = t.get('remediation') or []
        if isinstance(rem, str): rem = [rem]
        if rem:
            out += ['### Remediation', ''] + [f'- {para(r)}' for r in rem] + ['']
        refs = [str(r) for r in refs_of(t) if r]
        if refs:
            out += ['### References', ''] + [f'- {r}' for r in refs] + ['']
        out += ['---', '']
    return '\n'.join(out)

FEED_SIZE = 50
HOME_MAX_KB = 250   # the home page embeds every lab card; warn past this so it does not bloat unnoticed

def rss_feed(order):
    """/feed.xml (RSS 2.0): the newest labs. lastBuildDate is the newest lab's date, not the build time,
    so the several automatic rebuilds a day do not look like changes to feed readers."""
    from email.utils import format_datetime
    from datetime import datetime, timezone
    def rfc822(t):
        d = iso_date(t.get('added_date'))
        return format_datetime(datetime.fromisoformat(d).replace(tzinfo=timezone.utc)) if d else ''
    x = lambda s: html.escape(str(s), quote=False)
    items = []
    for t in order[:FEED_SIZE]:
        info = t.get('info', {}); tid = t['id']; did = disp_id(tid); url = f'{SITE}/{did}/'
        name = str(info.get('name') or did)
        title = lab_heading(t)
        body = meta_desc(info.get('description'), 400) or name
        sev = sev_of(t); cats = [info.get('type', 'Lab')] + ([sev] if sev else [])
        author = str(info.get('author') or ORG['name'])
        score = (info.get('cvss') or {}).get('score'); aff = info.get('affected_versions') or []
        # rich HTML body so feed readers show the facts and the run command, not just one line
        facts = [f'<li><strong>Type:</strong> {x(info.get("type", "Lab"))}</li>']
        if sev: facts.append(f'<li><strong>Severity:</strong> {x(sev)}' + (f' (CVSS {x(score)})' if score else '') + '</li>')
        if info.get('cve'): facts.append(f'<li><strong>CVE:</strong> {x(info["cve"])}</li>')
        if aff: facts.append('<li><strong>Affected:</strong> ' + x(', '.join(str(a) for a in aff[:4])) + '</li>')
        rich = (f'<p>{x(body)}</p><ul>' + ''.join(facts) + '</ul>'
                f'<p>Run it locally:</p><pre><code>vt start {x(tid)}</code></pre>'
                f'<p><a href="{x(url)}">Open the lab page</a></p>').replace(']]>', ']]&gt;')
        items.append('    <item>\n'
                     f'      <title>{x(title)}</title>\n      <link>{x(url)}</link>\n'
                     f'      <guid isPermaLink="true">{x(url)}</guid>\n'
                     f'      <dc:creator>{x(author)}</dc:creator>\n'
                     + (f'      <pubDate>{rfc822(t)}</pubDate>\n' if rfc822(t) else '')
                     + ''.join(f'      <category>{x(c)}</category>\n' for c in cats)
                     + f'      <description>{x(body + " Run it: vt start " + tid)}</description>\n'
                     f'      <content:encoded><![CDATA[{rich}]]></content:encoded>\n'
                     '    </item>\n')
    newest = next((rfc822(t) for t in order if rfc822(t)), '')
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"'
            ' xmlns:content="http://purl.org/rss/1.0/modules/content/"'
            ' xmlns:dc="http://purl.org/dc/elements/1.1/">\n  <channel>\n'
            f'    <title>{BRAND}: new labs</title>\n    <link>{SITE}/</link>\n'
            f'    <description>{x(HOME_DESC)}</description>\n    <language>en</language>\n'
            + (f'    <lastBuildDate>{newest}</lastBuildDate>\n' if newest else '')
            + f'    <atom:link href="{SITE}/feed.xml" rel="self" type="application/rss+xml"/>\n'
            f'    <image><url>{SITE}/icon-192.png</url><title>{BRAND}: new labs</title><link>{SITE}/</link></image>\n'
            + ''.join(items) + '  </channel>\n</rss>\n')

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)

# ---------------- loading: one template with a wrong type must not stop the build ----------------
# The pages read each field as one type (docs/SCHEMA.md). load_templates() makes every value that type,
# so the code above needs no type checks. vt-templates validates strictly; the site only has to stay up.
def as_text(v):
    """A number becomes text. A list or an object has no text form: None, the field is dropped."""
    return v if isinstance(v, str) else str(v) if isinstance(v, (int, float)) else None

def as_list(v):
    """A list of texts. One value becomes a list of one; an item that is a list or an object is dropped."""
    return [x for x in map(as_text, v if isinstance(v, list) else [v]) if x is not None]

def as_text_or_list(v):
    return as_list(v) if isinstance(v, list) else as_text(v)

def as_owasp(v):
    """Older templates give OWASP as an object ({'category': 'A03:2021', 'name': 'Injection'}): its values are kept."""
    return as_text_or_list(list(v.values()) if isinstance(v, dict) else v)

def as_dict(v):
    return v if isinstance(v, dict) else None

def as_score(v):
    """A CVSS score stays a number or a text, so labs.json keeps its type."""
    return v if isinstance(v, (str, int, float)) and not isinstance(v, bool) else None

def as_records(v):
    """A list (payloads, timeline) whose items the page reads one by one and type-checks itself."""
    return v if isinstance(v, list) else None

CVSS_FIELDS = {'score': as_score, 'severity': as_text, 'metrics': as_text}
FINDING_FIELDS = dict(
    {k: as_text for k in ('id', 'name', 'description', 'method', 'endpoint', 'param', 'location', 'cwe',
                          'precondition', 'request', 'response', 'note', 'payload_details')},
    chain=as_list, highlight=as_text_or_list, payloads=as_records, indicators=as_dict, authentication=as_dict)
INFO_FIELDS = dict(
    {k: as_text for k in ('name', 'description', 'author', 'type', 'cve', 'ghsa', 'ghsl', 'cwe', 'difficulty', 'fixed_version')},
    cvss=as_dict, cvss_v4=as_dict,
    **{k: as_list for k in ('targets', 'tags', 'references', 'affected_versions', 'patched_versions')})
TOP_FIELDS = dict(
    {k: as_text for k in ('technical', 'impact', 'category', 'added_date')},
    info=as_dict, poc=as_dict, providers=as_dict, references=as_list, disclosure_timeline=as_records,
    owasp=as_owasp, **{k: as_text_or_list for k in ('remediation', 'remedy', 'post-install')})
ID_OK = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')   # the ID is a folder name in dist/ and a URL segment

def clean_fields(node, fields, where, warn):
    """Make each listed field of node the type its converter gives. A value with no such form is removed.
    Each change is reported through warn; a null is removed without a report."""
    for key, convert in fields.items():
        if key not in node:
            continue
        old = node[key]
        new = None if old is None else convert(old)
        if new is None:
            del node[key]
        else:
            node[key] = new
        if old is not None and (new != old or type(new) is not type(old)):
            warn(f'{where}{key}: {type(old).__name__} {"dropped" if new is None else "made " + type(new).__name__}')

def clean_template(t, warn=lambda msg: None):
    """Give every field of the template t the type the pages expect, in place. Returns t."""
    clean_fields(t, TOP_FIELDS, '', warn)
    info = t.setdefault('info', {})
    clean_fields(info, INFO_FIELDS, 'info.', warn)
    for key in ('cvss', 'cvss_v4'):
        clean_fields(info.get(key) or {}, CVSS_FIELDS, f'info.{key}.', warn)
    clean_fields(t.get('poc') or {}, {k: as_list for k in t.get('poc') or {}}, 'poc.', warn)
    for name, provider in (t.get('providers') or {}).items():
        if isinstance(provider, dict):
            clean_fields(provider, {'image': as_text, 'ports': as_records}, f'providers.{name}.', warn)
    for i, finding in enumerate(findings_of(t)):
        where = f'vulnerabilities[{i}].'
        clean_fields(finding, FINDING_FIELDS, where, warn)
        clean_fields(finding.get('indicators') or {}, {'success': as_list, 'failure': as_list}, where + 'indicators.', warn)
    return t

def load_templates(path):
    """Read templates.json and return the templates that the site can build, each with clean types.
    A record that is not an object, or has no usable or a repeated ID, is skipped.
    Each fix and each skip is one WARNING line on stderr. A file that is not a list stops the build."""
    with open(path) as f:
        data = json.load(f)
    if not isinstance(data, list):
        print(f'{path}: expected a list of templates, found {type(data).__name__}', file=sys.stderr)
        sys.exit(1)
    out, seen = [], set()
    for i, t in enumerate(data):
        tid = t.get('id') if isinstance(t, dict) else None
        usable = isinstance(tid, str) and ID_OK.fullmatch(tid)
        if not usable or tid in seen:
            print(f'WARNING: template {i} skipped: {"repeated" if usable else "no usable"} id ({str(tid)[:60]!r})',
                  file=sys.stderr)
            continue
        seen.add(tid)
        out.append(clean_template(t, lambda msg: print(f'WARNING: {tid}: {msg}', file=sys.stderr)))
    return out

def main():
    if os.environ.get('REQUIRE_OG') == '1' and not og:   # before dist/ is touched
        print(f'REQUIRE_OG=1 but the per-lab share images cannot be drawn: {OG_ERROR}. Install Pillow.', file=sys.stderr)
        sys.exit(1)
    src = next((p for p in CANDIDATES if os.path.exists(p)), None)
    if not src:
        print('no templates.json found'); sys.exit(1)
    ts = load_templates(src)
    print(f'source: {os.path.relpath(src)}  ({len(ts)} templates)')
    if os.path.isdir(DIST): shutil.rmtree(DIST)
    os.makedirs(os.path.join(DIST, 'assets', 'brand'))
    shutil.copy(os.path.join(HERE, 'assets', 'app.css'), os.path.join(DIST, 'assets', 'app.css'))

    # brand: only the files the pages ask for are published. The publisher mark keeps its path,
    # the web icons and the share image go to the site root. The rest of assets/brand is working material.
    brand = os.path.join(HERE, 'assets', 'brand')
    shutil.copy(os.path.join(brand, 'hhs.svg'), os.path.join(DIST, 'assets', 'brand', 'hhs.svg'))
    web = os.path.join(brand, 'web')
    for fn in ('favicon.ico', 'favicon.svg', 'apple-touch-icon.png', 'icon-192.png', 'icon-512.png',
               'maskable-512.png', 'site.webmanifest', 'og-image.png'):
        shutil.copy(os.path.join(web, fn), os.path.join(DIST, fn))
    cname = os.path.join(HERE, 'CNAME')
    if os.path.exists(cname):
        shutil.copy(cname, os.path.join(DIST, 'CNAME'))

    home_html = render_home(ts)
    write(os.path.join(DIST, 'index.html'), home_html)
    home_kb = len(home_html.encode('utf-8')) / 1024   # the home embeds every lab card; watch it grow
    if og:   # the site's share image carries today's counts; without Pillow the committed one above stays
        kinds = [t.get('info', {}).get('type', 'Lab') for t in ts]
        og.render_home(os.path.join(DIST, 'og-image.png'),
                       [(len(ts), 'labs'), (kinds.count('CVE'), 'CVE repros'),
                        (kinds.count('Benchmark'), 'benchmarks'), (kinds.count('Lab'), 'app labs')])
    write(os.path.join(DIST, '404.html'), render_404())
    write(os.path.join(DIST, 'detail.html'), LEGACY_DETAIL)
    urls = [SITE + '/']
    aliases = 0
    order = newest_first(ts)          # same order as the home grid, so Newer/Older match it
    rel = related_index(ts)
    for i, t in enumerate(order):
        tid, did = t['id'], disp_id(t['id'])
        write(os.path.join(DIST, did, 'index.html'),
              render_detail(t, rel[tid], order[i - 1] if i > 0 else None, order[i + 1] if i + 1 < len(order) else None))
        urls.append(f'{SITE}/{did}/')
        # old site also published the lowercase /vt-…/ path. On a case-insensitive disk (macOS)
        # that path IS the real page, so skip; on Linux CI it is a separate redirect page.
        if tid != did and not os.path.exists(os.path.join(DIST, tid)):
            write(os.path.join(DIST, tid, 'index.html'), redirect_page(f'/{did}/', f'{SITE}/{did}/'))
            aliases += 1
        if og:
            info = t.get('info', {})
            og.render_lab(did, tid, info.get('name', tid), sev_of(t), os.path.join(DIST, 'og', f'{tid}.png'), info=info)

    dates = {f'{SITE}/{disp_id(t["id"])}/': iso_date(t.get('added_date')) for t in ts}
    dates[SITE + '/'] = max(d for d in dates.values() if d) if any(dates.values()) else ''
    write(os.path.join(DIST, 'sitemap.xml'),
          '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
          + ''.join(f'  <url><loc>{e(u)}</loc>' + (f'<lastmod>{dates[u]}</lastmod>' if dates.get(u) else '') + '</url>\n'
                    for u in urls) + '</urlset>\n')
    write(os.path.join(DIST, 'labs.json'), json.dumps(lab_catalog(order), ensure_ascii=False, indent=1) + '\n')
    write(os.path.join(DIST, 'llms.txt'), llms_txt(order))
    write(os.path.join(DIST, 'llms-full.txt'), llms_full_txt(order))
    write(os.path.join(DIST, 'feed.xml'), rss_feed(order))
    write(os.path.join(DIST, 'robots.txt'), f'User-agent: *\nAllow: /\nSitemap: {SITE}/sitemap.xml\n')
    print(f'built {len(ts)} detail pages + home ({home_kb:.0f} KB), {aliases} legacy aliases, 404, sitemap'
          f'{", per-lab OG images" if og else " (no Pillow: shared OG image)"} -> {os.path.relpath(DIST)}')
    if home_kb > HOME_MAX_KB:   # non-fatal: CI logs the warning so the growth is noticed before it hurts
        print(f'WARNING: home index.html is {home_kb:.0f} KB, over the {HOME_MAX_KB} KB budget — it embeds '
              'every lab card; consider paginating or trimming the embedded data.', file=sys.stderr)

if __name__ == '__main__':
    main()
