"""Social share images (1200x630): one per lab and one for the site, drawn like the site: a ruled frame on a dotted ground.

Each kind of lab gets its own right-hand panel, so a shared link says what it is at a glance:
  CVE / advisory   the CVSS score, large, in the severity colour
  Benchmark        a three-step level meter (Easy / Medium / Hard)
  App lab          the mark in dots

Optional: build.py calls render_lab() only when Pillow is importable (CI installs it).
Without Pillow every page falls back to the shared /og-image.png.
"""
import os
import re
from math import cos, sin, pi
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
W, H = 1200, 630
M = 56                      # frame margin
TOP, BOTTOM = 104, 514      # the two horizontal rules
SPLIT = 846                 # the vertical rule between title and panel
X0 = M + 36                 # left edge of the text
BG, BRIGHT, DIM, FAINT = '#0F1217', '#F4F7FB', '#A3ABB8', '#8B95A4'
ACCENT, CREAM, CORE = '#EB5160', '#EFE4C9', '#E8384A'
LINE, EDGE, DOT, SURFACE = '#262D38', '#4A5464', '#222934', '#161A21'
SEV = {'critical': '#FF7381', 'high': '#FF9F45', 'medium': '#FFC24A', 'low': '#56D6A0'}
LEVEL = {'Easy': '#56D6A0', 'Medium': '#FFC24A', 'Hard': '#FF9F45'}
BLUE = '#78AEFF'
KIND = {'CVE': 'CVE REPRODUCTION', 'GHSA': 'SECURITY ADVISORY', 'GHSL': 'SECURITY ADVISORY',
        'Benchmark': 'SECURITY BENCHMARK', 'Lab': 'APP LAB'}

# the site's own faces ship in assets/fonts (OFL); the system fonts are the fallback
DISPLAY = [os.path.join(HERE, 'assets', 'fonts', 'BricolageGrotesque.ttf'),
           '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
           '/System/Library/Fonts/Supplemental/Arial Bold.ttf']
MONO = [os.path.join(HERE, 'assets', 'fonts', 'JetBrainsMono.ttf'),
        '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',
        '/System/Library/Fonts/Menlo.ttc']
_fonts = {}


def _font(paths, size, weight=700):
    key = (paths[0], size, weight)
    if key not in _fonts:
        f = None
        for p in paths:
            if os.path.exists(p):
                f = ImageFont.truetype(p, size)
                try:    # variable face: set each axis by name, whatever order the file lists them in
                    want = {b'Weight': weight, b'Optical size': min(96, max(12, size)), b'Width': 100}
                    f.set_variation_by_axes([min(a['maximum'], max(a['minimum'], want.get(a['name'], a['default'])))
                                             for a in f.get_variation_axes()])
                except (OSError, AttributeError):
                    pass    # a static face
                break
        _fonts[key] = f or ImageFont.load_default(size)
    return _fonts[key]


def onion(draw, cx, cy, s, disc=CREAM, ring=BG, core=CORE):
    """The brand mark (48-unit geometry from assets/brand/onion-cross.md) at scale s."""
    def circle(x, y, r, **kw):
        draw.ellipse([cx + (x - 24 - r) * s, cy + (y - 24 - r) * s,
                      cx + (x - 24 + r) * s, cy + (y - 24 + r) * s], **kw)
    circle(24, 24, 18, fill=disc)
    for x, r, w in ((24, 13.5, 2.3), (24.6, 9, 2.1), (25.2, 5, 1.9)):
        circle(x, x, r + w / 2, outline=ring, width=max(1, round(w * s)))
    circle(25.6, 25.6, 3, fill=core)


def dot_onion(draw, cx, cy, s, colour=BRIGHT, core=CORE):
    """The mark in rings of dots (the same rings as the site's home hero)."""
    for k, (c, r, n) in enumerate(((24, 20.6, 28), (24.4, 15.6, 21), (24.8, 10.6, 14), (25.2, 5.8, 8))):
        col = _mix(colour, BG, (.5, .68, .85, 1)[k])
        for i in range(n):
            x = cx + (c - 24 + r * cos(2 * pi * i / n)) * s
            y = cy + (c - 24 + r * sin(2 * pi * i / n)) * s
            draw.ellipse([x - 1.1 * s, y - 1.1 * s, x + 1.1 * s, y + 1.1 * s], fill=col)
    x, y = cx + 1.6 * s, cy + 1.6 * s
    draw.ellipse([x - 2.7 * s, y - 2.7 * s, x + 2.7 * s, y + 2.7 * s], fill=core)


def _rgb(hx):
    hx = hx.lstrip('#')
    return tuple(int(hx[i:i + 2], 16) for i in (0, 2, 4))


def _mix(a, b, t):
    """Colour a over b at strength t (0..1)."""
    return tuple(round(x * t + y * (1 - t)) for x, y in zip(_rgb(a), _rgb(b)))


def _wrap(draw, text, font, width, max_lines):
    words, lines, cur = text.split(), [], ''
    for w in words:
        t = f'{cur} {w}'.strip()
        if draw.textlength(t, font=font) <= width:
            cur = t
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        last = lines[-1]
        while last and draw.textlength(last + '…', font=font) > width:
            last = last[:-1]
        lines[-1] = last.rstrip() + '…'
    return lines


def _fit(draw, text, font_of, width, sizes):
    """The largest of sizes at which text fits width on one line (else the smallest)."""
    for s in sizes:
        if draw.textlength(text, font=font_of(s)) <= width:
            return font_of(s)
    return font_of(sizes[-1])


_bases = {}


def _ground(split=True):
    """Everything every card shares: dotted ground, the ruled frame with its marks, brand row, domain.
    split draws the rule between title and panel (lab cards); the home card has one open field."""
    if split not in _bases:
        img = Image.new('RGB', (W, H), BG)
        d = ImageDraw.Draw(img)
        for y in range(20, H, 24):
            for x in range(24, W, 24):
                d.point((x, y), fill=DOT); d.point((x + 1, y), fill=DOT)
                d.point((x, y + 1), fill=DOT); d.point((x + 1, y + 1), fill=DOT)
        for x in (M, W - M):
            d.line([x, 0, x, H], fill=LINE)
        for y in (TOP, BOTTOM):
            d.line([M, y, W - M, y], fill=LINE)
        if split:
            d.line([SPLIT, TOP, SPLIT, BOTTOM], fill=LINE)
        for x in (M, W - M):
            for y in (TOP, BOTTOM):
                d.line([x - 7, y, x + 7, y], fill=EDGE); d.line([x, y - 7, x, y + 7], fill=EDGE)
        cy = TOP // 2
        onion(d, X0 + 19, cy, 1.05)
        f = _font(DISPLAY, 30, 700)
        d.text((X0 + 52, cy), 'vulnerable', font=f, fill=BRIGHT, anchor='lm')
        d.text((X0 + 52 + d.textlength('vulnerable', font=f), cy), 'target', font=_font(DISPLAY, 30, 400), fill=FAINT, anchor='lm')
        d.text((W - X0, (BOTTOM + H) // 2), 'vulnerabletarget.com', font=_font(MONO, 21, 500), fill=FAINT, anchor='rm')
        _bases[split] = img
    return _bases[split].copy()


def render_home(out_path, stats=()):
    """The site's own share image: the mark in dots beside the command, as on the home page.
    stats is a sequence of (number, label) shown along the bottom."""
    img = _ground(split=False)
    d = ImageDraw.Draw(img)
    d.text((W - X0, TOP // 2), 'LAB REGISTRY', font=_font(MONO, 21, 500), fill=DIM, anchor='rm')

    f_a, f_b = _font(DISPLAY, 122, 800), _font(MONO, 116, 500)
    mark, gap, bar = 132, 38, 7
    wa, wb = d.textlength('vt start', font=f_a), d.textlength('--id', font=f_b)
    x = (W - (mark + gap + wa + gap + bar + gap + wb)) / 2
    cy = TOP + 150
    dot_onion(d, x + mark / 2, cy + 4, mark / 46)
    x += mark + gap
    d.text((x, cy), 'vt start', font=f_a, fill=BRIGHT, anchor='lm'); x += wa + gap
    d.rectangle([x, cy - 62, x + bar, cy + 68], fill=ACCENT); x += bar + gap
    d.text((x, cy + 2), '--id', font=f_b, fill=BRIGHT, anchor='lm')
    d.text((W / 2, cy + 142), 'Spin up a vulnerable target from your terminal.', font=_font(DISPLAY, 36, 400), fill=DIM, anchor='mm')
    d.text((W / 2, cy + 192), 'Every lab starts with one command.', font=_font(DISPLAY, 36, 400), fill=FAINT, anchor='mm')

    x, by = X0, (BOTTOM + H) // 2
    f_n, f_l = _font(MONO, 24, 700), _font(MONO, 21, 500)
    for n, lab in stats:
        d.text((x, by), str(n), font=f_n, fill=BRIGHT, anchor='lm'); x += d.textlength(str(n), font=f_n) + 10
        d.text((x, by), lab, font=f_l, fill=FAINT, anchor='lm'); x += d.textlength(lab, font=f_l) + 34

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    img.save(out_path, 'PNG')


def render_lab(did, tid, name, sev, out_path, info=None):
    info = info or {}
    typ = info.get('type') or ('CVE' if sev else 'Lab')
    level = info.get('difficulty') or ''
    score = (info.get('cvss') or {}).get('score')
    ref = info.get('cve') or info.get('ghsa') or info.get('ghsl') or ''
    img = _ground()
    d = ImageDraw.Draw(img)
    mono = lambda s, w=500: _font(MONO, s, w)

    # top right: what kind of lab this is
    d.text((W - X0, TOP // 2), KIND.get(typ, str(typ).upper()), font=mono(21), fill=DIM, anchor='rm')

    # catalogue number, then the public ID people search for
    y = TOP + 52
    f_id = mono(30, 600)
    d.text((X0, y), did, font=f_id, fill=ACCENT, anchor='lm')
    if ref and ref.lower() not in did.lower().replace('vt-', 'cve-'):
        d.text((X0 + d.textlength(did, font=f_id) + 18, y), ref, font=mono(24), fill=FAINT, anchor='lm')

    # title: the ID is already above, so drop a trailing "(CVE-…)"; up to three lines, smaller when long
    title = re.sub(r'\s*\(' + re.escape(ref) + r'\)\s*$', '', str(name)) if ref else str(name)
    width = SPLIT - X0 - 36
    for size, lead in ((64, 70), (54, 60), (46, 52)):
        f_t = _font(DISPLAY, size, 700)
        lines = _wrap(d, title, f_t, width, 4)
        if len(lines) <= 3 and not lines[-1].endswith('…'):
            break
    lines = _wrap(d, title, f_t, width, 3)
    ty = TOP + 92
    for ln in lines:
        d.text((X0, ty), ln, font=f_t, fill=BRIGHT)
        ty += lead

    # tags, on the last line of the title area
    tags = [str(t) for t in (info.get('tags') or [])][:4]
    if tags and ty < BOTTOM - 62:
        line = ''
        for t in tags:
            nxt = f'{line}  ·  {t}' if line else t
            if d.textlength(nxt, font=mono(21)) > width:
                break
            line = nxt
        d.text((X0, BOTTOM - 40), line, font=mono(21), fill=FAINT, anchor='lm')

    # ---- right panel: one figure per kind ----
    px, py = (SPLIT + W - M) // 2, (TOP + BOTTOM) // 2
    def label(text, y, fill=FAINT, weight=500):
        d.text((px, y), text, font=mono(21, weight), fill=fill, anchor='mm')
    if typ == 'Benchmark' and level in LEVEL:
        col = LEVEL[level]; n = list(LEVEL).index(level) + 1
        label('LEVEL', TOP + 44)
        bw, gap, base = 52, 22, py + 92
        x = px - (3 * bw + 2 * gap) // 2
        for i, h in enumerate((70, 124, 178)):
            box = [x, base - h, x + bw, base]
            if i < n:
                d.rounded_rectangle(box, radius=8, fill=col)
            else:
                d.rounded_rectangle(box, radius=8, outline=EDGE, width=2)
            x += bw + gap
        label(level.upper(), BOTTOM - 44, col, 700)
    elif score not in (None, '') or sev in SEV:
        col = SEV.get(sev, ACCENT)
        label('CVSS', TOP + 44)
        if score not in (None, ''):
            txt = f'{float(score):.1f}' if str(score).replace('.', '', 1).isdigit() else str(score)
            f_s = _fit(d, txt, lambda s: _font(DISPLAY, s, 800), W - M - SPLIT - 48, (150, 128, 108))
            d.text((px, py + 4), txt, font=f_s, fill=col, anchor='mm')
        else:
            dot_onion(d, px, py, 4.6, colour=col, core=col)
        if sev in SEV:
            tw = d.textlength(sev.upper(), font=mono(21, 700))
            d.ellipse([px - tw / 2 - 22, BOTTOM - 50, px - tw / 2 - 10, BOTTOM - 38], fill=col)
            d.text((px + 8, BOTTOM - 44), sev.upper(), font=mono(21, 700), fill=col, anchor='mm')
    else:
        col = BLUE if typ == 'Lab' else CREAM
        target = str((info.get('targets') or [''])[0])
        label('RUNS LOCALLY' if typ == 'Lab' else str(typ).upper(), TOP + 44)
        dot_onion(d, px, py + 2, 4.6, colour=col)
        if target and d.textlength(target, font=mono(21, 700)) < W - M - SPLIT - 40:
            label(target, BOTTOM - 44, col, 700)

    # run command
    f_cmd = mono(24)
    cmd = f'vt start --id {tid}'
    by = (BOTTOM + H) // 2
    cw = d.textlength('$ ' + cmd, font=f_cmd)
    d.rounded_rectangle([X0, by - 30, X0 + cw + 44, by + 30], radius=12, fill=BG, outline=EDGE)
    d.text((X0 + 22, by), '$', font=f_cmd, fill=ACCENT, anchor='lm')
    d.text((X0 + 22 + d.textlength('$ ', font=f_cmd), by), cmd, font=f_cmd, fill=BRIGHT, anchor='lm')

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    img.save(out_path, 'PNG')
