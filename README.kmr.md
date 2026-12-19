<p align="center">
  <a href="https://vulnerabletarget.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/brand/onion-cross-dark.svg">
      <img src="assets/brand/onion-cross-light.svg" alt="Vulnerable Target" width="96" height="96">
    </picture>
  </a>
</p>

<h1 align="center">Vulnerable Target</h1>

<p align="center">
  <strong>Ji termînala xwe armanceke qels veke.</strong><br>
  Labên dubarekirî û bi qestî qels (dubarekirinên CVEyan, benchmarkên ewlehiyê û labên sepanan), her yek bi fermanekê.
</p>

<p align="center">
  <a href="https://vulnerabletarget.com"><img src="https://img.shields.io/badge/site-vulnerabletarget.com-E8384A?style=flat-square" alt="Website"></a>
  <a href="https://github.com/HappyHackingSpace/vt-site/actions/workflows/deploy.yml"><img src="https://img.shields.io/github/actions/workflow/status/HappyHackingSpace/vt-site/deploy.yml?branch=main&style=flat-square&label=deploy" alt="Deploy status"></a>
  <a href="https://vulnerabletarget.com/feed.xml"><img src="https://img.shields.io/badge/RSS-new%20labs-F29B30?style=flat-square&logo=rss&logoColor=white" alt="RSS feed of new labs"></a>
  <img src="https://img.shields.io/badge/license-MIT-4C8DFF?style=flat-square" alt="License: MIT">
</p>

<p align="center">
  <a href="https://vulnerabletarget.com">Li laban binêre</a> ·
  <a href="https://github.com/HappyHackingSpace/vt">vt CLI</a> ·
  <a href="https://github.com/HappyHackingSpace/vt-templates">Şablonên laban</a> ·
  <a href="https://vulnerabletarget.com/feed.xml">RSS</a>
</p>

<p align="center">
  <a href="https://vulnerabletarget.com"><img src="docs/screenshot.jpg" alt="Qeydkeriya Vulnerable Target: lêgerîn, parzûn û kartên laban" width="860"></a>
</p>

[English](README.md) · Kurmancî

---

## Labekê bixebitîne

[vt CLI](https://github.com/HappyHackingSpace/vt) saz bike (li README a wê binêre), li ser
[vulnerabletarget.com](https://vulnerabletarget.com) labekê hilbijêre û bi IDya wê bide destpêkirin:

```sh
vt start vt-2026-96654
```

Rûpela her labê qelsiyê belge dike (kurte, sedema bingehîn, bandor), gavên îstismarkirinê bi daxwazên HTTPê
yên têkildar, çareserî û referans.

> [!WARNING]
> Ev jîngeh bi qestî qels in. Wan tenê li ser makîneya xwe an li ser pergalên ku ji bo testkirina wan destûreke
> nivîskî ya eşkere te heye bixebitîne.

## Ev depo çi ye

Lab di [vt-templates](https://github.com/HappyHackingSpace/vt-templates) de dijîn. Ev depo wan vediguherîne
malperê: `build.py` çêkerekî malpera statîk ê bê girêdayî ye ku her tiştî li `dist/` dinivîse.

| Derketin | Çi ye |
|---|---|
| `index.html` | Qeydkerî: lêgerîn, parzûn, rêzkirin. Dîmen di URLyê de tê parastin, ji ber vê yekê dikare were parvekirin. |
| `VT-YYYY-NNNNN/index.html` | Ji bo her labê rûpeleke berê renderkirî, bi daneyên birêkûpêk (JSON-LD) ji bo motorên lêgerînê. |
| `vt-…/`, `detail.html` | Beralîkirin ji bo URLyên ku malpera berê weşandibûn, da ku girêdanên parvekirî bixebitin. |
| `404.html` | Lêgerînekê ji bo IDya winda û daxwazeke berê tijekirî ji bo zêdekirina wê wekî lab pêşkêş dike. |
| `feed.xml` | Feeda RSS a labên herî nû (ji bo xwînerên feedê ji her rûpelê tê girêdan). |
| `llms.txt`, `labs.json` | Katalogeke ku makîne dikarin bixwînin, ji bo motorên bersivê yên AI. |
| `sitemap.xml`, `robots.txt` | Yên asayî. |
| `og/<id>.png` | Wêneya parvekirinê ji bo her labê, dema Pillow sazkirî be ji aliyê `og.py` ve tê xêzkirin (CI wê saz dike). |

## Labeke nû çawa digihîje malperê

Tu gaveke bi dest tune: merge kirina labekê nav vt-templates wê di nav çend deqeyan de diweşîne.

```mermaid
flowchart LR
  A["lab index.yaml<br/>merged in vt-templates"] --> B["generate-data.yml<br/>builds templates.json"]
  B -- "templates-updated event" --> C["deploy.yml<br/>in this repository"]
  C --> D["build.py<br/>writes dist/"]
  D --> E["GitHub Pages<br/>vulnerabletarget.com"]
```

`generate-data.yml` her şev jî dixebite, ji ber vê yekê malper herî kêm rojê carekê ji nû ve tê avakirin.

## Avahiya projeyê

```
vt-site/
├── build.py              # site generator
├── og.py                 # per-lab share images (optional, needs Pillow)
├── assets/
│   ├── app.css           # design system (dark theme, tokens)
│   ├── brand/            # onion mark, icon set, share image
│   └── templates.json    # fallback data; CI replaces it with the latest from vt-templates
├── docs/
│   ├── SCHEMA.md         # template field reference
│   └── screenshot.jpg
└── .github/workflows/
    └── deploy.yml        # build + publish to GitHub Pages
```

## Malperê li herêmî bixebitîne

```sh
python3 build.py
python3 -m http.server 8791 -d dist
```

<http://127.0.0.1:8791/> veke. Dema ku checkouteke `vt-templates` li kêleka vê depoyê hebe, `build.py`
`templates.json` a wê dixwîne, ji ber vê yekê pêşdîtin kîjan branch li wir checkout bûbe nîşan dide. `index.yaml`eke
nû tenê piştî xebitandina `python .assets/generate_templates.py` di vt-templates de xuya dibe.

## Beşdarî

- **Labekê lê zêde bike an çêke:** li [vt-templates](https://github.com/HappyHackingSpace/vt-templates) pull requestekê veke.
- **Labekê bixwaze:** bi IDya CVE an advisoryê û guhertoya bandorlêbûyî [issueyekê veke](https://github.com/HappyHackingSpace/vt-templates/issues/new).
- **Malper bi xwe:** pull requestên li vir bi kêfxweşî têne pêşwazîkirin.

## Lîsans

MIT.

<p align="center"><sub>Bi 💀 ji aliyê <a href="https://github.com/HappyHackingSpace">HappyHackingSpace</a> ve hatiye çêkirin</sub></p>
