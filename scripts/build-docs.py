#!/usr/bin/env python3
"""Build the static docs site: frontend/docs-src/*.html (fragments) -> frontend/docs/**/index.html.

Run from the repo root:  python3 scripts/build-docs.py
Also regenerates frontend/sitemap.xml and frontend/llms.txt.
Standard library only.
"""
import html, json, re, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "frontend" / "docs-src"
OUT = ROOT / "frontend" / "docs"
FRONT = ROOT / "frontend"
SITE = "https://proof-pass-roan.vercel.app"
REPO = "https://github.com/Olalolo22/ProofPass"

# (url path, nav title, group, description, source fragment)
PAGES = [
    ("", "Documentation", "", "Prove you qualify, keep the document. Documentation for ProofPass, a zero-knowledge compliance layer on Stellar.", "index"),
    ("what-is-proofpass", "What is ProofPass", "Learn", "What ProofPass does, who it is for, and what stays private, explained with one worked example.", "what-is-proofpass"),
    ("concepts", "Concepts", "Learn", "A plain-English glossary: Pass, policy, issuer, proof, nullifier, gate and more.", "concepts"),
    ("passes", "The two Passes", "Learn", "The Accredited Investor Pass and the Licensed Pharmacist Pass: what each accepts, proves and unlocks.", "passes"),
    ("trust-model", "Trust model", "Learn", "Who and what you have to trust, what a proof guarantees, and what it cannot.", "trust-model"),
    ("using-proofpass", "Get a Pass", "Use", "Step by step: generate a proof, connect Freighter, submit it, and use a gated market.", "using-proofpass"),
    ("build/gate-your-contract", "Gate your contract", "Build", "Add a ProofPass check to your own Soroban contract with one cross-contract call.", "build-gate-your-contract"),
    ("build/proof-format", "Proof format", "Build", "The proof JSON, the 108-byte public output, and how the contract checks them.", "build-proof-format"),
    ("build/generate-a-proof", "Generate a proof", "Build", "Build the SP1 program and generate Groth16 proofs on CPU or GPU.", "build-generate-a-proof"),
    ("reference/network", "Network and contracts", "Reference", "Stellar Testnet details and every deployed ProofPass contract address.", "reference-network"),
    ("reference/contract", "Gate contract API", "Reference", "Every function, event and error code of the ZkInvestorGate contract.", "reference-contract"),
    ("reference/security", "Security and limits", "Reference", "Current status, known limits, and how to report a problem.", "reference-security"),
    ("faq", "FAQ", "Reference", "Short answers to the questions people ask most.", "faq"),
]
GROUPS = ["Learn", "Use", "Build", "Reference"]

def url(p):
    return "/docs/" + (p + "/" if p else "")

def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", s).lower()).strip("-")

def text_of(frag):
    t = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", frag, flags=re.S)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", html.unescape(t)).strip()

def prep(frag):
    """Add ids + anchor links to h2/h3 and wrap tables; return (html, toc)."""
    toc, seen = [], set()
    def h(m):
        lvl, attrs, inner = m.group(1), m.group(2), m.group(3)
        given = re.search(r'\bid="([^"]+)"', attrs)
        s = given.group(1) if given else (slug(inner) or "section")
        attrs = re.sub(r'\s*\bid="[^"]*"', "", attrs)
        base, n = s, 2
        while s in seen:
            s, n = f"{base}-{n}", n + 1
        seen.add(s)
        toc.append((lvl, s, re.sub(r"<[^>]+>", "", inner)))
        return f'<h{lvl} id="{s}"{attrs}>{inner}<a class="a" href="#{s}" aria-label="Link to this section">#</a></h{lvl}>'
    frag = re.sub(r"<h([23])([^>]*)>(.*?)</h\1>", h, frag, flags=re.S)
    frag = re.sub(r"(<table.*?</table>)", r'<div class="tbl">\1</div>', frag, flags=re.S)
    return frag, toc

ICON_MENU = '<svg width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M3 5.5h12M3 9h12M3 12.5h12"/></svg>'
ICON_MOON = '<svg class="moon" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"><path d="M14.5 10.5A6 6 0 0 1 7.5 3.5a6 6 0 1 0 7 7z"/></svg>'
ICON_SUN = '<svg class="sun" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="9" cy="9" r="3.2"/><path d="M9 1.8v1.6M9 14.6v1.6M1.8 9h1.6M14.6 9h1.6M3.9 3.9l1.1 1.1M13 13l1.1 1.1M14.1 3.9L13 5M5 13l-1.1 1.1"/></svg>'

def sidebar(cur):
    parts = ['<a class="mob-only" href="/ProofPassApp.dc.html">Launch app</a><a class="mob-only" href="/">Back to site</a><a class="mob-only" href="' + REPO + '" target="_blank" rel="noopener">GitHub</a>', f'<a href="{url("")}"{" aria-current=\"page\"" if cur == "" else ""}>Overview</a>']
    for g in GROUPS:
        parts.append(f"<h4>{g}</h4>")
        for p, t, grp, _, _ in PAGES:
            if grp == g:
                parts.append(f'<a href="{url(p)}"{" aria-current=\"page\"" if p == cur else ""}>{t}</a>')
    return "\n".join(parts)

def render(i):
    p, title, group, desc, src = PAGES[i]
    frag, toc = prep((SRC / f"{src}.html").read_text())
    home = p == ""
    full_title = "ProofPass Docs: prove you qualify, keep the document" if home else f"{title} \u00B7 ProofPass Docs"
    canonical = SITE + url(p)
    toc_html = ""
    if toc and not home:
        links = "".join(f'<a class="h{l}" href="#{s}">{html.escape(t)}</a>' for l, s, t in toc)
        toc_html = f'<aside class="toc" aria-label="On this page"><h4>On this page</h4>{links}</aside>'
    pager = ""
    if not home:
        prev = PAGES[i - 1] if i > 0 else None
        nxt = PAGES[i + 1] if i + 1 < len(PAGES) else None
        pa = f'<a class="prev" href="{url(prev[0])}"><span>Previous</span>{prev[1] if prev[0] else "Overview"}</a>' if prev else "<span></span>"
        na = f'<a class="next" href="{url(nxt[0])}"><span>Next</span>{nxt[1]}</a>' if nxt else ""
        pager = f'<nav class="pager" aria-label="Pages">{pa}{na}</nav><p class="edit"><a href="{REPO}/blob/main/frontend/docs-src/{src}.html" target="_blank" rel="noopener">Edit this page on GitHub</a></p>'
    crumb = f'<p class="crumb">{group}</p>' if group else ""
    h1 = "" if home else f"<h1>{title}</h1>"
    desc_lead = "" if home else ""
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(full_title)}</title>
<meta name="description" content="{html.escape(desc)}">
<link rel="canonical" href="{canonical}">
<meta name="theme-color" content="#F3F1EA">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon-32.png" type="image/png" sizes="32x32">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta property="og:type" content="website">
<meta property="og:site_name" content="ProofPass">
<meta property="og:title" content="{html.escape(full_title)}">
<meta property="og:description" content="{html.escape(desc)}">
<meta property="og:url" content="{canonical}">
<meta property="og:image" content="{SITE}/og-image.png">
<meta name="twitter:card" content="summary_large_image">
<script>try{{var t=localStorage.getItem('pp-theme');if(!t)t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';document.documentElement.setAttribute('data-theme',t);}}catch(e){{}}</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,300;0,6..72,400;0,6..72,500;1,6..72,300&family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/docs/docs.css">
</head>
<body>
<a class="skip" href="#content">Skip to content</a>
<header class="top"><div class="top-in">
<button class="icon-btn menu-btn" id="menu" aria-label="Open navigation" aria-expanded="false" aria-controls="side">{ICON_MENU}</button>
<a class="brand" href="/"><img class="logo-light" src="/logo.svg" width="24" height="24" alt=""><img class="logo-dark" src="/logo-light.svg" width="24" height="24" alt=""><b>proofpass</b><i>docs</i></a>
<div class="search"><input id="q" type="search" placeholder="Search the docs" aria-label="Search the docs" autocomplete="off"><kbd>/</kbd><div class="results" id="results" role="listbox"></div></div>
<div class="top-links"><a class="t" href="/">Site</a><a class="t" href="{REPO}" target="_blank" rel="noopener">GitHub</a><span class="tag"><i></i>Testnet</span><button class="icon-btn" id="theme" aria-label="Toggle dark mode">{ICON_MOON}{ICON_SUN}</button>&nbsp;<a class="btn primary" href="/ProofPassApp.dc.html">Launch app</a></div>
</div></header>
<div class="shell{" home" if home else ""}">
<nav class="side" id="side" aria-label="Documentation">
{sidebar(p)}
</nav>
<main class="main" id="content">
{crumb}{h1}
<div class="prose">
{frag}
</div>
{pager}
</main>
{toc_html}
</div>
<script src="/docs/docs.js" defer></script>
</body>
</html>
'''

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for f in ("docs.css", "docs.js"):
        shutil.copyfile(SRC / f, OUT / f)
    index = []
    for i, (p, title, group, desc, src) in enumerate(PAGES):
        d = OUT / p if p else OUT
        d.mkdir(parents=True, exist_ok=True)
        (d / "index.html").write_text(render(i))
        frag = (SRC / f"{src}.html").read_text()
        index.append({"title": title, "group": group or "Overview", "url": url(p), "text": text_of(frag)})
    (OUT / "search-index.json").write_text(json.dumps(index, separators=(",", ":")))
    urls = [SITE + "/"] + [SITE + url(p) for p, *_ in PAGES]
    (FRONT / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"  <url><loc>{u}</loc></url>\n" for u in urls) + "</urlset>\n")
    lines = ["# ProofPass", "",
             "> ProofPass lets someone prove to a regulated market that their signed document says what it needs to say, without handing the document over. Zero-knowledge proofs on Stellar (Soroban). Testnet only.", "",
             "## Docs", ""]
    for p, title, group, desc, _ in PAGES:
        lines.append(f"- [{title}]({SITE}{url(p)}): {desc}")
    lines += ["", "## Source", "", f"- [GitHub repository]({REPO})", ""]
    (FRONT / "llms.txt").write_text("\n".join(lines))
    print(f"built {len(PAGES)} pages")

if __name__ == "__main__":
    main()
