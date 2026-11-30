#!/usr/bin/env python3
"""
Regenerate the Content-Security-Policy for COP CareerFIT App.

WHEN YOU NEED THIS
------------------
Every page allows its own inline scripts by SHA-256 hash, which is what stops a
browser from running injected script. Change even one character inside a
<script> block in any .html file and the hash no longer matches, the browser
refuses to run that block, and the page comes up blank or half-working.

So: after editing any .html file in this folder, run

    python3 tools/make-csp.py

and re-upload. It rewrites the <meta> policy in each page and regenerates
_headers. Run it with --check to verify without writing anything - useful as a
last step before you deploy.

Editing CONFIG at the top of a module (the JOBS_API URL, REQUIRE_LOGIN) counts
as editing a script block. Run this afterwards.

No dependencies, Python 3.8+.
"""
import base64, hashlib, re, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ["index.html", "cyber/index.html", "cloud/index.html", "ai/index.html"]
CDN = "https://cdnjs.cloudflare.com https://cdn.jsdelivr.net"
META_RE = re.compile(r'\s*<meta http-equiv="Content-Security-Policy"[^>]*>', re.I)
SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S)
CHECK = "--check" in sys.argv


def hashes(src):
    return ["'sha256-" + base64.b64encode(
        hashlib.sha256(b.encode("utf-8")).digest()).decode() + "'"
        for b in SCRIPT_RE.findall(src)]


def policy(page, hs):
    h = " ".join(hs)
    if page == "index.html":
        # The hub needs no network at all, so say so.
        return ("default-src 'none'; "
                f"script-src {h}; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "font-src 'self'; "
                "connect-src 'none'; "
                "form-action 'none'; "
                "base-uri 'none'; "
                "object-src 'none'; "
                "frame-src 'none'; "
                "worker-src 'none'; "
                "manifest-src 'none'")
    # Modules need the two CDNs for the PDF/Word readers, and the jobs Worker
    # if you have deployed one. Add your own domain to connect-src if you put
    # the Worker behind a custom domain instead of workers.dev.
    return ("default-src 'none'; "
            f"script-src {h} 'self' {CDN}; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            f"connect-src 'self' {CDN} https://*.workers.dev; "
            f"worker-src 'self' blob: {CDN}; "
            "form-action 'none'; "
            "base-uri 'none'; "
            "object-src 'none'; "
            "frame-src 'none'; "
            "manifest-src 'none'")


problems, union = [], []
for page in PAGES:
    p = ROOT / page
    if not p.exists():
        problems.append(f"{page}: missing")
        continue
    original = p.read_text(encoding="utf-8")
    stripped = META_RE.sub("", original)
    hs = hashes(stripped)
    if not hs:
        problems.append(f"{page}: no inline <script> blocks found")
        continue
    union += hs
    want = f'<meta http-equiv="Content-Security-Policy" content="{policy(page, hs)}">'
    anchor = '<meta charset="utf-8">'
    at = stripped.find(anchor)
    if not 0 <= at < 400:
        problems.append(f"{page}: no <meta charset> in the first 400 bytes to anchor to")
        continue
    rebuilt = stripped[:at] + anchor + "\n" + want + stripped[at + len(anchor):]
    if CHECK:
        if rebuilt != original:
            problems.append(f"{page}: meta policy is STALE - run without --check")
        else:
            print(f"  ok      {page} ({len(hs)} script hash{'es' if len(hs) > 1 else ''})")
    else:
        p.write_text(rebuilt, encoding="utf-8")
        print(f"  written {page} ({len(hs)} script hash{'es' if len(hs) > 1 else ''})")

union = sorted(set(union))
hdr_csp = ("default-src 'none'; "
           f"script-src {' '.join(union)} 'self' {CDN}; "
           "style-src 'self' 'unsafe-inline'; "
           "img-src 'self' data: blob:; "
           "font-src 'self' data:; "
           f"connect-src 'self' {CDN} https://*.workers.dev; "
           f"worker-src 'self' blob: {CDN}; "
           "form-action 'none'; "
           "frame-ancestors 'none'; "
           "base-uri 'none'; "
           "object-src 'none'; "
           "frame-src 'none'; "
           "manifest-src 'none'")

headers = f"""# Response headers for COP CareerFIT App.
#
# Cloudflare Pages and Netlify read this file automatically when it sits next to
# index.html. Other static hosts ignore it harmlessly - which is why every page
# also carries the same policy in a <meta> tag, so the protection travels with
# the files even on a host that cannot set headers.
#
# script-src below is the union of the SHA-256 hashes of the inline scripts in
# all four pages. Each page's own <meta> tag narrows that to its own scripts and
# the browser enforces the intersection. Net effect: a browser runs exactly the
# scripts shipped in this folder and nothing else. Injected inline script is
# refused even if an attacker finds a way to write into the page.
#
# DO NOT HAND-EDIT. Regenerate with:  python3 tools/make-csp.py
# Editing any .html file invalidates these hashes and the page will stop working
# until you re-run it.

/*
  Content-Security-Policy: {hdr_csp}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=(), interest-cohort=()
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Strict-Transport-Security: max-age=31536000; includeSubDomains

# Always revalidate the pages themselves, so a re-upload reaches participants
# immediately instead of sitting in a browser cache mid-session.
/
  Cache-Control: public, max-age=0, must-revalidate
/index.html
  Cache-Control: public, max-age=0, must-revalidate
/cyber/index.html
  Cache-Control: public, max-age=0, must-revalidate
/cloud/index.html
  Cache-Control: public, max-age=0, must-revalidate
/ai/index.html
  Cache-Control: public, max-age=0, must-revalidate

# The optional vendored PDF/Word readers are version-pinned, so cache hard.
/vendor/*
  Cache-Control: public, max-age=604800, immutable
"""

hp = ROOT / "_headers"
if CHECK:
    if not hp.exists() or hp.read_text(encoding="utf-8") != headers:
        problems.append("_headers: STALE - run without --check")
    else:
        print(f"  ok      _headers ({len(union)} hashes)")
else:
    hp.write_text(headers, encoding="utf-8")
    print(f"  written _headers ({len(union)} hashes)")

if problems:
    print("\nPROBLEMS:")
    for x in problems:
        print("  - " + x)
    sys.exit(1)
print("\nAll good." if CHECK else "\nDone. Re-upload the folder.")
