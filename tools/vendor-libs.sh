#!/usr/bin/env bash
#
# Download the PDF and Word readers into this site, at patched versions.
#
# WHY YOU MIGHT WANT THIS
# -----------------------
# Two things, and the second is the reason it exists:
#
#  1. The site stops depending on a CDN. Campus and conference wifi sometimes
#     blocks cdnjs, and when that happens participants can only paste their
#     resume text instead of uploading a file. Vendoring removes that risk.
#
#  2. It upgrades both readers past known security advisories. The versions
#     the app falls back to (pdf.js 3.11.174 and mammoth 1.6.0) are the ones
#     it has always shipped and they are hardened in the app's own code, but
#     they are not the patched releases. See SECURITY.md for exactly what is
#     and is not mitigated without this step.
#
# This machine needs internet access and curl. Run it from the site folder:
#
#     bash tools/vendor-libs.sh
#
# Options
#   --offline     after vendoring, also remove the two CDN <script> tags from
#                 the page headers, so the site makes no external request at
#                 all. Safe: the readers are loaded on demand either way.
#   --pdf X.Y.Z   pin a different pdf.js version (default below)
#   --docx X.Y.Z  pin a different mammoth version (default below)
#
set -euo pipefail

# Defaults are the FIRST releases that carry the fixes, chosen because they are
# known to exist rather than because they are newest. Newer is fine - pass
# --pdf / --docx. Check the vendors' release pages before going newer, since a
# future major version could rename files again.
PDF_VER="4.2.67"      # CVE-2024-4367 fixed here (arbitrary JS from a malicious PDF)
DOCX_VER="1.12.3"     # clears the 2025-2026 mammoth advisories
OFFLINE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE=1; shift ;;
    --pdf)  PDF_VER="${2:?--pdf needs a version}"; shift 2 ;;
    --docx) DOCX_VER="${2:?--docx needs a version}"; shift 2 ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
ROOT="$PWD"
for d in index.html cyber/index.html cloud/index.html ai/index.html; do
  [ -f "$d" ] || { echo "Run this from the site folder - $d not found." >&2; exit 1; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Two mirrors each. jsdelivr first: its npm paths are predictable per version.
get() {                     # get <outfile> <url> [url...]
  local out="$1"; shift
  for u in "$@"; do
    echo "    trying $u"
    if curl -fsSL --max-time 120 -o "$out" "$u" && [ -s "$out" ]; then
      echo "    got $(wc -c < "$out" | tr -d ' ') bytes"
      return 0
    fi
  done
  echo "    FAILED: none of the mirrors served this file" >&2
  return 1
}

# Refuse to install something that is not the library we asked for.
check() {                   # check <file> <needle> <min-bytes>
  local f="$1" needle="$2" min="$3"
  local n; n=$(wc -c < "$f" | tr -d ' ')
  if [ "$n" -lt "$min" ]; then
    echo "    REJECTED: $f is only $n bytes, expected at least $min" >&2; return 1
  fi
  if ! grep -q "$needle" "$f"; then
    echo "    REJECTED: $f does not contain '$needle' - wrong file?" >&2; return 1
  fi
  echo "    verified ($n bytes, contains '$needle')"
}

sri() {                     # print the subresource-integrity value for a file
  printf 'sha384-%s' "$(openssl dgst -sha384 -binary "$1" | openssl base64 -A)"
}

echo
echo "Fetching pdf.js $PDF_VER (ES module build)"
get "$TMP/pdf.min.mjs" \
  "https://cdn.jsdelivr.net/npm/pdfjs-dist@${PDF_VER}/build/pdf.min.mjs" \
  "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/${PDF_VER}/pdf.min.mjs"
check "$TMP/pdf.min.mjs" "getDocument" 200000
get "$TMP/pdf.worker.min.mjs" \
  "https://cdn.jsdelivr.net/npm/pdfjs-dist@${PDF_VER}/build/pdf.worker.min.mjs" \
  "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/${PDF_VER}/pdf.worker.min.mjs"
check "$TMP/pdf.worker.min.mjs" "" 200000

echo
echo "Fetching mammoth $DOCX_VER"
get "$TMP/mammoth.browser.min.js" \
  "https://cdn.jsdelivr.net/npm/mammoth@${DOCX_VER}/mammoth.browser.min.js" \
  "https://cdnjs.cloudflare.com/ajax/libs/mammoth/${DOCX_VER}/mammoth.browser.min.js"
check "$TMP/mammoth.browser.min.js" "extractRawText" 100000

echo
echo "Installing into each track's vendor/ folder"
# Each module looks for vendor/ beside itself, so that it still works when the
# single file is emailed or copied to a USB stick. Three copies of a few
# hundred KB is nothing on a static host.
for t in cyber cloud ai; do
  mkdir -p "$ROOT/$t/vendor"
  cp "$TMP/pdf.min.mjs" "$TMP/pdf.worker.min.mjs" "$TMP/mammoth.browser.min.js" "$ROOT/$t/vendor/"
  echo "    $t/vendor/  <- 3 files"
done

if [ "$OFFLINE" = "1" ]; then
  echo
  echo "Removing the CDN <script> tags (--offline)"
  python3 - "$ROOT" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
pat = re.compile(r'[ \t]*<script defer src="https://cdnjs\.cloudflare\.com[^"]*"></script>\n')
for t in ("cyber", "cloud", "ai"):
    p = root / t / "index.html"
    s = p.read_text(encoding="utf-8")
    s2, n = pat.subn("", s)
    p.write_text(s2, encoding="utf-8")
    print(f"    {t}/index.html: {n} tag(s) removed")
PY
  echo "    The readers are now loaded on demand from vendor/ only."
  echo "    This changed no inline script, so the CSP hashes are still valid."
fi

echo
echo "Subresource-integrity values, if you ever serve these from a CDN instead:"
for f in pdf.min.mjs pdf.worker.min.mjs mammoth.browser.min.js; do
  printf '    %-26s %s\n' "$f" "$(sri "$TMP/$f")"
done

echo
echo "Done."
echo
echo "Now please check it actually works before your session:"
echo "  1. Re-upload the whole folder."
echo "  2. Open a track, upload a real .pdf and a real .docx."
echo "  3. If either fails, delete the three vendor/ folders and re-upload."
echo "     The app falls back to its pinned versions and works as before."
echo
echo "If a future pdf.js renames its files again, the import simply fails and"
echo "the app falls through to the version it ships with. It will not break."
