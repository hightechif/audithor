#!/bin/bash
# Scans the fixtures in TestFixtures/ and fails if an expected rule ID is missing.
# Usage: regression-check.sh [--no-build] [--update]
# Exit: 0 pass, 1 missing rule IDs or another failed expectation, 2 inconclusive (build/scan/report problem).
set -euo pipefail
# Byte-order everywhere so sort, comm and the Python output agree in any locale.
export LC_ALL=C

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURES="$REPO/TestFixtures"
BIN="$REPO/build/dd/Build/Products/Debug/AudiThor.app/Contents/MacOS/AudiThor"
OUT="$REPO/build/regression"
# input file : expected rule list. The IPA must match the archive it was made from.
CASES=(
  "vulnapp.apk:vulnapp.expected-rules.txt"
  "VulnApp.xcarchive:vulnios-app.expected-rules.txt"
  "VulnApp.ipa:vulnios-app.expected-rules.txt"
  "VulnKit.xcframework:vulnios-kit.expected-rules.txt"
)

build=1 update=0
for a in "$@"; do
  case "$a" in
    --no-build) build=0 ;;
    --update) update=1 ;;
    *) echo "usage: $0 [--no-build] [--update]" >&2; exit 2 ;;
  esac
done

err() { echo "ERROR: $*" >&2; exit 2; }

if [ "$build" = 1 ]; then
  out="$(cd "$REPO" && xcodebuild -scheme AudiThor -configuration Debug -destination 'platform=macOS' \
    -derivedDataPath build/dd build 2>&1 || true)"
  echo "$out" | grep -E 'error:|\*\* BUILD' | sort -u || true
  grep -q '\*\* BUILD SUCCEEDED \*\*' <<<"$out" || err "build failed"
fi
[ -x "$BIN" ] || err "binary not found at $BIN (run without --no-build)"

mkdir -p "$OUT"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Isolated HOME so the app never touches the user's history or caches.
scan() { HOME="$tmp" CFFIXED_USER_HOME="$tmp" "$BIN" --scan "$1" --out "$2" --format json >"$tmp/stdout" 2>"$tmp/stderr"; }

failed=0
for c in "${CASES[@]}"; do
  input="$FIXTURES/${c%%:*}" expected_file="$FIXTURES/${c#*:}" report="$OUT/${c%%:*}.json"
  [ -e "$input" ] || err "fixture missing: $input"
  rm -f "$report"
  scan "$input" "$report" || { cat "$tmp/stderr" >&2; err "scan of ${c%%:*} exited non-zero (see above)"; }
  [ -s "$report" ] || err "scan produced no report at $report"

  actual="$(/usr/bin/python3 -I -c '
import json, sys
for r in {f["ruleID"] for f in json.load(open(sys.argv[1]))["scan"]["findings"]}:
    print(r)
' "$report" | sort -u)" || err "could not parse $report"
  [ -n "$actual" ] || err "scan returned zero findings ($report)"

  # The IPA is only compared, so --update can't hide a difference from the archive.
  if [ "$update" = 1 ] && [ "${input##*.}" != ipa ]; then
    { grep '^#' "$expected_file" 2>/dev/null || true; echo "$actual"; } >"$tmp/new" && mv "$tmp/new" "$expected_file"
    echo "Updated $expected_file ($(echo "$actual" | wc -l | tr -d ' ') rule IDs)"
    continue
  fi

  expected="$(grep -vE '^[[:space:]]*(#|$)' "$expected_file" | sort -u)"
  missing="$(comm -23 <(echo "$expected") <(echo "$actual"))"
  new="$(comm -13 <(echo "$expected") <(echo "$actual"))"
  if [ -n "$new" ]; then
    echo "NOTE: ${c%%:*}: new rule ID(s) not in the expected list (run with --update to accept):"
    echo "$new" | sed 's/^/  + /'
  fi
  if [ -n "$missing" ]; then
    echo "FAIL: ${c%%:*}: $(echo "$missing" | wc -l | tr -d ' ') expected rule ID(s) missing:"
    echo "$missing" | sed 's/^/  - /'
    failed=1
  else
    echo "PASS: ${c%%:*}: all $(echo "$expected" | wc -l | tr -d ' ') expected rule IDs present"
  fi
  echo "Report: $report"
done

# An App Store IPA is encrypted, so it must be refused with an explanation instead of scanned.
store="VulnApp-appstore.ipa"
[ -e "$FIXTURES/$store" ] || err "fixture missing: $FIXTURES/$store"
rm -f "$OUT/$store.json"
if scan "$FIXTURES/$store" "$OUT/$store.json"; then
  echo "FAIL: $store: was scanned, but App Store IPAs must be refused"; failed=1
elif grep -q 'downloaded from the App Store' "$tmp/stderr" && [ ! -e "$OUT/$store.json" ]; then
  echo "PASS: $store: refused as an App Store download"
else
  cat "$tmp/stderr" >&2; echo "FAIL: $store: failed for another reason (see above)"; failed=1
fi

# The fixtures' fake secrets must never appear in a report.
if grep -lE 'AIzaSyA1b2C3d4|AKIAFIXTURE|q8Zr2LmX7|Vt5nQ2xLp|BEGIN PRIVATE KEY-----[A-Za-z0-9]' "$OUT"/*.json; then
  echo "FAIL: unmasked secrets in the reports above"; failed=1
else
  echo "PASS: secrets are masked in every report"
fi
exit "$failed"
