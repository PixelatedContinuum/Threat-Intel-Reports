#!/usr/bin/env bash
# new-report-gates.sh: the one command a doer runs on a NEW report before the preview push.
#
#   bash tools/report-tooling/new-report-gates.sh <report folder holding index.md> [--out DIR] [--baseline-md FILE] [--views FILE] [--defang-allow FILE] [--assets DIR]
#
# The folder may be OUTSIDE this checkout (threat-intel-vault/reports/<slug>/); nothing is
# written to the checkout. It prints one line per gate, PASS, FAIL or NOT CHECKED, then a count.
# Exit 0 only when every gate is PASS; 1 when any gate FAILs; 2 when none FAIL but one is NOT CHECKED.
#
# --baseline-md FILE  render the completeness baseline from FILE (tab lines stripped) instead of from the
#                     folder's own markdown. Use it when the report was copied or edited after the baseline text
#                     existed: pass the vault copy while checking the site copy, and a paragraph lost in between
#                     shows as missing. Without it the baseline is the folder's own markdown, which can only
#                     catch what the tab layout itself drops.
#
# --views FILE        the report's report_views curation file (what would be _data/report_views/<report folder>.yml),
#                     for a file that sits OUTSIDE this checkout, for example beside the vault report. It is passed to
#                     the render, so the page the gates measure carries the curated views the live page will carry, not
#                     the generic ones. Without it the render sees only the curation files already in this checkout.
#
# --assets DIR        a folder laid out as the site lays its assets (DIR/assets/images/<slug>/shot.png, clip.mp4): the screenshots and
#                     video of a report that is not in this checkout yet, served by the local server so the browser gate sees them
#                     (T-0721 P4e). The checkout's own assets win; DIR answers only what the checkout does not have.
# --defang-allow FILE more names for the defang gate to leave raw, on top of the report's own allow file. A report's own file needs
#                     no flag: check-defang.js reads tools/report-tooling/defang-allow/<report folder name>.txt by itself (a vault
#                     folder whose name differs is mapped by defang-allow/_aliases.txt) and the gate row ends with
#                     `allow file: <name or none>, N hit(s) suppressed, M block exception(s)`. Each line of an allow file is a
#                     vendor or product named as such, not infrastructure of the actor (defang-rules.md rule 1), or a one-block
#                     command exception, and carries a reason after `#`; a line without one makes the gate NOT CHECKED. Every
#                     suppressed hit is counted in the gate's output. A NEW report that needs a name allowed adds its own file there.
#
# Gates, in order:
#   defang              check-defang.js on the folder's source: every un-defanged non-private network indicator outside a block
#                       marked {: .hl-copy}, and every attacker code block with no bracketed command token (T-0500.1.12). Node only.
#                       The report's allow file is found by folder name (see --defang-allow); without one, only the built-in names pass
#   media               check-media.js (T-0721 P4e): the video figures, before/after pairs and, for a vulnerability research report, the screenshot
#                       figures: parameters, file names, magic bytes, sizes, figure numbers. A report with no media gets NO line from this gate, so its
#                       output is what it was; a report with media gets PASS, FAIL or NOT CHECKED with its denominators. --assets DIR is where it looks
#   render              render-report.rb renders the folder twice with the site's own layouts:
#                       tagged (as written) and untagged (every tab line removed)
#   check-tabs          check-tabs.js --require: a report that declares no tab tags FAILs
#   completeness        check-report-text.js at 1280 and 390, the untagged render as baseline. With --baseline-md it runs with
#                       --defang: only the defang forms of rules 1 and 2 are normalised on both sides, any other difference FAILs,
#                       and the count of tokens normalised is printed in the evidence file (completeness.txt)
#   control-body        the same with --control (deletes one body paragraph): must exit 1
#   control-teardown    the same with --control-teardown: removes a block of teardown text (a paragraph of 20 words or more, else any leaf li, td, th,
#                       dd, dt, p, pre or blockquote of 8 words or more; T-0721 P7b) and must exit 1
#   browser             check-browser-report.js on the tagged render, in a real browser
#
# WHAT IT NEEDS, and what it does without it (never a PASS):
#   node + npm ci in tools/report-tooling   check-tabs, completeness and browser; without node, or
#                                           without jsdom/js-yaml/ws, those gates are NOT CHECKED
#   ruby with the gems jekyll (3.x), jekyll-seo-tag, kramdown-parser-gfm and sass (Ruby Sass 3.7:
#                                           gem install jekyll jekyll-seo-tag kramdown-parser-gfm sass)
#                                           without them render is NOT CHECKED and so are the
#                                           completeness, control and browser gates, which need the render
#   openssl                                 a throwaway certificate for the local https server the
#                                           browser gate fetches from; missing, those gates are NOT CHECKED
#   network to the-hunters-ledger.com       the theme's main.css exists only on the live
#                                           site; unreachable, the page would run unstyled, so the
#                                           completeness, control and browser gates are NOT CHECKED
#   a Chrome or Chromium (HL_CHROME, or /usr/bin/chromium, /usr/bin/google-chrome, /usr/bin/brave)
#                                           none found: the gates that drive it are NOT CHECKED
#   A closed <details> teardown holding a block of 8 words or more is needed for control-teardown; with none it is NOT CHECKED.
#   The browser gate's rows for a figure-nav chip row, a glossary mark and an id inside a collapsed teardown read NOT APPLICABLE, with their reason, only when the
#   report's source shows the subject is absent (no figure_nav in the front matter, no glossary term in the body, no id in any <details>); see check-browser-report.js.
#   Images not yet copied into this checkout's assets/ are fetched from the live site and 404 there.
#
# It starts one local server and, in the gates, one headless browser at a time. Both are stopped on exit,
# on error and on Ctrl-C or kill. Each browser is started by the gate that uses it, on a port the browser picks
# (lib/cdp.js), and is never one this run did not start. Every browser step is bounded: HL_GATE_STEP_TIMEOUT
# seconds (default 1200), after which the step is stopped and reported NOT CHECKED. Within it the CDP driver
# bounds each command (HL_CDP_SEND_TIMEOUT_MS) and the whole browser run (HL_CDP_RUN_TIMEOUT_MS).

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
OUT=""
BASELINE_MD=""
VIEWS=""
FOLDER=""
DEFANG_ALLOW=""
ASSETS=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --baseline-md) BASELINE_MD="${2:-}"; shift 2 ;;
    --views) VIEWS="${2:-}"; shift 2 ;;
    --defang-allow) DEFANG_ALLOW="${2:-}"; shift 2 ;;
    --assets) ASSETS="${2:-}"; shift 2 ;;
    -*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    *) FOLDER="$1"; shift ;;
  esac
done
if [ -z "$FOLDER" ]; then echo "usage: bash new-report-gates.sh <report folder holding index.md> [--out DIR] [--baseline-md FILE] [--views FILE] [--defang-allow FILE] [--assets DIR]" >&2; exit 2; fi
if [ -f "$FOLDER" ]; then FOLDER="$(dirname "$FOLDER")"; fi
if [ ! -f "$FOLDER/index.md" ]; then echo "no index.md in $FOLDER" >&2; exit 2; fi
FOLDER="$(cd "$FOLDER" && pwd)"
MD="$FOLDER/index.md"
BASELINE_ARGS=()
if [ -n "$BASELINE_MD" ]; then
  if [ -d "$BASELINE_MD" ]; then BASELINE_MD="$BASELINE_MD/index.md"; fi
  if [ ! -f "$BASELINE_MD" ]; then echo "no baseline markdown at $BASELINE_MD" >&2; exit 2; fi
  BASELINE_ARGS=("$(cd "$(dirname "$BASELINE_MD")" && pwd)/$(basename "$BASELINE_MD")")
fi

OVERLAY_ARGS=()
if [ -n "$ASSETS" ]; then
  if [ ! -d "$ASSETS" ]; then echo "no assets folder at $ASSETS" >&2; exit 2; fi
  OVERLAY_ARGS=(--overlay "$(cd "$ASSETS" && pwd)")
fi

DEFANG_ARGS=()
if [ -n "$DEFANG_ALLOW" ]; then
  if [ ! -f "$DEFANG_ALLOW" ]; then echo "no defang allow file at $DEFANG_ALLOW" >&2; exit 2; fi
  DEFANG_ARGS=(--allow "$(cd "$(dirname "$DEFANG_ALLOW")" && pwd)/$(basename "$DEFANG_ALLOW")")
fi
# the completeness gates compare after normalising rules 1 and 2 only when a baseline from another copy was given
TEXT_FLAGS=()
if [ -n "$BASELINE_MD" ]; then TEXT_FLAGS=(--defang --baseline-md "${BASELINE_ARGS[0]}" --page-md "$MD"); fi   # the link count may drop only by the links the two sources show converted to text

VIEWS_ARGS=()
if [ -n "$VIEWS" ]; then
  if [ ! -f "$VIEWS" ]; then echo "no report_views file at $VIEWS" >&2; exit 2; fi
  VIEWS_ARGS=(--views "$(cd "$(dirname "$VIEWS")" && pwd)/$(basename "$VIEWS")")
fi

if [ -z "$OUT" ]; then OUT="$(mktemp -d /tmp/hl-new-report-gates.XXXXXX)"; KEEP=0; else mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; KEEP=1; fi

PASS=0; FAIL=0; NC=0
line() { # status gate detail
  printf '%-12s %-17s %s\n' "$1" "$2" "$3"
  case "$1" in PASS) PASS=$((PASS+1));; FAIL) FAIL=$((FAIL+1));; *) NC=$((NC+1));; esac
}
last() { grep -v '^\s*$' "$1" 2>/dev/null | tail -n 1 | cut -c1-200; }

# Browsers started by THIS run carry this tag in their profile directory name (lib/cdp.js reads
# HL_CDP_RUN_TAG), so the backstop below can stop exactly them and never a browser another run started.
export HL_CDP_RUN_TAG="g$$"
MY_BROWSERS='user-data-dir=[^ ]*hl-cdp-profile-g'"$$"'-'
SERVER_PID=""
CHILD_PID=""
cleanup() {
  if [ -n "$CHILD_PID" ]; then kill -TERM "$CHILD_PID" 2>/dev/null; wait "$CHILD_PID" 2>/dev/null; CHILD_PID=""; fi
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null; fi
  # The node steps clean up their own browsers on every exit path; this is the backstop for the ones
  # that could not (a step killed with SIGKILL), limited to this run's own tag.
  if pgrep -f "$MY_BROWSERS" >/dev/null 2>&1; then
    pkill -KILL -f "$MY_BROWSERS" 2>/dev/null
    sleep 0.5
  fi
  rm -rf "${TMPDIR:-/tmp}"/hl-cdp-profile-g$$-* 2>/dev/null
  [ "$KEEP" = 0 ] && rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# Run one node step in the background and wait on it, so Ctrl-C or a kill of this script acts at once
# (bash defers a trap until a foreground command ends) and the step is bounded. Sets rc: the step's exit
# code, or 2 (NOT CHECKED) when it ran past HL_GATE_STEP_TIMEOUT.
STEP_TIMEOUT="${HL_GATE_STEP_TIMEOUT:-1200}"
run_step() { # outfile command...
  local out="$1"; shift
  if ! command -v timeout >/dev/null 2>&1; then
    # The header promises every step is bounded by HL_GATE_STEP_TIMEOUT. Without timeout(1)
    # that promise cannot be kept, and running the step unbounded would void it silently --
    # a hung step would hold the whole run forever with the rc-124 mapping below unable to
    # fire. Refuse the step as NOT CHECKED, naming the missing tool.
    echo "NOT CHECKED  timeout(1) is not on PATH, so this step cannot be bounded and was not run" > "$out"
    rc=2
    return
  fi
  timeout --kill-after=15 "$STEP_TIMEOUT" "$@" > "$out" 2>&1 &
  CHILD_PID=$!
  wait "$CHILD_PID"; rc=$?
  CHILD_PID=""
  if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
    echo "NOT CHECKED  the step ran past ${STEP_TIMEOUT}s (HL_GATE_STEP_TIMEOUT) and was stopped" >> "$out"
    rc=2
  fi
}

echo "new-report-gates: $MD"
[ -n "$VIEWS" ] && echo "report_views:     ${VIEWS_ARGS[1]}"
echo "evidence folder:  $OUT$( [ "$KEEP" = 0 ] && echo ' (removed on exit; pass --out DIR to keep it)')"

HAVE_NODE=1; command -v node >/dev/null 2>&1 || HAVE_NODE=0
if [ "$HAVE_NODE" = 0 ]; then
  for g in defang check-tabs render completeness control-body control-teardown browser; do line "NOT CHECKED" "$g" "node is not on PATH"; done
  echo "gates: $PASS PASS, $FAIL FAIL, $NC NOT CHECKED"; exit 2
fi
cd "$HERE" || exit 2

# --- defang lint (needs only node): the source of the folder, not a render
node check-defang.js "$FOLDER" ${DEFANG_ARGS[@]+"${DEFANG_ARGS[@]}"} > "$OUT/defang.txt" 2>&1; rc=$?
case $rc in
  0) line PASS defang "$(last "$OUT/defang.txt")" ;;
  1) line FAIL defang "$(last "$OUT/defang.txt") (findings: $OUT/defang.txt, rerun with --all for every one)" ;;
  *) line "NOT CHECKED" defang "$(last "$OUT/defang.txt")" ;;
esac

# --- check-tabs --require (needs only node)
node check-tabs.js --require "$MD" > "$OUT/check-tabs.txt" 2>&1; rc=$?
case $rc in
  0) line PASS check-tabs "$(last "$OUT/check-tabs.txt")" ;;
  1) line FAIL check-tabs "$(last "$OUT/check-tabs.txt")" ;;
  *) line "NOT CHECKED" check-tabs "$(last "$OUT/check-tabs.txt")" ;;
esac

# --- proof media (needs only node; prints a line only when the report has media or a raw video)
ASSET_ARGS=(); [ -n "$ASSETS" ] && ASSET_ARGS=(--assets "$ASSETS")
node check-media.js "$MD" ${ASSET_ARGS[@]+"${ASSET_ARGS[@]}"} --silent-if-none > "$OUT/media.txt" 2>&1; rc=$?
if [ -s "$OUT/media.txt" ]; then
  case $rc in
    0) line PASS media "$(head -n 1 "$OUT/media.txt" | cut -c1-200)" ;;
    1) line FAIL media "$(head -n 1 "$OUT/media.txt" | cut -c1-200) (findings: $OUT/media.txt)" ;;
    *) line "NOT CHECKED" media "$(head -n 1 "$OUT/media.txt" | cut -c1-200) (what was not read: $OUT/media.txt)" ;;
  esac
fi

# --- render
RENDER_OK=0
if ! command -v ruby >/dev/null 2>&1; then
  line "NOT CHECKED" render "ruby is not on PATH"
else
  ruby render-report.rb "$FOLDER" "$OUT/render" ${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"} ${VIEWS_ARGS[@]+"${VIEWS_ARGS[@]}"} > "$OUT/render.txt" 2>&1; rc=$?
  case $rc in
    0) RENDER_OK=1; line PASS render "$(last "$OUT/render.txt")" ;;
    1) line FAIL render "$(last "$OUT/render.txt")" ;;
    *) line "NOT CHECKED" render "$(last "$OUT/render.txt")" ;;
  esac
fi

SLUG=""
[ "$RENDER_OK" = 1 ] && SLUG="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).slug)' "$OUT/render/render.json")"

# --- local server (needs the render, openssl and the live theme assets)
SERVER_OK=0; SERVER_WHY="the render did not complete"
if [ "$RENDER_OK" = 1 ]; then
  if ! command -v openssl >/dev/null 2>&1; then SERVER_WHY="openssl is not on PATH, so no certificate for the local https server"
  else
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -days 1 -subj "/CN=127.0.0.1" > /dev/null 2>&1
    # A reused --out holds the PREVIOUS run's ready.json: its ports would pass the wait below and
    # point the gates at a server that no longer exists (or at another run's). Delete it first.
    rm -f "$OUT/ready.json" "$OUT/server.log"
    node lib/gate-server.js --tagged "$OUT/render/tagged.html" --untagged "$OUT/render/untagged.html" --css "$OUT/render/custom.css" \
      --slug "$SLUG" --cert "$OUT/cert.pem" --key "$OUT/key.pem" --ready "$OUT/ready.json" ${OVERLAY_ARGS[@]+"${OVERLAY_ARGS[@]}"} > "$OUT/server.log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 100); do [ -s "$OUT/ready.json" ] && break; kill -0 "$SERVER_PID" 2>/dev/null || break; sleep 0.2; done
    if [ -s "$OUT/ready.json" ] && grep -q '"http"' "$OUT/ready.json" && kill -0 "$SERVER_PID" 2>/dev/null; then
      SERVER_OK=1
      HTTP_PORT="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).http)' "$OUT/ready.json")"
      HTTPS_PORT="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).https)' "$OUT/ready.json")"
    else
      SERVER_WHY="$(node -e 'try{console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).error)}catch(e){console.log("the local server did not start")}' "$OUT/ready.json" 2>/dev/null)"
      # The server was started by this run and is ours to stop (the header's contract: stopped
      # on exit, on error and on kill). It may still be fetching the live theme assets, pre-
      # listen, with nothing ever going to SIGTERM it: blanking the pid without killing it
      # abandons the process. SIGTERM ends it (gate-server installs its own SIGTERM handler
      # only once it listens), and the wait reaps it.
      kill -TERM "$SERVER_PID" 2>/dev/null
      wait "$SERVER_PID" 2>/dev/null
      SERVER_PID=""
    fi
  fi
fi

BASE_URL="http://127.0.0.1:${HTTP_PORT:-0}"
text_gate() { # gate-name expected-exit extra-flag
  local name="$1" want="$2" flag="${3:-}"
  if [ "$SERVER_OK" = 0 ]; then line "NOT CHECKED" "$name" "$SERVER_WHY"; return; fi
  run_step "$OUT/$name.txt" node check-report-text.js --baseline "$BASE_URL/__baseline/untagged/" --page "$BASE_URL/reports/$SLUG/" --width 1280,390 ${TEXT_FLAGS[@]+"${TEXT_FLAGS[@]}"} $flag
  if [ "$want" = 0 ]; then
    case $rc in 0) line PASS "$name" "$(last "$OUT/$name.txt")" ;; 1) line FAIL "$name" "$(last "$OUT/$name.txt")" ;; *) line "NOT CHECKED" "$name" "$(last "$OUT/$name.txt")" ;; esac
  else
    case $rc in
      1) line PASS "$name" "control fired (exit 1): $(last "$OUT/$name.txt")" ;;
      0) line FAIL "$name" "the control did NOT fire (exit 0): the completeness check cannot see a deleted paragraph" ;;
      *) line "NOT CHECKED" "$name" "$(last "$OUT/$name.txt")" ;;
    esac
  fi
}
text_gate completeness 0
text_gate control-body 1 --control
text_gate control-teardown 1 --control-teardown

# --- browser gate, on the tagged render, one browser at a time
if [ "$SERVER_OK" = 0 ]; then
  line "NOT CHECKED" browser "$SERVER_WHY"
else
  run_step "$OUT/browser.txt" env HL_SITE_BASE="https://127.0.0.1:$HTTPS_PORT" NODE_TLS_REJECT_UNAUTHORIZED=0 node check-browser-report.js "$SLUG" --md "$MD"
  summary="$(grep -E '^(PASS|FAIL|NOT CHECKED)' "$OUT/browser.txt" | tail -n 1 | cut -c1-200)"
  [ -z "$summary" ] && summary="$(last "$OUT/browser.txt")"
  case $rc in 0) line PASS browser "$summary" ;; 1) line FAIL browser "$summary (rows: $OUT/browser.txt)" ;; *) line "NOT CHECKED" browser "$summary" ;; esac
fi

echo "gates: $PASS PASS, $FAIL FAIL, $NC NOT CHECKED"
if [ "$FAIL" -gt 0 ]; then exit 1; fi
if [ "$NC" -gt 0 ]; then exit 2; fi
exit 0
