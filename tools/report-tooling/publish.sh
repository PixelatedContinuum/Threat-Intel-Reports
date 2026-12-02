#!/usr/bin/env bash
# publish.sh: the driver of a report PREVIEW (T-0838 P2). One command runs, in run order, the checks the
# hunters-ledger-publish skill lists for a preview, stops on the first FAIL or NOT CHECKED, and leaves a receipt.
#
#   bash tools/report-tooling/publish.sh preview <slug> --out DIR [--vault-dir DIR] [--keys k1,k2] [--views FILE]
#                                        [--assets DIR] [--keep-going] [--accept-victim-not-checked]
#                                        [--push [--no-browser] [--site-url URL]]
#
#   <slug>        the report's folder name in this repo (reports/<slug>/index.md), which is also its URL slug
#   --out DIR     the run folder: steps.log (one line per step as it runs), steps/<id>.txt (each step's full output),
#                 gates/ and gates-site/ (new-report-gates.sh evidence), receipt.json
#   --vault-dir   the vault report folder (threat-intel-vault/reports/<vault slug>/): the authored record. Its folder name is
#                 the vault slug used for the change-flagging record, the victim gate and the STIX bundle; without it the
#                 site slug is used for all three and the gate script's baseline is the site copy's own markdown (weaker)
#   --keys        the keys the `published` event will carry (case_ledger.py check-record --keys): without them the record is
#                 checked for existence and decided collisions only, and the log line says so
#   --views FILE, --assets DIR   passed to new-report-gates.sh (a curation file or proof media beside the vault report)
#   --keep-going  run every step even after a stop (a diagnostic run: the overall exit is still the worst verdict, and the
#                 receipt says keep_going: true). Without it the first FAIL or NOT CHECKED ends the run
#   --push        only after an overall PASS: stage the explicit preview file set, commit "Add report: <title>", push the
#                 current branch to origin, then run the post-push checks of a tabbed report (check-tabs.js against the live
#                 URL, retried while the answer is NOT CHECKED because Pages is still building; then verify:browser:report)
#   --no-browser  skip verify:browser:report after the push. The skipped pass is recorded as post-check-browser NOT CHECKED in
#                 steps.log and receipt.json and the overall exit is 2: no browser is NOT CHECKED, never a pass
#   --accept-victim-not-checked
#                 mirrors deploy_sigma.py --accept-baseline-not-checked. A vault feed that declares `victim_names: []` is a permitted
#                 publish that still reports NOT CHECKED (commit-push-and-after.md, "Step 5: the victim-naming precondition"). With
#                 this flag an exit 2 at 1i-victim-naming or 5-victim-publish does not stop the run: the step stays NOT CHECKED in
#                 steps.log and receipt.json, is listed in the receipt's accepted_not_checked, and the last verdict line names it.
#                 The overall exit is 0 only if every other step passed. Without the flag a NOT CHECKED there stops the run (exit 2).
#                 A FAIL (exit 1) is never accepted
#
# Exit 0 only when every step is PASS or an accepted NOT CHECKED (and, with --push, the push and its post-push checks too);
# 1 when a step FAILs; 2 when none FAILs but one is NOT CHECKED. A step's own exit decides its verdict: 0 PASS, 2 NOT CHECKED,
# anything else FAIL. A step that does not apply to the report's kind is recorded NOT APPLICABLE (a verdict that does not stop,
# is not a PASS and is not counted in the steps run): the three Step 6 STIX steps for a vulnerability research report, which has
# no IOC feed and no bundle (report-preparation.md, vulnerability research table, row "Step 6 STIX bundle"). The kind is read
# from the report's own file the way check-tabs.js kindOf does (`**Advisory:**` in the first 40 body lines); a report that also
# has a vault IOC feed or a Campaign Identifier or Threat Level line is a threat report and runs them (check_victim_naming.py
# _mixed_header_reasons).
# The last line is the one verdict line.
#
# THE STEPS, in run order (rows of the "Run order: preview and go-live" table whose Preview column says "runs"):
#   0a    case_ledger.py check-record               change-flagging record exists, collisions decided, keys covered
#   0-4   check-preview-files.js files              files exist; unlisted: true and sitemap: false on the report and BOTH copies of the
#                                                   detection file; catalog entry parked as a commented block (authoring is not run)
#   1a    check-report.js                           ATT&CK strip
#   1b    generate-detection-manifests.js, then check-detection-manifest.js   (the generator rewrites a tracked file: named)
#   1c    lib/check-figure-nav.js
#   1d    lib/check-tiers.js, check-tabs.js --require on the site copy (and on the vault copy with --vault-dir)
#   1e    npm run wire:pull (a failure to fetch is NOT CHECKED), then check-wire.js
#   1h    check-ioc-feeds.js
#   1h.5  generate-detection-attack.js (rewrites a tracked file: named), then check-detection-attack.js
#   --    verify_detection_alignment.py --offline
#   6     report_to_stix generate, check_bundle_safety.py, check_bundle_staleness.py (writes the STIX repo's working tree);
#         NOT APPLICABLE for a vulnerability research report
#   1i    check_victim_naming.py --slug
#   5     check_victim_naming.py --publish; the UTA activity-log precondition (check-preview-files.js uta-log)
#   5     new-report-gates.sh on the vault folder, then on the site folder with the vault copy as baseline
#   5     check-companions.js, check-catalog-kind.js, check-defang.js on the site report folder
#   The case_ledger precondition of Step 5 is the 0a command: it ran first and is not run twice.
# Not run, left to the person: writing the report, detection file, IOC feed and catalog entry; propose-tabs.js --write;
# 1m (a curation file); the UTA activity-log ROW (only that the log names the slug is checked); the commit and push of the
# private STIX repo (a push); the worktree publish; the unlisted curls of the preview hand-over; telling Joseph.
#
# Testing and overrides (environment): HL_TOOLS_DIR (default: this folder), HL_WF (the workflow root, default two levels above the
# repo's parent), HL_PY (default /usr/bin/python3), HL_GATES_PY (default $HL_WF/.venv-gates/bin/python3), HL_NODE (default node),
# HL_STIX_REPO (default $HL_WF/repos/hunters-ledger-stix), HL_PUSH_REMOTE (default origin), HL_POST_PUSH_TRIES (12) and
# HL_POST_PUSH_SLEEP (15 seconds): the post-push wait is at most tries x sleep.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${HL_TOOLS_DIR:-$HERE}"
REPO="$(cd "$HERE/../.." && pwd)"
WF="${HL_WF:-$(cd "$REPO/../.." && pwd)}"
PY="${HL_PY:-/usr/bin/python3}"
GATES_PY="${HL_GATES_PY:-$WF/.venv-gates/bin/python3}"
NODE="${HL_NODE:-node}"
STIX="${HL_STIX_REPO:-$WF/repos/hunters-ledger-stix}"
VAULT_ROOT="$WF/threat-intel-vault"
REMOTE="${HL_PUSH_REMOTE:-origin}"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

MODE="${1:-}"
case "$MODE" in
  -h|--help|"") usage; [ -z "$MODE" ] && exit 2; exit 0 ;;
  preview) shift ;;
  golive) echo "publish.sh golive: not built (T-0838 D1: the go-live arm is its own task). Nothing was run."; exit 2 ;;
  *) echo "publish.sh: unknown mode '$MODE' (preview)" >&2; exit 2 ;;
esac

SLUG=""; OUT=""; VAULT_DIR=""; KEYS=""; VIEWS=""; ASSETS=""; KEEP_GOING=0; PUSH=0; NO_BROWSER=0; ACCEPT_VICTIM=0
SITE_URL="${HL_SITE_URL:-https://the-hunters-ledger.com}"
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 ;;
    --vault-dir) VAULT_DIR="${2:-}"; shift 2 ;;
    --keys) KEYS="${2:-}"; shift 2 ;;
    --views) VIEWS="${2:-}"; shift 2 ;;
    --assets) ASSETS="${2:-}"; shift 2 ;;
    --site-url) SITE_URL="${2:-}"; shift 2 ;;
    --keep-going) KEEP_GOING=1; shift ;;
    --push) PUSH=1; shift ;;
    --no-browser) NO_BROWSER=1; shift ;;
    --accept-victim-not-checked) ACCEPT_VICTIM=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "publish.sh: unknown option $1" >&2; exit 2 ;;
    *) if [ -z "$SLUG" ]; then SLUG="$1"; else echo "publish.sh: unexpected argument $1" >&2; exit 2; fi; shift ;;
  esac
done
if [ -z "$SLUG" ] || [ -z "$OUT" ]; then echo "usage: bash tools/report-tooling/publish.sh preview <slug> --out DIR [options]" >&2; exit 2; fi
if [ ! -f "$REPO/reports/$SLUG/index.md" ]; then echo "publish.sh: no reports/$SLUG/index.md in $REPO" >&2; exit 2; fi
if [ -n "$VAULT_DIR" ] && [ ! -f "$VAULT_DIR/index.md" ]; then echo "publish.sh: no index.md in --vault-dir $VAULT_DIR" >&2; exit 2; fi
if [ -n "$VAULT_DIR" ]; then VAULT_DIR="$(cd "$VAULT_DIR" && pwd)"; VSLUG="$(basename "$VAULT_DIR")"; else VSLUG="$SLUG"; fi
mkdir -p "$OUT/steps" || exit 2
OUT="$(cd "$OUT" && pwd)"
SITE_MD="$REPO/reports/$SLUG/index.md"

STEPS_LOG="$OUT/steps.log"
STEPS_TSV="$OUT/steps.tsv"
: > "$STEPS_LOG"; : > "$STEPS_TSV"
log() { printf '%s\n' "$*" | tee -a "$STEPS_LOG"; }

n_run=0; n_pass=0; n_fail=0; n_nc=0; n_na=0
ACCEPTED=()     # ids of NOT CHECKED steps the person accepted with --accept-victim-not-checked
FIRST_STOP=0     # the exit code of the first FAIL or NOT CHECKED (1 or 2); 0 while every step passed
WORST=0          # 1 if any step FAILed, else 2 if any was NOT CHECKED, else 0
STOPPED=0

# A snapshot of every modified or untracked file in the repo (path and content hash), to name what a generator rewrote.
snap() { ( cd "$1" && git ls-files -z -m -o --exclude-standard 2>/dev/null | xargs -0 -r sha256sum 2>/dev/null ) | sort -k2; }
changed_between() { # beforefile afterfile -> paths whose line differs, space separated
  { comm -13 "$1" "$2"; comm -23 "$1" "$2"; } | sed 's/^[0-9a-f]\{64\}  //' | sort -u | tr '\n' ' ' | sed 's/ $//'
}

# step ID [--nc-on-fail] [--must] [--accept-nc] [--retry N SECONDS] [--rewrites DIR] [--cwd DIR] -- command...
# Runs one command, records its verdict. Returns 1 when the run must stop (a stop and no --keep-going, or --must).
# --accept-nc: an exit 2 does not stop the run when --accept-victim-not-checked was given; the verdict stays NOT CHECKED and
#              the id goes in ACCEPTED (the receipt's accepted_not_checked).
# --retry N S: run again while the exit is 2, up to N tries S seconds apart (a live page that Pages has not built yet);
#              only the last try is recorded.
step() {
  local id="$1"; shift
  local ncfail=0 rewrites="" cwd="$TOOLS" must=0 tries=1 nap=0 acceptable=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --nc-on-fail) ncfail=1; shift ;;
      --must) must=1; shift ;;
      --accept-nc) acceptable=1; shift ;;
      --retry) tries="$2"; nap="$3"; shift 3 ;;
      --rewrites) rewrites="$2"; shift 2 ;;
      --cwd) cwd="$2"; shift 2 ;;
      --) shift; break ;;
      *) break ;;
    esac
  done
  local outf="$OUT/steps/$id.txt" rc before="" after="" changed=""
  if [ -n "$rewrites" ]; then before="$OUT/steps/$id.before"; after="$OUT/steps/$id.after"; snap "$rewrites" > "$before"; fi
  local try=0
  while :; do
    try=$((try+1))
    ( cd "$cwd" && "$@" ) > "$outf" 2>&1; rc=$?
    [ "$rc" = 2 ] && [ "$try" -lt "$tries" ] || break
    log "$id: exit 2 on try $try of $tries; waiting ${nap}s"; sleep "$nap"
  done
  if [ -n "$rewrites" ]; then snap "$rewrites" > "$after"; changed="$(changed_between "$before" "$after")"; rm -f "$before" "$after"; fi
  local verdict
  if [ "$rc" = 0 ]; then verdict=PASS
  elif [ "$rc" = 2 ]; then verdict="NOT CHECKED"
  elif [ "$ncfail" = 1 ]; then verdict="NOT CHECKED"; rc=2
  else verdict=FAIL; [ "$rc" != 1 ] && rc=1
  fi
  local last
  last="$(grep -v '^[[:space:]]*$' "$outf" 2>/dev/null | tail -n 1 | tr '\t' ' ' | cut -c1-200)"
  [ -z "$last" ] && last="(no output)"
  [ -n "$changed" ] && last="$last [rewrote: $changed]"
  n_run=$((n_run+1))
  local accepted=0
  [ "$verdict" = "NOT CHECKED" ] && [ "$acceptable" = 1 ] && [ "$ACCEPT_VICTIM" = 1 ] && accepted=1
  case "$verdict" in
    PASS) n_pass=$((n_pass+1)) ;;
    FAIL) n_fail=$((n_fail+1)); [ "$WORST" != 1 ] && WORST=1; [ "$FIRST_STOP" = 0 ] && FIRST_STOP=1 ;;
    *) n_nc=$((n_nc+1))
       if [ "$accepted" = 1 ]; then ACCEPTED+=("$id")
       else [ "$WORST" = 0 ] && WORST=2; [ "$FIRST_STOP" = 0 ] && FIRST_STOP=2; fi ;;
  esac
  [ "$accepted" = 1 ] && last="$last [NOT CHECKED accepted: --accept-victim-not-checked]"
  log "$(date -u +%H:%M:%SZ)  $(printf '%-12s' "$verdict")  exit=$rc  $id  $last"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$verdict" "$rc" "$last" "$changed" "$accepted" >> "$STEPS_TSV"
  [ "$accepted" = 1 ] && return 0
  if [ "$verdict" != PASS ] && { [ "$KEEP_GOING" = 0 ] || [ "$must" = 1 ]; }; then STOPPED=1; return 1; fi
  return 0
}

# A step the run cannot make at all (the tool is not there): recorded as NOT CHECKED, never skipped quietly.
step_missing() { # id reason
  n_run=$((n_run+1)); n_nc=$((n_nc+1)); [ "$WORST" = 0 ] && WORST=2; [ "$FIRST_STOP" = 0 ] && FIRST_STOP=2
  log "$(date -u +%H:%M:%SZ)  $(printf '%-12s' 'NOT CHECKED')  exit=2  $1  $2"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "NOT CHECKED" 2 "$2" "" 0 >> "$STEPS_TSV"
  if [ "$KEEP_GOING" = 0 ]; then STOPPED=1; return 1; fi
  return 0
}

# A step that does not apply to this report's kind: NOT APPLICABLE. It does not stop the run, is not a PASS, and is not
# counted in the steps run; it is in steps.log, steps.tsv and the receipt with its reason.
step_na() { # id reason
  n_na=$((n_na+1))
  log "$(date -u +%H:%M:%SZ)  $(printf '%-14s' 'NOT APPLICABLE')  exit=0  $1  $2"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "NOT APPLICABLE" 0 "$2" "" 0 >> "$STEPS_TSV"
  return 0
}

# "vuln" when the site report is a vulnerability research report with no vault IOC feed, else "threat". The reading of
# check-tabs.js kindOf (the first 40 body lines hold `**Advisory:**`) plus the mixed-header guard of check_victim_naming.py: a
# vault IOC feed, a Campaign Identifier line or a Threat Level line make it a threat report, so the STIX steps run.
report_kind() {
  "$NODE" -e '
    var fs=require("fs"), L=fs.readFileSync(process.argv[1],"utf8").split(/\r?\n/), st=0;
    if (L[0] && L[0].trim()==="---") for (var i=1;i<L.length;i++) if (L[i].trim()==="---") { st=i+1; break; }
    var head=L.slice(st,st+40), adv=head.some(function(l){return /^\*\*Advisory:\*\*/.test(l.trim());});
    var mixed=head.some(function(l){return /^\*\*(Campaign Identifier|Threat Level):\*\*/.test(l.trim());}) || fs.existsSync(process.argv[2]);
    console.log(adv && !mixed ? "vuln" : "threat");' "$SITE_MD" "$VAULT_ROOT/ioc-feeds/$VSLUG-iocs.json" 2>/dev/null
}

finish_receipt() {
  local oe="$1" rc=0
  "$NODE" "$TOOLS/lib/publish-receipt.js" --repo "$REPO" --slug "$SLUG" --out "$OUT" --steps "$STEPS_TSV" \
    --overall-exit "$oe" --vault-slug "$VSLUG" --keep-going "$KEEP_GOING" > "$OUT/receipt.txt" 2>&1 || rc=$?
  return $rc
}

verdict_line() { # exit extra
  local v; case "$1" in 0) v=PASS ;; 1) v=FAIL ;; *) v="NOT CHECKED" ;; esac
  local na="" acc=""
  [ "$n_na" -gt 0 ] && na=", $n_na NOT APPLICABLE"
  if [ "${#ACCEPTED[@]}" -gt 0 ]; then
    acc="; accepted NOT CHECKED (--accept-victim-not-checked): ${ACCEPTED[*]}, the exit is 0 only because of that flag, the verdict of each is still NOT CHECKED"
  fi
  log "publish preview $SLUG: $v  ($n_run steps run: $n_pass PASS, $n_fail FAIL, $n_nc NOT CHECKED$na$2$acc; steps: $STEPS_LOG; receipt: $OUT/receipt.json)"
}

N="$NODE"; T="$TOOLS"
if ! command -v "$NODE" >/dev/null 2>&1; then
  step_missing preflight-node "node is not on PATH: no check of this driver can run and no receipt can be written"
  verdict_line 2 ""; exit 2
fi

log "publish preview $SLUG  site=$REPO  vault slug=$VSLUG  out=$OUT  keep-going=$KEEP_GOING push=$PUSH  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
[ -z "$KEYS" ] && log "note: no --keys given: 0a checks that the change-flagging record exists and its collisions are decided, not that it searched the published event's keys"

run_all() {
  local keyargs=(); [ -n "$KEYS" ] && keyargs=("--keys=$KEYS")
  step 0a-check-record --cwd "$WF" -- "$PY" "$WF/.claude/scripts/case_ledger.py" check-record "$VSLUG" ${keyargs[@]+"${keyargs[@]}"} || return 1
  step 0-preview-files -- "$N" "$T/check-preview-files.js" files "$SLUG" --repo "$REPO" --vault-root "$VAULT_ROOT" || return 1
  step 1a-check-report -- "$N" "$T/check-report.js" "$SITE_MD" || return 1
  step 1b-generate-manifests --rewrites "$REPO" -- "$N" "$T/generate-detection-manifests.js" || return 1
  step 1b-check-manifest -- "$N" "$T/check-detection-manifest.js" || return 1
  step 1c-figure-nav -- "$N" "$T/lib/check-figure-nav.js" "$SITE_MD" || return 1
  step 1d-tiers -- "$N" "$T/lib/check-tiers.js" "$SITE_MD" || return 1
  step 1d-tabs-site -- "$N" "$T/check-tabs.js" --require "$SITE_MD" || return 1
  if [ -n "$VAULT_DIR" ]; then step 1d-tabs-vault -- "$N" "$T/check-tabs.js" --require "$VAULT_DIR/index.md" || return 1; fi
  step 1e-wire-pull --nc-on-fail -- npm --prefix "$T" run wire:pull || return 1
  step 1e-check-wire -- "$N" "$T/check-wire.js" || return 1
  step 1h-ioc-feeds -- "$N" "$T/check-ioc-feeds.js" || return 1
  step 1h5-generate-attack --rewrites "$REPO" -- "$N" "$T/generate-detection-attack.js" || return 1
  step 1h5-check-attack -- "$N" "$T/check-detection-attack.js" || return 1
  step align-offline --cwd "$WF" -- env "HL_SITE_REPO=$REPO" "$PY" "$WF/Projects/detection-feeds/verify_detection_alignment.py" --offline || return 1
  if [ "$(report_kind)" = vuln ]; then
    local why="vulnerability research report (header opens on **Advisory:**, no vault IOC feed): it has no IOC feed and no STIX bundle (report-preparation.md, row Step 6 STIX bundle)"
    step_na 6-stix-generate "$why"; step_na 6-bundle-safety "$why"; step_na 6-bundle-staleness "$why"
  else
  step 6-stix-generate --cwd "$WF/Projects/report-to-stix" --rewrites "$STIX" -- "$GATES_PY" -m report_to_stix.generate "$VSLUG" \
    --vault "$VAULT_ROOT" --out "$STIX" --catalog "$REPO/_data/catalog.yml" || return 1
  step 6-bundle-safety --cwd "$WF/Projects/report-to-stix" -- "$PY" check_bundle_safety.py --bundles "$STIX/bundles" --feeds "$VAULT_ROOT/ioc-feeds" || return 1
  step 6-bundle-staleness --cwd "$WF/Projects/report-to-stix" -- "$GATES_PY" check_bundle_staleness.py --bundles "$STIX/bundles" \
    --vault "$VAULT_ROOT" --catalog "$REPO/_data/catalog.yml" || return 1
  fi
  step 1i-victim-naming --accept-nc --cwd "$WF" -- "$PY" "$WF/.claude/scripts/check_victim_naming.py" --slug "$VSLUG" --site "$REPO" || return 1
  step 5-victim-publish --accept-nc --cwd "$WF" -- "$PY" "$WF/.claude/scripts/check_victim_naming.py" --slug "$VSLUG" --site "$REPO" --publish || return 1
  step 5-uta-log -- "$N" "$T/check-preview-files.js" uta-log "$SLUG" --repo "$REPO" --vault-root "$VAULT_ROOT" --vault-slug "$VSLUG" || return 1
  local gv=(); [ -n "$VIEWS" ] && gv+=(--views "$VIEWS"); [ -n "$ASSETS" ] && gv+=(--assets "$ASSETS")
  if [ -n "$VAULT_DIR" ]; then
    step 5-gates-vault -- bash "$T/new-report-gates.sh" "$VAULT_DIR" --out "$OUT/gates" ${gv[@]+"${gv[@]}"} || return 1
    step 5-gates-site -- bash "$T/new-report-gates.sh" "$REPO/reports/$SLUG" --out "$OUT/gates-site" --baseline-md "$VAULT_DIR/index.md" ${gv[@]+"${gv[@]}"} || return 1
  else
    step 5-gates-site -- bash "$T/new-report-gates.sh" "$REPO/reports/$SLUG" --out "$OUT/gates-site" ${gv[@]+"${gv[@]}"} || return 1
  fi
  step 5-companions -- "$N" "$T/check-companions.js" --root "$REPO" || return 1
  step 5-catalog-kind -- "$N" "$T/check-catalog-kind.js" || return 1
  step 5-defang -- "$N" "$T/check-defang.js" "$REPO/reports/$SLUG" || return 1
  return 0
}

run_all
RUN_RC=$?
# A run that never stopped has FIRST_STOP 0; with --keep-going the overall exit is the worst verdict, otherwise the first stop's.
if [ "$KEEP_GOING" = 1 ]; then OVERALL="$WORST"; else OVERALL="$FIRST_STOP"; fi
[ "$STOPPED" = 1 ] && log "stopped at the first step that was not PASS; the steps after it were NOT RUN (steps run: $n_run)"

RCPT_RC=0
finish_receipt "$OVERALL" || RCPT_RC=$?
cat "$OUT/receipt.txt" 2>/dev/null | while IFS= read -r l; do log "$l"; done
if [ "$RCPT_RC" != 0 ]; then
  log "NOT CHECKED  the receipt copy in the git common dir could not be written (the pre-push hook will refuse): see $OUT/receipt.txt"
  [ "$OVERALL" = 0 ] && OVERALL=2
fi

PUSH_NOTE=""
if [ "$PUSH" = 1 ]; then
  if [ "$OVERALL" != 0 ]; then
    PUSH_NOTE="; --push NOT RUN: the checks did not all pass"
  else
    post_ok=1; NB_SKIPPED=0
    # The explicit preview file set (references/commit-push-and-after.md, "Step 5: adjusting the staged file set"): never git add .
    # The generators of 1b and 1h.5 write the two _data files the hook checks for staleness, so they are in the set.
    DETP="$("$NODE" -e 'var f=require("fs").readFileSync(process.argv[1],"utf8");var m=/^detection_page\s*:\s*(\S+)/m.exec(f);if(m)console.log("hunting-detections/"+m[1].replace(/["\x27]/g,"").replace(/\/+$/,"").split("/").pop().replace(/\.md$/,"")+".md")' "$SITE_MD" 2>/dev/null)"
    IOCP="$("$NODE" -e 'var f=require("fs").readFileSync(process.argv[1],"utf8");var m=/^ioc_feed\s*:\s*(\S+)/m.exec(f);if(m&&/\.json["\x27]?$/.test(m[1]))console.log("ioc-feeds/"+m[1].replace(/["\x27]/g,"").split("/").pop())' "$SITE_MD" 2>/dev/null)"
    CAND=("reports/$SLUG" "_data/catalog.yml" "_data/detection_manifests.yml" "_data/detection_attack.yml" "_data/report_views/$SLUG.yml" "assets/images/$SLUG")
    [ -n "$DETP" ] && CAND+=("$DETP"); [ -n "$IOCP" ] && CAND+=("$IOCP")
    STAGE=(); for p in "${CAND[@]}"; do [ -e "$REPO/$p" ] && STAGE+=("$p"); done
    TITLE="$("$NODE" -e 'var f=require("fs").readFileSync(process.argv[1],"utf8");var m=/^title\s*:\s*(.*?)\s*$/m.exec(f);console.log(m?m[1].replace(/^["\x27]|["\x27]$/g,""):"")' "$SITE_MD" 2>/dev/null)"
    if [ -z "$TITLE" ]; then
      step_missing push-commit "the report has no title: in its front matter, so there is no commit message"; post_ok=0
    else
      log "staging ${#STAGE[@]} path(s): ${STAGE[*]}"
      if step push-stage --must --cwd "$REPO" -- git add -- "${STAGE[@]}" \
        && step push-commit --must --cwd "$REPO" -- git commit -m "Add report: $TITLE" -- "${STAGE[@]}" \
        && step push-push --must --cwd "$REPO" -- git push "$REMOTE" HEAD; then
        :
      else
        post_ok=0
      fi
    fi
    if [ "$post_ok" = 1 ]; then
      if grep -q 'hl-tab-' "$SITE_MD"; then
        against="$SITE_MD"; [ -n "$VAULT_DIR" ] && against="$VAULT_DIR/index.md"
        if step post-check-tabs-live --must --retry "${HL_POST_PUSH_TRIES:-12}" "${HL_POST_PUSH_SLEEP:-15}" --cwd "$T" -- \
             "$NODE" "$T/check-tabs.js" "$SITE_URL/reports/$SLUG/" --against "$against"; then
          if [ "$NO_BROWSER" = 1 ]; then
            # No browser is NOT CHECKED, never a pass (commit-push-and-after.md, "No browser is NOT CHECKED, never a pass")
            step_missing post-check-browser "--no-browser given: verify:browser:report was NOT RUN" || true
            NB_SKIPPED=1
          else
            step post-check-browser --must --cwd "$T" -- npm run verify:browser:report -- "$SLUG" --md "$against" --shots "$OUT/shots" || post_ok=0
          fi
        else
          post_ok=0
        fi
      else
        log "$(date -u +%H:%M:%SZ)  SKIPPED       post-check-tabs-live  the report carries no hl-tab- line: not a tabbed report, the post-push tab checks do not apply"
      fi
    fi
    # the verdict now covers the push arm too
    if [ "$KEEP_GOING" = 1 ]; then OVERALL="$WORST"; else OVERALL="$FIRST_STOP"; fi
    [ "$OVERALL" = 0 ] && [ "$post_ok" = 0 ] && OVERALL=2
    if grep -q "^push-push	PASS" "$STEPS_TSV"; then
      if [ "$OVERALL" = 0 ]; then PUSH_NOTE="; pushed to $REMOTE$PUSH_NOTE"
      elif [ "$NB_SKIPPED" = 1 ] && [ "$post_ok" = 1 ]; then PUSH_NOTE="; pushed to $REMOTE; post-push browser pass NOT RUN (--no-browser): NOT CHECKED, not a pass"
      else PUSH_NOTE="; THE PUSH HAPPENED and a post-push step did not pass: if an unlisted check failed, revert and push the revert at once, then tell Joseph (preview-and-go-live.md)$PUSH_NOTE"; fi
    fi
    # the receipt now also carries the post-push steps (and the final overall exit); the push already happened, the hook read the first one
    # a failed rewrite leaves the pre-push receipt on disk, stale: NOT CHECKED, never folded into a PASS (a FAIL stays a FAIL)
    if ! finish_receipt "$OVERALL"; then
      log "NOT CHECKED  the receipt could not be rewritten after the push arm: see $OUT/receipt.txt"
      [ "$OVERALL" = 0 ] && OVERALL=2
      PUSH_NOTE="$PUSH_NOTE; the receipt rewrite after the push FAILED: receipt.json is stale (it predates the post-push steps), NOT CHECKED"
    fi
    [ "$STEPS_TSV" ] && "$NODE" -e 'var fs=require("fs");var o=process.argv[1];fs.writeFileSync(o+"/push.json",JSON.stringify({steps:fs.readFileSync(o+"/steps.tsv","utf8").split("\n").filter(Boolean).filter(function(l){return /^(push-|post-)/.test(l)}).map(function(l){var f=l.split("\t");return {id:f[0],verdict:f[1],exit:Number(f[2]),last_line:f[3]}}),overall_exit:Number(process.argv[2])},null,2)+"\n")' "$OUT" "$OVERALL" 2>/dev/null
  fi
fi

verdict_line "$OVERALL" "$PUSH_NOTE"
exit "$OVERALL"
