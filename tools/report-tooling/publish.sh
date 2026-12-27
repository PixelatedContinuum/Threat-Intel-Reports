#!/usr/bin/env bash
# publish.sh: the driver of a report PREVIEW (T-0838 P2) and of its GO-LIVE flip (T-0945). One command runs, in run order, the checks the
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
# The two victim steps (1i-victim-naming, 5-victim-publish) are NOT APPLICABLE for the same kind, but that is read from the gate:
# check_victim_naming.py --applicability says "NOT APPLICABLE: <reason>" (exit 0, first line) for a vulnerability research report, and only then
# is the step recorded NOT APPLICABLE; every other report runs both steps as before, so an advisory preview needs no
# --accept-victim-not-checked (T-1069).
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
#
# GO-LIVE (T-0945):  bash tools/report-tooling/publish.sh golive <slug> --out DIR [--vault-dir DIR] [--keys k1,k2] [--views FILE]
#                                        [--assets DIR] [--keep-going] [--accept-victim-not-checked]
#   Starts from a committed preview on main, makes the flip's mechanical edits, runs every go-live regeneration and gate, makes TWO
#   LOCAL commits (the site repo and the STIX repo, explicit paths, never git add -A) and writes <out>/go-live-request.md: every field
#   of the request rule, the `Repo: <name>  branch: main  sha: <hex>` lines check_golive_approval.py reads, and NO Approved line.
#   It never pushes and has no --push: pushing after Joseph's `Approved:` line (each branch head equal to its SHA) is the person's.
#   A run that stops (FAIL 1, NOT CHECKED 2) makes no commit, leaves the edits in the working tree and writes the request NOT READY
#   with no Repo line. receipt.json carries kind: golive and a golive block, and is NOT copied to .git/hl-receipts (that copy is the
#   preview receipt the pre-push hook reads). Files go-live edits outside the site repo (vault detection copy, vault report, vault feed
#   TLP, sid-map.json) are listed in the request, uncommitted.
#   Steps, in run order (ids are the Run by column of the skill's run-order table):
#     0a-check-record  0-main-branch (site and STIX on main)  0-preview-files (the report is still a preview)  0-site-clean (no uncommitted change in the site tree)  0-stix-clean
#     2-catalog-uncomment (parked block live, with stix_url; a stale title FAILs)  2-strip-flags (unlisted, sitemap: false, preview_* from the report
#       and both detection copies)  2-tlp-clear (feed TLP CLEAR)  1f-generate/check-ioc-index  1g-generate/check-ioc-tables
#     2-repoint-ioc-feed  4f-generate-actors, 4f-link-actors, 4f-check-actors  1b-generate/check  1h5-generate/check
#     4g-generate/check-xref  4d-suricata-generate, 4d-suricata-validate (exit 3 is NOT CHECKED), 4d-suricata-publish, 4d-feed-shipped
#     align-offline  4b-metrics, 4b-impact  4c-social-card, 4c-thumbnail  6-stix-generate, 6-bundle-safety, 6-bundle-staleness,
#     6-stix-index, 6-public-copy, 6-public-bundle-safety  1i-victim-naming (again, after the public copy)  4h-generate/check-misp,
#     4h-generate/check-stix-manifest  1a 1c 1d 1h 5-victim-publish 5-uta-log 5-gates-vault 5-gates-site 5-companions 5-catalog-kind
#     5-defang (the preview's gates over the flipped files)  5c-sponsors (informational NOT CHECKED: never stops the run)
#     7-site-commit  7-stix-commit
#   NOT APPLICABLE for a vulnerability research report: 0-stix-clean, 2-tlp-clear, 4f, the Step 6 steps, 7-stix-commit; 1f, 4g, 4b and
#   4h are recorded NOT CHECKED for it ("not run to date" in the docs), so such a go-live stays the person's.
#   Left to the person (the request's checklist): the catalog entry re-read, the social card look, the _data/actors.yml entry of a new
#   UTA and the family vocabulary, any Suricata lint exclusion, the review verdict, Joseph's go, the push, 5a, the post-push checks
#   (Pages, live tabs, browser), npm test, SOC alignment (the driver runs --offline), sponsors once public, the announcement.
#   Extra overrides: HL_VAULT_ROOT (default $WF/threat-intel-vault), HL_STIX_REPO.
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
VAULT_ROOT="${HL_VAULT_ROOT:-$WF/threat-intel-vault}"
REMOTE="${HL_PUSH_REMOTE:-origin}"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

MODE="${1:-}"
case "$MODE" in
  -h|--help|"") usage; [ -z "$MODE" ] && exit 2; exit 0 ;;
  preview|golive) shift ;;
  *) echo "publish.sh: unknown mode '$MODE' (preview, golive)" >&2; exit 2 ;;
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
    --push) if [ "$MODE" = golive ]; then echo "publish.sh golive: there is no --push for a go-live: the driver stops before any push and writes go-live-request.md; pushing after Joseph's Approved: line is the person's step (T-0945 D2)" >&2; exit 2; fi; PUSH=1; shift ;;
    --no-browser) NO_BROWSER=1; shift ;;
    --accept-victim-not-checked) ACCEPT_VICTIM=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "publish.sh: unknown option $1" >&2; exit 2 ;;
    *) if [ -z "$SLUG" ]; then SLUG="$1"; else echo "publish.sh: unexpected argument $1" >&2; exit 2; fi; shift ;;
  esac
done
if [ -z "$SLUG" ] || [ -z "$OUT" ]; then echo "usage: bash tools/report-tooling/publish.sh $MODE <slug> --out DIR [options]" >&2; exit 2; fi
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
INFO_NC=()      # ids of go-live steps that are informational when NOT CHECKED (--info-nc)
ACCEPTED=()     # ids of NOT CHECKED steps the person accepted with --accept-victim-not-checked
FIRST_STOP=0     # the exit code of the first FAIL or NOT CHECKED (1 or 2); 0 while every step passed
WORST=0          # 1 if any step FAILed, else 2 if any was NOT CHECKED, else 0
STOPPED=0

# A snapshot of every modified or untracked file in the repo (path and content hash), to name what a generator rewrote.
# A deleted tracked file is listed with a hash of zeros, so a generator that removes a file is named too.
snap() { ( cd "$1" && { git ls-files -z -m -o --exclude-standard 2>/dev/null | xargs -0 -r sha256sum 2>/dev/null; git ls-files -z -d 2>/dev/null | xargs -0 -r -I{} printf '%064d  %s\n' 0 '{}'; } ) | LC_ALL=C sort; }
changed_nl() { # beforefile afterfile -> paths whose line differs, one per line
  { LC_ALL=C comm -13 "$1" "$2"; LC_ALL=C comm -23 "$1" "$2"; } | sed 's/^[0-9a-f]\{64\}  //' | sort -u
}
changed_between() { changed_nl "$1" "$2" | tr '\n' ' ' | sed 's/ $//'; }

# step ID [--nc-on-fail] [--must] [--accept-nc] [--retry N SECONDS] [--rewrites DIR] [--cwd DIR] -- command...
# Runs one command, records its verdict. Returns 1 when the run must stop (a stop and no --keep-going, or --must).
# --accept-nc: an exit 2 does not stop the run when --accept-victim-not-checked was given; the verdict stays NOT CHECKED and
#              the id goes in ACCEPTED (the receipt's accepted_not_checked).
# --info-nc:   (go-live) an exit 2 is recorded NOT CHECKED, listed in the receipt's accepted_not_checked and in the request's
#              NOT CHECKED list, but does not stop the run or change the overall exit: the one step the docs say "does not block
#              the publish" (post-publish-steps.md, Step 5c). Never used for a FAIL.
# --retry N S: run again while the exit is 2, up to N tries S seconds apart (a live page that Pages has not built yet);
#              only the last try is recorded.
step() {
  local id="$1"; shift
  local ncfail=0 rewrites="" cwd="$TOOLS" must=0 tries=1 nap=0 acceptable=0 infonc=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --nc-on-fail) ncfail=1; shift ;;
      --must) must=1; shift ;;
      --accept-nc) acceptable=1; shift ;;
      --info-nc) infonc=1; shift ;;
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
  local info=0
  [ "$verdict" = "NOT CHECKED" ] && [ "$infonc" = 1 ] && { accepted=1; info=1; }
  case "$verdict" in
    PASS) n_pass=$((n_pass+1)) ;;
    FAIL) n_fail=$((n_fail+1)); [ "$WORST" != 1 ] && WORST=1; [ "$FIRST_STOP" = 0 ] && FIRST_STOP=1 ;;
    *) n_nc=$((n_nc+1))
       if [ "$accepted" = 1 ]; then if [ "$info" = 1 ]; then INFO_NC+=("$id"); else ACCEPTED+=("$id"); fi
       else [ "$WORST" = 0 ] && WORST=2; [ "$FIRST_STOP" = 0 ] && FIRST_STOP=2; fi ;;
  esac
  [ "$accepted" = 1 ] && [ "$info" = 0 ] && last="$last [NOT CHECKED accepted: --accept-victim-not-checked]"
  [ "$info" = 1 ] && last="$last [NOT CHECKED, informational: does not stop the run]"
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

# The victim steps (1i-victim-naming, 5-victim-publish) for one campaign. The gate decides whether it applies: check_victim_naming.py
# --applicability exits 0 either way; its first line "NOT APPLICABLE: <its reason>" (followed by the candidate scan and its count) names a
# vulnerability research report (T-1069). Only exit 0 with that first line
# records the step NOT APPLICABLE; any other exit (applies, a crash, an older checker without the flag) runs the step as before,
# so publish.sh holds no second classification of the report kind.
victim_step() { # id [--publish]
  local id="$1" extra="${2:-}" decision outf="$OUT/steps/$1.txt"
  if decision="$(cd "$WF" && "$PY" "$WF/.claude/scripts/check_victim_naming.py" --slug "$VSLUG" --site "$REPO" --applicability 2>/dev/null)" \
     && [ "${decision#NOT APPLICABLE: }" != "$decision" ]; then
    # the gate's full output (the decision line, the scan count, every candidate) is the step's output, as for any other step
    printf '%s\n' "$decision" > "$outf"
    step_na "$id" "$(printf '%s\n' "${decision#NOT APPLICABLE: }" | head -n 1 | cut -c1-400) [gate output with the candidate count: steps/$id.txt]"; return 0
  fi
  step "$id" --accept-nc --cwd "$WF" -- "$PY" "$WF/.claude/scripts/check_victim_naming.py" --slug "$VSLUG" --site "$REPO" ${extra:+$extra} || return 1
}

finish_receipt() {
  local oe="$1" rc=0
  "$NODE" "$TOOLS/lib/publish-receipt.js" --repo "$REPO" --slug "$SLUG" --out "$OUT" --steps "$STEPS_TSV" \
    --overall-exit "$oe" --vault-slug "$VSLUG" --keep-going "$KEEP_GOING" --kind "$MODE" ${GOLIVE_JSON:+--golive "$GOLIVE_JSON"} \
    > "$OUT/receipt.txt" 2>&1 || rc=$?
  return $rc
}

verdict_line() { # exit extra
  local v; case "$1" in 0) v=PASS ;; 1) v=FAIL ;; *) v="NOT CHECKED" ;; esac
  local na="" acc=""
  [ "$n_na" -gt 0 ] && na=", $n_na NOT APPLICABLE"
  [ "${#INFO_NC[@]}" -gt 0 ] && acc="; informational NOT CHECKED (does not stop the run, listed in the request): ${INFO_NC[*]}"
  if [ "${#ACCEPTED[@]}" -gt 0 ]; then
    acc="$acc; accepted NOT CHECKED (--accept-victim-not-checked): ${ACCEPTED[*]}, the exit is 0 only because of that flag, the verdict of each is still NOT CHECKED"
  fi
  log "publish $MODE $SLUG: $v  ($n_run steps run: $n_pass PASS, $n_fail FAIL, $n_nc NOT CHECKED$na$2$acc; steps: $STEPS_LOG; receipt: $OUT/receipt.json)"
}

N="$NODE"; T="$TOOLS"
if ! command -v "$NODE" >/dev/null 2>&1; then
  step_missing preflight-node "node is not on PATH: no check of this driver can run and no receipt can be written"
  verdict_line 2 ""; exit 2
fi

log "publish $MODE $SLUG  site=$REPO  vault slug=$VSLUG  out=$OUT  keep-going=$KEEP_GOING push=$PUSH  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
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
  victim_step 1i-victim-naming || return 1
  victim_step 5-victim-publish --publish || return 1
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

# =====================================================================================================================
# THE GO-LIVE ARM (T-0945). `publish.sh golive`: the mechanical edits and gates of the go-live flip, then two LOCAL commits,
# then go-live-request.md. This arm runs no `git` command that sends anything off the machine: the push after Joseph's
# `Approved:` line is the person's step (T-0945 D2). The step ids are the "Run by" column of the skill's run-order table.
# =====================================================================================================================

g_branch_guard() { # both repos on main (preview-and-go-live.md, go-live step 5: the main-branch guard)
  local r b rc=0 list=("$REPO"); [ "$(report_kind)" != vuln ] && list+=("$STIX")
  for r in "${list[@]}"; do
    if ! git -C "$r" rev-parse --git-dir >/dev/null 2>&1; then echo "NOT CHECKED: $r is not a git repository"; return 2; fi
    b="$(git -C "$r" rev-parse --abbrev-ref HEAD 2>/dev/null)"
    if [ "$b" != main ]; then echo "ABORT: $r is on '$b', not main: refusing to go live off a staging branch (its previews may be un-parked with their flags stripped)"; rc=1; else echo "$r is on main"; fi
  done
  [ "$rc" = 0 ] && echo "both repositories on main"
  return $rc
}
g_site_clean() { # authored inputs travel with the generated pages: nothing uncommitted in the site tree (T-0945 F1)
  local d; d="$(git -C "$REPO" status --porcelain 2>&1)" || { echo "NOT CHECKED: git status failed in $REPO: $d"; return 2; }
  if [ -n "$d" ]; then
    echo "FAIL: $REPO has uncommitted changes (tracked modified or staged, or untracked files). The go-live commit takes only the files this run changes, so an authored input left loose (a _data/actors.yml or _data/families.yml decision, say) would feed the generators and stay out of the commit while the pages built from it go in. Commit your authored inputs locally first (git commit --only <path>), so they travel in the outgoing range the request lists, then run again:"
    echo "$d" | head -n 20
    return 1
  fi
  echo "$REPO has no uncommitted changes"
}
g_stix_clean() { # so that the STIX commit holds only what this run wrote
  local d; d="$(git -C "$STIX" status --porcelain 2>&1)" || { echo "NOT CHECKED: git status failed in $STIX: $d"; return 2; }
  if [ -n "$d" ]; then echo "FAIL: $STIX has uncommitted changes; the go-live commit there would carry them. Commit or stash them first:"; echo "$d" | head -n 10; return 1; fi
  echo "$STIX has no uncommitted changes"
}
g_suricata_generate() {
  local d="$WF/Projects/detection-feeds" rc lint n=0
  lint="$d/out/lint-report.txt"; rm -f "$lint"
  DET_SRC_DIR="$REPO/hunting-detections" "$PY" "$d/generate_suricata_feed.py"; rc=$?
  [ -s "$lint" ] && { echo "FP-LINT excluded flood-risk rule(s): review before publishing:"; cat "$lint"; n="$(wc -l < "$lint")"; }
  echo "generate_suricata_feed exit $rc; lint report $n line(s)"
  return $rc
}
g_suricata_validate() { # validate-feed.sh: 0 PASS, 1 a rule rejected, 3 sensor unreachable (NOT CHECKED, never a pass)
  local d="$WF/Projects/detection-feeds" rc
  bash "$d/validate-feed.sh" "$d/out/hunters-ledger.rules"; rc=$?
  if [ "$rc" = 3 ]; then echo "NOT CHECKED: validate-feed exit 3, the sensor was unreachable or the engine faulted: the feed was NOT validated and must not be published as if it were"; return 2; fi
  return $rc
}
g_suricata_publish() { # stage ONLY a validated feed: this step runs after 4d-suricata-validate passed
  local d="$WF/Projects/detection-feeds"
  mkdir -p "$REPO/feeds/suricata" && cp "$d/out/hunters-ledger.rules" "$REPO/feeds/suricata/hunters-ledger.rules" && echo "copied $d/out/hunters-ledger.rules to feeds/suricata/hunters-ledger.rules ($(grep -c '^alert\|^drop\|^#alert' "$REPO/feeds/suricata/hunters-ledger.rules") rule line(s))"
}
g_stix_index() { # refresh the private repo's collection index (go-live-artifacts.md, Step 6)
  "$PY" -c "import json,pathlib; o=pathlib.Path(r'$STIX'); b=sorted(p.name for p in (o/'bundles').glob('*.json')); json.dump({'name':'hunters-ledger','description':'Hunters Ledger campaign STIX 2.1 bundles','bundles':b}, open(o/'collection'/'index.json','w',encoding='utf-8'), indent=2); print('collection/index.json lists', len(b), 'bundle(s)')"
}
g_public_copy() { # copy the regenerated bundle onto the public site, add catalog stix_url (2-catalog-uncomment already has) and front matter stix_bundle, rebuild the zip
  local src="$STIX/bundles/$VSLUG.json"
  [ -f "$src" ] || { echo "FAIL: the regenerated bundle $src does not exist"; return 1; }
  mkdir -p "$REPO/stix" && cp "$src" "$REPO/stix/$SLUG.json" || return 1
  ( cd "$WF/Projects/report-to-stix" && "$GATES_PY" - "$REPO" "$SLUG" "$VAULT_ROOT" "$VSLUG" <<'PYEOF'
import pathlib, sys
from report_to_stix.site import add_catalog_stix_url, add_front_matter_field, build_site_zip
site = pathlib.Path(sys.argv[1]); slug = sys.argv[2]
cat = site / '_data' / 'catalog.yml'
new = add_catalog_stix_url(cat.read_text(encoding='utf-8'), slug)
if f'stix_url: /stix/{slug}.json' not in new:
    print(f'FAIL: no `report_url: /reports/{slug}/` line to add stix_url after: the catalog entry is not live')
    sys.exit(1)
cat.write_text(new, encoding='utf-8')
rep = site / 'reports' / slug / 'index.md'
rep.write_text(add_front_matter_field(rep.read_text(encoding='utf-8'), 'stix_bundle', f'/stix/{slug}.json'), encoding='utf-8')
n = build_site_zip(site / 'stix', site / 'stix' / 'hunters-ledger-stix-bundles.zip')
print(f'STIX surfaced for {slug}: stix/{slug}.json, catalog stix_url, front matter stix_bundle, zip of {n} bundle(s)')
# T-1017: the vault copy of the report carries the same stix_bundle, so the vault gates see the buttons the site copy has.
# An absent vault or vault report is NOT CHECKED for that half (exit 2), as golive-flip.js strip and tlp treat it.
vroot = pathlib.Path(sys.argv[3]); vrep = vroot / 'reports' / sys.argv[4] / 'index.md'
if not vroot.is_dir():
    print(f'NOT CHECKED: vault {vroot} does not exist, so the vault copy of the report keeps its stix_bundle'); sys.exit(2)
if not vrep.is_file():
    print(f'NOT CHECKED: vault report {vrep} does not exist, so it was not given stix_bundle: /stix/{slug}.json'); sys.exit(2)
vrep.write_text(add_front_matter_field(vrep.read_text(encoding='utf-8'), 'stix_bundle', f'/stix/{slug}.json'), encoding='utf-8')
print(f'STIX surfaced for the vault copy: stix_bundle: /stix/{slug}.json in {vrep}')
PYEOF
  )
}
g_commit_site() {
  local -a paths=()
  mapfile -t paths < "$OUT/site-changed.txt"
  [ "${#paths[@]}" -gt 0 ] || { echo "FAIL: the run changed no site file, so there is nothing to commit"; return 1; }
  git add -- "${paths[@]}" || return 1
  git commit -q -m "Go live: $GL_TITLE" -- "${paths[@]}" || return 1
  echo "committed $(git rev-parse HEAD): ${#paths[@]} explicit path(s): Go live: $GL_TITLE"
}
g_commit_stix() {
  local -a paths=()
  mapfile -t paths < "$OUT/stix-changed.txt"
  if [ "${#paths[@]}" -eq 0 ]; then echo "no STIX change: the regenerated bundle and index equal the committed ones; head stays $(git rev-parse HEAD)"; return 0; fi
  git add -- "${paths[@]}" || return 1
  git commit -q -m "Regenerate STIX bundle for go-live: $VSLUG" -- "${paths[@]}" || return 1
  echo "committed $(git rev-parse HEAD): ${#paths[@]} explicit path(s)"
}

fmget() { "$NODE" -e 'var f=require("fs").readFileSync(process.argv[1],"utf8");var m=/^---\r?\n([\s\S]*?)\r?\n---/.exec(f);var r=m&&new RegExp("^"+process.argv[2]+"\\s*:\\s*(.*?)\\s*$","m").exec(m[1]);if(r)console.log(r[1].replace(/\s+#.*$/,"").replace(/^["\x27]|["\x27]$/g,""))' "$SITE_MD" "$1" 2>/dev/null; }
wf_hashes() { # sha256 of the workflow-repo files the flip may edit (the vault is not the site): path<TAB>hash, "-" when absent
  local f; for f in "${GL_WF_FILES[@]}"; do if [ -f "$f" ]; then printf '%s\t%s\n' "$f" "$(sha256sum < "$f" | cut -d' ' -f1)"; else printf '%s\t-\n' "$f"; fi; done
}

run_golive() {
  local keyargs=() kind; [ -n "$KEYS" ] && keyargs=("--keys=$KEYS")
  kind="$(report_kind)"
  local vq=(--vault-root "$VAULT_ROOT" --vault-slug "$VSLUG")
  local DETP IOCP; DETP="$(fmget detection_page | sed 's#/*$##; s#.*/##; s#\.md$##')"; IOCP="$(fmget ioc_feed | grep '\.json$' | sed 's#.*/##')"
  GL_TITLE="$(fmget title)"
  GL_WF_FILES=("$WF/Projects/detection-feeds/sid-map.json")
  [ -n "$DETP" ] && GL_WF_FILES+=("$VAULT_ROOT/hunting-detections/$DETP.md")
  [ -n "$IOCP" ] && GL_WF_FILES+=("$VAULT_ROOT/ioc-feeds/$IOCP")
  # the vault report the flip edits (strip, repoint, 6-public-copy write <vault-root>/reports/<vault-slug>/index.md): listed with or
  # without --vault-dir (T-1017 sol r1); a --vault-dir elsewhere is listed too
  GL_WF_FILES+=("$VAULT_ROOT/reports/$VSLUG/index.md")
  [ -n "$VAULT_DIR" ] && [ "$(cd "$VAULT_DIR" && pwd -P)/index.md" != "$(cd "$VAULT_ROOT/reports/$VSLUG" 2>/dev/null && pwd -P)/index.md" ] && GL_WF_FILES+=("$VAULT_DIR/index.md")
  wf_hashes > "$OUT/wf-before.tsv"
  snap "$REPO" > "$OUT/site-run-before.snap"; snap "$STIX" > "$OUT/stix-run-before.snap" 2>/dev/null

  # --- the guards: a go-live starts from a preview, on main, with the change-flagging record in place
  step 0a-check-record --cwd "$WF" -- "$PY" "$WF/.claude/scripts/case_ledger.py" check-record "$VSLUG" ${keyargs[@]+"${keyargs[@]}"} || return 1
  step 0-main-branch --must -- g_branch_guard || return 1
  step 0-preview-files -- "$N" "$T/check-preview-files.js" files "$SLUG" --repo "$REPO" --vault-root "$VAULT_ROOT" || return 1
  step 0-site-clean -- g_site_clean || return 1
  if [ "$kind" != vuln ]; then step 0-stix-clean -- g_stix_clean || return 1
  else step_na 0-stix-clean "vulnerability research report: no STIX repo is written"; fi

  # --- the flip's mechanical edits (preview-and-go-live.md, "Go-live flip", steps 1 and 2)
  local su=(); [ "$kind" != vuln ] && su=(--stix-url "/stix/$SLUG.json")
  step 2-catalog-uncomment --rewrites "$REPO" -- "$N" "$T/lib/golive-flip.js" catalog --repo "$REPO" --slug "$SLUG" ${su[@]+"${su[@]}"} || return 1
  step 2-strip-flags --rewrites "$REPO" -- "$N" "$T/lib/golive-flip.js" strip --repo "$REPO" --slug "$SLUG" "${vq[@]}" || return 1
  if [ "$kind" = vuln ]; then step_na 2-tlp-clear "vulnerability research report: it has no IOC feed"
  else step 2-tlp-clear --rewrites "$REPO" -- "$N" "$T/lib/golive-flip.js" tlp --repo "$REPO" --slug "$SLUG" "${vq[@]}" || return 1; fi

  # --- the indicator index and tables exist only once the entry is live (1f, 1g), then the report's ioc_feed points at the page
  if [ "$kind" = vuln ]; then
    local why="vulnerability research report: not run to date (report-preparation.md, vulnerability research table); recorded NOT CHECKED, not skipped"
    step_missing 1f-ioc-index "$why" || return 1
  else
    step 1f-generate-ioc-index --rewrites "$REPO" -- "$N" "$T/generate-ioc-index.js" || return 1
    step 1f-check-ioc-index -- "$N" "$T/check-ioc-index.js" || return 1
    step 1g-generate-ioc-tables --rewrites "$REPO" -- "$N" "$T/generate-ioc-tables.js" || return 1
    step 1g-check-ioc-tables -- "$N" "$T/check-ioc-tables.js" || return 1
    step 2-repoint-ioc-feed --rewrites "$REPO" -- "$N" "$T/lib/golive-flip.js" repoint --repo "$REPO" --slug "$SLUG" "${vq[@]}" || return 1
  fi

  # --- 4f actors (the _data/actors.yml entry for a new UTA is hand-written: the person's, see the request), then the generators
  #     that read the detection pages (1b, 1h.5) after link-actors has finished editing them, then 4g which reads both
  if [ "$kind" = vuln ]; then step_na 4f-actors "vulnerability research report: not applicable (report-preparation.md)"
  else
    step 4f-generate-actors --rewrites "$REPO" -- "$N" "$T/generate-actors.js" || return 1
    step 4f-link-actors --rewrites "$REPO" -- "$N" "$T/link-actors.js" || return 1
    step 4f-check-actors -- "$N" "$T/check-actors.js" || return 1
  fi
  step 1b-generate-manifests --rewrites "$REPO" -- "$N" "$T/generate-detection-manifests.js" || return 1
  step 1b-check-manifest -- "$N" "$T/check-detection-manifest.js" || return 1
  step 1h5-generate-attack --rewrites "$REPO" -- "$N" "$T/generate-detection-attack.js" || return 1
  step 1h5-check-attack -- "$N" "$T/check-detection-attack.js" || return 1
  if [ "$kind" = vuln ]; then step_missing 4g-xref "vulnerability research report: not run to date (report-preparation.md); recorded NOT CHECKED, not skipped" || return 1
  else
    step 4g-generate-xref --rewrites "$REPO" -- "$N" "$T/generate-xref.js" || return 1
    step 4g-check-xref -- "$N" "$T/check-xref.js" || return 1
  fi

  # --- 4d Suricata feed: after EVERY detection-file edit above (link-actors included); validated against the engine; then 4e
  step 4d-suricata-generate --cwd "$WF/Projects/detection-feeds" -- g_suricata_generate || return 1
  step 4d-suricata-validate --cwd "$WF/Projects/detection-feeds" -- g_suricata_validate || return 1
  step 4d-suricata-publish --rewrites "$REPO" -- g_suricata_publish || return 1
  step 4d-feed-shipped --cwd "$WF" -- env "HL_SITE_REPO=$REPO" "$PY" "$WF/Projects/detection-feeds/check_feed_shipped.py" || return 1
  step align-offline --cwd "$WF" -- env "HL_SITE_REPO=$REPO" "$PY" "$WF/Projects/detection-feeds/verify_detection_alignment.py" --offline || return 1

  # --- 4b metrics and impact, 4c social card (the card reads the severity of the live catalog entry)
  if [ "$kind" = vuln ]; then step_missing 4b-metrics "vulnerability research report: not run to date (report-preparation.md); recorded NOT CHECKED, not skipped" || return 1
  else
    step 4b-metrics --rewrites "$REPO" -- "$PY" "$T/update-metrics.py" || return 1
    step 4b-impact --cwd "$WF" --rewrites "$REPO" -- "$PY" "$WF/.claude/scripts/disclosure_outcomes.py" --site-yaml "$REPO/_data/impact.yml" || return 1
  fi
  step 4c-social-card --cwd "$REPO" --rewrites "$REPO" -- "$GATES_PY" "$REPO/tools/social-card/generate_card.py" "$SLUG" || return 1
  step 4c-thumbnail --cwd "$REPO" --rewrites "$REPO" -- "$GATES_PY" "$REPO/tools/social-card/ensure_thumbnail.py" "$SLUG" || return 1

  # --- Step 6: regenerate the bundle against the live catalog entry (labels), gate it, index it, copy it onto the public /stix/
  if [ "$kind" = vuln ]; then
    local why="vulnerability research report (header opens on **Advisory:**, no vault IOC feed): it has no IOC feed and no STIX bundle (report-preparation.md, row Step 6 STIX bundle)"
    step_na 6-stix-generate "$why"; step_na 6-bundle-safety "$why"; step_na 6-bundle-staleness "$why"; step_na 6-stix-index "$why"
    step_na 6-public-copy "$why"; step_na 6-public-bundle-safety "$why"
  else
    step 6-stix-generate --cwd "$WF/Projects/report-to-stix" --rewrites "$STIX" -- "$GATES_PY" -m report_to_stix.generate "$VSLUG" \
      --vault "$VAULT_ROOT" --out "$STIX" --catalog "$REPO/_data/catalog.yml" || return 1
    step 6-bundle-safety --cwd "$WF/Projects/report-to-stix" -- "$PY" check_bundle_safety.py --bundles "$STIX/bundles" --feeds "$VAULT_ROOT/ioc-feeds" || return 1
    step 6-bundle-staleness --cwd "$WF/Projects/report-to-stix" -- "$GATES_PY" check_bundle_staleness.py --bundles "$STIX/bundles" \
      --vault "$VAULT_ROOT" --catalog "$REPO/_data/catalog.yml" || return 1
    step 6-stix-index --rewrites "$STIX" -- g_stix_index || return 1
    step 6-public-copy --cwd "$REPO" --rewrites "$REPO" -- g_public_copy || return 1
    step 6-public-bundle-safety --cwd "$WF/Projects/report-to-stix" -- "$PY" check_bundle_safety.py --bundles "$REPO/stix" --feeds "$REPO/ioc-feeds" || return 1
  fi
  victim_step 1i-victim-naming || return 1

  # --- 4h MISP feed and STIX manifest: after the public bundle copy and the final detection page
  if [ "$kind" = vuln ]; then step_missing 4h-misp "vulnerability research report: not run to date (report-preparation.md); recorded NOT CHECKED, not skipped" || return 1
  else
    step 4h-generate-misp --rewrites "$REPO" -- "$N" "$T/generate-misp-feed.js" || return 1
    step 4h-check-misp -- "$N" "$T/check-misp-feed.js" || return 1
    step 4h-generate-stix-manifest --rewrites "$REPO" -- "$N" "$T/generate-stix-manifest.js" || return 1
    step 4h-check-stix-manifest -- "$N" "$T/check-stix-manifest.js" || return 1
  fi

  # --- Step 5 gates, the ones the preview ran, over the flipped files
  step 1a-check-report -- "$N" "$T/check-report.js" "$SITE_MD" || return 1
  step 1c-figure-nav -- "$N" "$T/lib/check-figure-nav.js" "$SITE_MD" || return 1
  step 1d-tiers -- "$N" "$T/lib/check-tiers.js" "$SITE_MD" || return 1
  if grep -q 'hl-tab-' "$SITE_MD"; then
    step 1d-tabs-site -- "$N" "$T/check-tabs.js" --require "$SITE_MD" || return 1
    if [ -n "$VAULT_DIR" ]; then step 1d-tabs-vault -- "$N" "$T/check-tabs.js" --require "$VAULT_DIR/index.md" || return 1; fi
  else
    step_na 1d-tabs-site "the report carries no hl-tab- line: not a tabbed report (preview-and-go-live.md, go-live step 7: the tabbed-report check)"
  fi
  step 1h-ioc-feeds -- "$N" "$T/check-ioc-feeds.js" || return 1
  victim_step 5-victim-publish --publish || return 1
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
  step 5c-sponsors --info-nc --cwd "$WF" -- "$PY" "$WF/.claude/scripts/check_sponsor_interests.py" --slug "$SLUG" \
    --catalog "$REPO/_data/catalog.yml" --sponsors "$REPO/_data/sponsors.yml" || return 1

  # --- the local commits, only when nothing above stopped the run (a stop leaves the edits in the working tree, uncommitted)
  if [ "$FIRST_STOP" != 0 ] || [ "$WORST" != 0 ]; then
    log "no commit made: a step above was not PASS, so there is nothing to put in front of Joseph (the flip's edits stay in the working tree; undo: see go-live-request.md)"
    return 0
  fi
  snap "$REPO" > "$OUT/site-run-after.snap"; changed_nl "$OUT/site-run-before.snap" "$OUT/site-run-after.snap" > "$OUT/site-changed.txt"
  snap "$STIX" > "$OUT/stix-run-after.snap" 2>/dev/null; changed_nl "$OUT/stix-run-before.snap" "$OUT/stix-run-after.snap" > "$OUT/stix-changed.txt"
  log "site commit set: $(wc -l < "$OUT/site-changed.txt") path(s) changed by this run (explicit paths, never git add -A): $OUT/site-changed.txt"
  step 7-site-commit --cwd "$REPO" -- g_commit_site || return 1
  if [ "$kind" = vuln ]; then step_na 7-stix-commit "vulnerability research report: no STIX repo is written"
  else step 7-stix-commit --cwd "$STIX" -- g_commit_stix || return 1; fi
  return 0
}

golive_request() { # always written, also after a stop: READY or NOT READY says which; returns the request script's exit
  wf_hashes > "$OUT/wf-after.tsv"
  { join -t "$(printf '\t')" -j 1 <(sort "$OUT/wf-before.tsv") <(sort "$OUT/wf-after.tsv") | awk -F'\t' '$2 != $3 {print $1}'; } > "$OUT/wf-changed.txt" 2>/dev/null
  "$NODE" "$T/lib/golive-request.js" --out "$OUT" --slug "$SLUG" --vault-slug "$VSLUG" --repo "$REPO" --stix "$STIX" --wf "$WF" \
    --vault-root "$VAULT_ROOT" --steps "$STEPS_TSV" --overall "$1" --site-base "$SITE_BASE" --stix-base "$STIX_BASE" \
    --site-url "$SITE_URL" --wf-changed "$OUT/wf-changed.txt" > "$OUT/request.txt" 2>&1
}

SITE_BASE="$(git -C "$REPO" rev-parse HEAD 2>/dev/null)"; STIX_BASE="$(git -C "$STIX" rev-parse HEAD 2>/dev/null)"; GOLIVE_JSON=""
if [ "$MODE" = golive ]; then run_golive; else run_all; fi
RUN_RC=$?
# A run that never stopped has FIRST_STOP 0; with --keep-going the overall exit is the worst verdict, otherwise the first stop's.
if [ "$KEEP_GOING" = 1 ]; then OVERALL="$WORST"; else OVERALL="$FIRST_STOP"; fi
[ "$STOPPED" = 1 ] && log "stopped at the first step that was not PASS; the steps after it were NOT RUN (steps run: $n_run)"
if [ "$MODE" = golive ]; then
  if golive_request "$OVERALL"; then
    log "$(cat "$OUT/request.txt")"; GOLIVE_JSON="$OUT/golive.json"
    # every step passed but the request is NOT READY (no upstream ref, so the outgoing range is unknown; or no approving Stage 6.8 record, T-0957): the run is NOT CHECKED, never PASS
    if [ "$OVERALL" = 0 ] && grep -q '^NOT READY' "$OUT/request.txt"; then
      log "NOT CHECKED  every step passed but go-live-request.md is NOT READY (its Status line says why: the push range could not be listed, or no approving Stage 6.8 record): see $OUT/go-live-request.md"
      OVERALL=2
    fi
  else
    step_missing 7-request "go-live-request.md could not be written: $(tail -n 1 "$OUT/request.txt" 2>/dev/null)" || true
    if [ "$KEEP_GOING" = 1 ]; then OVERALL="$WORST"; else OVERALL="$FIRST_STOP"; fi
  fi
fi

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
    CAND=("reports/$SLUG" "_data/catalog.yml" "_data/detection_manifests.yml" "_data/detection_attack.yml" "_data/report_views/$SLUG.yml" "assets/images/$SLUG" "tools/report-tooling/defang-allow/$SLUG.txt")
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
