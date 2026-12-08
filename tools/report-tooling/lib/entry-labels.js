'use strict';

/* The one definition of how an IOC feed entry gets its human label (role) and its BLOCK caveat, shared by
   lib/ioc-table-extract.js (the /ioc-feeds/<slug>/ viewer tables) and generate-ioc-index.js (the search
   index). T-0899 R4-07 (from T-0842): both files kept their own copy of ROLE_KEYS, CAVEAT_ROLE_KEYS,
   isRatingOnly, isRatingShaped and isBlockCaveatObject, each comment pointing at the other, and one copy
   had already gained a `type` key the other lacked. The next caveat or rating fix is one edit, here. The
   reasoning below moved here whole from lib/ioc-table-extract.js; nothing in it was changed. */

var C = require('../../../assets/js/ioc-classify.js');

/* Fields that carry a human label for the value beside them. `context`, `description`,
   `role` and `note` are unchanged from before this fix and keep first priority: an
   existing, genuinely descriptive label must not be displaced by a routine field.
   `false_positive_risk` and plural `notes` are appended as a FALLBACK, consulted only
   when none of the first four matched (absent, too long for the ordinary cap, or itself
   indicator-shaped) -- see CAVEAT_ROLE_KEYS and isBlockCaveatObject below for why. */
var ROLE_KEYS = ['context', 'description', 'role', 'note', 'false_positive_risk', 'notes'];

/* The one place the two surfaces differ. The IOC search index (generate-ioc-index.js) also accepts a `type`
   string as a label of last resort, because its rows show a role beside the key and a bare `type` ("C2",
   "Loader") is better than none there. The IOC viewer tables (lib/ioc-table-extract.js) leave it out:
   `type` is in that walk's NON_INDICATOR_KEYS, a classification field of the entry and not a label for its
   value. Callers choose through roleKeys({ withType: true }); neither surface may fork the rest of this file
   (T-0842 R4-07: the two copies had already drifted on exactly this key). */
function roleKeys(opts) { return opts && opts.withType ? ROLE_KEYS.concat('type') : ROLE_KEYS.slice(); }

/* Subset of ROLE_KEYS treated as a BLOCK caveat, not an ordinary label: exempt from the
   90-char cap (mirroring NB_ROLE_MAXLEN's Infinity, so the reason is read in full rather
   than trimmed to fit a hover label) and, unlike the other ROLE_KEYS, only consulted on an
   object the author marked `action: BLOCK` (see isBlockCaveatObject below).

   Both keys are corpus-wide overloaded for purposes that have nothing to do with a
   blockable indicator's caveat. `false_positive_risk` also rates a DETECTION method's own
   noise (253 occurrences corpus-wide, only 26 of them beside a value AND an
   `action: BLOCK`) and, even restricted to that 26, is sometimes just a routine risk
   rating with no bearing on this specific value (`"false_positive_risk": "low"` on every
   entry of one feed, russian-gemini-credential-mill, where a real `context` already says
   more). Plural `notes` is widely used as an ordinary indicator description with no
   relation to blocking at all (181 occurrences, only 39 beside a value AND
   `action: BLOCK`; see e.g. ioc-feeds/PULSAR-RAT.json's `"notes": "Server hosting the
   PULSAR RAT open directory..."`, which has no `action` field at all).

   Two measured false starts, kept here as the reason for both design choices: putting
   the caveat keys FIRST and gating only on presence changed 242 rows in
   `_data/ioc_tables.yml` against an expected ~51 (the overload above); putting them
   first but action-gated still let a routine "low" rating overwrite a genuinely useful
   existing `context` on 10 rows (the shadowing above). Appending them as a low-priority
   fallback, gated on `action: BLOCK`, fixes both: the two worked examples for this task
   (the original example listener's `context` is 139 chars, over the ordinary cap, so it still falls
   through to `false_positive_risk`; mail.hcjs2.jlengineering.se has none of the first
   four fields at all, so it falls through to `notes`) keep working, and an existing
   short, useful label is never displaced by a routine rating. */
var CAVEAT_ROLE_KEYS = { false_positive_risk: true, notes: true };

function isBlockCaveatObject(node) {
  var action = typeof node.action === 'string' ? node.action.trim().toUpperCase() : '';
  return /^BLOCK\b/.test(action);
}

/* A bare risk rating (`low`, `NONE`, `LOW (specific operator-controlled domain)`) is a
   detection-noise score, not a defender warning, however it is spelled: `false_positive_risk`
   is corpus-authored as a rating field first, a caveat second, and a bare or rating-prefixed
   value teaches a reader nothing -- `context: low` reads as broken, not as safe-to-ignore.

   HISTORY, kept because it explains why this is shaped the way it is. The first version
   (2026-09-17) excluded any value STARTING with a rating word. Too broad: it also excluded a
   genuine warning that happens to open with one. Independent review then added a six-word
   directive list (DIRECTIVE_RX below) requiring the remainder to name an action before it would
   survive. Also too narrow, and a SECOND independent review proved it the same day: a directive
   list is exactly the failure mode CLAUDE.md names -- "a check built from an enumeration finds
   what is on the enumeration and reports clean on everything else" -- and two genuine warnings
   using words absent from the six ("...operator owns the host", "...escalate to the abuse desk
   first") were silently dropped.

   INVERTED 2026-09-18, because the two failure directions are not equally bad. Carrying a bare
   rating as if it were a caveat is cosmetic noise: a reader sees `low` and learns nothing new.
   Dropping a genuine caveat is a victim harmed, the exact outcome this whole feature exists to
   prevent. So the rule now fails toward CARRYING: `isRatingOnly()` recognises exactly three
   narrow, testable SHAPES as rating-only, and anything else -- including anything this function
   cannot classify -- is carried, never dropped. This is a shape test, not a widened word list,
   which is the actual fix for the failure mode CLAUDE.md names; DIRECTIVE_RX survives only as a
   narrower, secondary net for phrasing already seen to slip past the shape test (see below).

   The three shapes, verified against every one of the 24 real corpus occurrences (22 bare "low"
   or "NONE", one parenthetical, one comma-qualifier -- see
   test/ioc-table-extract.test.js's "isRatingOnly" tests for the exact list):
     1. Bare: the rating word and nothing else ("low", "NONE").
     2. A single parenthetical immediately after the rating word, its interior one plain,
        unpunctuated fragment under 80 characters: "LOW (specific operator-controlled domain)".
     3. A single comma immediately after the rating word, followed by ONE unpunctuated fragment
        under 80 characters: "NONE, confirmed operator-owned infrastructure".
   A second comma, a semicolon, a period, a `!`/`?`, or any separator other than a lone leading
   comma or a single wrapping parenthetical disqualifies the value from shapes 2 and 3, so it
   falls through to "not rating-only" and is carried. Verified against all four of the reviewer's
   constructed genuine warnings across both review rounds: none fits any of the three shapes
   (each either has no comma/paren separator at all, or has more than one clause-boundary mark),
   so all four are now carried.

   WHAT THIS CANNOT COVER, stated because a list-shaped check must say so (CLAUDE.md, "a
   list-shaped check is only as wide as its list"). A genuine directive using an action word
   absent from DIRECTIVE_RX, phrased as a SINGLE comma-led fragment with no further
   clause-boundary punctuation -- e.g. "LOW, escalate to the abuse desk" (one comma, one clean
   fragment, no listed directive word) -- fits shape 3 and would be wrongly excluded. Closing
   that without either a directive word list (the defect this rewrite fixes) or an actual parser
   is not possible with a regex. It is a stated residual risk, not a gap this rule claims to
   close, and it does not exist in the corpus today (checked: none of the 24 real occurrences is
   a single-comma directive fragment). */
var RATING_RX = /^(none|negligible|low|medium|moderate|high|critical)\b/i;
var DIRECTIVE_RX = /\b(notify|do\s*not|don't|never\s+block|before\s+blocking|coordinate)\b/i;

function isRatingOnly(t) {
  var m = RATING_RX.exec(t);
  if (!m) return false;
  var rest = t.slice(m[0].length).trim();
  if (rest === '') return true;                                    // bare: "low", "NONE"

  var paren = /^\(([^()]*)\)$/.exec(rest);
  if (paren) {
    var inner = paren[1];
    return inner.length > 0 && inner.length <= 80 && !/[,;.!?()]/.test(inner);
  }

  if (rest.charAt(0) === ',') {
    var frag = rest.slice(1).trim();
    return frag.length > 0 && frag.length <= 80 && !/[,;.!?()]/.test(frag);
  }

  return false;   // no bounded qualifier shape recognised -> not rating-only -> carry
}

function isRatingShaped(s) {
  var t = s.trim();
  if (DIRECTIVE_RX.test(t)) return false;   // known instruction phrasing always survives
  return isRatingOnly(t);
}

/* The ordinary walk's label choice for one object: a plain label (first of roleKeys that is not a caveat
   key, a string under maxLen that ioc-classify does not read as an indicator) and a BLOCK caveat (first
   caveat key on an `action: BLOCK` object whose text is not an indicator and not rating-shaped), found
   independently so that one does not replace the other. Returns { plainRole, caveatText }; either may be
   null. Callers combine them (plain | caveat). */
function pickLabels(node, keys, maxLen) {
  var plainRole = null;
  for (var p = 0; p < keys.length; p++) {
    var pk = keys[p];
    if (CAVEAT_ROLE_KEYS[pk]) continue;                 // caveat keys: separately, below
    var pv = node[pk];
    if (typeof pv === 'string' && pv.trim() && pv.length < maxLen && !C.classify(pv)) {
      plainRole = pv.trim();
      break;
    }
  }
  var caveatText = null;
  if (isBlockCaveatObject(node)) {
    for (var c = 0; c < keys.length; c++) {
      var ck = keys[c];
      if (!CAVEAT_ROLE_KEYS[ck]) continue;
      var cv = node[ck];
      if (typeof cv === 'string' && cv.trim() && !C.classify(cv) && !isRatingShaped(cv)) {
        caveatText = cv.trim();
        break;
      }
    }
  }
  return { plainRole: plainRole, caveatText: caveatText };
}

module.exports = {
  ROLE_KEYS: ROLE_KEYS, CAVEAT_ROLE_KEYS: CAVEAT_ROLE_KEYS, roleKeys: roleKeys,
  isRatingOnly: isRatingOnly, isRatingShaped: isRatingShaped, isBlockCaveatObject: isBlockCaveatObject,
  pickLabels: pickLabels
};
