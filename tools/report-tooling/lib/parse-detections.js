'use strict';

/* Builds the detection-picker manifest from a detection file's MARKDOWN SOURCE.

   Source rather than rendered HTML, because the metadata being read is prose:
   Tier alone carries ten distinct string forms across the corpus. Parsing the
   source also sidesteps every kramdown rendering quirk the ATT&CK strip work
   spent a build fighting.

   A rule's text is the FIRST FENCE AFTER ITS HEADING and before the next
   heading. Positional pairing looks equivalent and is not: three corpus files
   open an engine section with a fence that is not a rule, and pairing by
   position offsets every rule in those files by one.

   Three authoring conventions were found by reading the corpus rather than
   counting it, and each is deliberate, so the parser learns them instead of the
   files being edited to suit the parser:

     1. A heading with no Tier is prose, not a rule. One file documents a
        retired rule that way, with a Status block explaining where its coverage
        went. Reporting it as a rule with a missing body would be wrong.
     2. A heading may carry several Tier lines when its fence holds a
        correlation rule with the base rules it references. The entry takes the
        highest tier, since Detection is what the bundle does once deployed.
        This is why the corpus counts 647 Tier lines against 644 headings.
     3. A rule's body may live in an earlier fence by necessity, because Sigma
        correlation rules must resolve their base rules within the same
        document. Such a rule has no fence of its own and is marked
        cross_referenced, which is a known state and not a failure.

   Only an unrecognised tier value is a failure. */

var path = require('node:path');

/* The SHIPPED hash module, required rather than reimplemented. The picker
   recomputes these hashes in the browser, so a second copy here would be free
   to drift and a drift reads as every rule failing verification. */
var H = require(path.join(__dirname, '..', '..', '..', 'assets', 'js', 'hl-hash.js'));

var ENGINES = {
  'YARA Rules': 'yara',
  'Sigma Rules': 'sigma',
  'Suricata Signatures': 'suricata'
};

var HEAD_LEN = 48;

// Detection outranks Hunting, because a bundle containing a Detection-tier
// correlation alerts once deployed regardless of its base rules' tiers.
var TIER_RANK = { Hunting: 1, Detection: 2 };

/* Tier is normalised on its LEADING WORD, because correlation rules append
   prose such as "(correlation rule) - bundled below with its 2 required
   non-alerting base rules". An unrecognised leading word is reported, never
   bucketed into whichever tier looks closest. */
function normaliseTier(raw) {
  var lead = String(raw || '').trim().split(/[^A-Za-z]/)[0].toLowerCase();
  if (lead === 'detection') return 'Detection';
  if (lead === 'hunting') return 'Hunting';
  return null;
}

/* ATT&CK Coverage is a MACHINE field: this generator's sole source for a
   rule's `attack:` IDs, read nowhere else. It must parse as a strict list of
   IDs, nothing else. Explanation belongs in the sibling `**ATT&CK Note:**`
   field, which nothing here ever reads.

   The regex-scrape this replaced (`match(/T\d{4}(?:\.\d{3})?/g)` against the
   raw field text) silently absorbed prose. A rule whose Coverage line
   explained that T1562/T1562.001 were revoked in favour of T1685 had both
   retired IDs scraped out of the explanatory sentence and reported two
   fences downstream as "not in ATT&CK 19.2" — the empty-result shape again,
   the warning appearing two tools away from its cause. This parser refuses
   instead: anything it cannot read as ID (or ID/ID.../ID) plus an optional
   parenthetical is a FAIL naming the exact text, not a partial scrape. */
var ATTACK_ID_SRC = 'T\\d{4}(?:\\.\\d{3})?';
var ATTACK_ID_RE = new RegExp(ATTACK_ID_SRC, 'g');
var ATTACK_ENTRY_RE = new RegExp(
  '^\\s*' + ATTACK_ID_SRC + '(?:\\s*/\\s*' + ATTACK_ID_SRC + ')*(?:\\s*\\([^()]*\\))?\\s*$'
);

/* Splits on top-level commas only, so a name legitimately holding its own
   comma inside parens ("T1102.001 (Dead Drop Resolver, campaign-level)")
   is not split in half. */
function splitCoverageEntries(value) {
  var parts = [], depth = 0, cur = '';
  for (var i = 0; i < value.length; i++) {
    var ch = value[i];
    if (ch === '(') { depth++; cur += ch; }
    else if (ch === ')') { depth--; cur += ch; }
    else if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; }
    else cur += ch;
  }
  parts.push(cur);
  return parts;
}

/* Returns { ok, ids }. ok false means the field could not be read as a
   strict ID list; ids is then [] rather than a best-effort partial scrape,
   because a partial result reads as a clean pass to everything downstream. */
function parseCoverage(raw) {
  var value = String(raw == null ? '' : raw).trim();
  if (value === '' || /^none$/i.test(value)) return { ok: true, ids: [] };
  var entries = splitCoverageEntries(value);
  var ok = entries.every(function (e) { return ATTACK_ENTRY_RE.test(e); });
  if (!ok) return { ok: false, ids: [] };
  var ids = [];
  entries.forEach(function (e) {
    var m = e.match(ATTACK_ID_RE);
    if (m) m.forEach(function (id) { if (ids.indexOf(id) === -1) ids.push(id); });
  });
  return { ok: true, ids: ids };
}

/* One definition of "a Tier line", shared with the generator's Tier-line
   reconcile: a line the SCAN sees outside every fence. Counted here (and
   returned as tier_lines) rather than re-counted by a raw-source regex in the
   generator, because a documentation fence may legitimately show a
   **Tier:** example the parser never consumes, and two definitions of one
   invariant drift apart exactly there (T-0842 R4-06). A Tier line outside
   every heading is counted too: nothing consumes it, which is the real drop
   the reconcile exists to catch. */
var TIER_LINE_RE = /^\*\*Tier:\*\*/;

function fieldsNamed(lines, name) {
  var re = new RegExp('^\\*\\*' + name + ':\\*\\*\\s*(.*)$');
  var out = [];
  lines.forEach(function (ln) {
    var m = String(ln).match(re);
    if (m) out.push(m[1].trim());
  });
  return out;
}

function firstField(lines, name) {
  var all = fieldsNamed(lines, name);
  return all.length ? all[0] : null;
}

function headOf(body) {
  return String(body).trim().replace(/\s+/g, ' ').slice(0, HEAD_LEN);
}

/* Walks the source once, tracking fence state so nothing inside a fence is ever
   mistaken for a heading. A rule body legitimately contains lines beginning
   with #, so this is load-bearing rather than defensive. */
function scan(src) {
  var events = [];
  var lines = String(src).split(/\r?\n/);
  var inFence = false, fenceIndex = -1, buf = null;
  for (var i = 0; i < lines.length; i++) {
    var ln = lines[i];
    if (/^```/.test(ln)) {
      if (!inFence) {
        inFence = true;
        fenceIndex++;
        buf = [];
        events.push({ type: 'fence', index: fenceIndex, body: buf });
      } else {
        inFence = false;
        buf = null;
      }
      continue;
    }
    if (inFence) { buf.push(ln); continue; }
    if (/^## /.test(ln)) events.push({ type: 'h2', text: ln.slice(3).trim() });
    else if (/^#### /.test(ln)) events.push({ type: 'h4', text: ln.slice(5).trim(), line: i + 1 });
    else events.push({ type: 'text', text: ln });
  }
  return events;
}

function parse(src, slug) {
  var events = scan(src);
  var rules = [], unresolved = [], attackProblems = [];
  var engine = null, pending = null, meta = [], tierLines = 0;

  function close(fenceEvent) {
    if (!pending) return;
    var name = pending.text;
    var tiersRaw = fieldsNamed(meta, 'Tier');

    // Convention 1: no Tier means this heading is prose, not a rule.
    if (!tiersRaw.length) { pending = null; meta = []; return; }

    // Convention 2: several Tier lines describe one bundled fence.
    var normalised = tiersRaw.map(normaliseTier);
    var badIndex = normalised.indexOf(null);
    if (badIndex !== -1) {
      unresolved.push({
        name: name, engine: engine, line: pending.line,
        // Carried so the generator can reconcile its Tier-line count exactly.
        // A bundle consumes several lines under one heading, so counting
        // entries instead of lines would make the invariant unenforceable.
        tier_raw: tiersRaw,
        reason: 'unrecognised tier "' + tiersRaw[badIndex] +
                '": expected a value beginning Detection or Hunting'
      });
      pending = null; meta = [];
      return;
    }
    var tier = normalised.reduce(function (best, t) {
      return TIER_RANK[t] > TIER_RANK[best] ? t : best;
    }, normalised[0]);

    var coverageRaw = firstField(meta, 'ATT&CK Coverage');
    var coverage = parseCoverage(coverageRaw);
    if (!coverage.ok) {
      attackProblems.push({
        name: name, engine: engine, line: pending.line,
        value: coverageRaw,
        reason: 'is not a strict ID list (ID, ID (Name), or ID/ID (Name), comma-separated) ' +
                '- move any explanation to a sibling **ATT&CK Note:** line'
      });
    }
    var attack = coverage.ids;
    var rob = firstField(meta, 'Robustness');
    var entry = {
      slug: slug,
      name: name,
      engine: engine,
      tier: tier,
      tier_raw: tiersRaw,
      robustness: rob !== null && rob !== '' && !isNaN(parseInt(rob, 10)) ? parseInt(rob, 10) : null,
      confidence: firstField(meta, 'Confidence'),
      attack: attack,
      cross_referenced: !fenceEvent,
      fence: fenceEvent ? fenceEvent.index : null,
      // head stays for human review of the generated diff. Verification uses
      // hash, because 15 of 56 pages carry rules sharing their first 48
      // characters and a shared prefix cannot detect an off-by-one.
      head: fenceEvent ? headOf(fenceEvent.body.join('\n')) : null,
      hash: fenceEvent ? H.ruleHash(fenceEvent.body.join('\n')) : null,
      body: fenceEvent ? fenceEvent.body.join('\n') : null
    };
    rules.push(entry);
    pending = null;
    meta = [];
  }

  for (var i = 0; i < events.length; i++) {
    var e = events[i];
    if (e.type === 'h2') {
      close(null);              // a section boundary ends any open heading
      engine = ENGINES[e.text] || null;
    } else if (e.type === 'h4') {
      if (engine) { close(null); pending = e; meta = []; }
    } else if (e.type === 'fence') {
      if (engine && pending) close(e);   // first fence after the heading wins
    } else {
      // Counted outside the `pending` guard: a Tier line with no open heading
      // is declared and consumed by nothing, and the reconcile must see it.
      if (TIER_LINE_RE.test(e.text)) tierLines++;
      if (pending) meta.push(e.text);
    }
  }
  close(null);

  return { slug: slug, rules: rules, unresolved: unresolved, attackProblems: attackProblems,
           tier_lines: tierLines };
}

module.exports = {
  parse: parse,
  hash: H.ruleHash,
  normaliseTier: normaliseTier,
  parseCoverage: parseCoverage,
  ENGINES: ENGINES,
  HEAD_LEN: HEAD_LEN
};
