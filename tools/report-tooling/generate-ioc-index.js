#!/usr/bin/env node
'use strict';

/* Builds assets/data/ioc-index.json from the published IOC feeds.

   The walk is SHAPE-AGNOSTIC. It recurses through whatever structure a feed
   has and never consults a bucket name, because across the 57 feeds the
   indicators live under 20+ differently-named keys, 55 feeds put them at the
   top level and 2 nest them under `iocs`, values appear both as bare strings
   and as objects, and buckets like `ExploitEndpoints` mix URI paths in beside
   real indicators. Only the value itself is reliable, so ioc-classify.js
   decides, on pattern alone.

   Only campaigns BOTH of whose publication signals say published are indexed.
   See lib/catalog-status.js: an embargoed campaign is live at its URL for the
   disclosure loop and must not become searchable. */

var fs = require('node:fs');
var path = require('node:path');
var C = require('../../assets/js/ioc-classify.js');
var CS = require('./lib/catalog-status.js');
var B = require('./lib/benign.js');
var H = require('./lib/feed-hygiene.js');
var FP = require('./lib/feed-private.js');

var ROOT = path.join(__dirname, '..', '..');
var FEED_DIR = path.join(ROOT, 'ioc-feeds');
var REPORT_DIR = path.join(ROOT, 'reports');
var CATALOG = path.join(ROOT, '_data', 'catalog.yml');
var OUT = path.join(ROOT, 'assets', 'data', 'ioc-index.json');

/* `false_positive_risk` and plural `notes` are appended as a FALLBACK after the original
   four (context, description, role, note), consulted only when none of those matched, and
   exempt from the 90-char cap below (see CAVEAT_ROLE_KEYS) so a caveat is read in full
   rather than trimmed to fit. Both keys are corpus-wide overloaded for purposes unrelated
   to a blockable indicator's caveat (a detection method's own noise rating -- including a
   routine "low" that would otherwise displace a genuinely useful existing `context` -- or
   a plain descriptive note with no `action` field at all; see the fuller measurement in
   lib/ioc-table-extract.js's comment on the same constant), so isBlockCaveatObject() below
   also restricts them to an object the author marked `action: BLOCK`, matching that
   file's fix exactly. */
var ROLE_KEYS = ['context', 'description', 'role', 'note', 'false_positive_risk', 'notes', 'type'];
var CAVEAT_ROLE_KEYS = { false_positive_risk: true, notes: true };

function isBlockCaveatObject(node) {
  var action = typeof node.action === 'string' ? node.action.trim().toUpperCase() : '';
  return /^BLOCK\b/.test(action);
}

/* A bare risk rating is a detection-noise score, not a defender warning. INVERTED 2026-09-18,
   matching the identical fix and full reasoning in lib/ioc-table-extract.js's comment on the
   same constants (history: prefix-only, then a directive word list, both proven too broad or
   too narrow by two independent reviews). The rule now fails toward CARRYING: `isRatingOnly()`
   recognises three narrow shapes (bare; a single wrapping parenthetical; a single leading comma
   plus one unpunctuated fragment, both under 80 chars), and anything else -- including anything
   this cannot classify -- is carried, never dropped. DIRECTIVE_RX survives only as a narrower,
   secondary net. See the other file's comment for the full history, the corpus verification, and
   the stated residual risk this shape test cannot cover. */
var RATING_RX = /^(none|negligible|low|medium|moderate|high|critical)\b/i;
var DIRECTIVE_RX = /\b(notify|do\s*not|don't|never\s+block|before\s+blocking|coordinate)\b/i;

function isRatingOnly(t) {
  var m = RATING_RX.exec(t);
  if (!m) return false;
  var rest = t.slice(m[0].length).trim();
  if (rest === '') return true;

  var paren = /^\(([^()]*)\)$/.exec(rest);
  if (paren) {
    var inner = paren[1];
    return inner.length > 0 && inner.length <= 80 && !/[,;.!?()]/.test(inner);
  }

  if (rest.charAt(0) === ',') {
    var frag = rest.slice(1).trim();
    return frag.length > 0 && frag.length <= 80 && !/[,;.!?()]/.test(frag);
  }

  return false;
}

function isRatingShaped(s) {
  var t = s.trim();
  if (DIRECTIVE_RX.test(t)) return false;
  return isRatingOnly(t);
}

var VALUE_KEYS = ['value', 'indicator', 'ip', 'domain', 'url', 'hash',
                  'sha256', 'sha1', 'md5', 'name'];

/* The never-block bucket is exempt from the ordinary walk, mirroring
   lib/feed-hygiene.js's own EXEMPT_TOP and the same fix already applied to
   tools/report-tooling/lib/ioc-table-extract.js (2026-09-13). Removal, not
   marking: this project's public search index must not carry these values as
   typed keys at all, because a script reading `Object.keys(idx.indicators)`
   gets the value regardless of any warning text sitting beside it. See
   returns/other-surfaces.md #2 in the ioc-never-block-leak-closure run. */
var EXEMPT_TOP = { hunt_only_never_block: true };

/* Index-side only. The PAGE still extracts these from pasted text so they
   count toward "N indicators checked"; they simply never match. See lib/benign.js.

   `suppressBenign` gates this. It is correct for the ordinary walk (a public
   search index should not be noisy with values every network contains) and
   wrong for the never-block walk: a value like `github.com` sitting in
   `hunt_only_never_block` is there for a specific recorded reason, and this
   collector's job for that walk is only to name it so it can be REMOVED from
   the ordinary index, not to decide a second time whether it is interesting. */
function keep(r, suppressBenign) {
  return r && (!suppressBenign || !B.isBenign(r.type, r.value));
}

/* `tier` is the bucket marking (lib/feed-hygiene.js `bucketMarking`) inherited from the nearest
   marked container, or null. The public search index must not carry, as an ordinary typed key,
   any value the feed gate would act on: `Object.keys(idx.indicators)` returns the value
   regardless of any warning text beside it. So a typed string is dropped here when
   `H.bucketActsOn(tier, type)` says the gate would act on it, and only then -- a value the gate
   leaves alone (a filename under a loose bucket, the whole subtree of an `action: BLOCK` entry)
   is ordinary and is still indexed. The predicate is shared with the gate, so the index cannot
   disagree with it about what a bucket is or what it covers. */
function collect(node, out, role, roleIsCaveat, exempt, suppressBenign, tier) {
  if (node == null) return;
  if (typeof node === 'string') {
    var r = C.classify(node);
    if (r && H.bucketActsOn(tier, r.type)) return;
    if (keep(r, suppressBenign)) {
      out.push({ key: r.type + ':' + r.value, role: role || null, isCaveat: !!roleIsCaveat });
    } else if (r) out.suppressed = (out.suppressed || 0) + 1;
    return;
  }
  if (Array.isArray(node)) {
    for (var i = 0; i < node.length; i++) collect(node[i], out, role, roleIsCaveat, exempt, suppressBenign, tier);
    return;
  }
  if (typeof node !== 'object') return;

  /* `action: BLOCK` on an entry inside a LOOSE bucket makes its whole subtree ordinary again
     (the gate does not act on it either). A victim bucket is never cleared this way: a victim
     marking is a disclosure question, not a blocklist one. Nor is an entry the author marked
     `role: TARGET|VICTIM` itself: scan() reports it even beside `action: BLOCK` (victim
     outranks), so the index keeps holding it out (T-0323 review, task_71138ea42fa340f8). */
  if (tier === H.LOOSE_TIER && H.actionIsBlock(node) &&
      H.authorMarkedHuntOnly(node) !== 'author-marked target or victim') tier = null;

  /* Plain label and BLOCK caveat found independently and combined, not one replacing
     the other -- matching the fix in lib/ioc-table-extract.js's runWalk and its comment
     there for why: an object commonly carries both a short `role` label and a
     substantive `notes` caveat, and a fallback-only design (this file's first draft)
     loses the caveat whenever the plain label is present. This file has no separate
     never-block role list to protect (unlike NB_ROLE_KEYS/NB_ROLE_MAXLEN in the other
     file): the never-block walk here reuses this same ROLE_KEYS/collect(), and no
     never-block bucket entry anywhere in the corpus carries `action: BLOCK`
     (corpus-verified), so `blockCaveatOk` is always false for it and this combination
     logic is a no-op there regardless. */
  var myRole = role;
  var myRoleIsCaveat = roleIsCaveat;
  var plainRole = null;
  for (var p = 0; p < ROLE_KEYS.length; p++) {
    var pk = ROLE_KEYS[p];
    if (CAVEAT_ROLE_KEYS[pk]) continue;
    var pv = node[pk];
    if (typeof pv === 'string' && pv.trim() && pv.length < 90 && !C.classify(pv)) {
      plainRole = pv.trim();
      break;
    }
  }

  var caveatText = null;
  if (isBlockCaveatObject(node)) {
    for (var c = 0; c < ROLE_KEYS.length; c++) {
      var ck = ROLE_KEYS[c];
      if (!CAVEAT_ROLE_KEYS[ck]) continue;
      var cv = node[ck];
      if (typeof cv === 'string' && cv.trim() && !C.classify(cv) && !isRatingShaped(cv)) {
        caveatText = cv.trim();
        break;
      }
    }
  }

  if (caveatText) {
    myRole = plainRole ? (plainRole + ' | ' + caveatText) : caveatText;
    myRoleIsCaveat = true;
  } else if (plainRole) {
    myRole = plainRole;
    myRoleIsCaveat = false;
  }

  var tookValue = false;
  for (var v = 0; v < VALUE_KEYS.length; v++) {
    var val = node[VALUE_KEYS[v]];
    if (typeof val === 'string') {
      var res = C.classify(val);
      /* A value the gate would act on inside the bucket it sits in is not an ordinary
         indicator: held out exactly as the value-level and bare-string cases are. */
      if (res && H.bucketActsOn(tier, res.type)) { tookValue = true; continue; }
      if (keep(res, suppressBenign)) {
        out.push({ key: res.type + ':' + res.value, role: myRole || null, isCaveat: !!myRoleIsCaveat });
        tookValue = true;
      } else if (res) { out.suppressed = (out.suppressed || 0) + 1; tookValue = true; }
    }
  }
  Object.keys(node).forEach(function (key) {
    if (tookValue && VALUE_KEYS.indexOf(key) > -1) return;
    if (exempt && exempt[key]) return;
    /* A value under a bucket marked never-block or victim is not an ordinary indicator either.
       Same reasoning as the hunt_only_never_block exemption above and as the 2026-09-13 fix in
       lib/ioc-table-extract.js: a public search index must not carry the value as a typed key at
       all, because a script reading Object.keys(idx.indicators) gets the value regardless of any
       warning beside it. The predicate is shared with the feed gate and the migration
       (lib/feed-hygiene.js `bucketMarking`/`bucketActsOn`) so the index cannot disagree with them
       about what a bucket is or what it covers; the marking is inherited down the subtree, and
       only the values the gate would act on inside it are held out. */
    var childTier = H.stricter(tier, H.bucketMarking(key, node[key]));
    collect(node[key], out, myRole, myRoleIsCaveat, exempt, suppressBenign, childTier);
  });
}

/* feeds: { 'slug-iocs.json': parsedJson }. catalogText: raw catalog.yml.
   unlistedBySlug: { slug: true } for reports carrying `unlisted: true`. */
function build(feeds, catalogText, unlistedBySlug) {
  var cat = CS.resolve(catalogText, unlistedBySlug || {});
  var indicators = {}, neverBlock = {}, reports = {};
  var suppressed = 0;
  var coverage = { indexed: [], embargoed: [], unknown: [], empty: [] };

  Object.keys(feeds).sort().forEach(function (file) {
    var state = CS.statusOf(cat, file);
    if (state === 'embargoed') { coverage.embargoed.push(file); return; }
    if (state === 'unknown')   { coverage.unknown.push(file); return; }

    /* Private vault-only metadata (lib/feed-private.js, T-0662) is removed before the walk.
       This walk descends into `metadata`. Today a hand-copied `victim_names` list is held out
       only because its key contains `victim` (feed-hygiene.js keyBucketTier); stripping by
       field means the index no longer depends on that naming rule. */
    var feed = FP.strip(feeds[file]).feed;
    var found = [];
    collect(feed, found, null, false, EXEMPT_TOP, true);
    if (found.suppressed) suppressed += found.suppressed;

    var nbRoot = (feed && typeof feed === 'object') ? feed.hunt_only_never_block : null;
    var foundNB = [];
    if (nbRoot != null) collect(nbRoot, foundNB, null, false, null, false);

    if (!found.length && !foundNB.length) { coverage.empty.push(file); return; }

    var slug = CS.slugOf(file);
    var m = cat.meta[file] || {};

    var seenNB = {};
    foundNB.forEach(function (f) {
      if (seenNB[f.key]) return;
      seenNB[f.key] = 1;
      (neverBlock[f.key] = neverBlock[f.key] || []).push(
        f.role ? { report: slug, role: f.role } : { report: slug });
    });

    /* The SAME value can appear as more than one raw object within one feed -- the
       CloudSync 91.197.98.188 shape, one object per port, each with its own `notes` --
       so a caveat role (isCaveat true) for a key already seen in THIS report is
       accumulated rather than dropped; see the matching fix and its reasoning in
       lib/ioc-table-extract.js's runWalk/push. A non-caveat role is unchanged:
       first occurrence in this report wins, exactly as before this fix. */
    var seenHere = {};
    found.forEach(function (f) {
      // Dedupe toward safety: a value present in both an ordinary bucket and
      // hunt_only_never_block (an incomplete migration, not a theoretical
      // case, see returns/revert-bad-relocations.md from this run) is
      // never-block only, never also an ordinary indexed key.
      if (seenNB[f.key]) return;
      var entry = seenHere[f.key];
      if (!entry) entry = seenHere[f.key] = { role: f.role || null, caveats: [] };
      if (f.isCaveat && f.role && entry.caveats.indexOf(f.role) === -1) {
        entry.caveats.push(f.role);
      }
    });
    Object.keys(seenHere).forEach(function (key) {
      var entry = seenHere[key];
      var role = entry.caveats.length ? entry.caveats.join(' | ') : entry.role;
      (indicators[key] = indicators[key] || []).push(
        role ? { report: slug, role: role } : { report: slug });
    });

    // Reached only when found.length || foundNB.length, per the early return above.
    reports[slug] = {
      title: m.title, date: m.date, severity: m.severity,
      report_url: m.report_url, detection_url: m.detection_url, ioc_url: m.ioc_url
    };
    coverage.indexed.push(file);
  });

  var multi = Object.keys(indicators).filter(function (k) {
    return indicators[k].length > 1;
  }).length;

  return {
    counts: {
      indicators: Object.keys(indicators).length,
      reports: Object.keys(reports).length,
      multi_report: multi,
      suppressed_benign: suppressed,
      never_block: Object.keys(neverBlock).length
    },
    coverage: coverage,
    conflicts: cat.conflicts || [],
    reports: reports,
    indicators: indicators,
    never_block: neverBlock
  };
}

function readFeeds(dir) {
  var out = {};
  fs.readdirSync(dir).filter(function (f) { return /\.json$/.test(f); })
    .forEach(function (f) {
      try { out[f] = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); }
      catch (e) { out[f] = { __unparseable: String(e.message) }; }
    });
  return out;
}

/* Reports whose front matter carries `unlisted: true`, the second publication
   signal. Read here rather than inside catalog-status so that module stays
   pure and testable without a filesystem. */
function readUnlisted(dir) {
  var map = {};
  if (!fs.existsSync(dir)) return map;
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (e) {
    if (!e.isDirectory()) return;
    var f = path.join(dir, e.name, 'index.md');
    if (!fs.existsSync(f)) return;
    if (/^unlisted:\s*true\s*$/m.test(fs.readFileSync(f, 'utf8').slice(0, 4000))) {
      map[e.name] = true;
    }
  });
  return map;
}

function render(idx, generatedAt) {
  var doc = { generated_at: generatedAt };
  Object.keys(idx).forEach(function (k) { doc[k] = idx[k]; });
  return JSON.stringify(doc, null, 1) + '\n';
}

module.exports = {
  build: build, collect: collect, readFeeds: readFeeds,
  readUnlisted: readUnlisted, render: render, EXEMPT_TOP: EXEMPT_TOP
};

if (require.main === module) {
  /* Exit codes match the other gates: 0 PASS, 1 FAIL, 2 NOT CHECKED
     (T-0842 R4-05). The CLI used to write the index and exit 0 whatever the
     state, so a manual run of a half-completed go-live looked clean while
     leaving the conflicted index on disk. A corpus with no feeds builds
     nothing and writes nothing: an empty index is NOT CHECKED, never a pass. */
  var feeds = readFeeds(FEED_DIR);
  if (!Object.keys(feeds).length) {
    console.log('NOT CHECKED  no feeds found under ' + FEED_DIR +
      ', so this run built nothing.');
    process.exit(2);
  }
  var idx = build(feeds, fs.readFileSync(CATALOG, 'utf8'), readUnlisted(REPORT_DIR));
  var stamp = process.env.HL_INDEX_STAMP || new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, render(idx, stamp));
  var c = idx.coverage;
  console.log('wrote ' + OUT);
  console.log('  ' + idx.counts.indicators + ' indicators across ' +
    idx.counts.reports + ' reports (' + idx.counts.multi_report + ' in more than one)');
  if (idx.counts.suppressed_benign) {
    console.log('  ' + idx.counts.suppressed_benign + ' benign value(s) suppressed ' +
      '(public resolvers, RFC1918, major platforms) so the page does not cry wolf');
  }
  if (idx.counts.never_block) {
    console.log('  ' + idx.counts.never_block + ' never-block value(s) held out of the ' +
      'index entirely (hunt_only_never_block), never a typed key a search can return');
  }
  console.log('  indexed ' + c.indexed.length + ', embargoed ' + c.embargoed.length +
    ', unknown ' + c.unknown.length + ', empty ' + c.empty.length);
  if (c.embargoed.length) console.log('  EMBARGOED (correctly excluded): ' + c.embargoed.join(', '));
  if (c.unknown.length)   console.log('  UNKNOWN (no catalog entry): ' + c.unknown.join(', '));
  if (c.empty.length)     console.log('  EMPTY (published but yielded nothing): ' + c.empty.join(', '));
  if (idx.conflicts.length) {
    console.log('  CONFLICT: the two publication signals disagree, a half-completed go-live:');
    idx.conflicts.forEach(function (x) {
      console.log('    ' + x.slug + ': catalog says ' + x.catalog +
        ', front matter says ' + x.front_matter);
    });
    /* The index is still WRITTEN above: a conflict withholds the feed
       (fail-safe direction), and the checker gates it either way. The exit
       code is what tells the operator the run was not clean. */
    process.exit(1);
  }
}
