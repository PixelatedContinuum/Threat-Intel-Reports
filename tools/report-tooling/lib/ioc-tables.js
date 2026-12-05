'use strict';

/* Builds the per-feed viewer manifest for /ioc-feeds/<slug>/.

   Pure: takes parsed feeds plus resolved publication status, returns the manifest
   and its YAML text. All file I/O lives in generate-ioc-tables.js so this is
   testable without a repo on disk.

   Two properties are load-bearing.

   ONLY PUBLISHED FEEDS GET A PAGE. Three campaigns are under disclosure embargo:
   live at their URL for the people in the loop, absent from every listing. Their
   raw JSON stays exactly where it is, deliberately, but they gain no new rendered
   surface here. Status comes from lib/catalog-status.js, which requires the
   catalog entry and the report front matter to agree and FAILS on a disagreement
   rather than guessing. Inventing a third list is how the third list eventually
   disagrees with the other two, and the direction it fails is a leak.

   THE NOT-TYPED COUNT TRAVELS WITH THE ROWS. A feed carries values the extractor
   cannot type by pattern, command names, JARM fingerprints, free-text behavioural
   notes. The page states how many rather than showing a table that looks complete.
   "22 indicators" and "22 indicators we could type" must not look alike. */

var X = require('./ioc-table-extract.js');
var FP = require('./feed-private.js');

/* TWO derivations, deliberately, because the site already has one and it cannot
   be changed without breaking the search index.

   `keyOf` is the site-wide convention: strip `-iocs.json` wherever it appears.
   That is exactly what the listing page's Liquid does (`remove: '-iocs.json'`)
   and what generate-ioc-index.js keys its reports by. 27 of the 57 feeds are
   named `<name>.json` with no `-iocs`, so for those the key KEEPS its `.json`
   suffix. That looks wrong and is not: changing it would desynchronise every
   card's data-slug from the search index that narrows those cards.

   `slugOf` is the page URL, which must be clean: a directory named
   `AdvancedRouterScanner.json` would sit at the same path as the feed file of
   that name and the build would collide.

   The two are reconciled by the manifest CARRYING the URL rather than anyone
   re-deriving it. The listing looks up `site.data.ioc_tables[islug].page_url`
   with the slug it already has, and the stub carries its own key in front
   matter. No second rule exists in Liquid, so no second rule can drift. */
function keyOf(file) {
  return String(file).split('-iocs.json').join('');
}

function slugOf(file) {
  return String(file).replace(/\.json$/i, '').replace(/-iocs$/i, '');
}

/* C0 control characters (except tab, and the newline/CR handled above) are not
   legal inside a YAML double-quoted scalar: one such character in one feed
   value made the whole generated file unloadable, and the no-loss gate then
   reported a comparison error that pointed at the comparison, not the feed
   (T-0842 R4-10). Escaped with YAML \xNN escapes AFTER the backslash escape,
   so the backslash each escape introduces is not itself doubled. A tab is
   legal YAML and stays literal. DEL (0x7f) and the C1 range (0x80-0x9f) are escaped the same
   way (T-0913 A4). */
function esc(s) {
  return '"' + String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')
    .replace(/\n/g, ' ').replace(/\r/g, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, function (ch) {
      return '\\x' + ('0' + ch.charCodeAt(0).toString(16)).slice(-2);
    }) + '"';
}

/* feeds: { 'x-iocs.json': parsedJson }. status: { file -> published|embargoed|unknown }.
   meta:   { file -> catalog entry }. */
function build(feeds, status, meta) {
  var out = {}, problems = [], skipped = { embargoed: 0, unknown: 0, empty: 0 };
  var bySlug = {}, suppressed = 0;

  Object.keys(feeds).sort().forEach(function (file) {
    var st = (status || {})[file] || 'unknown';
    if (st !== 'published') { skipped[st === 'embargoed' ? 'embargoed' : 'unknown']++; return; }

    var slug = slugOf(file);
    var key = keyOf(file);
    if (bySlug[slug]) {
      problems.push('two feeds derive the same page slug "' + slug + '": ' +
        bySlug[slug] + ' and ' + file);
      return;
    }
    if (out[key]) {
      problems.push('two feeds derive the same manifest key "' + key + '": ' +
        file + ' collides with an earlier feed');
      return;
    }
    bySlug[slug] = file;

    /* Private vault-only metadata never reaches a page (lib/feed-private.js, T-0662). The walk
       already skips `metadata` apart from `metadata.infrastructure`; stripping here keeps that
       true if the walk ever widens. */
    var s = X.summarise(FP.strip(feeds[file]).feed);
    var nbRows = s.neverBlockRows || [];
    /* Carried for the generator's and checker's printed notes (T-0842 R4-04),
       never emitted into the YAML: the layout renders nothing for it, and a
       new manifest field would stale every feed block against the committed
       file. */
    suppressed += s.suppressed || 0;
    if (!s.rows.length && !nbRows.length) { skipped.empty++; return; }

    /* Counts drive the type-filter chips on the ordinary table only. The
       never-block section is not filterable by them; see surface-fix-plan.md
       C.2 for why (small, and a second filter affordance re-creates the
       hazard this fix exists to remove). */
    var counts = {};
    s.rows.forEach(function (r) { counts[r.type] = (counts[r.type] || 0) + 1; });

    /* Per-feed flags for the viewer's optional columns (2026-10-09). True when
       at least one ORDINARY row carries the field; the never-block rows carry
       none of them, so they cannot switch a column on. The layout renders a
       column only when its flag is true, so the many older feeds that record
       no confidence, action or false_positive_risk keep their two-column table
       rather than gaining three empty ones. */
    function hasField(k) {
      return s.rows.some(function (r) { return r[k] != null; });
    }

    var m = (meta || {})[file] || {};
    out[key] = {
      slug: slug,
      page_url: '/ioc-feeds/' + slug + '/',
      title: m.title || slug,
      date: m.date || null,
      severity: m.severity || null,
      feed_url: m.ioc_url || ('/ioc-feeds/' + file),
      report_url: m.report_url || null,
      detection_url: m.detection_url || null,
      total: s.rows.length,
      untyped: s.untyped,
      counts: counts,
      has_confidence: hasField('confidence'),
      has_action: hasField('action'),
      has_fp_risk: hasField('fp_risk'),
      rows: s.rows,
      never_block_total: nbRows.length,
      never_block_rows: nbRows
    };
  });

  return { tables: out, problems: problems, skipped: skipped, suppressed: suppressed };
}

function toYaml(tables) {
  var lines = ['# Auto-generated by tools/report-tooling/generate-ioc-tables.js.',
               '# Do NOT edit by hand. Re-run the generator to refresh.',
               '# Embargoed feeds are deliberately absent: they keep their raw JSON',
               '# and gain no rendered page. See lib/ioc-tables.js.'];
  Object.keys(tables).sort().forEach(function (slug) {
    var t = tables[slug];
    lines.push(esc(slug) + ':');
    lines.push('  slug: ' + esc(t.slug));
    lines.push('  page_url: ' + esc(t.page_url));
    lines.push('  title: ' + esc(t.title));
    lines.push('  date: ' + (t.date ? esc(t.date) : 'null'));
    lines.push('  severity: ' + (t.severity ? esc(t.severity) : 'null'));
    lines.push('  feed_url: ' + esc(t.feed_url));
    lines.push('  report_url: ' + (t.report_url ? esc(t.report_url) : 'null'));
    lines.push('  detection_url: ' + (t.detection_url ? esc(t.detection_url) : 'null'));
    lines.push('  total: ' + t.total);
    lines.push('  untyped: ' + t.untyped);
    lines.push('  counts:');
    Object.keys(t.counts).sort().forEach(function (k) {
      lines.push('    ' + k + ': ' + t.counts[k]);
    });
    lines.push('  has_confidence: ' + (t.has_confidence ? 'true' : 'false'));
    lines.push('  has_action: ' + (t.has_action ? 'true' : 'false'));
    lines.push('  has_fp_risk: ' + (t.has_fp_risk ? 'true' : 'false'));
    lines.push('  rows:');
    t.rows.forEach(function (r) {
      lines.push('    - type: ' + esc(r.type));
      lines.push('      value: ' + esc(r.value));
      lines.push('      context: ' + (r.context ? esc(r.context) : 'null'));
      // Written as an explicit null rather than omitted, matching `context`, so a
      // reader of the YAML can tell "not recorded" from "key not yet generated".
      lines.push('      confidence: ' + (r.confidence ? esc(r.confidence) : 'null'));
      lines.push('      action: ' + (r.action ? esc(r.action) : 'null'));
      lines.push('      fp_risk: ' + (r.fp_risk ? esc(r.fp_risk) : 'null'));
    });
    lines.push('  never_block_total: ' + (t.never_block_total || 0));
    lines.push('  never_block_rows:');
    (t.never_block_rows || []).forEach(function (r) {
      lines.push('    - type: ' + esc(r.type));
      lines.push('      value: ' + esc(r.value));
      // Never null here: summarise() already substitutes the explicit
      // 'No reason recorded in the feed' string when a row has no reason
      // text, so a missing reason renders visibly rather than as an
      // empty cell that reads like a bug.
      lines.push('      context: ' + esc(r.context));
    });
  });
  return lines.join('\n') + '\n';
}

/* The stub page. Deliberately minimal: the layout does the rendering, and the
   only thing the stub must carry is the manifest key, so no Liquid rule has to
   re-derive a slug the generator already knows. */
function stub(key, t) {
  return [
    '---',
    'title: ' + esc(t.title + ' — Indicators'),
    'layout: ioc-table',
    'permalink: ' + t.page_url,
    'ioc_slug: ' + esc(key),
    'hide: true',
    '---',
    ''
  ].join('\n');
}

module.exports = { build: build, toYaml: toYaml, stub: stub,
                   slugOf: slugOf, keyOf: keyOf };
