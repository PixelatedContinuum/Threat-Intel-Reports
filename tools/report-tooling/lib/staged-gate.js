'use strict';

/* Decides which source-side checks a staged change set needs.

   The pre-commit hook exists for edits that never invoke the publish skill: a
   detection-tiering backfill, a redaction sweep, a bulk correction across published
   feeds. Those bypass hunters-ledger-publish Steps 1a-1f entirely, so nothing
   regenerates the artifacts they invalidate, and the picker or the search box goes
   on serving the previous shape.

   Routing keeps the hook proportional. A commit that touches only prose runs
   nothing, and the runner says so rather than staying silent: "ran and found
   nothing to check" and "not installed" must not look alike.

   What is deliberately NOT routed here is anything needing rendered HTML. The
   glossary's render side and the picker's rule binding both need the published
   build, which by construction does not contain the change being committed.
   Checking them here would pass, and pass for the wrong reason. They are reported
   as owed instead. */

function norm(p) { return String(p).replace(/\\/g, '/').replace(/^\.\//, ''); }

var CHECKS = {
  manifest: {
    id: 'manifest',
    label: 'detection manifest',
    cmd: 'check-detection-manifest.js',
    why: 'hunting-detections/ or its manifest is staged'
  },
  'ioc-index': {
    id: 'ioc-index',
    label: 'indicator index',
    cmd: 'check-ioc-index.js',
    why: 'ioc-feeds/, the catalog or the index itself is staged'
  },
  'feed-hygiene': {
    id: 'feed-hygiene',
    label: 'feed blocklist safety',
    cmd: 'check-ioc-feeds.js',
    why: 'ioc-feeds/ is staged'
  },
  'feed-attack': {
    id: 'feed-attack',
    label: 'feed ATT&CK IDs',
    cmd: 'check-ioc-feeds-attack.js',
    why: 'ioc-feeds/ is staged'
  },
  'embargo-artifacts': {
    id: 'embargo-artifacts',
    label: 'embargoed-campaign artifacts',
    cmd: 'check-embargo-artifacts.js',
    why: 'a report front matter or ioc-feeds/ is staged'
  },
  'ioc-tables': {
    id: 'ioc-tables',
    label: 'feed viewer tables',
    cmd: 'check-ioc-tables.js',
    why: 'ioc-feeds/, the catalog or a viewer stub is staged'
  },
  wire: {
    id: 'wire',
    label: 'wire data',
    cmd: 'check-wire.js',
    why: '_data/wire.yml is staged'
  },
  'detection-attack': {
    id: 'detection-attack',
    label: 'detection ATT&CK tables',
    cmd: 'check-detection-attack.js',
    why: 'hunting-detections/, its manifest, the ATT&CK tables or the catalog is staged'
  },
  actors: {
    id: 'actors',
    label: 'threat actor index',
    cmd: 'check-actors.js',
    why: '_data/actors.yml, its generated index, an actor page or its Navigator layer, the catalog, a report or a detection page is staged'
  },
  'catalog-kind': {
    id: 'catalog-kind',
    label: 'catalog kind',
    cmd: 'check-catalog-kind.js',
    why: '_data/catalog.yml is staged (T-0838, S8-16(4): it was in neither the hook nor CI)'
  },
  tags: {
    id: 'tags',
    label: 'catalog tags',
    cmd: 'check-tags.js',
    why: '_data/catalog.yml or _data/tags.yml is staged'
  },
  misp: {
    id: 'misp',
    label: 'MISP feed',
    cmd: 'check-misp-feed.js',
    why: 'feeds/misp/, a STIX bundle, a detection page, a report, the catalog or the ATT&CK catalog is staged'
  },
  'stix-manifest': {
    id: 'stix-manifest',
    label: 'STIX bundle manifest',
    cmd: 'check-stix-manifest.js',
    why: 'a STIX bundle, the bundles zip, stix/manifest.json or the catalog is staged'
  },
  xref: {
    id: 'xref',
    label: 'technique and family pages',
    cmd: 'check-xref.js',
    why: '_data/families.yml, a generated cross-reference index or page, the Navigator layer, the catalog, the actor data, a report, a detection page or an IOC feed is staged'
  }
};

var OWED_GLOSSARY =
  'glossary: a term applies retroactively to every published report, and the marks ' +
  'can only be checked against rendered HTML. Run `npm run verify` after the push.';

/* `paths` are staged repo-relative paths. `opts.existing` optionally lists which of
   them are still present on disk; when omitted, every path is treated as present.
   Deletions matter differently per check: a deleted detection file still makes the
   manifest stale, but a deleted report has no markdown left to read. */
function plan(paths, opts) {
  opts = opts || {};
  var added = {};
  (opts.added || []).map(norm).forEach(function (p) { added[p] = true; });
  var newReports = {};
  var list = (paths || []).map(norm).filter(Boolean);
  var present = opts.existing ? null : true;
  var existing = {};
  if (opts.existing) opts.existing.map(norm).forEach(function (p) { existing[p] = true; });
  function onDisk(p) { return present === true ? true : !!existing[p]; }

  var want = {}, reports = {}, defang = {}, owed = [], wantBundleSafety = false;

  list.forEach(function (p) {
    if (/^hunting-detections\/.+\.md$/.test(p) || p === '_data/detection_manifests.yml') {
      want.manifest = true;
      /* The ATT&CK tables derive from the manifest, so anything that can move the
         manifest can move them. They also have two sources of their own: the
         generated file itself, and the technique catalog an ATT&CK bump rewrites.
         Routing on the detection markdown alone would let a catalog regeneration
         land with 57 stale tables and every gate green. */
      want['detection-attack'] = true;
    }
    if (p === '_data/detection_attack.yml' ||
        p === 'tools/report-tooling/data/attack-techniques.tsv') {
      want['detection-attack'] = true;
    }
    if (/^ioc-feeds\/.+\.json$/.test(p) || p === '_data/catalog.yml' ||
        p === 'assets/data/ioc-index.json') {
      want['ioc-index'] = true;
    }
    /* A feed edit is the only way an unblockable value reaches the published
       product, so it always routes to the safety gate. */
    if (/^ioc-feeds\/.+\.json$/.test(p)) want['feed-hygiene'] = true;
    /* Same trigger as feed-hygiene: a feed edit is the only way a bare ATT&CK ID
       reaches this corpus, and check-detection-attack.js never looks at ioc-feeds/
       (it reads only the detection manifest), so nothing else routes here. */
    if (/^ioc-feeds\/.+\.json$/.test(p)) want['feed-attack'] = true;
    /* Either half can create the exposure, so both route here: adding a feed for a campaign
       already under embargo, or flipping a report to embargo while its feed is still in the
       repo. This gate exists because on 2026-09-08 an embargoed campaign's IOC feed was found
       committed and served from this PUBLIC repo, and had been for four weeks. A static JSON
       cannot be unlisted or noindexed, so obscurity was never the control it was described as. */
    /* stix/<slug>.json is the second half the gate inspects (R1-04): a bundle edit on an already
       embargoed campaign must wake it too (T-0913 A2). */
    if (/^ioc-feeds\/.+\.json$/.test(p) || /^stix\/.+\.json$/.test(p) ||
        /^reports\/[^/]+\/index\.md$/.test(p)) {
      want['embargo-artifacts'] = true;
    }
    /* The viewer tables derive from the same two sources as the index, plus the
       report front matter that carries the other half of the publication signal,
       and the generated stubs themselves. A stub surviving after its campaign
       went back under embargo is the failure this routing exists to reach. */
    if (/^ioc-feeds\//.test(p) || p === '_data/catalog.yml' ||
        p === '_data/ioc_tables.yml' || /^reports\/[^/]+\/index\.md$/.test(p)) {
      want['ioc-tables'] = true;
    }
    /* The data file, and now the page too. check-wire.js also reads
       wire/index.md, because the day filter is only correct while the page
       derives each row's day exactly once: the heading grouping and `data-day`
       must come from the same `day` variable. Routing on the data file alone
       would let an edit that re-derives it, drops `data-day` entirely, or
       forgets the script cache-bust commit with the gate never running. */
    if (p === '_data/wire.yml' || p === 'wire/index.md') want.wire = true;
    /* Both halves route to the tag gate. A catalog edit is where a retired
       spelling comes back; a vocabulary edit is where a spelling is retired, and
       that retirement is only true once every entry still carrying it has
       moved. Routing on the catalog alone would let the vocabulary say "Cred
       Theft" while four published entries still said "Credential Theft", with
       the gate never asked. */
    if (p === '_data/catalog.yml' || p === '_data/tags.yml') want.tags = true;
    /* The catalog's `kind` field (T-0838, S8-16(4)): an entry whose report is a vulnerability research
       report must carry kind: vuln-research and the reverse. The gate ran in neither this hook nor CI;
       it costs one yaml read. A parked (commented) entry is not parsed, so it passes until go-live. */
    if (p === '_data/catalog.yml') want['catalog-kind'] = true;
    /* The actor index derives from the hand-written record, the catalog (which
       says which reports are published), every report (its mentions and its
       ATT&CK table) and the detection pages (their mentions), and writes stub
       pages of its own. A report edit that adds a bare designation, or a
       catalog edit that publishes one, routes here so the link and the page
       land with it rather than at the next campaign. */
    if (p === '_data/actors.yml' || p === '_data/actors_index.yml' ||
        /^actors\/[^/]+\/index\.md$/.test(p) || /^actors\/[^/]+\/attack-navigator-layer\.json$/.test(p) ||
        p === '_data/catalog.yml' ||
        /^reports\/[^/]+\/index\.md$/.test(p) || /^hunting-detections\/.+\.md$/.test(p) ||
        p === 'tools/report-tooling/data/attack-techniques.tsv') {
      want.actors = true;
    }
    /* The technique and family pages derive from everything the actor index
       does plus the family vocabulary, the IOC feeds (their family fields) and
       the generated detection ATT&CK tables, and write stub pages and the
       Navigator layer of their own. Any of those staged routes here so a
       technique or family page never lists less than the site publishes. */
    if (p === '_data/families.yml' || p === '_data/attack_index.yml' || p === '_data/family_index.yml' ||
        p === '_data/detection_attack.yml' || p === '_data/actors.yml' || p === '_data/actors_index.yml' ||
        p === 'assets/data/attack-navigator-layer.json' ||
        /^techniques\/[^/]+\/index\.md$/.test(p) || /^families\/[^/]+\/index\.md$/.test(p) ||
        p === '_data/catalog.yml' || /^reports\/[^/]+\/index\.md$/.test(p) ||
        /^hunting-detections\/.+\.md$/.test(p) || /^ioc-feeds\/[^/]+\.json$/.test(p) ||
        p === 'tools/report-tooling/data/attack-techniques.tsv') {
      want.xref = true;
    }
    /* The MISP feed derives from the catalog, the reports' publication state,
       the STIX bundles, the detection pages and the ATT&CK names, and writes
       its own files under feeds/misp/; the STIX manifest from the bundles, the
       zip and the catalog. Either input staged routes to its gate so a
       subscriber's next pull never carries less than the site publishes. */
    if (/^feeds\/misp\/[^/]+$/.test(p) || /^stix\/[^/]+\.json$/.test(p) || p === '_data/catalog.yml' ||
        /^reports\/[^/]+\/index\.md$/.test(p) || /^hunting-detections\/.+\.md$/.test(p) ||
        p === 'tools/report-tooling/data/attack-techniques.tsv') {
      want.misp = true;
    }
    if (/^stix\/[^/]+\.(json|zip)$/.test(p) || p === '_data/catalog.yml') want['stix-manifest'] = true;
    if (p === '_data/glossary.yml' && owed.indexOf(OWED_GLOSSARY) === -1) owed.push(OWED_GLOSSARY);

    /* STIX bundle safety (2026-09-14): no value a feed marks unblockable may sit
       in a live Indicator SDO in a published bundle. This gate is NOT a `CHECKS`
       entry, unlike everything else routed here: it is a Python script living
       outside this repo entirely (Projects/report-to-stix/check_bundle_safety.py),
       so `runCheck()`, which spawns `node <cmd>` from inside tools/report-tooling,
       cannot run it. It is executed in precommit.js the way `checkVictimNaming`
       already runs its own cross-repo Python gate; this flag is only the trigger.

       BOTH `ioc-feeds/` and `stix/` route here, deliberately, not either alone.
       A `stix/*.json` edit is the direct case (a bundle was touched). But the
       live failure this gate exists for was `ioc-feeds/` alone: a marking change
       (db7c2aa) moved values into `hunt_only_never_block` in the FEED with no
       bundle ever touched, and the bundles went stale silently. Routing on
       `stix/` only would have missed the exact sequence that produced 9 unsafe
       indicator objects sitting in published bundles for weeks. See
       returns/gate-wiring.md from the ioc-never-block-leak-closure run. */
    if (/^ioc-feeds\/.+\.json$/.test(p) || /^stix\/.+\.json$/.test(p)) {
      wantBundleSafety = true;
    }

    // Only the report body carries the machinery. A figure beside it does not.
    var m = /^reports\/[^/]+\/index\.md$/.exec(p);
    if (m && onDisk(p)) reports[p] = true;
    /* The source defang lint (T-0901, card R2-01) reads a whole report folder, index and sub-pages, so any staged,
       on-disk .md under reports/<slug>/ routes its slug here, not only index.md. CI runs the lint only on rendered
       pages, which the render has already defanged. */
    var dm = /^reports\/([^/]+)\/.+\.md$/.exec(p);
    if (dm && onDisk(p)) defang[dm[1]] = true;
    /* A NEWLY ADDED report must declare its tabs (T-0838, S8-16(4)): check-report.js, which the hook runs
       on every staged report, reads tabs without --require, so an untagged new report passed the hook and
       failed only inside new-report-gates.sh. An edit to a published report is not routed here: a report
       published before the tabbed layout declares none and would FAIL a gate it was never written for. */
    if (m && added[p] && onDisk(p)) newReports[p] = true;
  });

  var checks = Object.keys(CHECKS)
    .filter(function (k) { return want[k]; })
    .map(function (k) { return CHECKS[k]; });

  return { checks: checks, reports: Object.keys(reports), owed: owed,
           wantBundleSafety: wantBundleSafety, newReports: Object.keys(newReports).sort(),
           defangSlugs: Object.keys(defang).sort() };
}

module.exports = { plan: plan, CHECKS: CHECKS };
