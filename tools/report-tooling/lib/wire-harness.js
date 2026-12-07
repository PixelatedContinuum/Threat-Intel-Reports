'use strict';

/* Builds the page the Wire browser check drives.

   WHAT THIS IS AND IS NOT. The rows, the day headings, the label chips and the
   530-item scale come from the page Jekyll actually rendered and published, so
   the check runs at real scale against real content rather than a fixture whose
   author already believed the code worked. Onto that it applies the working
   tree: the local stylesheet, the local filter module, and the markup the
   template change adds.

   So it proves the CSS and the JS behave, at scale, under a real pointer. It
   does NOT prove the deployed template emits what they need. Those are separate
   claims with separate gates: check-wire.js reads wire/index.md for the source
   shape, and the post-publish live sweep sees the real thing. Confusing the two
   would be the same mistake as a gate that re-derives an artifact and checks the
   derivation against itself.

   data-day is the one attribute synthesised here, because the published page
   predates it. It is taken from the day HEADING each row sits beneath, which is
   the rendered ground truth for which day owns that row, not a second opinion
   about how to compute one. */

var MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July',
  'August', 'September', 'October', 'November', 'December'];

// "Wednesday 19 August 2026" -> "2026-08-19"
function headingToDay(text) {
  var m = String(text).trim().match(/(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})/);
  if (!m) return null;
  var mi = MONTHS.indexOf(m[2]);
  if (mi < 0) return null;
  return m[3] + '-' + String(mi + 1).padStart(2, '0') + '-' +
    String(Number(m[1])).padStart(2, '0');
}

/* `JSDOM` is injected so this module does not care how the caller got it.
   Returns { html, days, dayCounts, gaps, rows } — the facts a check needs to
   assert against, derived from the real corpus rather than hardcoded. */
function build(JSDOM, parts) {
  var dom = new JSDOM(parts.liveHtml);
  var d = dom.window.document;

  var grid = d.querySelector('[data-filter-grid]');
  if (!grid) throw new Error('the fetched page has no [data-filter-grid]');
  var bar = d.querySelector('[data-listing-filter]');
  if (!bar) throw new Error('the fetched page has no [data-listing-filter]');

  var current = null;
  var rows = 0;
  var dayCounts = {};
  /* Once the day filter ships, the fetched page carries its OWN data-day, and
     the synthesis below becomes a CHECK instead: the value the published
     template emitted must equal the day of the heading the row is actually
     sitting under.

     This is the one place anything can see the deployed template, and a
     disagreement here is precisely the timezone split that carrying the day
     rather than deriving it twice exists to prevent. Before the filter shipped
     no row carried the attribute and this stays silent. */
  var disagreements = [];
  var carried = 0;
  var kids = [].slice.call(grid.children);
  for (var i = 0; i < kids.length; i++) {
    var node = kids[i];
    if (node.hasAttribute && node.hasAttribute('data-filter-group')) {
      current = headingToDay(node.textContent);
      if (!current) throw new Error('unparseable day heading: ' + node.textContent);
    } else if (node.classList && (node.classList.contains('hl-wire__row') || node.classList.contains('hl-wire__item'))) {
      /* T-0640: since T-0532 (2367a0c) a headline is a .hl-wire__row wrapper holding the .hl-wire__item
         anchor and its Details panel; the wrapper is the grid child, the filter item and the carrier of
         data-day. A bare anchor (the older markup) still counts, so old pages build too. */
      if (!current) throw new Error('a row appeared before any day heading');
      var was = node.getAttribute('data-day');
      if (was) {
        carried++;
        if (was !== current && disagreements.length < 5) {
          disagreements.push('a row under the ' + current + ' heading carries data-day="' + was + '"');
        }
      }
      node.setAttribute('data-day', current);
      rows++;
      dayCounts[current] = (dayCounts[current] || 0) + 1;
    }
  }
  if (!rows) throw new Error('the fetched page rendered no wire rows');
  /* Partial carriage means the template tags some rows and not others, and the
     untagged ones would be invisible to every date the reader picks. */
  if (carried && carried !== rows) {
    disagreements.push(carried + ' of ' + rows + ' rows carry data-day; the rest would be ' +
      'invisible to the day filter');
  }

  /* --- the filter-bar markup, added only if the published page lacks it ---

     Injecting unconditionally was right while the feature was unreleased. Now
     that it has shipped it would build a page with TWO date controls, and every
     assertion below would silently address the injected one rather than the
     deployed one. */
  var hadControl = !!bar.querySelector('[data-filter-date]');
  if (!hadControl) {
    var chips = bar.querySelector('.hl-filter__chips');
    var dateRow = d.createElement('div');
    dateRow.className = 'hl-filter__date';
    dateRow.innerHTML =
      '<label class="hl-filter__dim" for="hl-wire-date">Date</label>' +
      '<input class="hl-filter__dateinput" type="date" id="hl-wire-date" data-filter-date ' +
      'aria-label="Show only headlines from this date">' +
      '<button type="button" class="hl-filter__datereset" data-filter-date-clear hidden>Clear date</button>';
    chips.insertAdjacentElement('afterend', dateRow);
  }

  var search = bar.querySelector('.hl-filter__search');
  search.setAttribute('placeholder', 'Search headlines, topics, actors…');
  search.setAttribute('aria-label', 'Search headlines, topics and actors');

  var empty = bar.querySelector('[data-filter-empty]');
  var hadMsg = !!empty.querySelector('[data-filter-empty-msg]');
  if (!hadMsg) {
    var resetBtn = empty.querySelector('[data-filter-reset]');
    empty.innerHTML = '<span data-filter-empty-msg>No headlines match that filter.</span> ';
    if (resetBtn) empty.appendChild(resetBtn);
  }

  // --- swap every remote asset for the working tree ---
  [].slice.call(d.querySelectorAll('link[rel="stylesheet"], script[src]'))
    .forEach(function (e) { e.remove(); });
  var script = d.createElement('script');
  script.textContent = parts.filterJs;
  d.body.appendChild(script);

  /* Both sheets go in as raw text AFTER serialisation. Appending them as style
     elements makes jsdom parse them and its CSS parser rejects the minified
     theme sheet outright; only Chrome needs to read these.

     The theme sheet is not optional. Without it the body computes at 16px
     instead of 20px, `em` and `rem` coincide, and the check silently stops being
     able to see the one defect class it most exists for. */
  var css = parts.themeCss + '\n' + parts.customCss;
  var html = dom.serialize().replace('</head>', '<style>' + css + '</style></head>');

  var days = Object.keys(dayCounts).sort();
  var gaps = [];
  var t0 = Date.parse(days[0]);
  var t1 = Date.parse(days[days.length - 1]);
  for (var t = t0; t <= t1; t += 86400000) {
    var iso = new Date(t).toISOString().slice(0, 10);
    if (!dayCounts[iso]) gaps.push(iso);
  }

  return {
    html: html, rows: rows, days: days, dayCounts: dayCounts, gaps: gaps,
    // How much of what is under test the published page already ships, and
    // whether its own data-day agrees with its own headings.
    deployed: { control: hadControl, emptyMsg: hadMsg, carriedRows: carried },
    disagreements: disagreements
  };
}

/* ---------- reading the BUILT Wire: a hub and three pages ----------

   T-1160 split the single three-tab /wire/ into a summary hub (/wire/) and three pages (/wire/headlines/,
   /wire/nkevs/, /wire/cves/). The live-page path above takes a published page and swaps the working
   tree's assets onto it. A gate that runs against a build has nothing to swap: the pages and every asset
   they load are the build's own. What it needs from this module is the FACTS the browser's behaviour is
   asserted against, read from the static HTML (the markup the server sent, before any script or
   stylesheet touched it), so an expected row count never comes from the code that filters the rows.

   readPages(JSDOM, { hub, headlines, vulns, cves }) takes the four pages' HTML and returns
   { nav, sections, hub, strips, problems }:
     nav       by page key (headlines, vulns, cves): the Wire nav that page carries, in order:
               { href, key, label, count, current }; key is the page that href names (null if none)
     sections  by page key: { present, itemSel, rows, days, dayCounts, disagreements, bars, chips }
               rows: one record per filter item with the data-* values the filter reads, lower-cased
               the way the filter compares them
     hub       the summary page: { present, bytes, elements, cards, callout, rows, more, nkev, cve }
     strips    the child pages' Priority strips: vulns -> { n (the label's number), links, all (the
               "All N" button's N or null) }, cves likewise
     problems  structural defects found while reading (a page with no section, no filter grid, a
               heading that disagrees with the day its rows carry)

   Nothing here decides PASS or FAIL; the caller turns facts into checks. */
var TAB_IDS = ['headlines', 'vulns', 'cves'];
var PAGE_PATHS = { hub: '/wire/', headlines: '/wire/headlines/', vulns: '/wire/nkevs/', cves: '/wire/cves/' };
var AXES = ['tag', 'kind', 'list', 'sev', 'det', 'nvd', 'sig', 'vendor', 'age'];

// The page a nav href or a link names: '/wire/nkevs/', '/wire/nkevs/#x' or a path under a site base -> 'vulns'.
function pageKeyOf(href) {
  var p = String(href || '').split('#')[0].split('?')[0];
  var keys = Object.keys(PAGE_PATHS);
  for (var i = 0; i < keys.length; i++) {
    var w = PAGE_PATHS[keys[i]];
    if (p === w || p.slice(-w.length) === w) return keys[i] === 'hub' && p !== w ? null : keys[i];
  }
  return null;
}

/* T-1169: the nav between the three pages is the hub's count strip (_includes/wire-kpis.html), on the pages as on the hub: the
   three links in .hl-d-kpis--wire, each tile's label in .hl-d-kpi__cap and its count in .hl-d-kpi__n. The plain last-update tile is a div,
   not a link, so it is not read here. */
function readNav(d) {
  return [].slice.call(d.querySelectorAll('.hl-d-kpis--wire a.hl-d-kpi')).map(function (a) {
    var href = a.getAttribute('href') || '';
    var n = a.querySelector('.hl-d-kpi__n');
    var c = a.querySelector('.hl-d-kpi__cap');
    return {
      href: href, key: pageKeyOf(href),
      label: (c || a).textContent.trim(),
      count: n ? Number(n.textContent.replace(/[^\d]/g, '')) : null,
      current: a.getAttribute('aria-current') === 'page'
    };
  });
}

function readSection(d, id, problems) {
  var sec = d.getElementById(id);
  var out = { present: !!(sec && sec.classList.contains('hl-wtabs__sec')), itemSel: null,
    rows: [], days: [], dayCounts: {}, disagreements: [], bars: 0, chips: [] };
  if (!out.present) return out;
  var grid = sec.querySelector('[data-filter-grid]');
  var bars = sec.querySelectorAll('[data-listing-filter]');
  out.bars = bars.length;
  if (!grid) { problems.push('#' + id + ' has no [data-filter-grid]'); return out; }
  out.itemSel = grid.getAttribute('data-filter-item') || null;
  if (!out.itemSel) { problems.push('#' + id + ' grid names no data-filter-item'); return out; }
  var current = null;
  [].slice.call(grid.querySelectorAll('[data-filter-group], ' + out.itemSel)).forEach(function (node) {
    if (node.hasAttribute('data-filter-group')) {
      // T-0638: a Priority group heading (the CVEs picks, the nKEVs Priority group) is not a day; its
      // rows carry their own day, so no day is held against them.
      if (/^\s*Priority\b/.test(node.textContent)) { current = '*'; return; }
      current = headingToDay(node.textContent);
      if (!current) problems.push('#' + id + ': unparseable day heading "' + node.textContent.trim() + '"');
    } else if (node.matches(out.itemSel)) {
      var row = { id: node.getAttribute('id') || '', title: (node.getAttribute('data-title') || '').toLowerCase(),
        day: node.getAttribute('data-day') || '', heading: current,
        href: (node.querySelector('a.hl-wire__item') || { getAttribute: function () { return ''; } }).getAttribute('href') || '' };
      AXES.forEach(function (a) {
        var key = a === 'tag' ? 'data-tags' : 'data-' + a;
        row[a] = (node.getAttribute(key) || '').toLowerCase().split('|').filter(Boolean);
      });
      out.rows.push(row);
      if (row.day) out.dayCounts[row.day] = (out.dayCounts[row.day] || 0) + 1;
      if (current && current !== '*' && row.day && row.day !== current && out.disagreements.length < 5) {
        out.disagreements.push('#' + id + ': a row under the ' + current + ' heading carries data-day="' + row.day + '"');
      }
    }
  });
  out.days = Object.keys(out.dayCounts).sort();
  // Chips of the section's first bar: what each names and the count it prints.
  if (bars[0]) {
    [].slice.call(bars[0].querySelectorAll('.hl-chip-btn')).forEach(function (b) {
      var axis = null, value = null;
      AXES.forEach(function (a) { if (b.hasAttribute('data-' + a)) { axis = a; value = (b.getAttribute('data-' + a) || '').toLowerCase(); } });
      var n = b.querySelector('.hl-chip-btn__n');
      out.chips.push({ axis: axis, value: value, label: b.textContent.trim(), cls: b.className,
        printed: n ? Number(n.textContent.replace(/[^\d]/g, '')) : null });
    });
  }
  return out;
}

// A Priority strip: the number its label prints, every link it draws, and the "All N ..." button's N.
function readStrip(d, id) {
  var nav = d.getElementById(id);
  if (!nav) return null;
  var n = nav.querySelector('.hl-pstrip__n');
  var btn = nav.querySelector('.hl-pstrip__all');
  var bm = btn ? btn.textContent.match(/All\s+(\d+)/) : null;
  return {
    id: id, n: n ? Number(n.textContent.replace(/[^\d]/g, '')) : null,
    links: [].slice.call(nav.querySelectorAll('.hl-pstrip__list a')).map(function (a) { return a.getAttribute('href') || ''; }),
    all: bm ? Number(bm[1]) : null
  };
}

function readHub(d, html) {
  var out = { present: false, bytes: Buffer.byteLength(html || '', 'utf8'), elements: d.getElementsByTagName('*').length,
    cards: [], callout: '', rows: [], more: [], nkev: null, cve: null };
  var cards = d.querySelectorAll('.hl-d-kpis a.hl-d-kpi');
  var callout = d.querySelector('.hl-wire__callout');
  out.present = !!(cards.length || callout || d.getElementById('hub-headlines'));
  out.cards = [].slice.call(cards).map(function (a) {
    var n = a.querySelector('.hl-d-kpi__n');
    var c = a.querySelector('.hl-d-kpi__cap');
    return { href: a.getAttribute('href') || '', key: pageKeyOf(a.getAttribute('href')), cap: c ? c.textContent.trim() : '',
      n: n ? Number(n.textContent.replace(/[^\d]/g, '')) : null };
  });
  out.callout = callout ? callout.textContent.replace(/\s+/g, ' ').trim() : '';
  out.rows = [].slice.call(d.querySelectorAll('.hl-wire .hl-wire__row')).map(function (r) {
    var a = r.querySelector('a.hl-wire__item');
    return { kind: r.getAttribute('data-kind') || '', day: r.getAttribute('data-day') || '', href: a ? a.getAttribute('href') : '',
      id: r.getAttribute('id') || '' };
  });
  out.more = [].slice.call(d.querySelectorAll('a.hl-wire__more')).map(function (a) {
    var m = a.textContent.match(/See all\s+(\d+)/);
    return { href: a.getAttribute('href') || '', key: pageKeyOf(a.getAttribute('href')), n: m ? Number(m[1]) : null, text: a.textContent.trim() };
  });
  out.nkev = readStrip(d, 'hub-nkev-priority');
  out.cve = readStrip(d, 'hub-cve-picks');
  return out;
}

function readPages(JSDOM, htmls) {
  var problems = [];
  var docs = {};
  Object.keys(PAGE_PATHS).forEach(function (k) { docs[k] = new JSDOM(htmls[k] || '').window.document; });
  var nav = {}, sections = {}, strips = {};
  TAB_IDS.forEach(function (id) {
    nav[id] = readNav(docs[id]);
    sections[id] = readSection(docs[id], id, problems);
    if (!sections[id].present) problems.push(PAGE_PATHS[id] + ' has no #' + id + ' .hl-wtabs__sec section');
  });
  strips.vulns = readStrip(docs.vulns, 'vulns-priority');
  strips.cves = readStrip(docs.cves, 'cves-priority-picks');
  return { nav: nav, sections: sections, strips: strips, hub: readHub(docs.hub, htmls.hub), problems: problems };
}

/* How many of `rows` an AND of axes and a search term should leave, by the
   filter's own published rule (listing-filter.js: chips OR within an axis, axes
   AND, the term is a substring of "title|tags"). `want` is { axis: [values] }. */
function expectedCount(rows, want, term) {
  var t = String(term || '').trim().toLowerCase();
  return rows.filter(function (r) {
    var axesOk = Object.keys(want || {}).every(function (a) {
      var vals = want[a];
      return !vals.length || vals.some(function (v) { return r[a].indexOf(String(v).toLowerCase()) > -1; });
    });
    return axesOk && (!t || (r.title + '|' + r.tag.join('|')).indexOf(t) > -1);
  }).length;
}

module.exports = { build: build, headingToDay: headingToDay, readPages: readPages, readHub: readHub, readSection: readSection,
  pageKeyOf: pageKeyOf, expectedCount: expectedCount, TAB_IDS: TAB_IDS, PAGE_PATHS: PAGE_PATHS };
