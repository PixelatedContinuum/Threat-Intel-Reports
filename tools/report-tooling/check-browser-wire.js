#!/usr/bin/env node
'use strict';

/* Drives the Wire (the /wire/ hub and its three pages) in a real browser and asserts what jsdom cannot reach.

   The claim matrix carried "the Wire page renders and its links resolve" as
   NO GATE, with the note that it closes only with a real browser in the loop.
   This is that browser. It checks computed styles, real pointer input, and that
   the page transmits nothing while a reader filters it.

   Exit 0 PASS, 1 FAIL, 2 NOT CHECKED. A missing browser, an unreachable site or
   an absent dependency is NOT CHECKED with the reason named, never a pass.

   The Wire is a summary hub (/wire/) and three pages (/wire/headlines/, /wire/nkevs/, /wire/cves/) since
   T-1160; an old /wire/#vulns-style link forwards from the hub to its page and row (assets/js/wire-forward.js).

   Two modes, chosen by where the pages come from.

   LIVE (the default): fetch https://the-hunters-ledger.com/wire/headlines/ and its theme sheet, put the
   working tree's stylesheet and filter module on it (lib/wire-harness.js `build`) and drive that. It
   drives the Headlines page only: its first [data-filter-grid], whose published rows are filtered by the
   working tree's CSS and JS. It also fetches the live hub and the nKEVs and CVEs pages and reads the hub
   statically (count cards, explainer, headline cap, strips, See all buttons, weight, the forwarding
   script), each with a control. The browser-driven checks of the nKEVs and CVEs pages, the hub's clicks
   and the forwarding landings are BUILT mode's. A page that cannot be fetched (before go-live the three
   child pages are not there yet) is NOT CHECKED naming it, never a pass.

   BUILT (HL_SITE_DIR, or an http:// HL_SITE_BASE): drive a finished Jekyll `_site` exactly as built, with
   nothing substituted and nothing proxied: the hub and the three pages, one fresh load per check group.
   Every expected count is read from the static HTML (`readPages`), so the browser's filtering is asserted
   against the markup the server sent, not against itself. Third-party https requests the page makes
   (analytics, a signup form) are blocked and counted, so the verdict never depends on someone else's
   server being up.

   BUILT checks print their denominator, [n=...], and a check whose denominator is zero is NOT CHECKED,
   never a PASS. A LIVE check that is a property of one element (is the control painted, is the console
   clean) prints [no denominator]; LIVE checks that count rows carry their [n=...] too. In both modes the
   verdict is FAIL (exit 1) if any check FAILed, else NOT CHECKED (exit 2) if any could not run, else PASS
   (exit 0), from lib/gate-ledger.js; the LIVE empty-state branch and summary are lib/wire-live.js. Every
   row that a page defect can fail has a "control:" row beside it: the same verdict over a copy with one
   defect injected, which must FAIL, or the row reads nothing.

   Run: node check-browser-wire.js [--shots <dir>]
   Env: HL_CHROME     path to a Chrome/Chromium binary
        HL_SITE_BASE  defaults to https://the-hunters-ledger.com; an http://127.0.0.1:PORT
                      (or localhost) base selects BUILT mode against a server you started
        HL_SITE_DIR   a built _site directory; the gate serves it itself (BUILT mode)
   e.g. HL_SITE_DIR=/path/to/_site node check-browser-wire.js */

var path = require('node:path');
var fs = require('node:fs');
var https = require('node:https');
var http = require('node:http');

var ROOT = path.join(__dirname, '..', '..');
var BASE = (process.env.HL_SITE_BASE || 'https://the-hunters-ledger.com').replace(/\/+$/, '');
var SITE_DIR = process.env.HL_SITE_DIR || '';
var BUILT_MODE = !!SITE_DIR || /^http:\/\//i.test(BASE);

var shotsDir = null;
var ai = process.argv.indexOf('--shots');
if (ai > -1 && process.argv[ai + 1]) shotsDir = process.argv[ai + 1];

function notChecked(reason) {
  console.log('NOT CHECKED  ' + reason);
  process.exit(2);
}

var CDP, HARNESS, WIREHUB, SERVER, JSDOM;
try {
  CDP = require('./lib/cdp.js');
  HARNESS = require('./lib/wire-harness.js');
  WIREHUB = require('./lib/wire-hub.js');
  SERVER = require('./lib/page-server.js');
  JSDOM = require('jsdom').JSDOM;
} catch (e) {
  notChecked(e.message + '. Run `npm ci` in tools/report-tooling, then re-run.');
}

var LABELS, EXPLAINER_END, HUB_PROBE, hubVerdicts, staticProbe, stripProbe, collapsedVerdict, revealedVerdict;
if (WIREHUB) {
  LABELS = WIREHUB.LABELS; EXPLAINER_END = WIREHUB.EXPLAINER_END; HUB_PROBE = WIREHUB.HUB_PROBE; hubVerdicts = WIREHUB.hubVerdicts;
  staticProbe = WIREHUB.staticProbe; stripProbe = WIREHUB.stripProbe; collapsedVerdict = WIREHUB.collapsedVerdict; revealedVerdict = WIREHUB.revealedVerdict;
}

function fetchText(url) {
  var get = /^http:/i.test(url) ? http.get : https.get;
  return new Promise(function (resolve, reject) {
    get(url, { headers: { 'user-agent': 'hl-browser-check' } }, function (res) {
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(url + ' returned HTTP ' + res.statusCode));
      }
      var b = '';
      res.setEncoding('utf8');
      res.on('data', function (d) { b += d; });
      res.on('end', function () { resolve(b); });
    }).on('error', reject);
  });
}

/* The harness is served over HTTP by lib/page-server.js rather than opened
   from file://, and that module carries the reasons. In short: under file:// the
   page's root-relative asset URLs resolve against the drive root and the font
   request fails CORS outright, filling the console with errors that say nothing
   about the site. This checker had its own copy of that server until the report
   checker needed the same thing; one definition of one rule. */

/* LIVE mode's checks go through the same ledger as BUILT mode (lib/gate-ledger.js), so its verdict is
   one rule in one place: FAIL outranks NOT CHECKED, and a check that could not run is never a FAIL.
   The empty-state branch and the summary line are lib/wire-live.js, so `npm test` proves them without
   a browser (test/browser-gate-wire-live.test.js). */
var WIRE_LIVE = require('./lib/wire-live.js');

var LIVE_LEDGER = null;   // runLive's ledger, kept at module scope so the outer catch counts the FAILs of the ledger the run really used (T-1073 r1 A1)
async function runLive() {
  var L = require('./lib/gate-ledger.js').makeLedger(function (l) { console.log(l); });
  LIVE_LEDGER = L;
  var liveChk = L.chk, livePlain = L.plain;
  var liveHtml, themeCss, liveHtmls = {};
  var livePages = HARNESS.PAGE_PATHS;
  try {
    liveHtml = await fetchText(BASE + livePages.headlines);
    liveHtmls.headlines = liveHtml;
    liveHtmls.hub = await fetchText(BASE + livePages.hub);
    liveHtmls.vulns = await fetchText(BASE + livePages.vulns);
    liveHtmls.cves = await fetchText(BASE + livePages.cves);
    themeCss = await fetchText(BASE + '/assets/css/main.css');
  } catch (e) {
    notChecked('could not fetch the live page or its theme stylesheet (' +
      e.message + '), so nothing was verified in a browser.');
  }

  var built;
  try {
    built = HARNESS.build(JSDOM, {
      liveHtml: liveHtml,
      themeCss: themeCss,
      customCss: fs.readFileSync(path.join(ROOT, 'assets', 'css', 'custom.scss'), 'utf8'),
      filterJs: fs.readFileSync(path.join(ROOT, 'assets', 'js', 'listing-filter.js'), 'utf8')
    });
  } catch (e) {
    notChecked('could not build the harness from the live page: ' + e.message);
  }

  /* Facts come from the corpus, never hardcoded, so this keeps working as the
     Wire rolls forward. The two that matter: a day with the most rows, and a
     day inside the window holding none. */
  var busiest = built.days.slice().sort(function (a, b) {
    return built.dayCounts[b] - built.dayCounts[a];
  })[0];
  var quiet = built.gaps[0] || null;
  var first = built.days[0];
  var last = built.days[built.days.length - 1];

  var srv = await SERVER.start({ '/wire/headlines/': built.html }, { root: ROOT, base: BASE });
  var origin = srv.origin;

  var page;
  try {
    page = await CDP.open(origin + '/wire/headlines/');
  } catch (e) {
    srv.close();
    if (e.notChecked) notChecked(e.message);
    throw e;
  }

  // Brand, not just the Chromium engine string. See check-browser-report.js.
  console.log('browser: ' + page.label);
  console.log('corpus:  ' + built.rows + ' rows over ' + built.days.length +
    ' days (' + first + ' .. ' + last + '), busiest ' + busiest + '=' +
    built.dayCounts[busiest] + ', quiet day ' + (quiet || 'none'));
  console.log('');

  try {
    liveChk('every row on the live page loaded',
      (await page.evaluate('document.querySelectorAll(".hl-wire__item").length')) === built.rows,
      built.rows, 'rows', built.rows + ' rows expected');

    /* The published template's own data-day, checked against the published
       page's own day headings. This is the only thing anywhere that sees the
       DEPLOYED template rather than the working tree, and a disagreement is the
       timezone split that carrying the day exists to prevent. Before the filter
       shipped, no row carried the attribute and this reports NOT CHECKED. */
    if (!built.deployed.carriedRows) {
      L.skipped('the published data-day agrees with the published day headings',
        'the published page carries no data-day yet, so there is nothing to compare against its ' +
        'headings; the working-tree source shape is covered by check-wire.js instead');
    } else {
      liveChk('the published data-day agrees with the published day headings',
        built.disagreements.length === 0,
        built.deployed.carriedRows, 'rows',
        built.disagreements.length ? built.disagreements.join('; ')
          : built.deployed.carriedRows + ' of ' + built.rows + ' rows, every one matching');
    }

    /* T-1160: the live hub and the other two pages, read as the server sent them. The same hubVerdicts the BUILT run puts to a rendered
       hub, here over the static markup (no browser reads them in this mode), each with a control that must fail. */
    var LF = HARNESS.readPages(JSDOM, liveHtmls);
    var LFACTS = { sections: LF.sections, strips: LF.strips, hub: LF.hub, headlineHrefs: LF.sections.headlines.rows.map(function (r) { return r.href; }) };
    var LV = hubVerdicts(staticProbe(LF.hub), LFACTS);
    var LIVE_ROWS = [
      ['cards', 'the live hub\'s three count cards link to the three pages and show each page\'s row count'],
      ['explainer', 'the live hub\'s explainer is the concise D8 text'],
      ['rows', 'the live hub lists at most ten headlines, each a row of /wire/headlines/'],
      ['order', 'the live hub puts research above news'],
      ['nkev', 'the live hub shows the full nKEV Priority strip'],
      ['cve', 'the live hub shows every CVE pick'],
      ['more', 'each live hub section ends in a "See all N" button'],
      ['light', 'the live hub is light (under 150 KB and 2,000 elements)']
    ];
    LIVE_ROWS.forEach(function (r) { liveChk(r[1], LV[r[0]].ok, LV[r[0]].n, LV[r[0]].unit, LV[r[0]].detail); });
    var liveCtl = [
      ['cards', 'a count card pointed at the wrong page', function (p) { p.cards[0].to = '/wire/cves/'; }],
      ['explainer', 'the closing sentence cut', function (p) { p.callout.text = p.callout.text.replace(EXPLAINER_END, ''); }],
      ['rows', 'twelve headlines', function (p) { for (var i = 0; i < 12; i++) p.rows.push(p.rows[0]); }],
      ['order', 'research below news', function (p) { p.rows[0].kind = 'news'; p.rows[p.rows.length - 1].kind = 'research'; }],
      ['nkev', 'the last Priority link removed', function (p) { p.nkevS.links.pop(); }],
      ['cve', 'the last pick removed', function (p) { p.cveS.links.pop(); }],
      ['more', 'a See all button pointed at the wrong page', function (p) { p.more[0].to = '/wire/cves/'; }],
      ['light', 'two thousand extra elements', function (p) { p.elements += 2100; }]
    ];
    liveCtl.forEach(function (c) {
      var p2 = staticProbe(LF.hub);
      c[2](p2);
      var v2 = hubVerdicts(p2, LFACTS)[c[0]];
      liveChk('control: ' + c[1] + ' fails the live hub ' + c[0] + ' check', !v2.ok, v2.n, v2.unit,
        v2.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + v2.detail.slice(0, 110));
    });
    var fwOk = /wire-forward\.js/.test(liveHtmls.hub);
    liveChk('the live hub loads wire-forward.js, so an old /wire/#vulns-style link forwards', fwOk, 1, 'hub pages', fwOk ? 'script tag present' : 'no wire-forward.js script on the hub');
    var fwCtl = /wire-forward\.js/.test(liveHtmls.hub.replace(/wire-forward\.js/g, 'x.js'));
    liveChk('control: a hub with the script tag removed fails the forwarding-script check', !fwCtl, 1, 'hub pages', fwCtl ? 'the control did NOT fail: this check reads nothing' : 'failed as designed');

    var errs = page.consoleErrors();
    livePlain('no script error blocked the filter module', errs.length === 0,
      errs.length ? errs.slice(0, 3).join(' | ') +
        (srv.misses.length ? '  [assets not served: ' + srv.misses.join(', ') + ']' : '')
        : 'clean console');

    // --- the control renders ---
    var di = await page.computed('[data-filter-date]',
      ['display', 'fontSize', 'colorScheme', 'backgroundColor']);
    livePlain('the date control renders with real geometry',
      !!di && di._present && di._w > 60 && di._h > 20,
      di && di._present ? di._w + 'x' + di._h + ', display=' + di.display : 'ELEMENT ABSENT');
    livePlain('the native picker glyph is legible on the dark field',
      di && di.colorScheme === 'dark', 'color-scheme = ' + (di && di.colorScheme));

    /* The `rem` trap. The theme sets body to 1.25em = 20px while `rem` resolves
       against the 16px root, so a rem-sized control renders 22% small. That gap
       exists only while the real theme sheet is in the cascade, so the baseline
       is proved first and reported NOT CHECKED rather than passed if it is not. */
    var bodyFs = parseFloat(await page.evaluate('getComputedStyle(document.body).fontSize'));
    /* T-0842 (card R8-07): the chip is the comparison's baseline, so probe for it before
       reading its computed style: a page with no topic chip (a redesign, or a corpus with
       no labels) is a page fact the run names as NOT CHECKED (the decision lives in
       lib/wire-live.js, the T-0632 pattern), never an evaluate throw into "FAIL gate
       crashed". */
    var chipPresent = await page.evaluate('!!document.querySelector(".hl-chip-btn")');
    if (!chipPresent) {
      WIRE_LIVE.chipAbsent(L);
    } else if (bodyFs < 19) {
      L.skipped('the date control is sized in em like its neighbours, not rem',
        'the rem trap needs the real theme cascade: body computed at ' + bodyFs + 'px, expected ' +
        '~20px, and em and rem coincide here, so this check could not tell them apart');
    } else {
      var chipFs = await page.evaluate(
        'getComputedStyle(document.querySelector(".hl-chip-btn")).fontSize');
      livePlain('the date control is sized in em like its neighbours, not rem',
        di.fontSize === chipFs,
        'date input ' + di.fontSize + ' vs topic chip ' + chipFs + ' on a ' + bodyFs +
        'px body (the rem path would give 12.8px)');
    }

    /* `display: flex` on the row sets display on its children and overrides the
       `display: none` that the hidden attribute relies on, so a "hidden" control
       in a flex row is plainly visible without an explicit [hidden] rule. */
    var clr = await page.computed('[data-filter-date-clear]', ['display']);
    livePlain('the clear-date control is truly invisible before a date is picked',
      clr._present && clr.display === 'none' && clr._w === 0,
      'display=' + clr.display + ', box ' + clr._w + 'x' + clr._h);

    /* T-0913 A8: which of the controls the probes below read are on the page at all (lib/wire-live.js): a missing one is a named
       NOT CHECKED row for the check that needed it, never an evaluate throw into "FAIL gate crashed". */
    var pres = await WIRE_LIVE.probeControls(page);
    if (WIRE_LIVE.need(L, pres, 'date', 'min and max bound the input to the real corpus')) {
      var mm = await page.json('(function(){var e=document.querySelector("[data-filter-date]");' +
        'return {min:e.getAttribute("min"),max:e.getAttribute("max")};})()');
      livePlain('min and max bound the input to the real corpus',
        mm.min === first && mm.max === last, JSON.stringify(mm));
    }

    // --- filtering ---
    // Everything requested up to here is page load; anything after is not.
    var baseline = page.networkUrls().length;

    async function setDate(v) {
      if (!pres.date) return;   /* the dependent checks below record their own NOT CHECKED (T-0913 A8) */
      await page.evaluate('(function(){var e=document.querySelector("[data-filter-date]");' +
        'e.value=' + JSON.stringify(v) + ';e.dispatchEvent(new Event("change",{bubbles:true}));})()');
      await CDP.sleep(150);
    }

    await setDate(busiest);
    var rBusy = await page.visibleCount('.hl-wire__item');
    var dBusy = await page.visibleCount('[data-filter-group]');
    liveChk('picking the busiest day shows exactly its rows under one heading',
      rBusy === built.dayCounts[busiest] && dBusy === 1,
      built.dayCounts[busiest], 'rows',
      rBusy + ' rows under ' + dBusy + ' heading (expected ' + built.dayCounts[busiest] + ' under 1)');

    if (WIRE_LIVE.need(L, pres, 'count', 'the count line reports the narrowing')) {
      var cnt = await page.evaluate('document.querySelector("[data-filter-count]").textContent');
      livePlain('the count line reports the narrowing',
        cnt === 'Showing ' + built.dayCounts[busiest] + ' of ' + built.rows, '"' + cnt + '"');
    }

    var clr2 = await page.computed('[data-filter-date-clear]', ['display']);
    livePlain('the clear-date control appears once a date is set',
      clr2.display !== 'none' && clr2._w > 20, 'display=' + clr2.display + ' width=' + clr2._w);

    // A real pointer press and release, not el.click().
    if (pres.clear) await page.click('[data-filter-date-clear]');
    var rAll = await page.visibleCount('.hl-wire__item');
    var dAll = await page.visibleCount('[data-filter-group]');
    if (WIRE_LIVE.need(L, pres, 'date', 'a real pointer click on Clear date restores every row')) {
      var val = await page.evaluate('document.querySelector("[data-filter-date]").value');
      liveChk('a real pointer click on Clear date restores every row',
        rAll === built.rows && dAll === built.days.length && val === '',
        built.rows, 'rows',
        rAll + ' rows, ' + dAll + ' headings, input value "' + val + '"');
    }

    // --- the two empty states ---
    /* The no-quiet-day decision lives in lib/wire-live.js, not inline here, so a unit test can prove
       that a LIVE run whose corpus has no empty day is NOT CHECKED (exit 2) and not FAIL (exit 1). */
    var qm = null;
    var emptyOk = WIRE_LIVE.need(L, pres, 'empty', 'a quiet day inside the window says so and names the date');
    if (emptyOk && quiet) {
      await setDate(quiet);
      qm = await page.evaluate('document.querySelector("[data-filter-empty-msg]").textContent');
    }
    if (emptyOk) WIRE_LIVE.quietDay(L, quiet, qm);

    await setDate('2020-01-05');
    if (WIRE_LIVE.need(L, pres, 'empty', 'a date outside the window states the real bounds instead')) {
      var om = await page.evaluate('document.querySelector("[data-filter-empty-msg]").textContent');
      livePlain('a date outside the window states the real bounds instead',
        /outside the window/.test(om), om);
    }

    /* The date must not be blamed for another filter's emptiness. A day holding
       headlines that a topic chip removed is not a quiet day, and saying so is
       false. Found by looking at a screenshot after every other check passed. */
    var withTag = built.days.filter(function (d) { return built.dayCounts[d] > 0; })[0];
    await setDate(withTag);
    var notQuietName = 'a day with headlines is not called quiet when another filter emptied it';
    if (WIRE_LIVE.need(L, pres, 'search', notQuietName) && WIRE_LIVE.need(L, pres, 'empty', notQuietName)) {
      await page.evaluate('(function(){var s=document.querySelector(".hl-filter__search");' +
        's.value="zzz-no-such-headline";s.dispatchEvent(new Event("input",{bubbles:true}));})()');
      await CDP.sleep(150);
      var fm = await page.evaluate('document.querySelector("[data-filter-empty-msg]").textContent');
      livePlain(notQuietName,
        !/quiet/.test(fm) && /No headlines match that filter/.test(fm),
        withTag + ' holds ' + built.dayCounts[withTag] + ' headlines. message: "' + fm + '"');
    }

    /* --- privacy ---
       The claim is that filtering transmits nothing, not that the page loads no
       assets. So the baseline is everything requested up to the first filter
       interaction, and anything after it is a real transmission. */
    var after = page.networkUrls().slice(baseline).filter(function (u) {
      return u.indexOf('data:') !== 0;
    });
    livePlain('nothing was transmitted while the reader filtered',
      after.length === 0,
      after.length ? after.slice(0, 5).join(', ') :
        'none, against ' + baseline + ' asset requests at page load');

    if (shotsDir) {
      fs.mkdirSync(shotsDir, { recursive: true });
      await page.evaluate('document.querySelector("[data-filter-reset]").click()');
      await setDate(busiest);
      await page.evaluate('window.scrollTo(0,0)');
      await CDP.sleep(400);
      console.log('   shot  ' + await page.screenshot(path.join(shotsDir, 'wire-date-day.png')));
      if (quiet) {
        await setDate(quiet);
        await page.evaluate('window.scrollTo(0,0)');
        await CDP.sleep(400);
        console.log('   shot  ' + await page.screenshot(path.join(shotsDir, 'wire-date-quiet.png')));
      }
    }
  } finally {
    page.close();
    srv.close();
  }

  process.exit(WIRE_LIVE.finish(L, function (l) { console.log(l); }));
}


/* ======================================================================
   BUILT mode: the Wire hub and its three pages, driven as built.
   ====================================================================== */

var LEDGER = require('./lib/gate-ledger.js').makeLedger(function (l) { console.log(l); });   // chk / skipped / verdict: see lib/gate-ledger.js (a zero denominator is NOT CHECKED, not FAIL)
var checks = LEDGER.checks, chk = LEDGER.chk;

/* A control inside a CLOSED fold is not a target a reader can press. A closed <details> (the batch folds, _includes/wire-fold.html) still
   reports a box for its contents, at the position they would have if it were open, but paints none of it: the click point then holds
   whatever row really sits there ("would land on DIV.hl-vuln", the target "covered"), or nothing at all when the phantom box is below the
   fold of the viewport and scrollIntoView does not move (T-1171; T-1169 and T-1108 logs). Which control the gate meets first depends on the
   data (a day whose first rows are one source's batch), so the row passed on one day's data and failed on the next. REACHABLE_JS is the page-side
   predicate "this element is not in the content of a closed <details>" (a <summary> is the closed details' own face, so it is reachable);
   a control that is REAL but covered by something else is deliberately NOT skipped: that is the defect the click's landing check exists to find. */
var REACHABLE_JS = 'function(e){for(var a=e.parentElement;a;a=a.parentElement){if(a.tagName==="DETAILS"&&!a.open){var f=a.querySelector(":scope>summary");if(!(f&&f.contains(e)))return false}}return true}';

/* A step that threw (an element the page was meant to have is not there) is a FAIL of that step,
   not the end of the run: the gate keeps going and says what it could not do. A browser that died
   (e.notChecked) is not the page's fault and still ends the run as NOT CHECKED. */
function aborted(step, e) {
  if (e && e.notChecked) throw e;
  chk(step + ' ran to the end', false, 1, 'steps', 'aborted: ' + String(e && e.message).replace(/\s+/g, ' ').slice(0, 260));
}
var skipped = LEDGER.skipped;

// "rgb(1, 2, 3)" and "color(srgb 0.1 0.2 0.3)" both come out of getComputedStyle; read either as 0-255.
function parseColor(c) {
  var m = String(c).match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/);
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3])];
  m = String(c).match(/^color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/);
  if (m) return [Number(m[1]) * 255, Number(m[2]) * 255, Number(m[3]) * 255];
  return null;
}

/* Painted elements that reach past the viewport with no scroll or clip box
   between them and <body>. `html { overflow-x: clip }` hides a too-wide element
   from scrollWidth, so scrollWidth alone cannot be the test (see
   check-browser-report.js OVERFLOW_EXPR, whose test this is). Returns how many
   painted elements were examined, so a page that painted nothing is not clean. */
var OVERFLOW_JS = '(function(){var de=document.documentElement,client=de.clientWidth;' +
  'window.scrollTo(9999,window.scrollY);var sx=Math.round(window.scrollX);window.scrollTo(0,window.scrollY);' +
  'var escaped=[],painted=0,all=document.body.querySelectorAll("*");' +
  'for(var i=0;i<all.length;i++){var e=all[i],r=e.getBoundingClientRect();if(r.width<=0&&r.height<=0)continue;painted++;' +
  'if(r.right<=client+1&&r.left>=-1)continue;var a=e.parentElement,clipped=false;' +
  'while(a&&a!==document.body){var c=getComputedStyle(a);if(/auto|scroll|hidden|clip/.test(c.overflowX)){clipped=true;break}a=a.parentElement}' +
  'if(!clipped)escaped.push(e.tagName+"."+String(e.className||"").slice(0,40)+" "+Math.round(r.left)+".."+Math.round(r.right));}' +
  'return {client:client,scrollX:sx,painted:painted,escaped:escaped.length,first:escaped.slice(0,3)};})()';

async function runBuilt() {
  var srv = null, origin;
  if (SITE_DIR) {
    try { srv = await SERVER.startDir(SITE_DIR); }
    catch (e) { notChecked(e.message); }
    origin = srv.origin;
  } else {
    origin = BASE;
  }

  /* The hub and its three pages. A page that cannot be fetched is a page nobody read: NOT CHECKED naming it, exit 2,
     never a pass over the pages that did load. */
  var PG = HARNESS.PAGE_PATHS;
  var htmls = {};
  var pageKeys = Object.keys(PG);
  for (var fi = 0; fi < pageKeys.length; fi++) {
    try { htmls[pageKeys[fi]] = await fetchText(origin + PG[pageKeys[fi]]); }
    catch (e) {
      if (srv) srv.close();
      notChecked('could not fetch ' + origin + PG[pageKeys[fi]] + ' (' + e.message + '), so nothing was verified in a browser.');
    }
  }
  var facts;
  try { facts = HARNESS.readPages(JSDOM, htmls); }
  catch (e) { if (srv) srv.close(); notChecked('could not read the pages: ' + e.message); }

  var page;
  try { page = await CDP.open('about:blank', { settle: 50 }); }
  catch (e) {
    if (srv) srv.close();
    if (e.notChecked) notChecked(e.message);
    throw e;
  }
  var ev = page.evaluate;
  function sleep(ms) { return CDP.sleep(ms); }
  async function until(expr, ms) {
    var end = Date.now() + (ms || 8000);
    for (;;) {
      if (await ev(expr)) return true;
      if (Date.now() > end) return false;
      await sleep(100);
    }
  }
  async function setViewport(w, h) {
    await page.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
    await page.send('Emulation.setTouchEmulationEnabled', { enabled: w < 1024, maxTouchPoints: 5 });
    await sleep(150);
  }

  var S = facts.sections;
  var ids = HARNESS.TAB_IDS;
  var labels = LABELS;
  /* T-1169: what each count-strip tile is captioned (the CVEs tile reads "Significant new CVEs"). */
  var tileCap = { headlines: 'Headlines', vulns: 'nKEVs', cves: 'Significant new CVEs' };
  var F = { sections: S, strips: facts.strips, hub: facts.hub, headlineHrefs: S.headlines.rows.map(function (r) { return r.href; }) };
  var COUNT_READY = '!!document.querySelector("[data-filter-count]")&&/^Showing /.test(document.querySelector("[data-filter-count]").textContent)';
  /* The count line is how a page says its filter module started. The first time it never shows, the modules are dead on this build and
     the "filter modules started" row says so; every later wait for it is then short, so a broken build fails in minutes rather than
     spending 15 seconds on each of the ~60 page loads. */
  var countWait = 15000;
  var waitCount = async function () {
    var ok = await until(COUNT_READY, countWait);
    if (!ok) countWait = 800;
    return ok;
  };

  try {
    /* Third-party https is cut off before the page loads. The pages ask for
       analytics and a signup form; whether those answer says nothing about the
       Wire, and a gate that waited on them would pass or fail with the weather. */
    await page.send('Network.setBlockedURLs', { urls: ['https://*', 'wss://*'] });
    await setViewport(1440, 900);

    console.log('browser: ' + page.label);
    console.log('site:    ' + (SITE_DIR ? 'HL_SITE_DIR ' + path.resolve(SITE_DIR) : origin) + '  (BUILT mode, nothing substituted)');
    console.log('corpus:  ' + ids.map(function (i) { return labels[i] + ' ' + S[i].rows.length; }).join(', ') +
      ' rows; ' + ids.map(function (i) { return S[i].days.length; }).join('/') + ' days; hub ' + facts.hub.bytes + ' bytes, ' + facts.hub.rows.length + ' headlines');
    console.log('');

    var shown = function (id) {
      return ev('(function(){var e=document.getElementById(' + JSON.stringify(id) + ');if(!e)return false;' +
        'var r=e.getBoundingClientRect();return getComputedStyle(e).display!=="none"&&r.width>0&&r.height>0;})()');
    };
    var txt = function (sel) { return ev('(document.querySelector(' + JSON.stringify(sel) + ')||{}).textContent||""'); };
    var vis = function (sel) { return page.visibleCount(sel); };
    // Always from a blank page, so a same-URL or hash-only navigation can never stand in for a fresh load.
    var visit = async function (key, suffix) {
      await page.send('Page.navigate', { url: 'about:blank' });
      await page.send('Page.navigate', { url: origin + PG[key] + (suffix || '') });
      if (key === 'hub') await until('document.readyState==="complete"', 10000);
      else await waitCount();
      await sleep(250);
    };
    var shot = async function (name) {
      if (!shotsDir) return;
      fs.mkdirSync(shotsDir, { recursive: true });
      await sleep(250);
      console.log('   shot  ' + await page.screenshot(path.join(shotsDir, name + '.png')));
    };
    // A real press-and-release on one filter chip, found by what it filters rather than its position.
    async function clickChip(sec, axis, value) {
      var found = await ev('(function(){var bs=document.querySelectorAll("#' + sec + ' [data-listing-filter] .hl-chip-btn");' +
        'for(var i=0;i<bs.length;i++){var v=bs[i].getAttribute("data-' + axis + '");' +
        'if(v!==null&&v.toLowerCase()===' + JSON.stringify(value) + '){bs[i].setAttribute("data-hlgate","1");return true}}return false})()');
      if (!found) return false;
      await page.click('[data-hlgate="1"]');
      await ev('(function(){var e=document.querySelector("[data-hlgate]");if(e)e.removeAttribute("data-hlgate")})()');
      await sleep(250);
      return true;
    }
    async function setSearch(sec, v) {
      await ev('(function(){var s=document.querySelector("#' + sec + ' .hl-filter__search");s.value=' + JSON.stringify(v) +
        ';s.dispatchEvent(new Event("input",{bubbles:true}))})()');
      await sleep(250);
    }
    // A real click on whatever `sel` finds first, then wait for the browser to be at `pathname` with its page ready.
    async function clickTo(sel, pathname, key) {
      await ev('(function(){var e=document.querySelector(' + JSON.stringify(sel) + ');if(e)e.setAttribute("data-hlgate","1")})()');
      await page.click('[data-hlgate="1"]');
      var there = await until('location.pathname===' + JSON.stringify(pathname), 10000);
      if (there) {
        if (key === 'hub') await until('document.readyState==="complete"', 10000); else await waitCount();
        await sleep(300);
      }
      return there;
    }

    /* ---- 1. the pages' structure, as sent ---- */
    var navBad = [], navNames = [];
    ids.forEach(function (i) {
      var nv = facts.nav[i];
      if (!S[i].present || nv.length !== 3 || nv.map(function (t) { return t.key; }).join() !== ids.join() ||
          nv.filter(function (t) { return t.current; }).map(function (t) { return t.key; }).join() !== i) {
        navBad.push(PG[i] + ' (nav ' + nv.map(function (t) { return t.key + (t.current ? '*' : ''); }).join('/') + ', section ' + (S[i].present ? 'present' : 'ABSENT') + ')');
      }
      navNames.push(nv.map(function (t) { return t.label; }).join());
    });
    chk('each of the three pages holds the section it names, and carries the Wire count strip linking all three pages with its own tile current',
      navBad.length === 0 && facts.problems.length === 0, ids.length, 'pages',
      ids.map(function (i) { return PG[i] + ' #' + i; }).join(', ') + (navBad.length ? '  BAD: ' + navBad.join('; ') : '') +
        (facts.problems.length ? '  PROBLEMS: ' + facts.problems.join('; ') : ''));

    chk('the nav tiles are captioned Headlines, nKEVs and Significant new CVEs on every page',
      navNames.every(function (n) { return n === 'Headlines,nKEVs,Significant new CVEs'; }), ids.length * 3, 'nav links', 'found: ' + navNames.join(' | '));

    var empties = ids.filter(function (i) { return !S[i].rows.length; });
    chk('every page section holds rows',
      empties.length === 0, ids.length, 'page sections',
      ids.map(function (i) { return i + '=' + S[i].rows.length; }).join(', ') + (empties.length ? '  EMPTY: ' + empties.join(', ') : ''));

    var wantN = {
      headlines: S.headlines.rows.filter(function (r) { return r.kind.indexOf('vuln') < 0; }).length,
      vulns: S.vulns.rows.length, cves: S.cves.rows.length
    };
    var badgeBad = [];
    ids.forEach(function (pg) {
      facts.nav[pg].forEach(function (t) { if (t.count !== wantN[t.key]) badgeBad.push(PG[pg] + ' ' + t.label + ' badge ' + t.count + ' != ' + wantN[t.key]); });
    });
    chk('each nav badge, on every page, counts its page\'s rows (Headlines excludes the vuln digest rows)',
      badgeBad.length === 0, ids.length * 3, 'nav badges',
      ids.map(function (i) { return labels[i] + ' ' + wantN[i]; }).join(', ') + (badgeBad.length ? '  MISMATCH: ' + badgeBad.join('; ') : ''));

    var dis = [];
    ids.forEach(function (i) { dis = dis.concat(S[i].disagreements); });
    var dayRows = ids.reduce(function (a, i) { return a + S[i].rows.length; }, 0);
    chk('every row\'s data-day agrees with the day heading it sits under',
      dis.length === 0, dayRows, 'rows', dis.length ? dis.join('; ') : 'all three pages');

    /* ---- 2. what loaded: each page once, fresh, at 1440 ---- */
    var loadedN = {}, firstShown = {}, lines = {}, barCounts = {}, navTuples = {};
    for (var li = 0; li < ids.length; li++) {
      var id0 = ids[li];
      await visit(id0);
      barCounts[id0] = await ev('document.querySelectorAll("[data-filter-count]").length');
      lines[id0] = await txt('#' + id0 + ' [data-filter-count]');
      loadedN[id0] = S[id0].itemSel ? await ev('document.querySelectorAll(' + JSON.stringify('#' + id0 + ' ' + S[id0].itemSel) + ').length') : 0;
      firstShown[id0] = { own: await shown(id0), hash: await ev('location.hash'),
        others: await ev('[' + ids.filter(function (k) { return k !== id0; }).map(function (k) { return JSON.stringify(k); }).join() + '].filter(function(k){return !!document.getElementById(k)}).length') };
    }
    var upBad = ids.filter(function (i) { return barCounts[i] !== 1 || !/^Showing \d+ of \d+$/.test(lines[i]); });
    chk('the filter modules started (each of the three pages prints one count line)', upBad.length === 0,
      ids.reduce(function (a, i) { return a + barCounts[i]; }, 0), 'count lines',
      ids.map(function (i) { return PG[i] + ' ' + barCounts[i] + ' "' + lines[i] + '"'; }).join('; ') + '; each must read "Showing N of M"');

    var loadBad = ids.filter(function (i) { return loadedN[i] !== S[i].rows.length; });
    chk('every row the server sent is in the browser\'s DOM',
      loadBad.length === 0, dayRows, 'rows', ids.map(function (i) { return i + ' ' + loadedN[i] + '/' + S[i].rows.length; }).join(', '));

    // The hub is part of what loaded: it must start, and carry no filter bar of its own.
    await visit('hub');
    var details = page.consoleErrorDetails();
    // Third-party requests the gate itself cut off (blockedReason "inspector"): counted and named, not an error.
    var external = page.networkFailures().filter(function (f) { return f.blockedReason === 'inspector'; });
    var otherFail = page.networkFailures().filter(function (f) { return f.blockedReason !== 'inspector'; });
    var errs = details.map(function (d) { return d.text + (d.url ? ' @ ' + d.url : ''); })
      .concat(otherFail.map(function (f) { return 'request failed: ' + f.url + ' ' + f.errorText; }));
    var local404 = srv ? srv.misses.slice() : [];
    chk('no script error and no missing asset on the hub or the three pages', errs.length === 0 && local404.length === 0,
      page.networkUrls().length, 'requests',
      errs.length || local404.length ? errs.slice(0, 3).join(' | ') + (local404.length ? '  [404: ' + local404.slice(0, 5).join(', ') + ']' : '')
        : 'clean console; ' + external.length + ' third-party request(s) blocked by the gate and not counted as errors (' +
          external.map(function (f) { return f.url.replace(/^https?:\/\/([^/]+).*$/, '$1'); }).join(', ') + ')');

    var landIn = function (id) {
      return page.json('(function(){var e=document.getElementById(' + JSON.stringify(id) + ');if(!e)return {exists:false};var r=e.getBoundingClientRect();' +
        'return {exists:true,shown:getComputedStyle(e).display!=="none"&&r.width>0&&r.height>0,top:Math.round(r.top),h:Math.round(r.height),vh:innerHeight}})()');
    };
    /* "In view": the row is displayed and its box overlaps the viewport. Not "its top edge is at the top": a row's Details panel opens when it is the
       target, and rows above it change height as the browser lays the page out, so a far row's top can sit hundreds of pixels above the fold (measured
       2026-12-07, and the same on the old single page); the offset is printed in the detail of every landing so that drift is visible, and a
       row that is off the screen altogether, or absent, still fails. */
    var inView = function (e) { return e.exists && e.shown && e.top < e.vh && e.top + e.h > 0; };

    // Every link to a row, of the three kinds the gate follows, leaves one sample here; one row at the end asks whether the row was brought into view.
    var viewSamples = [];
    var sampleView = function (what, el) { viewSamples.push({ what: what, el: el }); };

    /* ---- 2b. the hub (T-1160 D2 to D8, C1, C2) ---- */
    try {
    var hubProbe = async function () { return page.json(HUB_PROBE); };
    var HV = hubVerdicts(await hubProbe(), F);
    chk('the hub\'s three count cards link to /wire/headlines/, /wire/nkevs/ and /wire/cves/ and show each page\'s row count', HV.cards.ok, HV.cards.n, HV.cards.unit, HV.cards.detail);
    chk('the hub\'s explainer is the concise D8 text: names the three pages, ends with the sentence that each page explains its own picking, and is not long', HV.explainer.ok, HV.explainer.n, HV.explainer.unit, HV.explainer.detail);
    chk('the hub lists at most ten of today\'s headlines, each one a row of /wire/headlines/', HV.rows.ok, HV.rows.n, HV.rows.unit, HV.rows.detail);
    chk('the hub puts research above news', HV.order.ok, HV.order.n, HV.order.unit, HV.order.detail);
    chk('the hub shows the full nKEV Priority strip, every link naming a row of /wire/nkevs/', HV.nkev.ok, HV.nkev.n, HV.nkev.unit, HV.nkev.detail);
    chk('the hub shows every CVE pick, every link naming a row of /wire/cves/', HV.cve.ok, HV.cve.n, HV.cve.unit, HV.cve.detail);
    chk('each hub section ends in a "See all N" button naming its page and its row count', HV.more.ok, HV.more.n, HV.more.unit, HV.more.detail);
    chk('the hub is light: under 150 KB sent and 2,000 elements (C2)', HV.light.ok, HV.light.n, HV.light.unit, HV.light.detail);
    await shot('wire-hub-1440-top');

    /* controls: the same verdict over a hub with one defect injected; each must FAIL, or the row reads nothing. */
    var HUB_CONTROLS = [
      ['cards', 'a count card pointed at the wrong page', 'document.querySelector(".hl-d-kpis a.hl-d-kpi").setAttribute("href","/wire/cves/")'],
      ['explainer', 'the closing sentence cut from the explainer', 'var c=document.querySelector(".hl-wire__callout");c.textContent=c.textContent.replace(' + JSON.stringify(EXPLAINER_END) + ',"")'],
      ['rows', 'twelve headlines instead of ten', 'var l=document.querySelector(".hl-wire .hl-wire__row");for(var i=0;i<12;i++)l.parentNode.appendChild(l.cloneNode(true))'],
      ['order', 'a research row placed below the news rows', 'var r=document.querySelectorAll(".hl-wire .hl-wire__row");r[0].setAttribute("data-kind","news");r[r.length-1].setAttribute("data-kind","research")'],
      ['nkev', 'the last Priority link removed from the strip', 'var s=document.getElementById("hub-nkev-priority").querySelectorAll(".hl-pstrip__list li");s[s.length-1].remove()'],
      ['cve', 'the last CVE pick removed from the strip', 'var s=document.getElementById("hub-cve-picks").querySelectorAll(".hl-pstrip__list li");s[s.length-1].remove()'],
      ['more', 'a See all button pointed at the wrong page', 'document.querySelector("a.hl-wire__more").setAttribute("href","/wire/cves/")'],
      ['light', 'two thousand extra elements', 'for(var i=0;i<2100;i++)document.body.appendChild(document.createElement("i"))']
    ];
    var HUB_ROW = { cards: 'count-cards', explainer: 'explainer', rows: 'headlines', order: 'research-above-news', nkev: 'nKEV strip', cve: 'CVE picks', more: 'See all', light: 'weight' };
    for (var hci = 0; hci < HUB_CONTROLS.length; hci++) {
      await visit('hub');
      await ev('(function(){' + HUB_CONTROLS[hci][2] + '})()');
      var hv = hubVerdicts(await hubProbe(), F)[HUB_CONTROLS[hci][0]];
      chk('control: ' + HUB_CONTROLS[hci][1] + ' fails the hub ' + HUB_ROW[HUB_CONTROLS[hci][0]] + ' check', !hv.ok, hv.n, hv.unit,
        hv.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + hv.detail.slice(0, 110));
    }

    // Real clicks: each card and each See all button lands on its page; a strip link lands on its row, in view.
    var hubNav = [['headlines', '.hl-d-kpis a.hl-d-kpi[href$="/wire/headlines/"]', 'a count card'], ['vulns', '.hl-d-kpis a.hl-d-kpi[href$="/wire/nkevs/"]', 'a count card'], ['cves', '.hl-d-kpis a.hl-d-kpi[href$="/wire/cves/"]', 'a count card'],
      ['headlines', 'a.hl-wire__more[href$="/wire/headlines/"]', 'the See all button'], ['vulns', 'a.hl-wire__more[href$="/wire/nkevs/"]', 'the See all button'], ['cves', 'a.hl-wire__more[href$="/wire/cves/"]', 'the See all button']];
    var hubClickBad = [];
    for (var hn = 0; hn < hubNav.length; hn++) {
      await visit('hub');
      var landed = await clickTo(hubNav[hn][1], PG[hubNav[hn][0]], hubNav[hn][0]);
      if (!landed || !(await shown(hubNav[hn][0]))) hubClickBad.push(hubNav[hn][2] + ' for ' + hubNav[hn][0]);
    }
    chk('a real click on each hub count card and each See all button lands on its page, with that page\'s section shown',
      hubClickBad.length === 0, hubNav.length, 'clicks', hubClickBad.length ? 'did not land: ' + hubClickBad.join(', ') : hubNav.length + ' clicks landed');

    var stripLand = [['vulns', 'hub-nkev-priority', facts.hub.nkev && facts.hub.nkev.links[0]], ['cves', 'hub-cve-picks', facts.hub.cve && facts.hub.cve.links[0]]];
    var stripBad = [], stripN = 0, stripTops = [];
    for (var sl = 0; sl < stripLand.length; sl++) {
      if (!stripLand[sl][2]) continue;
      stripN++;
      await visit('hub');
      var want = stripLand[sl][2].split('#');
      var ok2 = await clickTo('#' + stripLand[sl][1] + ' .hl-pstrip__list a', want[0], stripLand[sl][0]);
      await sleep(2800);   // the strip link re-lands on its row for up to two seconds (wire-chips.js)
      var at = ok2 ? await landIn(want[1]) : { exists: false };
      stripTops.push(at.exists ? at.top : 'none');
      sampleView('hub strip link ' + stripLand[sl][2], at);
      if (!ok2 || !at.exists || !at.shown) stripBad.push(stripLand[sl][1] + ' -> ' + stripLand[sl][2] + ' ' + JSON.stringify(at));
    }
    chk('a real click on the first link of each hub strip lands on its page, and the row it names is there and displayed',
      stripBad.length === 0, stripN, 'strip links', stripBad.length ? 'missed: ' + stripBad.join('; ') : stripLand.map(function (s, i) { return s[2] + ' (top ' + stripTops[i] + 'px)'; }).join(', '));
    } catch (e) { aborted('the hub checks', e); }

    /* ---- 3. the pages' own state and the nav between them ---- */
    /* T-1169: the nav is the count strip's three links (.hl-d-kpis--wire), not the old tab row. */
    var tabSel = { headlines: '.hl-d-kpis--wire a.hl-d-kpi[href*="/wire/headlines/"]', vulns: '.hl-d-kpis--wire a.hl-d-kpi[href*="/wire/nkevs/"]', cves: '.hl-d-kpis--wire a.hl-d-kpi[href*="/wire/cves/"]' };
    var afterLoadBad = ids.filter(function (i) { return !(firstShown[i].own && firstShown[i].others === 0 && firstShown[i].hash === ''); });
    chk('each page opens with no hash showing its own section, and carries none of the other two',
      afterLoadBad.length === 0, ids.length, 'pages', JSON.stringify(firstShown));

    try {
    var styleTuple = function () {
      return page.json('[].map.call(document.querySelectorAll(".hl-d-kpis--wire a.hl-d-kpi"),function(a){var c=getComputedStyle(a);' +
        'return c.backgroundColor+"|"+c.boxShadow+"|"+c.color})');
    };
    await visit('headlines');
    var order = ['vulns', 'cves', 'headlines'];
    for (var ti = 0; ti < order.length; ti++) {
      var tid = order[ti];
      var there = await clickTo(tabSel[tid], PG[tid], tid);
      var st = { own: await shown(tid), others: await ev('[' + ids.filter(function (k) { return k !== tid; }).map(function (k) { return JSON.stringify(k); }).join() + '].filter(function(k){return !!document.getElementById(k)}).length') };
      var cur = await ev('[].filter.call(document.querySelectorAll(".hl-d-kpis--wire a.hl-d-kpi"),function(a){return a.getAttribute("aria-current")==="page"}).map(function(a){return a.querySelector(".hl-d-kpi__cap").textContent}).join()');
      chk('a real click on the ' + labels[tid] + ' link in the nav lands on ' + PG[tid] + ', shows #' + tid + ', drops the other two sections and marks that link current',
        there && st.own && st.others === 0 && cur === tileCap[tid], ids.length, 'pages',
        'landed ' + there + ', ' + JSON.stringify(st) + ', current link "' + cur + '"');
      var tup = await styleTuple();
      var ci = ids.indexOf(tid);
      var others = tup.filter(function (_, k) { return k !== ci; });
      chk('the ' + labels[tid] + ' link, once current, is styled apart from the two others',
        tup[ci] !== others[0] && tup[ci] !== others[1], tup.length, 'nav links', 'selected: ' + tup[ci].slice(0, 90));
      await shot('wire-' + tid + '-landed-by-nav');
    }

    /* A day or a row anchor opens its page at that row: the old :target tab switch is gone, so what is left to prove is that
       the anchor exists on the page the link names and the browser brings it into view. Run from a blank page each time. */
    var deep = [];
    if (S.headlines.rows[0] && S.headlines.rows[0].id) deep.push(['headlines', S.headlines.rows[0].id]);
    if (S.vulns.rows[0]) deep.push(['vulns', S.vulns.rows[0].id]);
    if (S.cves.rows[0]) deep.push(['cves', S.cves.rows[0].id]);
    if (S.vulns.rows.length > 2) deep.push(['vulns', S.vulns.rows[Math.floor(S.vulns.rows.length / 2)].id]);
    if (S.cves.rows.length > 2) deep.push(['cves', S.cves.rows[Math.floor(S.cves.rows.length / 2)].id]);
    if (S.vulns.days[0]) deep.push(['vulns', 'vulns-' + S.vulns.days[0]]);
    if (S.cves.days[0]) deep.push(['cves', 'cves-' + S.cves.days[0]]);
    var deepBad = [], deepTops = [];
    for (var dk = 0; dk < deep.length; dk++) {
      await visit(deep[dk][0], '#' + deep[dk][1]);
      await sleep(900);
      var dat = await landIn(deep[dk][1]);
      deepTops.push(dat.exists ? dat.top : 'none');
      sampleView('deep link #' + deep[dk][1], dat);
      if (!dat.exists || !dat.shown || !(await shown(deep[dk][0]))) deepBad.push('#' + deep[dk][1] + ' ' + JSON.stringify(dat));
    }
    chk('a deep link to a row or a day opens its page with that row there and displayed',
      deepBad.length === 0, deep.length, 'deep links', deepBad.length ? 'row missing or hidden: ' + deepBad.join(', ') : deep.map(function (d, i) { return PG[d[0]] + '#' + d[1] + ' (top ' + deepTops[i] + 'px)'; }).join(', '));
    // control: an anchor that names no row is not "in view".
    await visit('vulns', '#cve-cve-2099-0000000');
    await sleep(300);
    var noRow = await landIn('cve-cve-2099-0000000');
    chk('control: an anchor naming no row fails the deep-link check and the in-view check', !(noRow.exists && noRow.shown) && !inView(noRow), 1, 'anchors', 'exists=' + noRow.exists);
    } catch (e) { aborted('the page and nav checks', e); }

    /* ---- 3b. old links forward to the right page and row (assets/js/wire-forward.js, C4) ---- */
    try {
    var H = S.headlines.rows;
    var H0 = H[0], HT = H.filter(function (r) { return r.tag.length && r.kind.length; })[0] || H[0], V0 = S.vulns.rows[0], C0 = S.cves.rows[0];
    var vDay = S.vulns.days[0], cDay = S.cves.days[0];
    var hTag = (HT.tag && HT.tag[0]) || '';
    var word = function (t) { var m = String(t).match(/[a-z]{5,}/); return m ? m[0] : String(t).split(' ')[0]; };
    var qh = word(H0.title), qv = V0.title.split(' ')[0], qc = C0.title.split(' ')[0];
    var FW = [
      // [form, suffix on /wire/, landing page, landing hash, element that must be in view, filter probe]
      ['#headlines', '#headlines', 'headlines', '', null, null],
      ['#h-<row>', '#' + H0.id, 'headlines', '#' + H0.id, H0.id, null],
      ['#vulns', '#vulns', 'vulns', '', null, null],
      ['#vulns-<day>', '#vulns-' + vDay, 'vulns', '#vulns-' + vDay, 'vulns-' + vDay, null],
      ['#vulns-priority', '#vulns-priority', 'vulns', '#vulns-priority', 'vulns-priority', null],
      ['#nkev-explanation', '#nkev-explanation', 'vulns', '#nkev-explanation', 'nkev-explanation', null],
      ['#cve-<id>', '#' + V0.id, 'vulns', '#' + V0.id, V0.id, null],
      ['#cves', '#cves', 'cves', '', null, null],
      ['#cves-<day>', '#cves-' + cDay, 'cves', '#cves-' + cDay, 'cves-' + cDay, null],
      ['#cves-<id>', '#' + C0.id, 'cves', '#' + C0.id, C0.id, null],
      ['#cves-priority-picks', '#cves-priority-picks', 'cves', '#cves-priority-picks', 'cves-priority-picks', null],
      ['#cves-explanation', '#cves-explanation', 'cves', '#cves-explanation', 'cves-explanation', null],
      ['#tag=..&kind=.. (legacy filter hash)', '#tag=' + encodeURIComponent(hTag) + '&kind=' + HT.kind[0], 'headlines', '', null,
        { sec: 'headlines', rows: H, want: { tag: [hTag], kind: [HT.kind[0]] }, term: '', q: false }],
      ['?q=<term>', '?q=' + qh, 'headlines', '', null, { sec: 'headlines', rows: H, want: {}, term: qh, q: true }],
      ['?date=<day>', '?date=' + H0.day, 'headlines', '', null, { sec: 'headlines', rows: H, want: {}, term: '', q: false, day: H0.day }],
      ['?vq=<term>', '?vq=' + qv, 'vulns', '', null, { sec: 'vulns', rows: S.vulns.rows, want: {}, term: qv, q: true }],
      ['?cq=<term>', '?cq=' + qc, 'cves', '', null, { sec: 'cves', rows: S.cves.rows, want: {}, term: qc, q: true }],
      ['?q=<term>#headlines (query and hash together)', '?q=' + qh + '#headlines', 'headlines', '', null, { sec: 'headlines', rows: H, want: {}, term: qh, q: true }]
    ];
    // Controls that must stay on the hub: no hash, a non-Wire hash, a hub section id, a query that is none of the filter keys.
    var STAY = [['no hash', ''], ['#main', '#main'], ['#hub-nkevs (a hub section)', '#hub-nkevs'], ['?utm_source=x (not a filter key)', '?utm_source=x']];
    var LAND_JS = '(function(){var c=document.querySelector("[data-filter-count]"),q=document.querySelector(".hl-filter__search");' +
      'return {p:location.pathname,s:location.search,h:location.hash,hub:!!document.getElementById("hub-headlines"),line:c?c.textContent:"",term:q?q.value:""}})()';
    function landVerdict(c, st, el, visible) {
      var why = [];
      if (c.stay) {
        if (st.p !== PG.hub) why.push('left the hub for ' + st.p);
        if (st.h !== c.hash) why.push('hash became "' + st.h + '"');
        if (!st.hub) why.push('the hub is not on the page');
        return { ok: why.length === 0, detail: why.length ? why.join('; ') : 'stayed on ' + st.p + st.s + st.h };
      }
      if (st.p !== PG[c.page]) why.push('landed on ' + st.p + ', want ' + PG[c.page]);
      if (st.h !== c.hash) why.push('hash "' + st.h + '", want "' + c.hash + '"');
      if (c.el && !(el.exists && el.shown)) why.push('#' + c.el + ' ' + (el.exists ? 'is on the page but not displayed' : 'does not exist on the page'));
      if (c.filter) {
        var f = c.filter, exp = f.day ? f.rows.filter(function (r) { return r.day === f.day; }).length : HARNESS.expectedCount(f.rows, f.want, f.term);
        if (f.q && st.term !== f.term) why.push('search box holds "' + st.term + '", want "' + f.term + '"');
        if (visible !== exp || st.line !== 'Showing ' + exp + ' of ' + f.rows.length) why.push('visible ' + visible + ' with count line "' + st.line + '", the markup implies ' + exp + ' of ' + f.rows.length);
        if (!(exp > 0 && exp < f.rows.length)) why.push('the filter would leave ' + exp + ' of ' + f.rows.length + ', which cannot show it applied');
      }
      return { ok: why.length === 0, detail: why.length ? why.join('; ') : 'landed ' + st.p + st.s + st.h + (c.filter ? ', ' + st.line : '') };
    }
    var fwWait = 8000;
    async function runForward(c) {
      await page.send('Page.navigate', { url: 'about:blank' });
      await page.send('Page.navigate', { url: origin + PG.hub + c.suffix });
      if (c.stay) await sleep(1500);
      else {
        // The first old link that never leaves the hub says forwarding is dead on this build; the later waits are then short.
        if (!(await until('location.pathname!==' + JSON.stringify(PG.hub), fwWait))) fwWait = 600;
        await waitCount();
        await sleep(700);
      }
      var st = await page.json(LAND_JS);
      var el = c.el ? await landIn(c.el) : null;
      var visible = c.filter ? await vis('#' + c.filter.sec + ' ' + S[c.filter.sec].itemSel) : null;
      return { st: st, el: el, visible: visible };
    }
    var fwCases = FW.map(function (f) { return { form: f[0], suffix: f[1], page: f[2], hash: f[3], el: f[4], filter: f[5] }; });
    var fwBad = [], fwKept = {};
    for (var fw = 0; fw < fwCases.length; fw++) {
      var fc = fwCases[fw];
      var res = await runForward(fc);
      var fv = landVerdict(fc, res.st, res.el, res.visible);
      fwKept[fc.form] = res;
      if (fc.el && res.el) sampleView('forwarded ' + fc.form, res.el);
      if (!fv.ok) fwBad.push(fc.form + ': ' + fv.detail);
      if (fc.form === '#cves-<id>' || fc.form === '?vq=<term>') await shot('wire-forward-' + (fc.form === '?vq=<term>' ? 'query-nkevs' : 'row-cves'));
    }
    chk('an old /wire/ link of each form (' + fwCases.length + ' forms: tab ids, day and row anchors, explanation and strip ids, the legacy filter hash, each bar\'s query keys) forwards to the right page and row',
      fwBad.length === 0, fwCases.length, 'old link forms', fwBad.length ? 'WRONG: ' + fwBad.join(' | ') : fwCases.map(function (c) { return c.form; }).join(', '));

    var stayBad = [];
    for (var sy = 0; sy < STAY.length; sy++) {
      var sc = { stay: true, hash: STAY[sy][1].charAt(0) === '#' ? STAY[sy][1] : '', suffix: STAY[sy][1] };
      var sres = await runForward(sc);
      var sv = landVerdict(sc, sres.st, null, null);
      if (!sv.ok) stayBad.push(STAY[sy][0] + ': ' + sv.detail);
    }
    chk('control: a /wire/ address that names nothing old (' + STAY.map(function (s) { return s[0]; }).join(', ') + ') stays on the hub',
      stayBad.length === 0, STAY.length, 'hub addresses', stayBad.length ? 'FORWARDED WRONGLY: ' + stayBad.join(' | ') : 'all stayed');

    // controls for the forwarding rows: the verdict must be able to fail.
    var wrongPage = landVerdict({ page: 'cves', hash: '', el: null, filter: null }, fwKept['#vulns'].st, null, null);
    chk('control: a landing checked against the wrong page fails the forwarding check', !wrongPage.ok, 1, 'landings', wrongPage.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + wrongPage.detail);
    var leftHub = landVerdict({ stay: true, hash: '' }, fwKept['#vulns'].st, null, null);
    chk('control: a link that did forward fails the stay-on-the-hub check', !leftHub.ok, 1, 'landings', leftHub.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + leftHub.detail);
    var ghost = { form: 'ghost', suffix: '#cve-cve-2099-0000000', page: 'vulns', hash: '#cve-cve-2099-0000000', el: 'cve-cve-2099-0000000', filter: null };
    var gres = await runForward(ghost);
    var gv = landVerdict(ghost, gres.st, gres.el, null);
    chk('control: an old anchor that names a row the page does not have fails the landing check', !gv.ok, 1, 'landings', gv.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + gv.detail);
    var noFilter = landVerdict(Object.assign({}, fwCases[0], { page: 'headlines', hash: '', el: null, filter: { sec: 'headlines', rows: H, want: {}, term: qh, q: true } }), fwKept['#headlines'].st, null, fwKept['#headlines'].st && H.length);
    chk('control: a forward that leaves a query filter unapplied fails the filter check', !noFilter.ok, 1, 'landings', noFilter.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + noFilter.detail.slice(0, 110));
    } catch (e) { aborted('the old-link forwarding checks', e); }

    /* The row a link names is brought into view. Not "its top edge sits at the top": the Details panel of a targeted row opens and rows above it change height as the page lays out, so
       a far row can end up hundreds of pixels off. The same drift was measured on the old single page (a direct #cves-cve-... landing: row top 327px above the fold, 2026-12-07); the hub's
       cross-page strip links lose the re-landing loop that wire-chips.js runs for same-page strip clicks. A row whose box does not touch the viewport is a reader looking at the wrong place. */
    try {
    var viewMiss = viewSamples.filter(function (v) { return !inView(v.el); });
    chk('a link that names a row (hub strip links, deep links, forwarded old links) brings that row into the viewport',
      viewMiss.length === 0, viewSamples.length, 'row links',
      viewMiss.length ? viewMiss.length + ' of ' + viewSamples.length + ' off screen: ' + viewMiss.slice(0, 4).map(function (v) { return v.what + ' (top ' + v.el.top + 'px, row ' + v.el.h + 'px tall, viewport ' + v.el.vh + 'px)'; }).join('; ') :
        viewSamples.length + ' row links, row tops ' + viewSamples.map(function (v) { return v.el.top; }).join(', ') + 'px');
    var offScreen = inView({ exists: true, shown: true, top: -5000, h: 300, vh: 900 }) || inView({ exists: true, shown: true, top: 1200, h: 300, vh: 900 });
    chk('control: a row wholly above or below the viewport fails the in-view check', !offScreen, 2, 'positions', offScreen ? 'the control did NOT fail: this check reads nothing' : 'failed as designed');
    } catch (e) { aborted('the in-view check', e); }

    /* ---- 4. computed colour, on the Headlines page and on the hub's own headlines ----
       The publisher rule (T-0556 w5b, re-baselined by w6; Joseph asked for the hue back and for readable, main-ink prose):
         edge   each headline row carries a 3px solid left edge in its publisher's --wire-src
         name   the source name is painted in the publisher's hue: --wire-src-t where a hue misses AA on the row, else --wire-src
         read   that name reaches WCAG 4.5:1 against the row's background
         title  the headline title is main ink, never the publisher's hue (every title one colour, a grey, at least 7:1)
         chips  the Headlines topic chips carry no per-topic hue (the hue belongs to the source); each reads at 4.5:1
       The probe reads the variables the row resolved and what the browser painted; a probe element turns "#fb923c" and var() chains
       into the same rgb, so nothing is compared as text. Each rule has a CONTROL below: the same verdict over a copy with one defect. */
    var colourProbe = function (root, chipRoot) {
      return '(function(){function px(v){var p=document.createElement("span");p.style.color=v;document.body.appendChild(p);var c=getComputedStyle(p).color;p.remove();return c}' +
      'function bgOf(e){var L=[];for(var a=e;a;a=a.parentElement){var b=getComputedStyle(a).backgroundColor;var m=String(b).match(/rgba?\\(([^)]+)\\)/);if(m){var v=m[1].split(/[ ,\\/]+/).filter(Boolean).map(parseFloat);var al=v.length>3?v[3]:1;if(al>0){L.push([v[0],v[1],v[2],al]);if(al>=1)break}}}' +
      'var c=[255,255,255];for(var i=L.length-1;i>=0;i--){var l=L[i];c=[l[0]*l[3]+c[0]*(1-l[3]),l[1]*l[3]+c[1]*(1-l[3]),l[2]*l[3]+c[2]*(1-l[3])]}return c}' +
      'var rows=document.querySelectorAll(' + JSON.stringify(root + ' .hl-wire__item') + ');var o={n:rows.length,noVar:0,pubs:{},colours:{},edgeBad:[],srcBad:[],srcRows:[],titles:{},titleRows:[]};' +
      'for(var i=0;i<rows.length;i++){var it=rows[i],cs=getComputedStyle(it),v=cs.getPropertyValue("--wire-src").trim(),vt=cs.getPropertyValue("--wire-src-t").trim();' +
      'var src=it.querySelector(".hl-wire__src"),ti=it.querySelector(".hl-wire__title");if(!v||!src||!ti){o.noVar++;continue}' +
      'var want=px(v),wantT=px(vt||v);o.colours[want]=1;var pub=(it.className.match(/hl-wire__item--src-([\\w-]+)/)||[0,"?"])[1];o.pubs[pub]=1;' +
      'var bw=parseFloat(cs.borderLeftWidth),bs=cs.borderLeftStyle,bc=cs.borderLeftColor;if(!(bw===3&&bs==="solid"&&bc===want))o.edgeBad.push(pub+" edge "+bw+"px "+bs+" "+bc+" != 3px solid "+want);' +
      'var sc=getComputedStyle(src).color;if(sc!==wantT)o.srcBad.push(pub+" "+sc+" != "+wantT);o.srcRows.push([sc,bgOf(it)]);o.titleRows.push([getComputedStyle(ti).color,bgOf(it)])}' +
      'o.pubs=Object.keys(o.pubs);o.colours=Object.keys(o.colours);' +
      'var cs2=document.querySelectorAll(' + JSON.stringify(chipRoot + ' .hl-chip-btn--topic:not(.is-on)') + ');o.chips=[];for(var j=0;j<cs2.length;j++)o.chips.push([getComputedStyle(cs2[j]).color,bgOf(cs2[j]),getComputedStyle(cs2[j]).borderTopColor]);return o})()';
    };
    function lumOf(c) { var f = function (v) { v = v / 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); }
    function ratioOf(a, b) { var l1 = lumOf(a), l2 = lumOf(b); return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); }
    function colourVerdicts(d) {
      var minName = 99, minTitle = 99, minChip = 99, nameBad = 0, titleBad = 0, chipBad = 0;
      d.srcRows.forEach(function (r) { var k = ratioOf(parseColor(r[0]), r[1]); minName = Math.min(minName, k); if (k < 4.5) nameBad++; });
      var tcol = {};
      d.titleRows.forEach(function (r) { var c = parseColor(r[0]), k = ratioOf(c, r[1]); minTitle = Math.min(minTitle, k); tcol[r[0]] = 1;
        if (k < 7 || Math.max(c[0], c[1], c[2]) - Math.min(c[0], c[1], c[2]) > 8) titleBad++; });
      var tn = Object.keys(tcol).length;
      var chipHues = {};
      d.chips.forEach(function (r) { var c = parseColor(r[0]), k = ratioOf(c, r[1]); minChip = Math.min(minChip, k); if (k < 4.5) chipBad++; chipHues[r[0]] = 1; });
      var ch = Object.keys(chipHues).length;
      return {
        edge: { ok: d.edgeBad.length === 0 && d.noVar === 0, n: d.n, detail: d.pubs.length + ' publishers, ' + d.colours.length + ' distinct edge colours' + (d.edgeBad.length ? '  WRONG: ' + d.edgeBad.slice(0, 3).join(' | ') : '') + (d.noVar ? '  ' + d.noVar + ' rows carry no --wire-src or no source/title element' : '') },
        name: { ok: d.srcBad.length === 0 && d.noVar === 0, n: d.n, detail: d.pubs.length + ' publishers' + (d.srcBad.length ? '  WRONG: ' + d.srcBad.slice(0, 3).join(' | ') : '') },
        read: { ok: nameBad === 0, n: d.srcRows.length, detail: 'lowest name contrast ' + minName.toFixed(2) + ':1 (need 4.5)' + (nameBad ? '; ' + nameBad + ' rows under it' : '') },
        title: { ok: titleBad === 0 && tn === 1, n: d.titleRows.length, detail: tn + ' distinct title colour(s), lowest contrast ' + minTitle.toFixed(2) + ':1 (need 7 and a grey)' + (titleBad ? '; ' + titleBad + ' titles hued or under 7:1' : '') },
        chips: { ok: chipBad === 0 && ch === 1, n: d.chips.length, detail: ch + ' distinct chip colour(s) (the hue belongs to the source, so 1), lowest contrast ' + minChip.toFixed(2) + ':1 (need 4.5)' + (chipBad ? '; ' + chipBad + ' chips under it' : '') },
        distinct: { ok: d.colours.length >= 4 && d.pubs.length >= 4, n: d.pubs.length, detail: d.colours.length + ' distinct --wire-src colours across ' + d.pubs.length + ' publishers (need at least 4 of each)' }
      };
    }
    try {
    await visit('headlines');
    var COLOUR_PROBE = colourProbe('#headlines', '#headlines');
    var colour = await page.json(COLOUR_PROBE);
    var CV = colourVerdicts(colour);
    chk('each headline row carries a 3px solid left edge in its publisher\'s --wire-src', CV.edge.ok, CV.edge.n, 'headline rows', CV.edge.detail);
    chk('each headline\'s source name is painted in its publisher\'s hue (--wire-src, or --wire-src-t where the hue misses AA)', CV.name.ok, CV.name.n, 'headline rows', CV.name.detail);
    chk('each source name reaches WCAG 4.5:1 against its row', CV.read.ok, CV.read.n, 'headline rows', CV.read.detail);
    chk('publishers get different colours (a rule that collapses them all to one hue fails)', CV.distinct.ok, CV.distinct.n, 'publishers', CV.distinct.detail);
    chk('each headline title is main ink: one grey, never the publisher\'s hue, at least 7:1', CV.title.ok, CV.title.n, 'titles', CV.title.detail);
    chk('the Headlines topic chips carry no per-topic hue and read at 4.5:1 (the hue belongs to the source)', CV.chips.ok, CV.chips.n, 'headline topic chips', CV.chips.detail);

    /* controls: the same verdict on a copy of the page with one defect injected; each must FAIL, or the check reads nothing */
    var COLOUR_CONTROLS = [
      ['edge', 'edge removed', '.hl-idx--wire .hl-wire__item{border-left:0!important}'],
      ['name', 'source name in plain grey', '.hl-idx--wire .hl-wire__src{color:#a8a8a8!important}'],
      ['read', 'source name in a hue under 4.5:1', '.hl-idx--wire .hl-wire__src{color:#3a1f1f!important}'],
      ['title', 'titles painted in the publisher hue', '.hl-idx--wire .hl-wire__title{color:var(--wire-src)!important}'],
      ['chips', 'topic chips painted in a hue each', '#headlines .hl-chip-btn--topic:nth-child(3n+1){color:#f87171!important}#headlines .hl-chip-btn--topic:nth-child(3n+2){color:#4ade80!important}#headlines .hl-chip-btn--topic:nth-child(3n){color:#a371f7!important}']
    ];
    for (var cci = 0; cci < COLOUR_CONTROLS.length; cci++) {
      await visit('headlines');
      await ev('(function(){var s=document.createElement("style");s.id="hl-gate-colour-ctl";s.textContent=' + JSON.stringify(COLOUR_CONTROLS[cci][2]) + ';document.head.appendChild(s)})()');
      await sleep(150);
      var cv = colourVerdicts(await page.json(COLOUR_PROBE))[COLOUR_CONTROLS[cci][0]];
      chk('control: ' + COLOUR_CONTROLS[cci][1] + ' fails the ' + COLOUR_CONTROLS[cci][0] + ' check', !cv.ok, cv.n, 'rows', cv.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + cv.detail.slice(0, 110));
    }

    // The same publisher rule on the hub's own headline rows (they reuse the row template; this proves they did not lose its CSS).
    await visit('hub');
    var HUB_COLOUR = colourProbe('.hl-wire', '.hl-wire');
    var HCV = colourVerdicts(await page.json(HUB_COLOUR));
    chk('each hub headline carries the publisher edge in its --wire-src', HCV.edge.ok, HCV.edge.n, 'hub headline rows', HCV.edge.detail);
    chk('each hub headline\'s source name is painted in its publisher\'s hue and reads at 4.5:1', HCV.name.ok && HCV.read.ok, HCV.read.n, 'hub headline rows', HCV.name.detail + '; ' + HCV.read.detail);
    chk('each hub headline title is main ink: one grey, at least 7:1', HCV.title.ok, HCV.title.n, 'hub titles', HCV.title.detail);
    for (var hcc = 0; hcc < 2; hcc++) {
      await visit('hub');
      await ev('(function(){var s=document.createElement("style");s.textContent=' + JSON.stringify(COLOUR_CONTROLS[hcc][2]) + ';document.head.appendChild(s)})()');
      await sleep(150);
      var hcv = colourVerdicts(await page.json(HUB_COLOUR))[COLOUR_CONTROLS[hcc][0]];
      chk('control: ' + COLOUR_CONTROLS[hcc][1] + ' fails the hub ' + COLOUR_CONTROLS[hcc][0] + ' check', !hcv.ok, hcv.n, 'hub rows', hcv.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + hcv.detail.slice(0, 110));
    }
    } catch (e) { aborted('the colour checks', e); }

    /* ---- 5. filters, each by real clicks, each against the count the static HTML implies; one page at a time,
       with the requests made while the reader filtered counted per page (section 6) ---- */
    var filterWindows = [];
    var filterCase = async function (sec, itemSel, rowsAll, name, steps, want, term, extra, shotName) {
      for (var k = 0; k < steps.length; k++) {
        var okc = await clickChip(sec, steps[k][0], steps[k][1]);
        if (!okc) { chk(name, false, rowsAll.length, 'rows', 'no chip data-' + steps[k][0] + '="' + steps[k][1] + '" on the page'); return; }
      }
      if (term) await setSearch(sec, term);
      var exp = HARNESS.expectedCount(rowsAll, want, term);
      var got = await vis('#' + sec + ' ' + itemSel);
      var line = await txt('#' + sec + ' [data-filter-count]');
      chk(name, got === exp && line === 'Showing ' + exp + ' of ' + rowsAll.length && exp > 0 && exp < rowsAll.length,
        rowsAll.length, 'rows',
        'expected ' + exp + ' by the markup; visible ' + got + '; count line "' + line + '"' + (extra || ''));
      if (shotName) await shot(shotName);
      // back to unfiltered through the controls a reader has
      if (term) await setSearch(sec, '');
      for (var r = steps.length - 1; r >= 0; r--) await clickChip(sec, steps[r][0], '');
      var back = await vis('#' + sec + ' ' + itemSel);
      if (back !== rowsAll.length) {
        chk(name + ': clearing it restores every row', false, rowsAll.length, 'rows', 'visible ' + back);
      }
    };
    var winStart = function () { return page.networkUrls().length; };
    var winEnd = function (from) { filterWindows.push({ at: from, urls: page.networkUrls().slice(from).filter(function (u) { return u.indexOf('data:') !== 0; }) }); };

    try {
    var hTotal = H.length;
    await visit('headlines');
    var w0 = winStart();
    chk('Headlines opens unfiltered: the count line and the visible rows both equal every row',
      (await txt('#headlines [data-filter-count]')) === 'Showing ' + hTotal + ' of ' + hTotal && (await vis('#headlines .hl-wire__row')) === hTotal,
      hTotal, 'rows', '"' + await txt('#headlines [data-filter-count]') + '"');

    // The topic chip with the most rows and one with fewer, so a chip stuck on All cannot pass by luck.
    var topicChips = S.headlines.chips.filter(function (c) { return c.axis === 'tag' && c.value; });
    var t1 = topicChips[0], t2 = topicChips[Math.min(5, topicChips.length - 1)];
    if (t1) {
      var pc = t1.printed;
      await filterCase('headlines', '.hl-wire__row', H, 'a topic chip (' + t1.value + ') narrows Headlines to exactly its rows',
        [['tag', t1.value]], { tag: [t1.value] }, '', '; chip prints ' + pc, 'wire-headlines-topic-chip');
      chk('the topic chip\'s printed count equals the rows the markup tags with it',
        pc === HARNESS.expectedCount(H, { tag: [t1.value] }, ''), topicChips.length, 'topic chips (this one: ' + t1.value + ')', 'printed ' + pc);
    } else skipped('a topic chip narrows Headlines', 'the page renders no topic chip');
    if (t2 && t2 !== t1) {
      await filterCase('headlines', '.hl-wire__row', H, 'a second, smaller topic chip (' + t2.value + ') narrows Headlines to exactly its rows',
        [['tag', t2.value]], { tag: [t2.value] }, '');
    }
    await filterCase('headlines', '.hl-wire__row', H, 'the Kind chip News shows exactly the news rows',
      [['kind', 'news']], { kind: ['news'] }, '');
    await filterCase('headlines', '.hl-wire__row', H, 'the Kind chip Research shows exactly the research rows',
      [['kind', 'research']], { kind: ['research'] }, '');
    if (t1) {
      await filterCase('headlines', '.hl-wire__row', H, 'a topic chip and a Kind chip together show the rows that match both',
        [['tag', t1.value], ['kind', 'research']], { tag: [t1.value], kind: ['research'] }, '');
    }
    await filterCase('headlines', '.hl-wire__row', H, 'searching "ransomware" shows exactly the rows whose title or labels hold it',
      [], {}, 'ransomware');

    await setSearch('headlines', 'zzz-no-such-headline-zzz');
    var emptyMsgVis = await vis('#headlines [data-filter-empty]');
    chk('a search matching nothing shows no rows and the empty message',
      (await vis('#headlines .hl-wire__row')) === 0 && emptyMsgVis > 0 && HARNESS.expectedCount(H, {}, 'zzz-no-such-headline-zzz') === 0,
      hTotal, 'rows', 'visible rows ' + await vis('#headlines .hl-wire__row') + ', empty message boxes ' + emptyMsgVis);
    await setSearch('headlines', '');

    // The date control, still on this page.
    var busiest = S.headlines.days.slice().sort(function (a, b) { return S.headlines.dayCounts[b] - S.headlines.dayCounts[a]; })[0];
    var geom = await page.computed('#headlines [data-filter-date]', ['display']);
    chk('the date control renders with real geometry', !!geom && geom._present && geom._w > 60 && geom._h > 20, 1, 'controls',
      geom && geom._present ? geom._w + 'x' + geom._h : 'ELEMENT ABSENT');
    var mm = await page.json('(function(){var e=document.querySelector("#headlines [data-filter-date]");return {min:e.getAttribute("min"),max:e.getAttribute("max")}})()');
    chk('min and max bound the date input to the Headlines days',
      mm.min === S.headlines.days[0] && mm.max === S.headlines.days[S.headlines.days.length - 1], S.headlines.days.length, 'days', JSON.stringify(mm));
    async function setDate(v) {
      await ev('(function(){var e=document.querySelector("#headlines [data-filter-date]");e.value=' + JSON.stringify(v) +
        ';e.dispatchEvent(new Event("change",{bubbles:true}))})()');
      await sleep(200);
    }
    await setDate(busiest);
    var rb = await vis('#headlines .hl-wire__row'), db = await vis('#headlines [data-filter-group]');
    chk('picking the busiest day shows exactly its rows under one heading',
      rb === S.headlines.dayCounts[busiest] && db === 1, hTotal, 'rows', busiest + ': ' + rb + ' rows under ' + db + ' heading (expected ' + S.headlines.dayCounts[busiest] + ' under 1)');
    await page.click('#headlines [data-filter-date-clear]');
    var ra = await vis('#headlines .hl-wire__row');
    chk('a real click on Clear date restores every row', ra === hTotal, hTotal, 'rows', ra + ' rows visible');
    winEnd(w0);

    } catch (e) { aborted('the Headlines filter checks', e); }

    /* The Priority strip's collapse, on both pages that have one. nKEVs: D7 asks for the CVE strip's behaviour; the CVE strip
       was never driven by this gate, so its button is driven here too. */
    var STRIPS = [
      { key: 'vulns', navId: 'vulns-priority', sec: 'vulns', item: '.hl-vuln', word: 'priority', chip: 'np', labelIsTotal: true, total: F.strips.vulns && F.strips.vulns.all, name: 'nKEVs Priority strip' },
      { key: 'cves', navId: 'cves-priority-picks', sec: 'cves', item: '.hl-vuln', word: 'picks', chip: 'pick', labelIsTotal: false, total: F.strips.cves && F.strips.cves.all, name: 'CVEs picks strip' }
    ];
    for (var sti = 0; sti < STRIPS.length; sti++) {
      var SP = STRIPS[sti];
      try {
        await visit(SP.key);
        var probeJs = stripProbe(SP.navId, SP.sec);
        var before = await page.json(probeJs);
        var Mrows = S[SP.key].rows.length;
        var expRows = HARNESS.expectedCount(S[SP.key].rows, { sig: [SP.chip] }, '');
        var cv0 = collapsedVerdict(before, SP.total, SP.word, SP.labelIsTotal);
        chk('the ' + SP.name + ' opens collapsed: its top links and an "All N ' + SP.word + '" button, fewer links than the page\'s total', cv0.ok, cv0.n, cv0.unit, cv0.detail);
        await ev('(function(){var n=document.getElementById(' + JSON.stringify(SP.navId) + ');if(n)n.scrollIntoView({block:"center",behavior:"instant"})})()');
        await shot('wire-' + SP.key + '-strip-collapsed');
        if (before.present && before.btn) {
          var visBefore = await vis('#' + SP.sec + ' ' + SP.item);
          await page.click('#' + SP.navId + ' .hl-pstrip__all');
          await sleep(400);
          var after = await page.json(probeJs);
          var visAfter = await vis('#' + SP.sec + ' ' + SP.item);
          var rv = revealedVerdict(after, visAfter, expRows, SP.total, Mrows);
          chk('a real click on "All ' + SP.total + ' ' + SP.word + '" in the ' + SP.name + ' leaves exactly the ' + SP.total + ' rows it counts', rv.ok, rv.n, rv.unit, rv.detail);
          await ev('(function(){var n=document.getElementById(' + JSON.stringify(SP.navId) + ');if(n)n.scrollIntoView({block:"center",behavior:"instant"})})()');
          await shot('wire-' + SP.key + '-strip-all-clicked');
          // controls: the revealed verdict over the state before the click, and the collapsed verdict with the button removed.
          var rvc = revealedVerdict(before, visBefore, expRows, SP.total, Mrows);
          chk('control: the ' + SP.name + ' before the click fails the "after the click" check', !rvc.ok, rvc.n, rvc.unit, rvc.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + rvc.detail.slice(0, 110));
        } else {
          skipped('a real click on the ' + SP.name + ' "All N" button', 'the button is not on the page or not shown, so there was nothing to click (the collapsed row names it)');
        }
        await visit(SP.key);
        await ev('(function(){var b=document.querySelector("#' + SP.navId + ' .hl-pstrip__all");if(b)b.remove()})()');
        var cvc = collapsedVerdict(await page.json(probeJs), SP.total, SP.word, SP.labelIsTotal);
        chk('control: the ' + SP.name + ' with its "All N" button removed fails the collapsed check', !cvc.ok, cvc.n, cvc.unit, cvc.ok ? 'the control did NOT fail: this check reads nothing' : 'failed as designed: ' + cvc.detail.slice(0, 110));
      } catch (e) { aborted('the ' + SP.name + ' checks', e); }
    }

    try {
    // nKEVs page filters
    var V = S.vulns.rows;
    await visit('vulns');
    var w1 = winStart();
    chk('nKEVs opens unfiltered: the count line and the visible rows both equal every row',
      (await txt('#vulns [data-filter-count]')) === 'Showing ' + V.length + ' of ' + V.length && (await vis('#vulns .hl-vuln')) === V.length,
      V.length, 'rows', '"' + await txt('#vulns [data-filter-count]') + '"');
    var vl = S.vulns.chips.filter(function (c) { return c.axis === 'list' && c.value; })[0];
    if (vl) await filterCase('vulns', '.hl-vuln', V, 'the nKEV list chip (' + vl.value + ') shows exactly its rows', [['list', vl.value]], { list: [vl.value] }, '', '; chip prints ' + vl.printed, 'wire-nkevs-list-chip');
    else skipped('the nKEV list chip', 'the page renders no list chip');
    var vs = S.vulns.chips.filter(function (c) { return c.axis === 'sev' && c.value === 'critical'; })[0];
    if (vs) await filterCase('vulns', '.hl-vuln', V, 'the nKEV severity chip (critical) shows exactly its rows', [['sev', 'critical']], { sev: ['critical'] }, '', '; chip prints ' + vs.printed);
    else skipped('the nKEV severity chip', 'the page renders no critical severity chip');
    if (vl && vs) await filterCase('vulns', '.hl-vuln', V, 'a list chip and a severity chip together show the rows that match both',
      [['list', vl.value], ['sev', 'critical']], { list: [vl.value], sev: ['critical'] }, '');
    winEnd(w1);

    } catch (e) { aborted('the nKEV filter checks', e); }

    try {
    // CVEs page filters
    var C = S.cves.rows;
    await visit('cves');
    var w2 = winStart();
    chk('CVEs opens unfiltered: the count line and the visible rows both equal every row',
      (await txt('#cves [data-filter-count]')) === 'Showing ' + C.length + ' of ' + C.length && (await vis('#cves .hl-vuln')) === C.length,
      C.length, 'rows', '"' + await txt('#cves [data-filter-count]') + '"');
    var cs = S.cves.chips.filter(function (c) { return c.axis === 'sig' && c.value; })[0];
    if (cs) await filterCase('cves', '.hl-vuln', C, 'the CVEs signal chip (' + cs.value + ') shows exactly its rows', [['sig', cs.value]], { sig: [cs.value] }, '', '; chip prints ' + cs.printed, 'wire-cves-signal-chip');
    else skipped('the CVEs signal chip', 'the page renders no signal chip');
    var cvs = S.cves.chips.filter(function (c) { return c.axis === 'sev' && c.value === 'critical'; })[0];
    if (cvs) await filterCase('cves', '.hl-vuln', C, 'the CVEs severity chip (critical) shows exactly its rows', [['sev', 'critical']], { sev: ['critical'] }, '', '; chip prints ' + cvs.printed);
    else skipped('the CVEs severity chip', 'the page renders no critical severity chip');
    winEnd(w2);

    } catch (e) { aborted('the CVEs filter checks', e); }

    /* ---- 6. privacy: everything above was page loads, nav clicks and filters ---- */
    /* A page that paints text that was display:none at load can fetch a font file the first view never needed (the
       italic face, say). That is the browser fetching a static asset for pixels, with no query string and nothing
       the reader typed. It is listed, not counted; every other request after a page's load, and any request
       carrying a query string, is a transmission. The window is each page's filtering, after its own load. */
    var lazyAsset = function (u) {
      return u.indexOf(origin + '/assets/') === 0 && u.indexOf('?') < 0 && /\.(woff2?|ttf|png|svg|jpe?g|webp)$/i.test(u);
    };
    var afterAll = [];
    filterWindows.forEach(function (w) { afterAll = afterAll.concat(w.urls); });
    var lazy = afterAll.filter(lazyAsset);
    var sent = afterAll.filter(function (u) { return !lazyAsset(u); });
    chk('nothing was transmitted while the reader filtered any of the three pages',
      sent.length === 0, filterWindows.length, 'filtered pages (each measured after its own load)',
      sent.length ? sent.slice(0, 5).join(', ') : 'none after load, across every filter step' +
        (lazy.length ? '; ' + lazy.length + ' lazy static asset(s) not counted: ' + lazy.map(function (u) { return u.replace(origin, ''); }).join(', ') : ''));

    var widths = [1440, 390];
    try {
    /* ---- 7. Details toggles and popovers (the details JSON is fetched on a click, so this follows the privacy window) ---- */
    for (var dj = 1; dj < ids.length; dj++) {
      var dsec = ids[dj], dsel = S[dsec].itemSel;
      await visit(dsec);
      var togg = await ev('document.querySelectorAll("#' + dsec + ' .hl-dt:not([hidden])").length');
      chk('every ' + labels[dsec] + ' row has a visible Details toggle once the script runs',
        togg === S[dsec].rows.length, S[dsec].rows.length, 'rows', togg + ' visible toggles');
      var opened = await ev('(function(){var ok=' + REACHABLE_JS + ',l=document.querySelectorAll("#' + dsec + ' .hl-dt:not([hidden])");for(var i=0;i<l.length;i++){if(ok(l[i])){l[i].setAttribute("data-hlgate","1");return true}}return false})()');
      if (!opened) { chk('a Details toggle opens its panel on a real click', false, 0, 'toggles', 'no toggle to click'); continue; }
      await page.click('[data-hlgate="1"]');
      var ok = await until('(function(){var p=document.querySelector("#' + dsec + ' .hl-dt__panel");return !!p&&!/^Loading details/.test(p.textContent)&&p.textContent.length>20})()', 5000);
      var ptxt = await ev('(function(){var p=document.querySelector("#' + dsec + ' .hl-dt__panel");return p?p.textContent.slice(0,90):""})()');
      var expd = await ev('document.querySelector("[data-hlgate]").getAttribute("aria-expanded")');
      chk('a real click on a ' + labels[dsec] + ' Details toggle opens a panel with its details',
        ok && expd === 'true' && !/could not be loaded/.test(ptxt), 1, 'toggles', 'aria-expanded=' + expd + ', panel: "' + ptxt + '"');
      await shot('wire-' + dsec + '-details-open');
      await page.click('[data-hlgate="1"]');
      await sleep(200);
      var closed = await ev('!document.querySelector("#' + dsec + ' .hl-dt__panel")&&document.querySelector("[data-hlgate]").getAttribute("aria-expanded")==="false"');
      chk('a second click on the ' + labels[dsec] + ' Details toggle closes the panel', closed, 1, 'toggles', closed ? 'closed' : 'still open');
      await ev('(function(){var e=document.querySelector("[data-hlgate]");if(e)e.removeAttribute("data-hlgate")})()');
    }

    } catch (e) { aborted('the Details toggle checks', e); }

    try {
    var POP_JS = '(function(){var iw=document.documentElement.clientWidth,n=0,over=0,left=0,worst=0;' +
      'document.querySelectorAll(".hl-wtabs__sec details.hl-vuln__pop").forEach(function(d){var b=d.querySelector(".hl-vuln__popbody");if(!b)return;' +
      'var wasOpen=d.open;d.open=true;var q=b.getBoundingClientRect();d.open=wasOpen;if(q.width<=0)return;n++;' +
      'if(q.right>iw+0.5){over++;worst=Math.max(worst,q.right-iw)}if(q.left<-0.5){left++;worst=Math.max(worst,-q.left)}});' +
      'return {iw:iw,n:n,over:over,left:left,worst:Math.round(worst)}})()';
    /* control (T-1171): the click-target filter itself, on a fold the page does not have to supply. A button in a CLOSED details reports a box
       (so the box test alone would take it), is NOT reachable, and a summary, a button in an OPEN details and a bare button ARE. If the closed
       one counted as reachable, or never had a box, this reads nothing. */
    await visit('vulns');
    var rc = await page.json('(function(){var ok=' + REACHABLE_JS + ',h=document.createElement("div");' +
      'h.innerHTML="<details id=hlc-closed><summary>f</summary><button id=hlc-in-closed>x</button></details><details id=hlc-open open><summary>f</summary><button id=hlc-in-open>x</button></details><button id=hlc-bare>x</button>";' +
      'document.body.appendChild(h);var g=function(i){return document.getElementById(i)},box=function(e){var q=e.getBoundingClientRect();return q.width>0&&q.height>0};' +
      'var r={closedBox:box(g("hlc-in-closed")),closedOk:ok(g("hlc-in-closed")),summaryOk:ok(g("hlc-closed").firstChild),openOk:ok(g("hlc-in-open")),bareOk:ok(g("hlc-bare"))};h.remove();return r})()');
    var rcOk = rc.closedBox === true && rc.closedOk === false && rc.summaryOk === true && rc.openOk === true && rc.bareOk === true;
    chk('control: a button inside a closed fold has a box but is not a click target; a summary, an open fold\'s button and a bare button are', rcOk, 4, 'fixture buttons',
      rcOk ? 'failed as designed for the closed one: ' + JSON.stringify(rc) : 'the control did NOT behave: this check reads nothing: ' + JSON.stringify(rc));
    for (var wi = 0; wi < widths.length; wi++) {
      await setViewport(widths[wi], widths[wi] === 390 ? 844 : 900);
      await visit('vulns');
      var pe = await page.json(POP_JS);
      chk('every nKEV popover opens inside the viewport at ' + widths[wi] + 'px',
        pe.over === 0 && pe.left === 0, pe.n, 'popovers opened', pe.over + ' past the right edge, ' + pe.left + ' past the left, worst ' + pe.worst + 'px');
      /* The first summary in the DOM can be a collapsed overflow chip: wire-chips.js sets chip.hidden on the chips past the row's cap until "+N more" is pressed (T-0684: the first one was hidden, its rect 0,0, so the click was refused over the sticky header). Click the first one that is rendered, as POP_JS above counts only popovers with a width. */
      /* A page opened with no hash has not yet scrolled any row into view, and the chip fitting runs when a row arrives (wire-chips.js): a chip that
         rendered at load can be collapsed into "+N more" once its row is scrolled to. So scroll to the first rendered summary, let the fit settle,
         and pick again among the summaries painted inside the viewport. */
      var pickJs = function (inView) { return '(function(){var ok=' + REACHABLE_JS + ',l=document.querySelectorAll("#vulns details.hl-vuln__pop > summary"),s=null;for(var i=0;i<l.length;i++){var q=l[i].getBoundingClientRect();if(q.width>0&&q.height>0&&ok(l[i])' + (inView ? '&&q.top>=0&&q.bottom<=innerHeight' : '') + '){s=l[i];break}}if(!s)return false;' + (inView ? 's.setAttribute("data-hlgate","1");' : 's.scrollIntoView({block:"center",behavior:"instant"});') + 'return true})()'; };
      var clicked = false;
      for (var tries = 0; tries < 8 && !clicked; tries++) {
        if (!(await ev(pickJs(false)))) break;
        await sleep(500);
        clicked = await ev(pickJs(true));
      }
      if (clicked) {
        await page.click('[data-hlgate="1"]');
        await sleep(250);
        var box = await page.json('(function(){var d=document.querySelector("#vulns details.hl-vuln__pop[open] .hl-vuln__popbody");if(!d)return null;var q=d.getBoundingClientRect();return {w:Math.round(q.width),l:Math.round(q.left),r:Math.round(q.right),iw:document.documentElement.clientWidth}})()');
        chk('a real click on a popover chip opens it, inside the viewport, at ' + widths[wi] + 'px',
          !!box && box.w > 0 && box.l >= 0 && box.r <= box.iw, 1, 'popovers', JSON.stringify(box));
        await ev('(function(){var e=document.querySelector("[data-hlgate]");if(e)e.removeAttribute("data-hlgate");var o=document.querySelector("details.hl-vuln__pop[open]");if(o)o.open=false})()');
      } else {
        chk('a real click on a popover chip opens it', false, 0, 'popovers', 'no popover chip on the nKEV page');
      }
    }

    } catch (e) { aborted('the popover checks', e); }

    try {
    /* ---- 8. no horizontal overflow, the hub and every page, both widths ---- */
    var shots = [];
    var overflowKeys = ['hub'].concat(ids);
    for (var wj = 0; wj < widths.length; wj++) {
      await setViewport(widths[wj], widths[wj] === 390 ? 844 : 900);
      for (var oi = 0; oi < overflowKeys.length; oi++) {
        await visit(overflowKeys[oi]);
        var ov = await page.json(OVERFLOW_JS);
        chk('no horizontal overflow on ' + (overflowKeys[oi] === 'hub' ? 'the hub' : labels[overflowKeys[oi]]) + ' at ' + widths[wj] + 'px',
          ov.escaped === 0 && ov.scrollX === 0 && ov.client === widths[wj], ov.painted, 'painted elements',
          'viewport ' + ov.client + ', document scrolled ' + ov.scrollX + 'px, ' + ov.escaped + ' escaped' + (ov.first.length ? ': ' + ov.first.join(' | ') : ''));
        if (shotsDir) {
          fs.mkdirSync(shotsDir, { recursive: true });
          await ev('window.scrollTo(0,0)');
          await sleep(300);
          shots.push(await page.screenshot(path.join(shotsDir, 'wire-' + overflowKeys[oi] + '-' + widths[wj] + '.png')));
        }
      }
    }
    shots.forEach(function (f) { console.log('   shot  ' + f); });
    } catch (e) { aborted('the overflow checks', e); }

  } finally {
    page.close();
    if (srv) srv.close();
  }

  var VER = LEDGER.verdict();
  console.log('\n' + VER.verdict + '  /wire/ in a real browser, BUILT mode  (' + VER.passes + ' PASS, ' + VER.fails + ' FAIL, ' + VER.notChecked + ' NOT CHECKED, of ' + VER.total + ' checks)');
  process.exit(VER.code);
}

(BUILT_MODE ? runBuilt() : runLive()).catch(function (e) {
  /* T-0678: a debugging connection that dropped, or a listener that could not be started, is this
     gate's own instrument failing (lib/cdp.js and lib/page-server.js mark those errors notChecked).
     Nothing about the site was read, so the verdict is NOT CHECKED (exit 2), never FAIL (exit 1):
     FAIL says the site is broken, and it would be saying that about the instrument. Every other
     error is this gate crashing, and stays FAIL, so a run is never NOT CHECKED for everything. */
  var r = require('./lib/gate-ledger.js').uncaught('the wire gate', e, (BUILT_MODE ? LEDGER : LIVE_LEDGER || LEDGER).verdict().fails);   // T-1073: the one shared mapping; the ledger of the mode that ran
  console.log(r.line);
  process.exit(r.code);
});
