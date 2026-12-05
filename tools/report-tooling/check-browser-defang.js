#!/usr/bin/env node
'use strict';

/* The BROWSER half of the defang gate (T-0500.1.7.4 fix-r1; review finding 1 and the sweep it asked for).

   check-defang.js --site reads the built HTML and cannot see what a page's SCRIPTS write after load: the IOC search result sentence, a copy button's clipboard text, the
   Wire details panels, the report tabs' generated views. jsdom runs no script there, and the review's two reproductions (the IOC search echoing a raw address, the IOC
   viewer's Defanged/Live button) were exactly that blind spot. This gate drives a real Chromium over the built site, lets every script run, presses every control that copies,
   shares, downloads or exports, and judges what ended up in the DOM and what was handed to the clipboard, the share sheet and a download, with the SAME scanner and the SAME
   allow data as check-defang.js (lib/defang-site.js makeScanner; a report page is judged against its own allow file).

   node check-browser-defang.js --site <_site dir> [--allow-data FILE] [--only REGEX] [--sample N] [--widths 1280,390] [--out result.json] [--list]
   Env: HL_CHROME  path to a Chrome/Chromium binary.   Browsers run only under the shared lock (flock .../T-0500.1.10/gate.lock node ...).

   WHAT IT DOES, per selected page and width:
     1. loads the page from a local server that serves the built directory and nothing else (third-party https and wss are blocked by Network.setBlockedURLs; the block is not counted, because the browser's failed-request list also holds local failures and a count of it would not be a count of what was blocked, T-0913 A7); installs capture stubs BEFORE any page
        script runs: navigator.clipboard.writeText, navigator.share, URL.createObjectURL (the blob's text is read), document.execCommand('copy');
     2. opens every <details>, expands every collapsed disclosure button, presses (and later un-presses) every button that carries aria-pressed, a filter chip or a toggle in either starting state, and after each of the three passes presses every button whose text, label, title or data-act says copy,
        share, download, export, cite or bibtex (and the picker's "Select all shown" first), reading what each press captured;
     3. per page type: /ioc-feeds/ types a defanged and a raw query (an address, a domain, a URL, a list carrying a withheld value and feeds whose titles carry an address) and
        loads a ?q= link with a raw indicator; the Wire opens every Details panel; /search/ types an address and a name into the site search;
     4. serialises the DOM as it stands (input values written back into the markup, except the IOC search box a query was typed into: that text is the reader's own) and judges
        it with scanDocument: text nodes, tooltip attributes (title, alt, aria-label, placeholder, data-copy, data-gloss), links, the head; and judges every captured string
        line by line.
   EXEMPT BY DECISION 5 (counted, never judged): a copy or download taken from a <pre> (the .hl-copy rule blocks) and, on a detection page only, the rule picker's bundle download; a share
   is never exempt, nor is anything else a detection page does (lib/browser-defang-core.js captureExempt). The machine feed files are not reached by this gate at all.
   INPUT VALUES are judged (the serialiser writes them into the markup and the scanner reads the value of every displayed input); the one exemption is the box the gate itself typed into,
   while it still holds exactly what was typed.

   EXIT: 0 PASS; 1 FAIL (a raw indicator in the rendered DOM, an input's value or a captured string, or a page that did not load); 2 NOT CHECKED (no browser, a missing dependency, an
   unreadable site, no page selected, a debugging connection that dropped or a browser that exited after it opened, a listener that could not be started, or any surface that could not be
   checked: a zero denominator of pages, text nodes, controls or captures, an unreadable ioc-index.json, a scenario that did not run). A FAIL outranks a NOT CHECKED; a NOT CHECKED outranks
   a PASS, so a run with a surface it could not check never ends PASS (T-0500.1.7.4 fix-r2, finding S1; the gate's own outage is NOT CHECKED: T-0500.1.7.6 finding 4).
   PRINTS: pages, widths, controls pressed by kind, captures by kind and how many were judged and how many exempt, DOM text nodes and tooltip attributes judged, and a CANNOT SEE line.

   THE GATE'S OWN KNOWN POSITIVE is a separate script, tasks/runs/T-0500.1.7.4/build/fix-r1/browser-defang-control.sh: it stages a scratch copy of the site, plants one defect per page (an inline
   script that writes a raw address after load; a copy button whose clipboard text is a raw URL; the share sheet given a raw title; a download whose blob holds a raw domain; the IOC viewer, the
   IOC search and the detection picker as they were before the review; a viewer page whose CSV carries a raw data-fp), runs this gate on those pages and on their clean twins, and requires every
   planted page to be reported for its own defect and every clean twin to pass. Without it a green run could be a gate that sees nothing. */

var path = require('node:path');
var fs = require('node:fs');

function notChecked(reason) { console.log('NOT CHECKED  ' + reason); process.exit(2); }

var CDP, SERVER, SITE, CORE, LEDGER;
try {
  CDP = require('./lib/cdp.js');
  SERVER = require('./lib/page-server.js');
  SITE = require('./lib/defang-site.js');
  CORE = require('./lib/browser-defang-core.js');
  LEDGER = require('./lib/gate-ledger.js');
} catch (e) { notChecked(e.message + '. Run `npm ci` in tools/report-tooling, then re-run.'); }

var ROOT = path.join(__dirname, '..', '..');
function arg(name, dflt) { var i = process.argv.indexOf(name); return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : dflt; }
var siteDir = arg('--site', process.env.HL_SITE_DIR || '');
var allowData = arg('--allow-data', path.join(ROOT, '_data', 'defang_allow.yml'));
var only = arg('--only', '') ? new RegExp(arg('--only')) : null;
var sample = Number(arg('--sample', '0')) || 0;
var widths = arg('--widths', '1280').split(',').map(Number).filter(Boolean);
var outFile = arg('--out', '');
var listOnly = process.argv.indexOf('--list') > -1;
if (!siteDir || !fs.existsSync(siteDir)) notChecked('--site <built _site directory> is missing or not a directory (' + siteDir + ').');

/* Page selection. Every page of a type with at most `sample` pages is visited; a bigger type is sampled at even spacing and said so. With --sample 0 every page is visited. */
function selectPages() {
  var rels = SITE.walkHtml(siteDir).map(function (f) { return path.relative(siteDir, f).split(path.sep).join('/'); })
    .filter(function (r) { return !SITE.excluded(r) && (!only || only.test(r)); });
  var byType = {};
  rels.forEach(function (r) { var t = SITE.pageType(r); (byType[t] = byType[t] || []).push(r); });
  var picked = [], notes = [];
  Object.keys(byType).sort().forEach(function (t) {
    var l = byType[t];
    if (sample && l.length > sample) {
      var step = l.length / sample, got = [];
      for (var i = 0; i < sample; i++) got.push(l[Math.floor(i * step)]);
      picked = picked.concat(got); notes.push(t + ': sampled ' + sample + ' of ' + l.length);
    } else { picked = picked.concat(l); notes.push(t + ': all ' + l.length); }
  });
  return { pages: picked, notes: notes, total: rels.length };
}
var sel = selectPages();
if (listOnly) { console.log(sel.pages.join('\n')); console.log('# ' + sel.pages.length + ' of ' + sel.total + ' pages; ' + sel.notes.join('; ')); process.exit(0); }
if (!sel.pages.length) { console.log('NOT CHECKED  no page selected (' + sel.total + ' pages in the site, selection ' + (only ? only : 'all') + '): a gate that visits nothing has checked nothing, and says so (exit 2), neither PASS nor FAIL'); process.exit(2); }

/* The stubs, installed before the page's own scripts. They record and return, they never write the real clipboard or leave the page. */
var CAPTURE_SRC = '(' + function () {
  var cap = window.__hlcap = { clip: [], share: [], blobs: [], blobPending: [], exec: [], errors: [] };
  try {
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
      writeText: function (t) { cap.clip.push(String(t)); return Promise.resolve(); },
      readText: function () { return Promise.resolve(''); } } });
  } catch (e) { cap.errors.push('clipboard stub: ' + e.message); }
  try {
    Object.defineProperty(navigator, 'share', { configurable: true, writable: true, value: function (d) { cap.share.push(JSON.stringify(d || {})); return Promise.resolve(); } });
    Object.defineProperty(navigator, 'canShare', { configurable: true, writable: true, value: function () { return true; } });
  } catch (e) { cap.errors.push('share stub: ' + e.message); }
  var orig = URL.createObjectURL;
  /* T-0842 R7-13: the read promise is kept so the driver can await this press's blob texts before it slices the record;
     a rejection is handled here too, so a read that fails is a missing blob, never an unhandled rejection. */
  URL.createObjectURL = function (b) { try { if (b && b.text) cap.blobPending.push(b.text().then(function (t) { cap.blobs.push(t); }, function () {})); } catch (e) { /* counted below as zero blobs */ } return orig.apply(URL, arguments); };
  var ex = document.execCommand;
  document.execCommand = function (c) {
    if (c === 'copy') {
      var a = document.activeElement, s = '';
      if (a && (a.tagName === 'TEXTAREA' || a.tagName === 'INPUT') && a.selectionEnd > a.selectionStart) s = a.value.slice(a.selectionStart, a.selectionEnd);
      cap.exec.push(s || String(window.getSelection()));
    }
    return ex.apply(document, arguments);
  };
} + ')();';

/* In-page driver: opens, expands, presses. Returns one record per press. */
var DRIVE_FN = async function (opts) {
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  var out = { presses: [], expanded: 0, chips: 0, details: 0 };
  var cap = window.__hlcap;
  Array.prototype.forEach.call(document.querySelectorAll('details:not([open])'), function (d) { d.open = true; out.details++; });
  if (opts.expand) {
    Array.prototype.forEach.call(document.querySelectorAll('button[aria-expanded="false"]'), function (b) { try { b.click(); out.expanded++; } catch (e) { /* counted */ } });
    await sleep(200);
  }
  if (opts.chips) {
    // every toggle and filter chip, whichever state it starts in: a button that starts pressed (the old Defanged/Live toggle) is flipped too
    Array.prototype.forEach.call(document.querySelectorAll('button[aria-pressed]'), function (b) { try { b.click(); out.chips++; } catch (e) { /* counted */ } });
    await sleep(250);
  }
  // the picker's checkboxes are selected before its download button can act
  Array.prototype.forEach.call(document.querySelectorAll('.hl-picker__btn[data-act="all"]'), function (b) { try { b.click(); } catch (e) { /* counted */ } });
  await sleep(100);
  var RX = /copy|share|download|export|cite|bibtex|permalink/i;
  var cands = Array.prototype.filter.call(document.querySelectorAll('button,[role="button"]'), function (b) {
    if (b.disabled || b.hasAttribute('hidden')) return false;
    var t = (b.textContent || '') + ' ' + (b.getAttribute('aria-label') || '') + ' ' + (b.title || '') + ' ' + (b.getAttribute('data-act') || '') + ' ' + (b.className || '');
    return RX.test(t);
  });
  for (var i = 0; i < cands.length; i++) {
    var b = cands[i];
    var before = [cap.clip.length, cap.share.length, cap.blobs.length, cap.exec.length];
    var pendBefore = cap.blobPending.length;
    var label = String(b.getAttribute('data-act') || b.getAttribute('aria-label') || b.textContent || '').trim().slice(0, 48);
    var cls = String(b.className || '').split(/\s+/).filter(Boolean).slice(0, 2).join('.');
    var inPre = !!b.closest('pre'), inPicker = !!b.closest('.hl-picker');
    try { b.click(); } catch (e) { out.presses.push({ label: label, cls: cls, error: String(e.message) }); continue; }
    await sleep(140);
    /* T-0842 R7-13: the blob stub's text read is asynchronous; await this press's reads before slicing the record, so a
       large bundle whose read outlasts the fixed 140 ms window is still judged (the sleep above stays the bound). */
    if (cap.blobPending.length > pendBefore) await Promise.all(cap.blobPending.slice(pendBefore));
    out.presses.push({ label: label, cls: cls, inPre: inPre, inPicker: inPicker, clip: cap.clip.slice(before[0]), share: cap.share.slice(before[1]), blobs: cap.blobs.slice(before[2]), exec: cap.exec.slice(before[3]) });
  }
  out.here = location.pathname + location.search;
  return out;
};
var DRIVE_SRC = '(' + DRIVE_FN.toString() + ')';

var SERIALISE_SRC = '(' + CORE.SERIALISE_FN.toString() + ')';

function sleep(ms) { return CDP.sleep(ms); }

var T;   // the run's tally; module scope so the final catch can see how many findings were recorded before an error
(async function main() {
  /* T-0842 R7-14: the allow data is loaded once, by makeScanner below (lib/defang-site.js:331-334); the duplicate
     load and its unused value were removed. */
  var scanner = SITE.makeScanner(allowData);
  var srv, page;
  try { srv = await SERVER.startDir(siteDir); } catch (e) { notChecked('could not serve ' + siteDir + ': ' + e.message); }
  try { page = await CDP.open('about:blank', { settle: 50 }); } catch (e) { srv.close(); if (e.notChecked) notChecked(e.message); throw e; }
  var ev = page.evaluate;
  T = { pages: 0, loads: 0, loadFails: [], runs: 0, presses: 0, pressErrors: 0, byKind: {}, captures: { clip: 0, share: 0, blobs: 0, exec: 0 }, judged: 0, exempt: 0, extras: 0,
            consoleThrows: [], findings: [], seen: {}, literals: [], literalCells: 0, stubs: 0, wirePanels: 0, wireKept: 0, wireExemptTokens: {}, perPage: {}, unavailable: [] };
  var idxJson = null;
  try { idxJson = JSON.parse(fs.readFileSync(path.join(siteDir, 'assets/data/ioc-index.json'), 'utf8')); } catch (e) { /* the search scenario then says NOT CHECKED for itself */ }

  async function navigate(rel, width) {
    await page.send('Emulation.setDeviceMetricsOverride', { width: width, height: 900, deviceScaleFactor: 1, mobile: false });
    await page.send('Emulation.setTouchEmulationEnabled', { enabled: width < 1024, maxTouchPoints: 5 });
    var url = srv.origin + '/' + rel.replace(/index\.html$/, '');
    await page.send('Page.navigate', { url: url });
    var end = Date.now() + 15000, ok = false;
    for (;;) {
      await sleep(150);
      /* T-0842 R7-09: a notChecked-tagged error here is the browser dying mid-poll; rethrow it to the final catch (NOT CHECKED)
         as the comment below already promises, instead of swallowing it and recording the page as LOAD-FAILED after the window.
         A transient error while genuinely navigating is still swallowed. */
      try { if ((await ev('document.readyState')) === 'complete' && (await ev('location.href')).indexOf(srv.origin) === 0) { ok = true; break; } } catch (e) { if (e && e.notChecked) throw e; }
      if (Date.now() > end) break;
    }
    if (ok) await sleep(450);   // the scripts that build views after load
    return ok;
  }

  /* A captured string, judged unless exempt. kind: clip / share / blob / exec. */
  function judgeCapture(rel, kind, label, text, exempt) {
    T.captures[kind === 'blob' ? 'blobs' : kind]++;
    if (exempt) { T.exempt++; return; }
    T.judged++;
    scanner.scanText(rel, kind + ':' + label, text, T.literals).forEach(function (f) { T.findings.push(f); });
  }
  function judgePresses(rel, pageType, log, note) {
    if (!log || !log.presses) return;
    log.presses.forEach(function (p) {
      T.presses++;
      var k = p.cls || p.label || 'button';
      T.byKind[k] = (T.byKind[k] || 0) + 1;
      if (p.error) { T.pressErrors++; return; }
      // exact by decision 5 only for a copy or download taken from a rule block (or, on a detection page, from the rule picker); a share is always judged (CORE.captureExempt)
      (p.clip || []).forEach(function (t) { judgeCapture(rel, 'clip', p.label, t, CORE.captureExempt(pageType, p, 'clip')); });
      (p.share || []).forEach(function (t) { judgeCapture(rel, 'share', p.label, t, CORE.captureExempt(pageType, p, 'share')); });
      (p.blobs || []).forEach(function (t) { judgeCapture(rel, 'blob', p.label, t, CORE.captureExempt(pageType, p, 'blob')); });
      (p.exec || []).forEach(function (t) { judgeCapture(rel, 'exec', p.label, t, CORE.captureExempt(pageType, p, 'exec')); });
    });
  }
  function unavailable(why) { T.unavailable.push(why); console.log('   NOT CHECKED  ' + why); }
  var WIRE_PANEL = '.hl-dt__panel';
  var wireStrings = null;
  // the two fact-sheet files the panels are built from: the nKEVs tab (details-nkev.json) and the CVEs tab (details-cves.json), the same kind of third-party CVE-record text
  try { wireStrings = ['details-nkev.json', 'details-cves.json'].reduce(function (all, f) { return all.concat(SITE.wireDetailsStrings(fs.readFileSync(path.join(siteDir, 'wire', f), 'utf8'))); }, []); } catch (e) { wireStrings = null; }
  async function snapshot(rel, skip, typed) {
    var isWire = SITE.pageType(rel) === 'wire';
    var raw = await ev(SERIALISE_SRC + '(' + JSON.stringify(skip || '') + ',' + JSON.stringify(typeof typed === 'string' ? typed : null) + (isWire ? ',' + JSON.stringify(WIRE_PANEL) : '') + ')');
    var html = raw, panels = [];
    if (isWire) { var o = JSON.parse(raw); html = o.html; panels = o.panels; }
    var found = scanner.scan(rel, html);
    // Wire details panels: judged apart; a finding whose token is a string of wire/details-nkev.json is third-party advisory text and is counted as exempt (lib/defang-site.js, wireDetailsSplit); every other finding in a panel is kept.
    panels.forEach(function (ph) {
      var pf = scanner.scan(rel, '<!DOCTYPE html><html><body>' + ph + '</body></html>');
      if (!wireStrings) { found = found.concat(pf); T.wirePanelNoFile = true; return; }
      var sp = SITE.wireDetailsSplit(pf, wireStrings);
      T.wirePanels++; T.wireKept += sp.kept.length; sp.exempt.forEach(function (f) { T.wireExemptTokens[f.kind + '\u0001' + f.token] = 1; });
      found = found.concat(sp.kept);
    });
    // the scanner returns this state's findings; they must be COLLECTED here (an earlier version judged the DOM and dropped the verdict, so a planted DOM defect was never reported).
    // The same token seen in several states of one page is one finding.
    found.forEach(function (f) {
      var key = [f.page, f.ctx, f.kind, f.token].join('\u0001');
      if (!T.seen[key]) { T.seen[key] = 1; T.findings.push(f); }
    });
    return found;
  }
  async function drive(rel, type, opts) {
    var log = await ev(DRIVE_SRC + '(' + JSON.stringify(opts) + ')');
    judgePresses(rel, type, log, '');
    return log;
  }

  /* ---- per-type scenarios (each snapshot is judged as a page state) ---- */
  async function scenarioIocIndex(rel) {
    // Every way this scenario cannot run is a surface that was NOT CHECKED (fix-r2, review finding S1): it is counted into the verdict, not only printed.
    if (!idxJson) { T.extras++; unavailable(rel + ': assets/data/ioc-index.json unreadable, so the IOC search scenario did not run'); return; }
    if (!(await ev('!!document.querySelector(".hl-iocsearch__in") && !!document.querySelector(".hl-iocsearch__result")'))) { T.extras++; unavailable(rel + ': no IOC search box (.hl-iocsearch__in) or result line on the page, so the IOC search scenario did not run'); return; }
    var keys = Object.keys(idxJson.indicators || {});
    var pick = function (t) { var k = keys.filter(function (x) { return x.indexOf(t + ':') === 0 && !/^ipv4:(10\.|192\.168\.|127\.)/.test(x); }); return k.map(function (x) { return x.slice(t.length + 1); }); };
    var ips = pick('ipv4'), doms = pick('domain').filter(function (d) { return /^[a-z0-9-]+\.[a-z]{2,}$/.test(d); }), urls = pick('url');
    if (ips.length < 2 || doms.length < 3 || !urls.length) { T.extras++; unavailable(rel + ': ioc-index.json holds too few indicators to build the queries (' + ips.length + ' addresses, ' + doms.length + ' domains, ' + urls.length + ' URLs; needs 2, 3 and 1)'); return; }
    var titled = Object.keys(idxJson.reports || {}).filter(function (r) { return /\d+\.\d+\.\d+\.\d+/.test(idxJson.reports[r].title); });
    var inTitled = keys.filter(function (k) { return /^(domain|ipv4):/.test(k) && idxJson.indicators[k].some(function (h) { return titled.indexOf(h.report) > -1; }); }).slice(0, 3).map(function (k) { return k.replace(/^[a-z0-9]+:/, ''); });
    var nb = Object.keys(idxJson.never_block || {}).filter(function (k) { return /^(domain|url):/.test(k); }).map(function (k) { return k.replace(/^[a-z0-9]+:/, ''); });
    var queries = [['defanged address', ips[0].replace(/\./g, '[.]')], ['raw address', ips[0]], ['domain', doms[0]], ['URL', urls[0]],
      ['list of five', [ips[0], doms[0], urls[0], ips[1], doms[1]].join('\n')], ['list whose feed titles carry an address', inTitled.join('\n')],
      ['list with a withheld value and a miss', [ips[0], nb[0] || doms[2], 'not-in-any-feed.example.net'].join('\n')]];
    for (var i = 0; i < queries.length; i++) {
      if (!queries[i][1]) { T.extras++; unavailable(rel + ': IOC search query "' + queries[i][0] + '" is empty (nothing in the index to build it from)'); continue; }
      await ev('(function(q){var i=document.querySelector(".hl-iocsearch__in");i.value=q;i.dispatchEvent(new Event("input",{bubbles:true}));})(' + JSON.stringify(queries[i][1]) + ')');
      await sleep(600);
      var res = await ev('document.querySelector(".hl-iocsearch__result").textContent.length');
      T.extras++; (T.perPage[rel].scenarios = T.perPage[rel].scenarios || []).push(queries[i][0] + ' (result ' + res + ' chars)');
      if (!res) unavailable(rel + ': IOC search query "' + queries[i][0] + '" produced no result sentence, so there was nothing to judge (is the search script running?)');
      await snapshot(rel, '.hl-iocsearch__in', queries[i][1]);   // the box holds exactly what the gate typed: the reader's own text. If the page rewrote it, it is judged.
    }
    // a ?q= link that carries a raw indicator: the page fills the box itself, so the box is judged
    await page.send('Page.navigate', { url: srv.origin + '/ioc-feeds/?q=' + encodeURIComponent([ips[0], doms[0]].join('\n')) });
    await sleep(1200);
    T.extras++; (T.perPage[rel].scenarios = T.perPage[rel].scenarios || []).push('?q= link with a raw address and domain');
    await snapshot(rel, '');
  }
  async function scenarioWire(rel) {
    // a toggle opens or closes its panel, and the expander pass has usually opened them all already: press only the ones that are closed, then count the panels that are open
    var n = await ev('(function(){var b=document.querySelectorAll(".hl-dt"),k=0;b.forEach(function(x){if(x.getAttribute("aria-expanded")!=="true"){k++;try{x.click()}catch(e){}}});return b.length})()');
    await sleep(1800);   // the two details files are fetched once each
    var panels = await ev('document.querySelectorAll(".hl-dt__panel").length');
    T.extras++; (T.perPage[rel].scenarios = T.perPage[rel].scenarios || []).push('Wire details opened: ' + n + ' toggles pressed, ' + panels + ' panels in the DOM');
    if (!n || !panels) unavailable(rel + ': no Wire details toggle pressed or no panel opened (' + n + ' toggles / ' + panels + ' panels): a zero denominator, so the Wire details panels were not judged');
    await snapshot(rel, '');
  }
  var SITE_SEARCH_BOX = '#hl-search input, input[type=search], .pagefind-ui__search-input';
  async function scenarioSearch(rel) {
    var has = await ev('!!document.querySelector(' + JSON.stringify(SITE_SEARCH_BOX) + ')');
    var v4 = idxJson ? Object.keys(idxJson.indicators || {}).filter(function (k) { return k.indexOf('ipv4:') === 0; }) : [];
    var qs = v4.length ? [v4[0].slice(5), 'xworm'] : ['xworm'];
    if (!has) unavailable(rel + ': no site search box found (' + SITE_SEARCH_BOX + '), so no site search query was typed');
    for (var i = 0; i < qs.length; i++) {
      if (has) {
        await ev('(function(q){var i=document.querySelector(' + JSON.stringify(SITE_SEARCH_BOX) + ');i.focus();i.value=q;i.dispatchEvent(new Event("input",{bubbles:true}));})(' + JSON.stringify(qs[i]) + ')');
        await sleep(2000);
      }
      T.extras++; (T.perPage[rel].scenarios = T.perPage[rel].scenarios || []).push('site search "' + qs[i] + '" (' + (has ? 'typed' : 'NO SEARCH BOX FOUND') + ')');
      await snapshot(rel, has ? SITE_SEARCH_BOX : '', qs[i]);   // only the box the gate typed into, and only while it still holds what was typed
    }
  }

  try { await page.send('Network.setBlockedURLs', { urls: ['https://*', 'wss://*'] }); } catch (e) { /* blocking is a courtesy: third parties cannot change a verdict on local content */ }
  try { await page.send('Browser.setDownloadBehavior', { behavior: 'deny' }); } catch (e) { /* a refused download is not a page defect */ }
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: CAPTURE_SRC });

  console.log('check-browser-defang: ' + sel.pages.length + ' of ' + sel.total + ' pages (' + sel.notes.join('; ') + '), widths ' + widths.join('/') + ', site ' + siteDir);
  var started = Date.now();
  for (var pi = 0; pi < sel.pages.length; pi++) {
    var rel = sel.pages[pi], type = SITE.pageType(rel);
    T.pages++;
    for (var wi = 0; wi < widths.length; wi++) {
      var w = widths[wi];
      T.perPage[rel] = T.perPage[rel] || { type: type, runs: 0 };
      var before = T.findings.length;
      var loaded = false;
      // a redirect stub (Jekyll's "Redirecting..." page: a script and a meta refresh to the live host) leaves the local server by design; it is judged as the small static file it is and counted, not driven
      var stub = '';
      try { stub = fs.readFileSync(path.join(siteDir, rel), 'utf8'); } catch (e) { stub = ''; }
      if (stub.length < 2000 && /<title>Redirecting(?:&hellip;|\.\.\.)<\/title>/.test(stub) && /http-equiv="refresh"/.test(stub)) {
        T.stubs++; T.perPage[rel].runs++;
        scanner.scan(rel, stub).forEach(function (f) { T.findings.push(f); });
        continue;
      }
      // a lost debugging connection is the gate's own infrastructure failing, never a page that did not load (T-0500.1.7.6 finding 4):
      // cdp.js marks those errors notChecked, and they go up to the final catch, which reports NOT CHECKED.
      try { loaded = await navigate(rel, w); } catch (e) { if (e && e.notChecked) throw e; loaded = false; }
      if (!loaded) { T.loadFails.push(rel + ' @' + w); T.findings.push({ page: rel, type: type, ctx: 'load', kind: 'LOAD-FAILED', token: 'the page did not reach readyState complete at ' + w }); continue; }
      T.loads++; T.runs++; T.perPage[rel].runs++;
      // the page's own data-literal cells (hash, filename, path, registry values printed as recorded): a copy or download of them is exact by the same rule the page-wide pass applies
      T.literals = await ev('Array.prototype.map.call(document.querySelectorAll("[data-literal]"),function(e){return {type:e.getAttribute("data-literal"),value:e.textContent.trim()}})') || [];
      T.literalCells += T.literals.length;
      var errs = await ev('window.__hlcap ? window.__hlcap.errors : null');
      if (errs && errs.length) T.findings.push({ page: rel, type: type, ctx: 'stub', kind: 'STUB-FAILED', token: errs.join('; ') });
      // the page as loaded, then after the controls are pressed (two passes: expanders first, then the filter chips too)
      await snapshot(rel, '');
      await drive(rel, type, { expand: true, chips: false });
      await snapshot(rel, '');
      await drive(rel, type, { expand: false, chips: true });    // pass 2: every toggle and chip flipped
      await snapshot(rel, '');
      await drive(rel, type, { expand: false, chips: true });    // pass 3: flipped back, copied again
      if (type === 'ioc-feeds-index') await scenarioIocIndex(rel);
      else if (type === 'wire') await scenarioWire(rel);
      else if (rel === 'search/index.html') await scenarioSearch(rel);
      await snapshot(rel, '');
      T.perPage[rel].findings = (T.perPage[rel].findings || 0) + (T.findings.length - before);
    }
    if ((pi + 1) % 10 === 0) console.log('   ... ' + (pi + 1) + ' of ' + sel.pages.length + ' pages, ' + T.findings.length + ' findings, ' + Math.round((Date.now() - started) / 1000) + ' s');
  }
  /* T-0842 R7-14: the network-failure count was computed and never read; the page object still collects it
     (lib/cdp.js networkFailures) for any caller that wants the blocked-request detail. */
  page.close(); srv.close();

  var st = scanner.stats;
  var byPage = {};
  T.findings.forEach(function (f) { var k = f.page + ' [' + f.type + ']'; (byPage[k] = byPage[k] || []).push(f); });
  console.log('');
  console.log('redirect stubs     ' + T.stubs + ' page(s) are Jekyll redirect stubs (script + meta refresh to the live host): read as static files, not driven');
  console.log('pages visited      ' + T.loads + ' loads of ' + (T.pages * widths.length) + ' planned (' + T.pages + ' pages x ' + widths.length + ' width(s)); failed to load: ' + T.loadFails.length);
  console.log('DOM states judged  ' + st.pages + ' (page as loaded, after expanders, after chips, after each scenario); text nodes ' + st.textNodes + ', tooltip attributes ' + st.attrs + ', indicator tokens: ' +
              st.matchedFlagged + ' flagged, ' + st.matchedDefanged + ' defanged, ' + st.matchedPrivate + ' private, ' + st.matchedAllowed + ' allowed');
  console.log('controls pressed   ' + T.presses + ' (errors ' + T.pressErrors + '): ' + Object.keys(T.byKind).sort().map(function (k) { return k + ' ' + T.byKind[k]; }).join(', '));
  console.log('captures           clipboard ' + T.captures.clip + ', share sheet ' + T.captures.share + ', downloads (blob text) ' + T.captures.blobs + ', execCommand copy ' + T.captures.exec +
              ' = ' + (T.captures.clip + T.captures.share + T.captures.blobs + T.captures.exec) + '; judged ' + T.judged + ', exempt ' + T.exempt + ' (taken from a <pre> rule block, or on a detection page: decision 5)');
  console.log('literal cells      ' + T.literalCells + ' data-literal cells read across the page loads; a captured line is judged without a value that equals one of them (hash, filename, path, registry as recorded)');
  console.log('wire exemption     ' + (wireStrings ? Object.keys(T.wireExemptTokens).length + ' distinct finding(s) inside Wire details panels exempt (' + T.wirePanels + ' panel states judged apart): the token is a string value of wire/details-nkev.json or wire/details-cves.json (third-party advisory text, lead decision T-0500.1.7.4 fix-r1); ' + T.wireKept + ' panel finding(s) kept as findings' : 'NONE (wire/details-nkev.json or details-cves.json not readable: every finding in a panel is kept)'));
  console.log('scenarios          ' + T.extras + ' (IOC search queries and ?q= link, Wire details, site search)');
  // zero denominators are NOT CHECKED surfaces (gate-honesty-contract: a count of nothing is never a pass and never a defect of the page)
  if (!T.loads && !T.stubs && !T.loadFails.length) unavailable('no page loaded');
  if (!T.loads && T.stubs) unavailable('every selected page is a redirect stub: none was driven, so no script ran');
  if (T.loads && !st.textNodes) unavailable('no text node judged');
  if (T.loads && !T.presses) unavailable('no control pressed on any page');
  if (T.loads && !T.judged) unavailable('no captured string judged (the clipboard stub never fired: it is not proven to work)');
  Object.keys(byPage).sort().forEach(function (k) {
    var l = byPage[k], seen = {};
    console.log('FAIL  ' + k + ': ' + l.length);
    l.forEach(function (f) { var line = '        ' + f.kind + ' [' + f.ctx + '] ' + require('./check-defang.js').defangForPrint(String(f.token)).slice(0, 110) + (f.near ? '   near: ' + require('./check-defang.js').defangForPrint(String(f.near)).slice(0, 80) : ''); if (!seen[line] && Object.keys(seen).length < 6) { seen[line] = 1; console.log(line); } });
  });
  var V = CORE.verdictOf({ findings: T.findings, unavailable: T.unavailable });
  if (outFile) fs.writeFileSync(outFile, JSON.stringify({ verdict: V.status, totals: { pages: T.pages, loads: T.loads, presses: T.presses, captures: T.captures, judged: T.judged, exempt: T.exempt, textNodes: st.textNodes, attrs: st.attrs, inputValues: st.inputValues }, findings: T.findings, unavailable: T.unavailable, perPage: T.perPage }, null, 1));
  console.log('');
  var cannot = 'CANNOT SEE: the real system clipboard and share sheet (stubbed: what the page hands them is judged), print and PDF output, hover and keyboard-only states beyond the presses above, browsers other than Chromium, pages and widths not in the selection above, text a third-party script writes (blocked), CSS generated content (::before/::after content: attr()), the machine feed downloads and rule bodies (exact by decision 5).';
  if (V.status === 'FAIL') console.log('FAIL  ' + T.findings.length + ' finding(s) on ' + Object.keys(byPage).length + ' page(s)' + (V.unavailable ? '; ' + V.unavailable + ' surface(s) were also NOT CHECKED (listed above)' : '') + '. ' + cannot);
  else if (V.status === 'NOT CHECKED') console.log('NOT CHECKED  ' + V.unavailable + ' surface(s) could not be checked (listed above as NOT CHECKED lines); nothing that did run found a raw indicator, but this is not a PASS: ' + T.unavailable.map(function (u) { return u.slice(0, 160); }).join(' | ') + '. ' + cannot);
  else console.log('PASS  no raw network indicator in the rendered DOM (text, tooltips, input values) of ' + T.loads + ' page loads, in anything copied, shared or downloaded by ' + T.presses + ' presses, or in the IOC search, Wire details and site search scenarios. ' + cannot);
  process.exit(V.code);
})().catch(function (e) {
  // T-0500.1.7.6 finding 4: lib/cdp.js marks every error that means the browser or its connection is gone (a dropped socket, a command that timed out, a browser
  // that exited), and lib/page-server.js marks a listener that could not be started. No page surface was read when one of those is the cause, so the verdict is
  // NOT CHECKED (exit 2), never FAIL (exit 1): a gate that blames the site for its own outage is a gate that cannot be trusted when it does say PASS.
  // T-0899 (T-0842 notes-F7b): an untagged error that escapes is the same instrument failure, and takes the same verdict through the one shared mapping
  // (lib/gate-ledger.js uncaught), as home, sweep and hero do; findings already recorded keep the verdict FAIL.
  var r = LEDGER.uncaught('the defang gate', e, T && T.findings ? T.findings.length : 0);
  console.log(r.line); process.exit(r.code);
});
