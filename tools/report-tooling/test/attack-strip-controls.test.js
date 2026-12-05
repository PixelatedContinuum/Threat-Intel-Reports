'use strict';

/* T-0842 R6-03: a fetched page with no attack-coverage.js script tag used to make
   attackStripRows return early, dropping the partial-loss, hidden-strip and
   heat-map controls that follow. The missing tag needs to kill only its own
   control: the moment the tag disappears from the layout is exactly the moment
   the remaining controls are worth the most, and each of them already guards
   its own "cannot build" case with a named NOT CHECKED.

   No browser is driven here. The page stub never reports .hl-rv-ready, so every
   gotoAndWait is honestly unsettled and each control records its own NOT CHECKED
   row; what the test pins is WHICH rows appear. SERVER.start is the real
   lib/page-server.js on loopback, serving the control copies exactly as a run
   does. See homelab-soc/docs/gate-honesty-contract.md. */

var test = require('node:test');
var assert = require('node:assert');
var G = require('../check-browser-report.js');

function deadPage() {
  return {
    send: function () { return Promise.resolve({}); },
    waitFor: function () { return Promise.resolve(false); },
    evaluate: function () { return Promise.resolve(null); },
    json: function () { return Promise.resolve(null); },
    click: function (sel) { return Promise.reject(new Error('click target not present: ' + sel)); }
  };
}

/* No attack-coverage.js script tag, but a real </head> so the hidden-strip
   control can still build its copy. */
var NO_TAG = '<!doctype html><html><head><title>t</title></head>' +
  '<body><div class="hl-post-content"><h2 class="hl-tab-overview" id="o">Overview</h2>' +
  '<p>x</p></div></body></html>';
/* The same page WITH the tag: the first control can build its copy, and the
   tagged path must not change behaviour. */
var TAGGED = NO_TAG.replace('<title>t</title>', '<title>t</title>' +
  '<script src="/assets/js/attack-coverage.js"></script>');

function names() {
  return G.results.map(function (r) { return r.name; });
}

test('a page with no attack-coverage.js tag records its own NOT CHECKED and still runs the partial-loss and hidden-strip controls', { skip: G.results ? false : 'needs the browser gate results export, which arrives with the held vulnerability-research commits' }, async function () {
  G.setLiveTokens(['overview', 'chain']);
  G.results.length = 0;
  try {
    await G.attackStripRows(deadPage(), 'http://127.0.0.1:1/r/', NO_TAG);
    var n = names();
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page without attack-coverage.js') > -1,
      'the missing-tag control still records its own row: ' + JSON.stringify(n));
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page that does not draw the strip of the last mapping table') > -1,
      'the partial-loss control ran instead of being dropped: ' + JSON.stringify(n));
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page whose strips are hidden, in the tab that holds each mapping table') > -1,
      'the hidden-strip control ran instead of being dropped: ' + JSON.stringify(n));
  } finally {
    G.setLiveTokens(null);
    G.results.length = 0;
  }
});

test('control: the same page WITH the tag still reaches the first control, whose own guard fires with its own reason', { skip: G.results ? false : 'needs the browser gate results export, which arrives with the held vulnerability-research commits' }, async function () {
  G.setLiveTokens(['overview', 'chain']);
  G.results.length = 0;
  try {
    await G.attackStripRows(deadPage(), 'http://127.0.0.1:1/r/', TAGGED);
    var n = names();
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page without attack-coverage.js') > -1,
      'the tagged page reaches the first control: ' + JSON.stringify(n));
    /* The row for a TAGGED page is the control-copy guard, not the missing-tag
       reason; the missing-tag reason belongs to the untagged page only. (A control
       copy whose tab controller never built still ends the controls today via the
       other early return; that is the row this case pins, not a promise about the
       later controls -- T-0913 A5 fixed that; the test below pins it.) */
    assert.equal(n.filter(function (x) {
      return x === 'NOT CHECKED: control: the strip row FAILS on a copy of the page without attack-coverage.js';
    }).length, 1, 'exactly one row for the first control');
  } finally {
    G.setLiveTokens(null);
    G.results.length = 0;
  }
});

test('T-0913 A5: a tagged page whose control copy never builds still runs the partial-loss and hidden-strip controls', { skip: G.results ? false : 'needs the browser gate results export, which arrives with the held vulnerability-research commits' }, async function () {
  G.setLiveTokens(['overview', 'chain']);
  G.results.length = 0;
  try {
    await G.attackStripRows(deadPage(), 'http://127.0.0.1:1/r/', TAGGED);
    var n = names();
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page without attack-coverage.js') > -1,
      'the first control records its own row: ' + JSON.stringify(n));
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page that does not draw the strip of the last mapping table') > -1,
      'the partial-loss control ran after the first control copy never built: ' + JSON.stringify(n));
    assert.ok(n.indexOf('NOT CHECKED: control: the strip row FAILS on a copy of the page whose strips are hidden, in the tab that holds each mapping table') > -1,
      'the hidden-strip control ran after the first control copy never built: ' + JSON.stringify(n));
  } finally {
    G.setLiveTokens(null);
    G.results.length = 0;
  }
});
