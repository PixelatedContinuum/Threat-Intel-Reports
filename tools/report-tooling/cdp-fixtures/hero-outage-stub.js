'use strict';
/* HL-FIXTURE: a stand-in for lib/cdp.js and lib/page-server.js, loaded with `node --require` ahead of
   check-browser-hero.js (T-0842 R7-04), the same pattern as cdp-outage-stub.js.

   The first page of the run loads and every panel measurement is sound; every Page.navigate AFTER
   the first rejects with the notChecked-tagged error lib/cdp.js raises when the browser is gone
   (failPending: "the browser closed its debugging connection"). A gate that dies mid-run must say
   NOT CHECKED, not fold the outage into a FAIL that blames the site's panels.

   HL_HERO_HARD=1: the rejected error is a plain Error with no notChecked mark (the control: a
   real error at the same point is still the gate's to report as FAIL). */
var Module = require('node:module');
var realLoad = Module._load;
var navigated = 0;

function measurement(expr) {
  if (expr.indexOf('firstItem') > -1) return { visible: true, panel: { l: 20, t: 100, r: 240, b: 380 }, vw: 375, vh: 900, scrollY: 0,       /* AFTER_FN (checked first: it also mentions elementFromPoint) */
    firstItem: { label: 'YARA', covered: false, hit: null }, expanded: 'true' };
  if (expr.indexOf('scrollIntoView') > -1) return {};                                                                                       /* BEFORE_FN */
  if (expr.indexOf('elementFromPoint') > -1) return { x: 10, y: 10, ok: true, hit: null, scrollY: 0 };                                       /* POINT_FN */
  return null;
}

var page = {
  label: 'stub browser (hero-outage-stub.js)',
  send: function (method) {
    if (String(method) === 'Page.navigate') {
      navigated++;
      if (navigated > 1) {
        var e = new Error('stub: the browser closed its debugging connection');
        if (process.env.HL_HERO_HARD !== '1') e.notChecked = true;
        return Promise.reject(e);
      }
    }
    return Promise.resolve({});
  },
  evaluate: function () { return Promise.resolve(null); },
  json: function (expr) { return Promise.resolve(measurement(String(expr))); },
  waitFor: function () { return Promise.resolve(); },
  close: function () {}
};

var cdp = { open: function () { return Promise.resolve(page); }, sleep: function () { return Promise.resolve(); } };
var server = { startDir: function () { return Promise.resolve({ origin: 'http://127.0.0.1:9', close: function () {} }); } };

Module._load = function (request) {
  if (/[\/\\]cdp\.js$/.test(request)) return cdp;
  if (/[\/\\]page-server\.js$/.test(request)) return server;
  return realLoad.apply(this, arguments);
};
