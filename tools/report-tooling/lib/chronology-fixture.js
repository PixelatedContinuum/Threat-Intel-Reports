'use strict';

/* T-1106: a chronology the gate puts into a copy of the page so the timeline strip's equal-pitch control can run on any report.

   The control "markers at an equal pitch make the strip row FAIL" can only tell an equal pitch from the right spacing where the chronology holds a pair
   of gaps a factor of ten apart in time (inlineTimelineVerdict compares 10 * (short + 1) <= long + 1). A report whose few events hold no such pair left the
   control NOT CHECKED on every run (T-1099 p1, the Brazil report). The gate now rewrites the date cells of the report's own chronology table, in the copy it
   serves, to dates with such a pair, and runs the same control there: the page's own script draws the strip from the rewritten table, so what is measured is
   the shipped layout, not a canned page.

   The chronology table is the first table whose header row has a first column named Date, Time or When (the rule hl-report-tabs.js uses to find it).
   Only the text of the date cells changes; the number of rows, the observations and every other cell stay as the report prints them. */

/* hours from the first event: gaps of 1, 48, 1, 48, 1, 1, 198 repeating (a chronology of three rows already holds the pair 1 and 48); short gaps (1 h) against long ones (48, 198 h) give
   pairs a factor of ten and more apart, and the gap labels (6 h and over) get both a labelled and an unlabelled gap */
var GAPS = [1, 48, 1, 48, 1, 1, 198];

function pad(n) { return (n < 10 ? '0' : '') + n; }
function stamp(ms) {
  var d = new Date(ms);
  return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) + ' ' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes());
}

/* the date text for n rows: n >= 3 or there are not two gaps to compare */
function fixtureDates(n) {
  var out = [], t = Date.UTC(2026, 0, 1, 0, 0);
  for (var i = 0; i < n; i++) {
    if (i > 0) t += GAPS[(i - 1) % GAPS.length] * 3600000;
    out.push(stamp(t));
  }
  return out;
}

/* html in, { html, rows, dates } out; null when the page has no chronology table with at least 3 body rows */
function rewrite(html) {
  var re = /<table\b[^>]*>[\s\S]*?<\/table>/gi, m;
  while ((m = re.exec(html))) {
    var t = m[0];
    var head = /<thead\b[^>]*>([\s\S]*?)<\/thead>/i.exec(t);
    if (!head) continue;
    var ths = head[1].match(/<th\b[^>]*>[\s\S]*?<\/th>/gi) || [];
    var col = -1;
    for (var c = 0; c < ths.length; c++) {
      if (/^(Date|Time|When)/i.test(ths[c].replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim())) { col = c; break; }
    }
    if (col < 0) continue;
    var body = /<tbody\b[^>]*>([\s\S]*?)<\/tbody>/i.exec(t);
    if (!body) continue;
    var trs = body[1].match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) || [];
    if (trs.length < 3) continue;
    var dates = fixtureDates(trs.length), k = 0, bad = false;
    var newTrs = trs.map(function (tr, i) {
      var idx = -1;
      var out = tr.replace(/(<td\b[^>]*>)([\s\S]*?)(<\/td>)/gi, function (all, open, inner, close) {
        idx++;
        return idx === col ? open + dates[i] + close : all;
      });
      if (idx < col) bad = true;
      k++;
      return out;
    });
    if (bad) continue;
    var newBody = body[1];
    trs.forEach(function (tr, i) { newBody = newBody.replace(tr, function () { return newTrs[i]; }); });
    var newTable = t.replace(body[1], function () { return newBody; });
    return { html: html.slice(0, m.index) + newTable + html.slice(m.index + t.length), rows: trs.length, dates: dates };
  }
  return null;
}

module.exports = { rewrite: rewrite, fixtureDates: fixtureDates, GAPS: GAPS };
