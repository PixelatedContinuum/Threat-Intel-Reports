/* T-1160: forwards the old single-page Wire addresses to the page and row that now hold them.
   /wire/ used to carry every Headline, nKEV and CVE row behind hash tabs (#headlines, #vulns,
   #cves, a day or a row anchor) with the filter bars' state in the query string. /wire/ is now a
   summary hub; the rows live on /wire/headlines/, /wire/nkevs/ and /wire/cves/. This script runs
   on the hub only, before the page paints, and sends an old link to its new address. A hub
   address that names nothing old (no hash, #main, a hub section) stays where it is.

   Hash forms read (ids are the ones the old page and its Atom entries and search records used):
     #headlines, #h-<row id>                  -> /wire/headlines/ (a bare tab id drops the hash)
     #tag=..&kind=.. (a filter hash from before the query-string move) -> /wire/headlines/?tag=..&kind=..
     #vulns, #vulns-YYYY-MM-DD, #vulns-priority, #nkev-explanation, #cve-cve-YYYY-N -> /wire/nkevs/
     #cves, #cves-YYYY-MM-DD, #cves-cve-YYYY-N, #cves-priority-picks, #cves-explanation -> /wire/cves/
   Query forms read (the filter bars' keys, one prefix per bar):
     q, date, tag, kind          -> Headlines   (no prefix)
     vq, vdate, vtag, vlist, vsig, vsev, vdet, vnvd, vvendor, vage, vadded -> nKEVs
     cq, cdate, ctag, ckind, clist, csig, csev, cdet, cnvd, cvendor, cage, cadded -> CVEs
   When a hash names a page, that page wins and only its own query keys travel with it; with no
   hash, the first bar whose keys are present (nKEVs, then CVEs, then Headlines) decides. */
(function (root) {
  'use strict';
  var DIMS = ['q', 'date', 'tag', 'kind', 'list', 'sig', 'sev', 'det', 'nvd', 'vendor', 'age', 'added'];
  function keyBar(k) {
    if (['q', 'date', 'tag', 'kind'].indexOf(k) > -1) return 'headlines';
    var p = k.charAt(0), rest = k.slice(1);
    if (DIMS.indexOf(rest) > -1) { if (p === 'v') return 'nkevs'; if (p === 'c') return 'cves'; }
    return null;
  }
  function hashBar(h) {
    var l = h.toLowerCase();
    if (l === 'headlines' || l.indexOf('h-') === 0) return 'headlines';
    if (l === 'vulns' || l.indexOf('vulns-') === 0 || l.indexOf('cve-') === 0 || l === 'nkev-explanation') return 'nkevs';
    if (l === 'cves' || l.indexOf('cves-') === 0) return 'cves';
    return null;
  }
  var PAGE = { headlines: 'wire/headlines/', nkevs: 'wire/nkevs/', cves: 'wire/cves/' };
  /* pathname is the hub's path ("/wire/", or "/base/wire/"); returns the new path+query+hash, or null. */
  function target(pathname, search, hash) {
    var base = String(pathname || '/wire/').replace(/wire\/(?:index\.html)?$/, '');
    var h = String(hash || '').replace(/^#/, '');
    var q = String(search || '').replace(/^\?/, '');
    var parts = q ? q.split('&').filter(Boolean) : [];
    var bars = {};
    parts.forEach(function (p) { var b = keyBar(p.split('=')[0]); if (b) bars[b] = true; });
    var bar = null, keepHash = '';
    var legacy = h.indexOf('=') > -1;
    if (legacy) {
      // #tag=ransomware&kind=news: the Headlines bar's own keys, from before they moved to the query.
      var lp = h.split('&').filter(function (p) { return p.indexOf('=') > 0 && keyBar(p.split('=')[0]) === 'headlines'; });
      if (lp.length) { bar = 'headlines'; parts = parts.filter(function (p) { return keyBar(p.split('=')[0]) !== 'headlines'; }).concat(lp); }
    }
    if (!bar && h) {
      bar = hashBar(h);
      if (bar) {
        var l = h.toLowerCase();
        keepHash = (l === 'headlines' || l === 'vulns' || l === 'cves') ? '' : '#' + (/^(?:cves?-|vulns-)/.test(l) ? l : h);
      }
    }
    if (!bar) {
      if (h && !legacy) return null;           // a hash that is not an old Wire address: leave it be
      bar = bars.nkevs ? 'nkevs' : bars.cves ? 'cves' : bars.headlines ? 'headlines' : null;
    }
    if (!bar) return null;
    var keep = parts.filter(function (p) { return keyBar(p.split('=')[0]) === bar; });
    return base + PAGE[bar] + (keep.length ? '?' + keep.join('&') : '') + keepHash;
  }
  if (typeof module !== 'undefined' && module.exports) { module.exports = { target: target }; }
  if (root && root.location && root.document) {
    var t = target(root.location.pathname, root.location.search, root.location.hash);
    if (t) root.location.replace(t);
  }
})(typeof window !== 'undefined' ? window : null);
