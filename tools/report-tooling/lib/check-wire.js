'use strict';

/* Verifies _data/wire.yml, the data behind /wire/.

   The failure this exists for is the quiet one. The timer on LXC-102 dies,
   nothing errors anywhere, and the page keeps serving month-old headlines under
   a name that promises freshness. Nothing in the Jekyll build would notice, and
   neither would a reader.

   PASS, FAIL and NOT CHECKED, the third never folded into the first. A missing
   file and an empty item list both mean this run verified nothing, and both say
   so rather than reporting a clean sweep of zero. See
   homelab-soc/docs/gate-honesty-contract.md. */

// Calibrated against the 15-minute timer (T-0458, 2026-10-28; hourly with a 4 hour
// limit from 2026-10-02, and two-hourly with an 8 hour limit before that). One hour
// is four consecutive misses of the 15-minute timer, which is a dead timer rather
// than a blip, as the old four hours was four misses of the hourly one. Measured
// before the change: 479 hourly runs from 2026-10-09 to 2026-10-28 with no gap over
// 1.05 hours, and one failed run (2026-10-14) that the next slot recovered. A healthy
// file is at most one slot plus the timer's 3 minute jitter old when written (18
// minutes), and the build adds a median 2.2 minutes (maximum 9.3 over 100 runs), so
// one hour sits more than twice above a healthy age yet still lets one OpenCTI
// hiccup or one push collision (one to two missed runs) pass.
var STALE_HOURS = 1;
var REQUIRED = ['title', 'url', 'source', 'date', 'kind'];
// Hues defined in assets/css/custom.scss as .hl-topic-c1 .. .hl-topic-c12.
var PALETTE_SIZE = 12;
// How many tags the page draws per item; the rest are never rendered.
// Two, not three: three left 60% of rows wrapping their tags to a second line.
var DISPLAYED_LABELS = 2;
// `vuln` is the daily VulnCheck KEV digest row the exporter adds (T-0396).
var KINDS = { research: 1, news: 1, vuln: 1 };
// The nKEVs tab (was Vulnerabilities) is fed by a separate read (VulnCheck's API) that can
// fail on its own. Its freshness is warned about past a day, never failed. Left at a day
// when the timer went to 15 minutes (T-0458): the exporter reads VulnCheck once a run, so
// a failed read already warns at once through vulns_status 'stale', and this limit only
// backstops a stale cache that keeps being republished. Not tied to the 15-minute
// cadence: a transient VulnCheck outage must not warn on every build for hours.
var VULNS_STALE_HOURS = 24;
var VULN_STATUSES = { ok: 1, stale: 1, unavailable: 1 };
// T-0522: the CVEs tab has its own read (cve.now), warned about the same way: past a day, never failed.
var CVES_STALE_HOURS = 24;
var CVES_CAP = 250;
var CVE_SHAPE = /^CVE-\d{4}-\d{4,}$/;
var DAY_SHAPE = /^\d{4}-\d{2}-\d{2}$/;
// T-0399: each row's CVSS base score, all four fields empty or all set. A row
// written before T-0399 carries none of them and checks clean.
var SCORE_KEYS = ['cvss', 'cvss_version', 'severity', 'scored_by'];
var SEVERITIES = { critical: 1, high: 1, medium: 1, low: 1 };
var CVSS_VERSIONS = { '4.0': 1, '3.1': 1, '3.0': 1, '2.0': 1 };
// 'cve.now': Revision 3's arm A takes cve.now's score and vector when our NVD data holds none, and the row says so.
var SCORED_BY = { NVD: 1, CNA: 1, ADP: 1, 'cve.now': 1 };

function vedasProblem(r) {
  if (!hasKey(r, 'vedas')) return '';
  return typeof r.vedas === 'number' && Number.isFinite(r.vedas) && r.vedas >= 0 && r.vedas <= 1
    ? '' : 'has vedas ' + JSON.stringify(r.vedas) + ', not a number in [0, 1]';
}

function scoreProblem(r) {
  var present = SCORE_KEYS.filter(function (k) { return hasKey(r, k); });
  if (present.length === 0) return '';
  if (present.length !== SCORE_KEYS.length) return 'carries only some score fields (' + present.join(', ') + ')';
  var empty = SCORE_KEYS.filter(function (k) { return r[k] === '' || r[k] === null; });
  if (empty.length === SCORE_KEYS.length) return '';
  if (empty.length) return 'has a partial score (' + empty.join(', ') + ' empty)';
  var n = Number(r.cvss);
  if (!(n > 0 && n <= 10)) return 'has cvss ' + JSON.stringify(r.cvss) + ', not a score in (0, 10]';
  if (!CVSS_VERSIONS[String(r.cvss_version)]) return 'has cvss_version ' + JSON.stringify(r.cvss_version);
  if (!SEVERITIES[String(r.severity)]) return 'has severity ' + JSON.stringify(r.severity);
  if (!SCORED_BY[String(r.scored_by)]) return 'has scored_by ' + JSON.stringify(r.scored_by);
  return '';
}

function hasKey(o, k) { return !!o && Object.prototype.hasOwnProperty.call(o, k); }

/* T-0407: the row's pointers. A row written before T-0407 carries none of
   them and checks clean; one that carries them is held to the exporter's
   shapes, since the page draws each as a link or a filter key. */
// Printable ASCII only after the host, the exporter's rule: a raw control
// character passes a "not whitespace" class (T-0407 review F1).
var REPORT_URL = /^https:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:[\/?#][!#-&(-;=?-\[\]-_a-~]*)?$/;
var NUCLEI_PATH = /^[A-Za-z0-9_.\/-]+\.ya?ml$/;
// T-0496: a rule file in cisagov/SIGMA_Rules, repo-relative. The same plain charset as a
// Nuclei path, so the link the page builds from it needs no escaping, plus no leading
// slash (that would make the blob URL carry an empty segment).
var CISA_PATH = /^[A-Za-z0-9_.\/-]+\.ya?ml$/;
function isCount(v) { return typeof v === 'number' && Number.isInteger(v) && v >= 0; }
function reportsOf(r) { return Array.isArray(r.reports) ? r.reports : []; }
function pointerProblems(r) {
  var out = [];
  if (hasKey(r, 'reports')) {
    if (!Array.isArray(r.reports)) out.push('has reports that are not a list');
    else {
      if (r.reports.length > 3) out.push('carries ' + r.reports.length + ' report links, over 3');
      r.reports.forEach(function (rp, i) {
        if (!rp || !REPORT_URL.test(String(rp.url || '')) || String(rp.url).length > 500) {
          out.push('report ' + (i + 1) + ' has url ' + JSON.stringify(rp && rp.url) + ', not a plain https link');
        } else if (typeof rp.host !== 'string' || !rp.host) {
          out.push('report ' + (i + 1) + ' has no host');
        }
      });
    }
  }
  ['reports_more', 'stories'].forEach(function (k) {
    if (hasKey(r, k) && !isCount(r[k])) out.push('has ' + k + ' ' + JSON.stringify(r[k]) + ', not a count');
  });
  if (hasKey(r, 'et_sids') && !(Array.isArray(r.et_sids) && r.et_sids.every(function (s) {
    return isCount(s) && s > 0; }))) {
    out.push('has et_sids ' + JSON.stringify(r.et_sids) + ', not a list of SIDs');
  }
  if (hasKey(r, 'nuclei') && r.nuclei !== '' &&
      !(typeof r.nuclei === 'string' && NUCLEI_PATH.test(r.nuclei) && r.nuclei.indexOf('..') === -1)) {
    out.push('has nuclei ' + JSON.stringify(r.nuclei) + ', not a template path');
  }
  // T-0496: CISA Sigma rule files and Snort 3 community SIDs. A row written before them
  // carries neither and checks clean; checkVulns holds a file that declares their counts
  // to carry both on every row.
  if (hasKey(r, 'cisa_sigma') && !(Array.isArray(r.cisa_sigma) && r.cisa_sigma.every(function (p) {
    return typeof p === 'string' && CISA_PATH.test(p) && p.indexOf('..') === -1 &&
      p.charAt(0) !== '/' && p.length <= 200; }))) {
    out.push('has cisa_sigma ' + JSON.stringify(r.cisa_sigma) + ', not a list of rule file paths');
  }
  if (hasKey(r, 'snort3_sids') && !(Array.isArray(r.snort3_sids) && r.snort3_sids.every(function (s, i, a) {
    return isCount(s) && s > 0 && (i === 0 || s > a[i - 1]); }))) {
    out.push('has snort3_sids ' + JSON.stringify(r.snort3_sids) + ', not a sorted list of distinct SIDs');
  }
  return out;
}

/* T-0468: the nKEV fields. `disclosed` is NVD's published day, `gap` the whole
   days from it to the VulnCheck KEV add (negative: VulnCheck listed it first),
   and the EPSS fields come from FIRST. A row written before T-0468 carries none
   of them and checks clean; one that carries them is held to the exporter's
   shapes, because the page prints each one, `epss_spark` straight into an SVG
   attribute, and the ratios are claims that can be recomputed from the row. */
// Anything below a space, DEL and the C1 range: a raw control character passes
// most "not whitespace" tests and breaks the YAML or the markup (T-0407 review F1).
var CONTROL_CHAR = /[\u0000-\u001f\u007f-\u009f]/;
// The exporter's points string: numbers, one decimal at most, commas and single spaces.
var SPARK_POINTS = /^\d+(?:\.\d)?,\d+(?:\.\d)?(?: \d+(?:\.\d)?,\d+(?:\.\d)?)*$/;
var SPARK_MAX_POINTS = 30;
var RATIO_SHAPE = /^\d+(?:\.\d)?$/;
// A score or percentile as the exporter writes it: a decimal string from 0 to 1.
var UNIT_SHAPE = /^(?:0(?:\.\d{1,9})?|1(?:\.0{1,9})?)$/;
function realDay(v) {
  if (typeof v !== 'string' || !DAY_SHAPE.test(v)) return NaN;
  var t = Date.parse(v + 'T00:00:00Z');
  return !isNaN(t) && new Date(t).toISOString().slice(0, 10) === v ? t : NaN;
}
function isEmpty(v) { return v === '' || v === null || v === undefined; }
function controlProblems(o, prefix, out) {
  if (typeof o === 'string') {
    if (CONTROL_CHAR.test(o)) out.push('has a control character in ' + prefix);
  } else if (Array.isArray(o)) {
    o.forEach(function (v, i) { controlProblems(v, prefix + '[' + i + ']', out); });
  } else if (o && typeof o === 'object') {
    Object.keys(o).forEach(function (k) { controlProblems(o[k], prefix ? prefix + '.' + k : k, out); });
  }
  return out;
}
function nkevProblems(r) {
  var out = controlProblems(r, '', []);
  out = out.concat(detailsFieldProblems(r));
  var has = hasKey(r, 'disclosed') || hasKey(r, 'gap');
  if (hasKey(r, 'disclosed') !== hasKey(r, 'gap')) out.push('carries only one of disclosed and gap');
  if (hasKey(r, 'disclosed') && !isEmpty(r.disclosed) && isNaN(realDay(r.disclosed))) {
    out.push('has disclosed ' + JSON.stringify(r.disclosed) + ', not empty or a real day');
  }
  if (hasKey(r, 'gap') && !isEmpty(r.gap) && !(typeof r.gap === 'number' && Number.isInteger(r.gap))) {
    out.push('has gap ' + JSON.stringify(r.gap) + ', not empty or an integer');
  }
  if (has && !isEmpty(r.gap) && isEmpty(r.disclosed)) out.push('has a gap but no disclosed day');
  if (has && isEmpty(r.gap) && !isEmpty(r.disclosed)) out.push('has a disclosed day but no gap');
  if (typeof r.gap === 'number' && !isNaN(realDay(r.disclosed)) && !isNaN(realDay(r.added))) {
    var days = Math.round((realDay(r.added) - realDay(r.disclosed)) / 86400000);
    if (days !== r.gap) out.push('has gap ' + r.gap + ' but added minus disclosed is ' + days + ' days');
  }
  ['epss', 'epss_pct', 'epss_pre', 'epss_max'].forEach(function (k) {
    if (hasKey(r, k) && !isEmpty(r[k]) && !(typeof r[k] === 'string' && UNIT_SHAPE.test(r[k]))) {
      out.push('has ' + k + ' ' + JSON.stringify(r[k]) + ', not empty or a number from 0 to 1');
    }
  });
  if (hasKey(r, 'epss_date') && !isEmpty(r.epss_date) && isNaN(realDay(r.epss_date))) {
    out.push('has epss_date ' + JSON.stringify(r.epss_date) + ', not empty or a real day');
  }
  // Which comparisons cross an EPSS model change; only an EPSS row can carry a mark.
  if (hasKey(r, 'epss_xmodel') && !isEmpty(r.epss_xmodel)) {
    if (typeof r.epss_xmodel !== 'string' || !/^(?:pre|spark|pre,spark)$/.test(r.epss_xmodel)) {
      out.push('has epss_xmodel ' + JSON.stringify(r.epss_xmodel) + ', not empty, pre, spark or pre,spark');
    } else if (isEmpty(r.epss)) {
      out.push('has epss_xmodel ' + r.epss_xmodel + ' but no epss');
    } else if (r.epss_xmodel.indexOf('pre') === 0 && isEmpty(r.epss_pre)) {
      out.push('has epss_xmodel pre but no epss_pre');
    }
  }
  if (hasKey(r, 'epss_spark') && !isEmpty(r.epss_spark)) {
    var sp = r.epss_spark;
    if (typeof sp !== 'string' || sp.length > 800 || !SPARK_POINTS.test(sp)) {
      out.push('has epss_spark that is not a points list of numbers');
    } else if (sp.split(' ').length > SPARK_MAX_POINTS) {
      out.push('has epss_spark with over ' + SPARK_MAX_POINTS + ' points');
    }
  }
  ['ratio_now', 'ratio_pre'].forEach(function (k) {
    if (hasKey(r, k) && !isEmpty(r[k]) && !(typeof r[k] === 'string' && RATIO_SHAPE.test(r[k]))) {
      out.push('has ' + k + ' ' + JSON.stringify(r[k]) + ', not empty or a number');
    }
  });
  // The ratio is (CVSS / 10) / EPSS to one decimal: recompute it from the row.
  [['ratio_now', 'epss'], ['ratio_pre', 'epss_pre']].forEach(function (pair) {
    var ratio = r[pair[0]], e = r[pair[1]];
    if (isEmpty(ratio) || !RATIO_SHAPE.test(String(ratio))) return;
    var cv = Number(r.cvss), ev = Number(e);
    if (isEmpty(e) || !(ev > 0) || !(cv > 0 && cv <= 10)) {
      out.push('has ' + pair[0] + ' ' + ratio + ' but no CVSS or ' + pair[1] + ' to compute it from');
    } else if (Math.abs((cv / 10) / ev - Number(ratio)) > 0.11) {
      out.push('has ' + pair[0] + ' ' + ratio + ' but (CVSS / 10) / ' + pair[1] + ' is ' + ((cv / 10) / ev).toFixed(1));
    }
  });
  return out;
}

/* T-0522: the cve.now fields. They arrive on nKEV rows (only when the entry carries them) and on
   every CVEs row. A row written before them carries none and checks clean; one that carries them
   is held to the exporter's shapes, because the page builds a link from a Metasploit path, an
   Exploit-DB id and an advisory id, and prints the rest. The shape rule behind absence: a flag that
   cve.now did not evaluate is simply not written (never "none"), so an empty value here means
   "nothing to show", not "checked and clear". */
var SSVC_EXPL = { none: 1, poc: 1, active: 1 };
var SSVC_AUTO = { yes: 1, no: 1 };
var SSVC_IMPACT = { partial: 1, total: 1 };
// cve.now lists a Metasploit module as a repo-relative path; the page appends it to
// github.com/rapid7/metasploit-framework/blob/master/. No "..", plain charset, so no escaping is needed.
var MSF_PATH = /^modules\/[A-Za-z0-9_.\/-]+\.rb$/;
var EDB_ID = /^\d{1,8}$/;
// Starts with a digit, or v and a digit; no wildcard. The exporter's validator for a fixed version
// (cve.now carries junk such as "log4j-core*").
var FIXED_VERSION = /^[vV]?\d[0-9A-Za-z.+_-]{0,39}$/;
// The real exporter output (T-0522 sample) joins one fixed version per product branch with ", "
// ("10.4.3, 10.2.7"; Windows builds "10.0.14393.9612, 10.0.17763.9376"). Every item must be a version.
var FIXED_MAX_ITEMS = 12;
var FIXED_MAX_LEN = 300;
function fixedProblem(v) {
  if (typeof v !== 'string' || v.length > FIXED_MAX_LEN) return 'not empty or a version, or a comma-separated list of versions';
  var items = v.split(',');
  if (items.length > FIXED_MAX_ITEMS) return 'lists ' + items.length + ' versions, over ' + FIXED_MAX_ITEMS;
  for (var i = 0; i < items.length; i++) {
    if (!FIXED_VERSION.test(items[i].replace(/^ /, ''))) return 'not empty or a version, or a comma-separated list of versions';
  }
  return '';
}
var ALIAS_ID = /^(?:GHSA(?:-[a-z0-9]{4}){3}|EUVD-\d{4}-\d{4,})$/i;
var MAX_LIST = 25;
function cvenowProblems(r) {
  var out = [];
  [['ssvc_expl', SSVC_EXPL], ['ssvc_auto', SSVC_AUTO], ['ssvc_impact', SSVC_IMPACT]].forEach(function (p) {
    if (hasKey(r, p[0]) && !isEmpty(r[p[0]]) && !(typeof r[p[0]] === 'string' && p[1][r[p[0]]] === 1)) {
      out.push('has ' + p[0] + ' ' + JSON.stringify(r[p[0]]) + ', not empty or one of ' + Object.keys(p[1]).join('/'));
    }
  });
  function list(k, re) {
    if (!hasKey(r, k)) return;
    var v = r[k];
    if (!Array.isArray(v)) { out.push('has ' + k + ' that is not a list'); return; }
    if (v.length > MAX_LIST) out.push('has ' + v.length + ' ' + k + ', over ' + MAX_LIST);
    v.forEach(function (x) {
      if (typeof x !== 'string' || !re.test(x) || x.indexOf('..') !== -1 || x.length > 200) {
        out.push('has ' + k + ' entry ' + JSON.stringify(x) + ', not the expected shape');
      }
    });
  }
  list('msf', MSF_PATH);
  list('edb', EDB_ID);
  list('aliases', ALIAS_ID);
  if (hasKey(r, 'fixed') && !isEmpty(r.fixed) && fixedProblem(r.fixed)) {
    out.push('has fixed ' + JSON.stringify(r.fixed) + ', ' + fixedProblem(r.fixed));
  }
  if (hasKey(r, 'kev_due') && !isEmpty(r.kev_due) && isNaN(realDay(r.kev_due))) {
    out.push('has kev_due ' + JSON.stringify(r.kev_due) + ', not empty or a real day');
  }
  return out;
}

/* T-0532: the fields part E of the task adds, on either tab's rows: the Details fact
   sheet prints or links them, so each holds the exporter's shape (design section 5).
   `desc` is the CVE record's English description, capped at 3,000 characters; `cwe` a
   list of at most five CWE ids; `affected` at most six affected-version lines, each at
   most 160 characters. Control characters in any of them are caught by
   controlProblems, which already runs over the whole row. A row that carries none of
   the new keys checks clean: a wire.yml written before part E is valid input. */
var DESC_MAX_LEN = 3000;
var CWE_SHAPE = /^CWE-\d+$/;
var CWE_MAX = 5;
var AFFECTED_MAX = 6;
var AFFECTED_ITEM_MAX = 160;
function briefly(v) {
  var t = JSON.stringify(v);
  return t.length > 80 ? t.slice(0, 77) + '...' : t;
}
function detailsFieldProblems(r) {
  var out = [];
  if (hasKey(r, 'desc') && !isEmpty(r.desc) &&
      !(typeof r.desc === 'string' && r.desc.length <= DESC_MAX_LEN && r.desc.trim() !== '')) {
    out.push('has desc ' + briefly(r.desc) + ', not empty or text up to ' + DESC_MAX_LEN + ' characters');
  }
  if (hasKey(r, 'cwe')) {
    if (!Array.isArray(r.cwe)) out.push('has cwe that is not a list');
    else {
      if (r.cwe.length > CWE_MAX) out.push('has ' + r.cwe.length + ' cwe entries, over ' + CWE_MAX);
      r.cwe.forEach(function (x) {
        if (typeof x !== 'string' || !CWE_SHAPE.test(x)) {
          out.push('has a cwe entry ' + briefly(x) + ', not a CWE id');
        }
      });
    }
  }
  if (hasKey(r, 'affected')) {
    if (!Array.isArray(r.affected)) out.push('has affected that is not a list');
    else {
      if (r.affected.length > AFFECTED_MAX) {
        out.push('has ' + r.affected.length + ' affected entries, over ' + AFFECTED_MAX);
      }
      r.affected.forEach(function (x) {
        if (typeof x !== 'string' || !x.trim() || x.length > AFFECTED_ITEM_MAX) {
          out.push('has an affected entry ' + briefly(x) + ', not text up to ' +
            AFFECTED_ITEM_MAX + ' characters');
        }
      });
    }
  }
  /* The vector the score came from, on nKEV rows as well now (the CVEs tab carried
     it from T-0522). */
  if (hasKey(r, 'cvss_vector') && !isEmpty(r.cvss_vector) &&
      !(typeof r.cvss_vector === 'string' && r.cvss_vector.length <= 120 && CVSS_VECTOR.test(r.cvss_vector))) {
    out.push('has cvss_vector ' + briefly(r.cvss_vector) + ', not empty or a CVSS vector');
  }
  if (!isEmpty(r.cvss_vector) && isEmpty(r.cvss)) out.push('has a cvss_vector but no cvss');
  return out;
}

/* T-0899 (R8-09): the three rules every per-row exporter family below repeated, one definition each.
   keyGroup: a family's keys are all present or all absent; 'partial' carries the exporter's message.
   reasonOrderProblems: a reason list uses only names in its order list, each once, in that order.
   reconcileCount: a count the file declares must equal the rows' count (warns in the one shared wording). */
var GROUP_WORDS = { 4: 'four', 5: 'five' };
function keyGroup(r, keys, label) {
  var present = keys.filter(function (k) { return hasKey(r, k); });
  if (!present.length) return { state: 'none', present: present };
  if (present.length !== keys.length) {
    return { state: 'partial', present: present, message: 'carries only some ' + label + ' keys (' + present.join(', ') +
      '); the exporter writes all ' + (GROUP_WORDS[keys.length] || keys.length) + ' or none' };
  }
  return { state: 'all', present: present };
}
function reasonOrderProblems(list, order, label) {
  var out = [], last = -1;
  list.forEach(function (t) {
    var at = order.indexOf(t);
    if (at === -1) out.push('lists unknown ' + label + ' reason ' + JSON.stringify(t));
    else if (at <= last) out.push('lists ' + label + ' reason ' + t + ' out of order or twice (order: ' + order.join(', ') + ')');
    else last = at;
  });
  return out;
}
function reconcileCount(warnings, scope, k, declared, actual) {
  if (Number(declared) !== actual) warnings.push(scope + ' ' + k + ' disagrees with the rows: declared ' + declared + ', actual ' + actual);
}

/* The `vulns:` section, against the canonical row schema (cve, added, vendor,
   product, cisa_added, evidence, older; T-0394 design section 4), the score
   (T-0399) and the pointers (T-0407).

   Every problem here is a WARNING, never a FAIL. The Pages gate in pages.yml
   keeps wire.yml only when every FAIL is a stale: one, so a vulnerability
   FAIL would drop the HEADLINES too, for a fault in a separate API read. The
   page already falls back on its own: it draws the unavailable notice when
   vulns_status is not ok or stale, and skips a row with no cve or added.

   The one exception is a description key, returned in `problems` (a FAIL):
   only a code defect could produce one, the publisher refuses it too, and the
   Wire never ships body text. `now` is epoch ms. */
function checkVulns(doc, now) {
  var problems = [];
  var warnings = [];
  var rows = doc.vulns;
  if (!hasKey(doc, 'vulns_status') && !hasKey(doc, 'vulns')) {
    warnings.push('no vulns section, so the Vulnerabilities tab shows its ' +
      'unavailable notice (a wire.yml from before T-0396?)');
    return { problems: problems, warnings: warnings, total: 0 };
  }
  var status = doc.vulns_status;
  if (!VULN_STATUSES[status]) {
    warnings.push('vulns_status is ' + JSON.stringify(status) +
      ', not ok, stale or unavailable; the tab will show its unavailable notice');
  } else if (status !== 'ok') {
    warnings.push('vulns_status is ' + status + ': the VulnCheck read failed on ' +
      'the last run' + (status === 'stale' ? ', so the tab shows the cached rows' : ''));
  }
  if (!Array.isArray(rows)) rows = [];
  if ((status === 'ok' || status === 'stale') && !rows.length) {
    warnings.push('vulns_status is ' + status + ' but there are no rows');
  }

  var vgen = Date.parse(doc.vulns_generated_at || '');
  if (rows.length && !vgen) {
    warnings.push('vulns_generated_at is missing or unparseable: ' + doc.vulns_generated_at);
  } else if (vgen && (now - vgen) / 3600000 > VULNS_STALE_HOURS) {
    warnings.push('vulns_generated_at is ' + ((now - vgen) / 3600000).toFixed(1) +
      ' hours old, over ' + VULNS_STALE_HOURS);
  }

  var seen = Object.create(null);
  var nCisa = 0, nOlder = 0, nUnscored = 0;
  var nSev = { critical: 0, high: 0, medium: 0, low: 0 };
  var nPtr = { reported: 0, stories: 0, et: 0, nuclei: 0, detect: 0 };
  // T-0496: counted apart, since a file written before them declares neither.
  var nRule = { cisa_sigma: 0, snort3: 0 };
  var nNoRuleFields = 0;
  var nNkev = { disclosed: 0, prenvd: 0, epss: 0, epss_pre: 0 };
  var nNp = 0, npRows = [], nEventMoved = 0;
  rows.forEach(function (r, n) {
    r = r || {};
    var where = 'vulns row ' + (n + 1) + ' (' + String(r.cve || '?') + ')';
    var vp = vedasProblem(r);
    if (vp) problems.push(where + ' ' + vp);
    if (hasKey(r, 'description')) {
      problems.push(where + ' carries a description field. The Wire publishes ' +
        'no body text, VulnCheck\'s included.');
    }
    if (!CVE_SHAPE.test(String(r.cve || ''))) warnings.push(where + ' has no CVE id in CVE shape');
    if (!DAY_SHAPE.test(String(r.added || ''))) warnings.push(where + ' has no added day (YYYY-MM-DD)');
    if (typeof r.vendor !== 'string') warnings.push(where + ' has no vendor field');
    ['cisa_added', 'evidence'].forEach(function (k) {
      var v = r[k];
      if (v !== undefined && v !== null && v !== '' && !DAY_SHAPE.test(String(v))) {
        warnings.push(where + ' has ' + k + ' ' + JSON.stringify(v) + ', not empty or a day');
      }
    });
    if (typeof r.older !== 'boolean') warnings.push(where + ' has a non-boolean older');
    var sp = scoreProblem(r);
    if (sp) warnings.push(where + ' ' + sp);
    else if (SEVERITIES[String(r.severity)]) nSev[r.severity]++;
    else nUnscored++;
    pointerProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    nkevProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    npProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    eventProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    if (hasKey(r, 'event') && typeof r.event === 'string' && r.event !== r.added) nEventMoved++;
    if (isNp(r)) { nNp++; npRows.push(r); }
    cvenowProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    if (!isEmpty(r.disclosed)) nNkev.disclosed++;
    if (typeof r.gap === 'number' && r.gap < 0) nNkev.prenvd++;
    if (!isEmpty(r.epss)) nNkev.epss++;
    if (!isEmpty(r.epss_pre)) nNkev.epss_pre++;
    if (reportsOf(r).length) nPtr.reported++;
    if (Number(r.stories) > 0) nPtr.stories++;
    var hasEt = Array.isArray(r.et_sids) && r.et_sids.length > 0;
    var hasNu = typeof r.nuclei === 'string' && r.nuclei !== '';
    var hasCs = Array.isArray(r.cisa_sigma) && r.cisa_sigma.length > 0;
    var hasSn = Array.isArray(r.snort3_sids) && r.snort3_sids.length > 0;
    if (hasEt) nPtr.et++;
    if (hasNu) nPtr.nuclei++;
    if (hasCs) nRule.cisa_sigma++;
    if (hasSn) nRule.snort3++;
    if (hasEt || hasNu || hasCs || hasSn) nPtr.detect++;
    if (!hasKey(r, 'cisa_sigma') || !hasKey(r, 'snort3_sids')) nNoRuleFields++;
    if (r.cve && seen[r.cve]) warnings.push(where + ' repeats a CVE');
    if (r.cve) seen[r.cve] = 1;
    if (r.cisa_added) nCisa++;
    if (r.older === true) nOlder++;
  });

  var vc = doc.vulns_counts || {};
  if (rows.length && (Number(vc.total) !== rows.length || Number(vc.cisa) !== nCisa ||
      Number(vc.older) !== nOlder)) {
    warnings.push('vulns_counts disagree with the rows: declared total=' + vc.total +
      ' cisa=' + vc.cisa + ' older=' + vc.older + ', actual ' + rows.length + '/' +
      nCisa + '/' + nOlder);
  }
  // The per-band counts arrive with T-0399; a file written before carries
  // none, and is not held to them.
  if (rows.length && hasKey(vc, 'unscored')) {
    var bad = Object.keys(nSev).filter(function (k) { return Number(vc[k]) !== nSev[k]; });
    if (Number(vc.unscored) !== nUnscored) bad.push('unscored');
    if (bad.length) {
      warnings.push('vulns_counts severity disagrees with the rows on ' + bad.join(', ') +
        ': declared ' + bad.map(function (k) { return k + '=' + vc[k]; }).join(' ') +
        ', actual ' + bad.map(function (k) { return k + '=' + (k === 'unscored' ? nUnscored : nSev[k]); }).join(' '));
    }
  }
  // The pointer counts arrive with T-0407 and feed the page's chips.
  if (rows.length && hasKey(vc, 'reported')) {
    var badp = Object.keys(nPtr).filter(function (k) { return Number(vc[k]) !== nPtr[k]; });
    if (badp.length) {
      warnings.push('vulns_counts pointers disagree with the rows on ' + badp.join(', ') +
        ': declared ' + badp.map(function (k) { return k + '=' + vc[k]; }).join(' ') +
        ', actual ' + badp.map(function (k) { return k + '=' + nPtr[k]; }).join(' '));
    }
  }
  // T-0496: the CISA Sigma and Snort 3 counts feed the two filter buttons. A file that
  // declares either must carry both fields on every row, and the declared count must
  // match the rows; rows that carry rules while the count is missing would draw the Rules
  // chip but no filter button, so that warns too. A file with neither is an older one.
  if (rows.length) {
    var declares = hasKey(vc, 'cisa_sigma') || hasKey(vc, 'snort3');
    if (declares && nNoRuleFields) {
      warnings.push('vulns_counts declares CISA Sigma or Snort 3 counts but ' + nNoRuleFields +
        ' of ' + rows.length + ' rows lack cisa_sigma or snort3_sids');
    }
    Object.keys(nRule).forEach(function (k) {
      if (hasKey(vc, k)) {
        reconcileCount(warnings, 'vulns_counts', k, vc[k], nRule[k]);
      } else if (nRule[k] > 0) {
        warnings.push('rows carry ' + nRule[k] + ' ' + k + ' rule rows but vulns_counts has no ' +
          k + ', so the filter button is not drawn');
      }
    });
  }
  // The nKEV counts arrive with T-0468 and feed the page's pre-NVD chip.
  if (rows.length && hasKey(vc, 'prenvd')) {
    var badn = Object.keys(nNkev).filter(function (k) { return Number(vc[k]) !== nNkev[k]; });
    if (badn.length) {
      warnings.push('vulns_counts nKEV fields disagree with the rows on ' + badn.join(', ') +
        ': declared ' + badn.map(function (k) { return k + '=' + vc[k]; }).join(' ') +
        ', actual ' + badn.map(function (k) { return k + '=' + nNkev[k]; }).join(' '));
    }
  }
  // T-0638: the Priority group. Held to the rows when declared; rows with the keys but no counts, or
  // counts but no keys, render the group from the rows alone (the counts only label it).
  var anyNp = rows.some(function (r) { return r && NP_KEYS.some(function (k) { return hasKey(r, k); }); });
  if (rows.length && hasKey(vc, 'np_priority')) {
    if (!isCount(vc.np_priority)) warnings.push('vulns_counts np_priority is ' + JSON.stringify(vc.np_priority) + ', not a whole number of 0 or more');
    else reconcileCount(warnings, 'vulns_counts', 'np_priority', vc.np_priority, nNp);
  } else if (nNp > 0) {
    warnings.push('rows carry ' + nNp + ' np_rank rows but vulns_counts has no np_priority');
  }
  // T-0667 (R2): the cap is gone. The old shape carries np_top (a cap) and is held to it; the new shape
  // carries np_per_product: true and no np_top, and is held to one ranked row per product instead.
  var npTop = hasKey(vc, 'np_top') && isCount(vc.np_top) ? vc.np_top : null;
  if (hasKey(vc, 'np_top') && !isCount(vc.np_top)) warnings.push('vulns_counts np_top is ' + JSON.stringify(vc.np_top) + ', not a whole number of 0 or more');
  if (npTop !== null && nNp > npTop) warnings.push('the Priority group has ' + nNp + ' rows, over np_top ' + npTop);
  var perProduct = hasKey(vc, 'np_per_product');
  if (perProduct && vc.np_per_product !== true) warnings.push('vulns_counts np_per_product is ' + JSON.stringify(vc.np_per_product) + ', not true');
  perProduct = perProduct && vc.np_per_product === true;
  if (hasKey(vc, 'np_threshold') && !isCount(vc.np_threshold)) warnings.push('vulns_counts np_threshold is ' + JSON.stringify(vc.np_threshold) + ', not a whole number of 0 or more');
  if (hasKey(vc, 'np_classes') && NP_CLASS_SETS.indexOf(vc.np_classes) === -1) warnings.push('vulns_counts np_classes is ' + JSON.stringify(vc.np_classes) + ', not one of ' + NP_CLASS_SETS.join(', '));
  if (anyNp) {
    var npRanks = npRows.map(function (r) { return r.np_rank; }).sort(function (a, b) { return a - b; });
    if (npRanks.some(function (v, i) { return v !== i + 1; })) warnings.push('np_rank is not 1..' + nNp + ' without gaps or repeats');
    var byRank = npRows.slice().sort(function (a, b) { return a.np_rank - b.np_rank; });
    byRank.forEach(function (r, i) {
      if (i && r.np_score > byRank[i - 1].np_score) warnings.push(r.cve + ' np_rank puts it below a lower score');
      else if (i && perProduct && r.np_score === byRank[i - 1].np_score) {
        var tie = npTieProblem(byRank[i - 1], r);
        if (tie) warnings.push(r.cve + ' ' + tie);
      }
      if (hasKey(vc, 'np_threshold') && isCount(vc.np_threshold) && r.np_score < vc.np_threshold) warnings.push(r.cve + ' has np_rank but np_score ' + r.np_score + ' is under np_threshold ' + vc.np_threshold);
    });
    // One ranked row per product (new shape), and every product with a row at the threshold has its one.
    var rankedProducts = Object.create(null);
    byRank.forEach(function (r) {
      var key = npProductKey(r);
      if (key === '') return;
      if (perProduct && rankedProducts[key]) warnings.push(r.cve + ' is a second ranked row for ' + npProductLabel(key) + ' (' + rankedProducts[key] + ' holds the rank): np_per_product allows one');
      else rankedProducts[key] = r.cve;
    });
    if (hasKey(vc, 'np_threshold') && isCount(vc.np_threshold)) {
      var lastScore = byRank.length ? byRank[byRank.length - 1].np_score : null;
      var full = npTop !== null && nNp >= npTop;
      rows.forEach(function (r) {
        if (!(r && hasKey(r, 'np_rank') && r.np_rank === 0 && Number.isInteger(r.np_score) && r.np_score >= vc.np_threshold)) return;
        if (perProduct) {
          // Unranked by the one-per-product rule: fine when its product has a ranked row, wrong when it has none.
          var pk = npProductKey(r);
          if (pk !== '' && rankedProducts[pk]) return;
          warnings.push(r.cve + ' scores ' + r.np_score + ' (threshold ' + vc.np_threshold + ') but has no np_rank and no ranked row of its product');
          return;
        }
        // A full group (np_top reached) leaves lower-ranked rows over the threshold out; then only a row that
        // outscores the group's last row is wrong.
        if (!full || r.np_score > lastScore) warnings.push(r.cve + ' scores ' + r.np_score + ' (threshold ' + vc.np_threshold + (full ? ', group full at ' + npTop : '') + ') but has no np_rank');
      });
    }
  }
  // T-0667 (R1): the counts the exporter adds with the event day. Each is held to the rows when it can be.
  ['cisa_admitted', 'cisa_missing', 'event_moved'].forEach(function (k) {
    if (hasKey(vc, k) && !isCount(vc[k])) warnings.push('vulns_counts ' + k + ' is ' + JSON.stringify(vc[k]) + ', not a whole number of 0 or more');
  });
  if (rows.length && hasKey(vc, 'event_moved') && isCount(vc.event_moved) && rows.some(function (r) { return hasKey(r, 'event'); }) && vc.event_moved !== nEventMoved) {
    reconcileCount(warnings, 'vulns_counts', 'event_moved', vc.event_moved, nEventMoved);
  }
  if (hasKey(vc, 'cisa_admitted') && isCount(vc.cisa_admitted) && vc.cisa_admitted > rows.length) {
    warnings.push('vulns_counts cisa_admitted ' + vc.cisa_admitted + ' is more than the ' + rows.length + ' rows');
  }
  // T-0565 contract: older files remain readable; a grouped export must be complete.
  if (rows.some(function (r) { return hasKey(r, 'age_group') || hasKey(r, 'prio'); })) {
    var ages = {new: 0, mid: 0, old: 0, unknown: 0}, ranks = {}, batches = {}, wp = 0;
    rows.forEach(function (r) {
      var days = isEmpty(r.disclosed) ? NaN : (realDay(r.added) - realDay(r.disclosed)) / 86400000;
      var age = isNaN(days) ? 'unknown' : days < 30 ? 'new' : days <= 365 ? 'mid' : 'old';
      if (r.age_group !== age) warnings.push(r.cve + ' age_group differs from disclosure-to-listing age');
      if (hasKey(ages, r.age_group)) ages[r.age_group]++;
      if (!Number.isInteger(r.prio) || r.prio < 1 || r.prio > rows.length || ranks[r.prio])
        warnings.push(r.cve + ' prio is not a unique rank in 1..' + rows.length);
      ranks[r.prio] = true;
      if (hasKey(r, 'wp') && r.wp !== true) warnings.push(r.cve + ' wp must be true or absent');
      if (r.wp) wp++;
      if (hasKey(r, 'batch')) {
        // T-0667 (R3): a batch is keyed by the row's event day (its added day on a row with no event).
        if (!r.wp || r.batch !== 'wp-' + eventDay(r)) warnings.push(r.cve + ' batch must match its WordPress event day');
        batches[r.batch] = (batches[r.batch] || 0) + 1;
      }
    });
    Object.keys(ages).forEach(function (a) {
      if (vc['age_' + a] !== ages[a]) warnings.push('vulns_counts age_' + a + ' disagrees with rows');
    });
    if (vc.wp !== wp) warnings.push('vulns_counts wp disagrees with rows');
    var declared = Array.isArray(vc.batches) ? vc.batches : [];
    if (declared.length !== Object.keys(batches).length) warnings.push('vulns_counts batches disagrees with rows');
    declared.forEach(function (b) {
      if (b.key !== 'wp-' + b.day || b.n !== batches[b.key] || b.n < WP_FOLD_MIN)
        warnings.push('vulns_counts batch differs from rows or has fewer than ' + WP_FOLD_MIN + ' rows');
    });
  }
  return { problems: problems, warnings: warnings, total: rows.length };
}

/* The `cves:` section (T-0522), the CVEs tab. The same WARN policy as `vulns:`, for the same reason:
   pages.yml drops the whole wire.yml on a non-stale FAIL, and the headlines must never depend on
   the cve.now read. Two things are a FAIL, because only a code defect could produce them and the
   Wire's rules forbid them: a row carrying body text (`description`, `summary` or `context`), since
   cve.now's model-written summaries are never published (design, Part 4: it omitted a fix status
   3 of 3 times, affected versions 6 of 6, and invented a claim once).

   The guarantee stated at the exporter and re-checked here: every row is a CVE the selection rule
   admits. Each signal the row lists must be visible in the row (a Metasploit signal with no Metasploit
   module is a claim the page cannot show), and each signal the row shows must be listed. `now` is
   epoch ms. A CVE id in both sections is a FAIL, decided in check() (the two tabs are disjoint by
   construction, and a repeat means the exporter's exclusion broke). */
var CVES_KEYS = ['cve', 'published', 'vendor', 'product', 'title', 'cvss', 'cvss_version', 'severity',
  'scored_by', 'epss', 'epss_pct', 'epss_date', 'epss_max', 'epss_spark', 'signals', 'msf', 'edb',
  'et_sids', 'nuclei', 'cisa_sigma', 'snort3_sids', 'ssvc_expl', 'ssvc_auto', 'ssvc_impact',
  'fixed', 'aliases', 'stories', 'cvss_vector', 'kev_product', 'kev_product_n'];
/* T-0565: tooling sources admit alongside the two probability reasons. */
var CVES_SIGNALS = { msf: 1, edb: 1, nuclei: 1, et: 1, epss90: 1, epss_vedas: 1, wp_unauth: 1 };
var CVES_ARMS = ['msf', 'edb', 'nuclei', 'et', 'epss90', 'epss_vedas', 'wp_unauth'];
var CVSS_VECTOR = /^(?:CVSS:\d\.\d\/)?[A-Za-z]{1,3}:[A-Za-z0-9]{1,3}(?:\/[A-Za-z]{1,3}:[A-Za-z0-9]{1,3})*$/;
var CVES_BODY_KEYS = ['description', 'summary', 'context'];
/* T-0628: the priority picks. Five keys the exporter writes on every row once picks exist (empty on a
   row that is not a pick), checked only when present so data from before them still passes (the site
   deploys before the exporter). Contract: tasks/runs/T-0628/contract.md. Like every CVEs-tab data
   check here they are WARN lines, not a FAIL: pages.yml drops the whole wire.yml on a FAIL, and the
   headlines must not depend on this read. */
var PICK_KEYS = ['pick_day', 'pick_score', 'pick_reasons', 'pick_class', 'pick_seeded'];
var PICK_REASON_ORDER = ['tooling', 'nomi', 'ssvc', 'epss90', 'noauth', 'critical', 'class'];
var PICK_CLASSES = ['Edge and network device', 'File transfer', 'IT and remote management', 'Identity and access',
  'Virtualization and backup', 'Email and collaboration', 'Operating system or browser', 'Enterprise application', 'CMS core'];
/* T-0638: the nKEVs Priority group. Four keys the exporter writes on every nKEV row once the ranking
   exists, checked only when present so data from before them still passes and renders no group (the
   site deploys before the exporter). Contract: tasks/runs/T-0638/contract.md. WARN lines, not FAILs,
   for the reason the CVEs picks give above. */
var NP_KEYS = ['np_score', 'np_reasons', 'np_class', 'np_rank'];
/* T-0668: 'cisa' is no longer a point (a KEV listing is what puts a row on the tab). It stays in the
   order list so data written before the exporter change, which lists it for 1 point, still validates;
   a new row that omits it but keeps the point in np_score fails the add-up check below. */
var NP_REASON_ORDER = ['noauth', 'critical', 'class', 'tooling', 'cisa', 'fresh'];
var NP_CLASSES = PICK_CLASSES.concat(['AI and ML application', 'OT and industrial control']);
var NP_CLASS_SETS = ['v2+addendum', 'v2', 'none'];
function isNp(r) { return hasKey(r, 'np_rank') && Number.isInteger(r.np_rank) && r.np_rank > 0; }
function npPoints(r) {
  var t = 0;
  if (!Array.isArray(r.np_reasons)) return NaN;
  r.np_reasons.forEach(function (k) {
    if (k === 'class') t += r.np_class === 'Operating system or browser' ? 1 : 2;
    else t += 1;
  });
  return t;
}
function npProblems(r) {
  var out = [];
  var group = keyGroup(r, NP_KEYS, 'np_');
  if (group.state === 'none') return out;
  if (group.state === 'partial') { out.push(group.message); return out; }
  if (!(Number.isInteger(r.np_score) && r.np_score >= 0)) out.push('has np_score ' + JSON.stringify(r.np_score) + ', not a whole number of 0 or more');
  if (!(Number.isInteger(r.np_rank) && r.np_rank >= 0)) out.push('has np_rank ' + JSON.stringify(r.np_rank) + ', not a whole number of 0 or more');
  if (!Array.isArray(r.np_reasons)) out.push('has np_reasons that are not a list');
  else {
    reasonOrderProblems(r.np_reasons, NP_REASON_ORDER, 'np').forEach(function (m) { out.push(m); });
    var hasClassToken = r.np_reasons.indexOf('class') !== -1;
    if (typeof r.np_class === 'string') {
      if (hasClassToken && r.np_class === '') out.push('lists the class reason but np_class is empty');
      if (!hasClassToken && r.np_class !== '') out.push('has an np_class but does not list the class reason');
    }
    if (Number.isInteger(r.np_score) && !out.length && npPoints(r) !== r.np_score) {
      out.push('has np_score ' + r.np_score + ' but its reasons add up to ' + npPoints(r));
    }
    if (r.np_reasons.indexOf('fresh') !== -1 && hasKey(r, 'age_group') && r.age_group !== 'new') {
      out.push('lists the fresh reason but its age_group is ' + JSON.stringify(r.age_group));
    }
  }
  if (typeof r.np_class !== 'string') out.push('has an np_class that is not text');
  else if (r.np_class !== '' && NP_CLASSES.indexOf(r.np_class) === -1) out.push('has unknown np_class ' + JSON.stringify(r.np_class));
  return out;
}
/* T-0667 (R1, R3, R4): the event day. Five keys the exporter writes on every nKEV row once it dates rows by
   their latest exploitation event, checked only when present (all five or none) so data from before them
   still passes and renders by `added` (the site deploys before the exporter). `event` is the latest of
   `added` (the VulnCheck add), `cisa_added` and `first_seen`, and `first_seen` counts only when it is 2 or
   more days after the later of `added` and `cisa_added` (a backdated arrival; one day is the UTC day
   boundary; P1-return.md, 2026-11-17). Ties go to vulncheck,
   then cisa, then first_seen. A row built from the CISA entry alone (the CVE is not in VulnCheck) has
   added = cisa_added and event_src cisa. Contract: tasks/runs/T-0667/contract.md. WARN lines, as for the
   Priority keys above. */
var EV_KEYS = ['event', 'event_src', 'first_seen', 'canary', 'ransomware'];
var EV_SRCS = ['vulncheck', 'cisa', 'first_seen'];
var WP_FOLD_MIN = 5;
function eventDay(r) { return hasKey(r, 'event') && typeof r.event === 'string' && DAY_SHAPE.test(r.event) ? r.event : r.added; }
function expectedEvent(r) {
  var best = { day: r.added, src: 'vulncheck' };
  var add = realDay(r.added);
  var cand = [['cisa', r.cisa_added]];
  var later = isNaN(realDay(r.cisa_added)) ? add : Math.max(add, realDay(r.cisa_added));
  if (!isNaN(realDay(r.first_seen)) && !isNaN(later) && (realDay(r.first_seen) - later) / 86400000 >= 2) cand.push(['first_seen', r.first_seen]);
  cand.forEach(function (c) {
    var t = realDay(c[1]);
    if (!isNaN(t) && (isNaN(realDay(best.day)) || t > realDay(best.day))) best = { day: c[1], src: c[0] };
  });
  return best;
}
// A CISA-only row has no VulnCheck day: its candidate dates are cisa_added and first_seen (first_seen wins at 2 or more days later).
function expectedCisaOnlyEvent(r) {
  var best = { day: r.cisa_added, src: 'cisa' };
  var c = realDay(r.cisa_added), f = realDay(r.first_seen);
  if (!isNaN(c) && !isNaN(f) && (f - c) / 86400000 >= 2) best = { day: r.first_seen, src: 'first_seen' };
  return best;
}
function eventProblems(r) {
  var out = [];
  // T-0667 F3: cisa_only is the exporter's explicit key (a row VulnCheck does not list); a file from before it has none.
  var cisaOnly = hasKey(r, 'cisa_only') && r.cisa_only === true;
  if (hasKey(r, 'cisa_only')) {
    if (typeof r.cisa_only !== 'boolean') out.push('has cisa_only ' + JSON.stringify(r.cisa_only) + ', not true or false');
    else if (cisaOnly && reportsOf(r).length > 0) out.push('has cisa_only true but lists ' + reportsOf(r).length + ' VulnCheck report(s)');
  }
  var group = keyGroup(r, EV_KEYS, 'event');
  if (group.state === 'none') return out;
  if (group.state === 'partial') { out.push(group.message); return out; }
  if (isNaN(realDay(r.event))) out.push('has event ' + JSON.stringify(r.event) + ', not a real day');
  if (EV_SRCS.indexOf(r.event_src) === -1) out.push('has event_src ' + JSON.stringify(r.event_src) + ', not one of ' + EV_SRCS.join(', '));
  if (!isEmpty(r.first_seen) && isNaN(realDay(r.first_seen))) out.push('has first_seen ' + JSON.stringify(r.first_seen) + ', not empty or a real day');
  if (typeof r.canary !== 'boolean') out.push('has canary ' + JSON.stringify(r.canary) + ', not true or false');
  if (typeof r.ransomware !== 'boolean') out.push('has ransomware ' + JSON.stringify(r.ransomware) + ', not true or false');
  if (!isNaN(realDay(r.event)) && !isNaN(realDay(r.added)) && EV_SRCS.indexOf(r.event_src) !== -1) {
    if (realDay(r.event) < realDay(r.added)) {
      out.push('has event ' + r.event + ' before its added day ' + r.added);
    } else {
      var want = cisaOnly ? expectedCisaOnlyEvent(r) : expectedEvent(r);
      if (want.day !== r.event || want.src !== r.event_src) {
        out.push('has event ' + r.event + ' from ' + r.event_src + ' but its dates (added ' + r.added + ', cisa_added ' +
          JSON.stringify(r.cisa_added || '') + ', first_seen ' + JSON.stringify(r.first_seen || '') + ') give ' + want.day + ' from ' + want.src);
      }
    }
  }
  return out;
}
// T-0667 F2: the product is the (vendor, product) pair, each lowercased with whitespace collapsed, exactly as the exporter's
// product_key does (wire_export.py): (Acme Beta, Gamma) and (Acme, Beta Gamma) are two products. '' when a row names neither.
var NP_KEY_SEP = '\u0001';
function npNorm(v) { return String(v || '').toLowerCase().split(/\s+/).filter(Boolean).join(' '); }
function npProductKey(r) {
  var v = npNorm(r.vendor), p = npNorm(r.product);
  return v || p ? v + NP_KEY_SEP + p : '';
}
function npProductLabel(key) { return key.split(NP_KEY_SEP).filter(Boolean).join(' '); }
function cveParts(id) { var m = /^CVE-(\d+)-(\d+)$/.exec(String(id)); return m ? [Number(m[1]), Number(m[2])] : [0, 0]; }
// Within one score the order is event desc, EPSS desc (missing last), CVE id desc (R2). `a` ranks above `b`.
function npTieProblem(a, b) {
  var ea = realDay(eventDay(a)), eb = realDay(eventDay(b));
  if (ea !== eb && !isNaN(ea) && !isNaN(eb)) return ea > eb ? '' : 'np_rank puts it below a row of the same score with an earlier event day';
  var pa = isEmpty(a.epss) ? -1 : Number(a.epss), pb = isEmpty(b.epss) ? -1 : Number(b.epss);
  if (pa !== pb && !isNaN(pa) && !isNaN(pb)) return pa > pb ? '' : 'np_rank puts it below a row of the same score and event day with a lower EPSS';
  var ca = cveParts(a.cve), cb = cveParts(b.cve);
  if (ca[0] !== cb[0] || ca[1] !== cb[1]) return (ca[0] > cb[0] || (ca[0] === cb[0] && ca[1] > cb[1])) ? '' : 'np_rank puts it below a row with a higher CVE id at the same score, event day and EPSS';
  return '';
}
function isPick(r) { return hasKey(r, 'pick_day') && !isEmpty(r.pick_day); }
function pickProblems(r, genDay) {
  var out = [];
  var group = keyGroup(r, PICK_KEYS, 'pick');
  if (group.state === 'none') return out;
  if (group.state === 'partial') { out.push(group.message); return out; }
  var pick = !isEmpty(r.pick_day);
  if (pick && typeof r.pick_day !== 'string') { out.push('has a pick_day that is not text'); return out; }
  if (pick) {
    var pd = realDay(r.pick_day);
    if (isNaN(pd)) out.push('has pick_day ' + JSON.stringify(r.pick_day) + ', not empty or a real YYYY-MM-DD day');
    else {
      if (genDay && pd > genDay) out.push('has pick_day ' + r.pick_day + ', after cves_generated_at');
      if (!isNaN(realDay(r.published)) && pd < realDay(r.published)) out.push('has pick_day ' + r.pick_day + ', before its published day ' + r.published);
    }
  }
  if (!(typeof r.pick_score === 'number' && Number.isInteger(r.pick_score) && r.pick_score >= 0)) {
    out.push('has pick_score ' + JSON.stringify(r.pick_score) + ', not a whole number of 0 or more');
  } else if (!pick && r.pick_score !== 0) {
    out.push('has pick_score ' + r.pick_score + ' but no pick_day (a row that is not a pick scores 0)');
  }
  if (!Array.isArray(r.pick_reasons)) out.push('has pick_reasons that are not a list');
  else {
    reasonOrderProblems(r.pick_reasons, PICK_REASON_ORDER, 'pick').forEach(function (m) { out.push(m); });
    if (!pick && r.pick_reasons.length) out.push('lists pick reasons but has no pick_day');
    var hasClassToken = r.pick_reasons.indexOf('class') !== -1;
    if (pick && hasClassToken && isEmpty(r.pick_class)) out.push('lists the class reason but pick_class is empty');
    if (pick && !hasClassToken && !isEmpty(r.pick_class)) out.push('has a pick_class but does not list the class reason');
  }
  if (typeof r.pick_class !== 'string') out.push('has a pick_class that is not text');
  else if (r.pick_class !== '' && PICK_CLASSES.indexOf(r.pick_class) === -1) out.push('has unknown pick_class ' + JSON.stringify(r.pick_class));
  else if (!pick && r.pick_class !== '') out.push('has a pick_class but no pick_day');
  if (typeof r.pick_seeded !== 'boolean') out.push('has pick_seeded ' + JSON.stringify(r.pick_seeded) + ', not true or false');
  else if (!pick && r.pick_seeded) out.push('is marked seeded but has no pick_day');
  return out;
}
/* T-0665: the "Just published" rows. Four keys the exporter writes on every CVE row once the rule exists
   (empty on a row that is not one), checked only when present so data from before them still passes (the
   site deploys before the exporter). Contract: tasks/runs/T-0665/contract.md. A fresh row ranks a new CVE
   on what a new CVE already has, so no tooling and no EPSS reason exists, and the reasons are the five
   pick reasons that can exist at publication, in the pick order. WARN lines like every CVEs-tab data
   check here, for the reason the picks give above. */
var FRESH_KEYS = ['fresh', 'fresh_score', 'fresh_reasons', 'fresh_class'];
var FRESH_REASON_ORDER = ['nomi', 'ssvc', 'noauth', 'critical', 'class'];
function isFresh(r) { return hasKey(r, 'fresh') && r.fresh === true; }
function freshProblems(r) {
  var out = [];
  var group = keyGroup(r, FRESH_KEYS, 'fresh');
  if (group.state === 'none') return out;
  if (group.state === 'partial') { out.push(group.message); return out; }
  if (typeof r.fresh !== 'boolean') out.push('has fresh ' + JSON.stringify(r.fresh) + ', not true or false');
  var fresh = r.fresh === true;
  if (!(typeof r.fresh_score === 'number' && Number.isInteger(r.fresh_score) && r.fresh_score >= 0)) {
    out.push('has fresh_score ' + JSON.stringify(r.fresh_score) + ', not a whole number of 0 or more');
  } else if (!fresh && r.fresh_score !== 0) {
    out.push('has fresh_score ' + r.fresh_score + ' but is not fresh (a row that is not fresh scores 0)');
  }
  if (!Array.isArray(r.fresh_reasons)) out.push('has fresh_reasons that are not a list');
  else {
    reasonOrderProblems(r.fresh_reasons, FRESH_REASON_ORDER, 'fresh').forEach(function (m) { out.push(m); });
    if (!fresh && r.fresh_reasons.length) out.push('lists fresh reasons but is not fresh');
    var hasClassToken = r.fresh_reasons.indexOf('class') !== -1;
    if (fresh && hasClassToken && isEmpty(r.fresh_class)) out.push('lists the class reason but fresh_class is empty');
    if (fresh && !hasClassToken && !isEmpty(r.fresh_class)) out.push('has a fresh_class but does not list the class reason');
    // The contract's score is the sum of what the reasons earn: 2 for the class (1 for an operating system or browser), 1 for each other.
    if (fresh && !out.length && Number.isInteger(r.fresh_score)) {
      var pts = 0;
      r.fresh_reasons.forEach(function (t) { pts += t === 'class' ? (r.fresh_class === 'Operating system or browser' ? 1 : 2) : 1; });
      if (pts !== r.fresh_score) out.push('has fresh_score ' + r.fresh_score + ' but its reasons add up to ' + pts);
    }
  }
  if (typeof r.fresh_class !== 'string') out.push('has a fresh_class that is not text');
  else if (r.fresh_class !== '' && PICK_CLASSES.indexOf(r.fresh_class) === -1) out.push('has unknown fresh_class ' + JSON.stringify(r.fresh_class));
  else if (!fresh && r.fresh_class !== '') out.push('has a fresh_class but is not fresh');
  return out;
}
var EPSS_HIGH_PCT = 0.90;
function signalFacts(r) {
  var epct = Number(r.epss_pct);
  var cv = Number(r.cvss);
  return {
    wp_unauth: Array.isArray(r.signals) && r.signals.includes('wp_unauth'),
    msf: Array.isArray(r.msf) && r.msf.length > 0,
    edb: Array.isArray(r.edb) && r.edb.length > 0,
    nuclei: typeof r.nuclei === 'string' && r.nuclei !== '',
    et: Array.isArray(r.et_sids) && r.et_sids.length > 0,
    epss90: !isEmpty(r.epss_pct) && epct >= EPSS_HIGH_PCT,
    epss_vedas: typeof r.vedas === 'number' && r.vedas >= 0.80 && r.vedas <= 1 &&
      !isEmpty(r.cvss) && cv >= 7 && !isEmpty(r.epss) && Number(r.epss) >= 0.01
  };
}
function checkCves(doc, now) {
  var problems = [];
  var warnings = [];
  var rows = doc.cves;
  if (!hasKey(doc, 'cves_status') && !hasKey(doc, 'cves')) {
    warnings.push('no cves section, so the CVEs tab shows its unavailable notice ' +
      '(a wire.yml from before T-0522?)');
    return { problems: problems, warnings: warnings, total: 0 };
  }
  var status = doc.cves_status;
  if (!VULN_STATUSES[status]) {
    warnings.push('cves_status is ' + JSON.stringify(status) +
      ', not ok, stale or unavailable; the tab will show its unavailable notice');
  } else if (status !== 'ok') {
    warnings.push('cves_status is ' + status + ': the cve.now read failed on the last run' +
      (status === 'stale' ? ', so the tab shows the cached rows' : ''));
  }
  if (!Array.isArray(rows)) rows = [];
  if (status === 'stale' && !rows.length) warnings.push('cves_status is stale but there are no rows');
  if (status === 'ok' && !rows.length) {
    warnings.push('cves_status is ok but there are no rows: possible if nothing passes the rule, ' +
      'but the measurement behind the rule found 25 rows over 30 days');
  }
  // Picks sit above the list and outside its cap (T-0628); so do the Just published rows (T-0665).
  var nPicksRows = rows.filter(isPick).length;
  var nFreshOnly = rows.filter(function (r) { return isFresh(r) && !isPick(r); }).length;
  var nOutsideCap = nPicksRows + nFreshOnly;
  if (rows.length - nOutsideCap > CVES_CAP) {
    warnings.push('carries ' + (rows.length - nOutsideCap) + ' rows' +
      (nPicksRows ? ' besides ' + nPicksRows + ' priority picks' : '') +
      (nFreshOnly ? (nPicksRows ? ' and ' : ' besides ') + nFreshOnly + ' just published rows' : '') +
      ', over the cap of ' + CVES_CAP);
  }

  var cgen = Date.parse(doc.cves_generated_at || '');
  if (rows.length && !cgen) {
    warnings.push('cves_generated_at is missing or unparseable: ' + doc.cves_generated_at);
  } else if (cgen && (now - cgen) / 3600000 > CVES_STALE_HOURS) {
    warnings.push('cves_generated_at is ' + ((now - cgen) / 3600000).toFixed(1) +
      ' hours old, over ' + CVES_STALE_HOURS);
  }
  var genDayMs = cgen ? Date.parse(new Date(cgen).toISOString().slice(0, 10) + 'T00:00:00Z') : null;
  var nPicks = 0, nPicksToday = 0, nFresh = 0;
  var windowDays = Number(doc.window_days);
  var oldest = cgen && windowDays ? cgen - (windowDays + 1) * 86400000 : null;

  var seen = Object.create(null);
  var nSev = { critical: 0, high: 0, medium: 0, low: 0 };
  var nUnscored = 0;
  var nSig = { msf: 0, edb: 0, epss90: 0, epss_vedas: 0, nuclei: 0, et: 0, wp_unauth: 0 };
  var byVendor = Object.create(null);
  rows.forEach(function (r, n) {
    r = r || {};
    var where = 'cves row ' + (n + 1) + ' (' + String(r.cve || '?') + ')';
    var vp = vedasProblem(r);
    if (vp) problems.push(where + ' ' + vp);
    CVES_BODY_KEYS.forEach(function (k) {
      if (hasKey(r, k)) {
        problems.push(where + ' carries a ' + k + ' field. The Wire publishes no body text, and ' +
          'cve.now\'s model-written summaries are never published.');
      }
    });
    var missing = CVES_KEYS.filter(function (k) { return !hasKey(r, k); });
    if (missing.length) warnings.push(where + ' lacks keys the schema promises: ' + missing.join(', '));
    if (!CVE_SHAPE.test(String(r.cve || ''))) warnings.push(where + ' has no CVE id in CVE shape');
    if (isNaN(realDay(r.published))) {
      warnings.push(where + ' has published ' + JSON.stringify(r.published) + ', not a real day');
    } else if (oldest && realDay(r.published) < oldest) {
      warnings.push(where + ' was published ' + r.published + ', outside the ' + windowDays + '-day window');
    } else if (cgen && realDay(r.published) > cgen) {
      warnings.push(where + ' was published ' + r.published + ', after cves_generated_at');
    }
    ['vendor', 'product', 'title'].forEach(function (k) {
      if (hasKey(r, k) && typeof r[k] !== 'string') warnings.push(where + ' has a ' + k + ' that is not text');
    });
    if (typeof r.title === 'string' && r.title.length > 500) {
      warnings.push(where + ' has a title of ' + r.title.length + ' characters, over 500');
    }
    if (typeof r.vendor === 'string' && r.vendor.indexOf('|') !== -1) {
      warnings.push(where + ' has a vendor containing "|", which the vendor filter cannot match');
    }
    pickProblems(r, genDayMs).forEach(function (p) { warnings.push(where + ' ' + p); });
    freshProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    if (isPick(r)) {
      nPicks++;
      if (genDayMs && realDay(r.pick_day) === genDayMs) nPicksToday++;
    }
    if (isFresh(r)) nFresh++;
    var sp = scoreProblem(r);
    if (sp) warnings.push(where + ' ' + sp);
    else if (SEVERITIES[String(r.severity)]) nSev[r.severity]++;
    else nUnscored++;
    pointerProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    nkevProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    cvenowProblems(r).forEach(function (p) { warnings.push(where + ' ' + p); });
    if (hasKey(r, 'kev_product') && !isEmpty(r.kev_product) && !(typeof r.kev_product === 'string' && r.kev_product.length <= 120)) {
      warnings.push(where + ' has a kev_product that is not short text');
    }
    if (hasKey(r, 'kev_product_n') && !isEmpty(r.kev_product_n) && !(isCount(r.kev_product_n))) {
      warnings.push(where + ' has kev_product_n ' + JSON.stringify(r.kev_product_n) + ', not empty or a count');
    }
    if (isEmpty(r.kev_product) !== (isEmpty(r.kev_product_n) || r.kev_product_n === 0)) {
      warnings.push(where + ' carries kev_product and kev_product_n only in part (a product needs its count of earlier CISA KEV entries, and a count needs its product)');
    }
    // The signals the row lists against the facts the row shows.
    var listed = Array.isArray(r.signals) ? r.signals : null;
    if (!listed) warnings.push(where + ' has signals that are not a list');
    else {
      listed.forEach(function (s) {
        if (s === 'nomi_poc') problems.push(where + ' lists retired reason nomi_poc; nomi is context only');
        if (s === 'crit_noauth_kev_product') problems.push(where + ' lists retired reason crit_noauth_kev_product');
        if (!CVES_SIGNALS[s]) warnings.push(where + ' lists unknown signal ' + JSON.stringify(s));
      });
      var facts = signalFacts(r);
      Object.keys(CVES_SIGNALS).forEach(function (s) {
        var has = listed.indexOf(s) !== -1;
        if (has && !facts[s]) warnings.push(where + ' lists signal ' + s + ' but the row shows no ' + s + ' fact');
        if (!has && facts[s]) warnings.push(where + ' shows ' + s + ' but does not list it as a signal');
        if (facts[s]) nSig[s]++;
      });
      // A pick or a Just published row no admission reason selects may list no signal (T-0628, T-0665); any other row must list an arm.
      if (!isPick(r) && !isFresh(r) && !CVES_ARMS.some(function (s) { return listed.indexOf(s) !== -1; })) {
        warnings.push(where + ' lists no selection arm (' + CVES_ARMS.join(', ') + '), so nothing admits it under the rule');
      }
    }
    if (r.cve && seen[r.cve]) warnings.push(where + ' repeats a CVE');
    if (r.cve) seen[r.cve] = 1;
    if (!isEmpty(r.cisa_added) || (hasKey(r, 'kev_due') && !isEmpty(r.kev_due))) {
      warnings.push(where + ' carries a CISA KEV date, but the tab lists CVEs not on a KEV list');
    }
    if (typeof r.vendor === 'string' && r.vendor) byVendor[r.vendor] = (byVendor[r.vendor] || 0) + 1;
  });

  var cc = doc.cves_counts || {};
  if (hasKey(cc, 'crit_noauth_kev_product')) problems.push('cves_counts carries retired reason crit_noauth_kev_product');
  if (rows.length) reconcileCount(warnings, 'cves_counts', 'total', cc.total, rows.length);
  if (rows.length && hasKey(cc, 'unscored')) {
    var bad = Object.keys(nSev).filter(function (k) { return Number(cc[k]) !== nSev[k]; });
    if (Number(cc.unscored) !== nUnscored) bad.push('unscored');
    if (bad.length) {
      warnings.push('cves_counts severity disagrees with the rows on ' + bad.join(', '));
    }
  }
  // T-0628: the pick counts, held to the rows when declared; pick_pool is only a count.
  if (rows.length && hasKey(cc, 'picks')) reconcileCount(warnings, 'cves_counts', 'picks', cc.picks, nPicks);
  if (rows.length && hasKey(cc, 'picks_today') && genDayMs) reconcileCount(warnings, 'cves_counts', 'picks_today', cc.picks_today, nPicksToday);
  ['picks', 'picks_today', 'pick_pool'].forEach(function (k) {
    if (hasKey(cc, k) && !isCount(cc[k])) warnings.push('cves_counts ' + k + ' is ' + JSON.stringify(cc[k]) + ', not a whole number of 0 or more');
  });
  // T-0665: the Just published count, held to the rows when declared (a file from before it declares none).
  if (rows.length && hasKey(cc, 'fresh')) reconcileCount(warnings, 'cves_counts', 'fresh', cc.fresh, nFresh);
  if (hasKey(cc, 'fresh') && !isCount(cc.fresh)) warnings.push('cves_counts fresh is ' + JSON.stringify(cc.fresh) + ', not a whole number of 0 or more');
  // A signal count the file declares must match the rows; one it does not declare is not held to it.
  Object.keys(nSig).forEach(function (k) {
    if (rows.length && hasKey(cc, k)) reconcileCount(warnings, 'cves_counts', k, cc[k], nSig[k]);
  });
  // The vendor chips filter on the label exactly; one no row carries selects an empty page.
  var vs = Array.isArray(doc.cve_vendors) ? doc.cve_vendors : [];
  vs.forEach(function (v) {
    var lab = v && v.label;
    if (typeof lab !== 'string' || !lab) { warnings.push('cve_vendors has an entry with no label'); return; }
    if (!byVendor[lab]) warnings.push('cve_vendors chip "' + lab + '" matches no row, so it would filter the tab to nothing');
    else if (Number(v.count) !== byVendor[lab]) {
      warnings.push('cve_vendors chip "' + lab + '" declares ' + v.count + ' rows, actual ' + byVendor[lab]);
    }
  });
  return { problems: problems, warnings: warnings, total: rows.length };
}

/* `data` and `stale` are the two classes the CLI's WIRE-VERDICT line carries for wire.yml: `stale` is
   the age check alone, `data` is every other check on the values. A verdict that checked neither
   (an absent file, no items, a clone behind origin, origin unreadable) is NOT CHECKED on both. */
function verdict(status, reason, problems, warnings, counts, vulnWarnings, cveWarnings, parts) {
  return {
    status: status,
    data: parts ? parts.data : (status === 'NOT CHECKED' ? 'NOT CHECKED' : status),
    stale: parts ? parts.stale : (status === 'NOT CHECKED' ? 'NOT CHECKED' : status),
    /* A value fault filed under the page class (see check()). T-0842 (card R8-05):
       absent `parts` means wire.yml was never examined (absent file, no items, a
       clone behind origin, origin unreadable), so the VEDAS sub-check never ran and
       defaults to NOT CHECKED, never PASS, so a local reader of page=PASS is never
       told a check happened that did not. CI is unaffected: the workflow fetches
       wire.yml before the gate, so `parts` is always present there. */
    valuePage: parts && parts.page ? parts.page : 'NOT CHECKED',
    reason: reason || null,
    problems: problems || [],
    warnings: warnings || [],
    counts: counts || null,
    // Vulnerabilities-tab problems, reported as WARN (see checkVulns).
    vulnWarnings: vulnWarnings || [],
    // CVEs-tab problems, reported as WARN too (see checkCves).
    cveWarnings: cveWarnings || []
  };
}

function normTitle(t) {
  return String(t || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

/* `doc` is the parsed wire.yml, or null when it could not be read.
   `sources` is the parsed wire-sources.yml `sources` map, or null if absent.
   `now` is epoch ms, injected so the staleness case is testable.
   `remote` is `{ generated_at }` from origin's copy of wire.yml, or null when
   origin's state could not be established. Injected for the same reason as
   `now`, and it is what separates the two ways this file goes old.

   Those two ways look identical from inside the working tree and are not the
   same event. The generator pushes wire.yml straight to origin every 15 minutes (to
   the wire-data branch; see tools/wire/push-wire-data.sh), so a clone nobody
   has fetched falls behind by exactly as many runs as
   it has sat there, while the live page stays current. Reading local age alone,
   this gate called a three-day-old clone a dead timer and named LXC-102 as the
   cause; measured over the ten days after the two-hourly cadence landed, the
   timer had missed zero of its runs on every occasion it said so. An alarm that
   fires on a healthy pipeline is spent, so the local file's age is now only the
   trigger for the question, never the answer to it. */
function check(doc, sources, now, remote) {
  if (!doc) {
    return verdict('NOT CHECKED', 'wire.yml is absent or unparseable. It is not ' +
      'committed on main: run `npm run wire:pull` to fetch the newest copy from ' +
      'origin/wire-data (the generator on LXC-102 writes it there every 15 minutes).');
  }

  var items = doc.items;
  if (!Array.isArray(items) || !items.length) {
    return verdict('NOT CHECKED', 'wire.yml declares no items, so this run ' +
      'verified nothing about the page content.');
  }

  var problems = [];
  var warnings = [];

  var gen = Date.parse(doc.generated_at || '');
  if (!gen) {
    problems.push('generated_at is missing or unparseable: ' + doc.generated_at);
  } else if ((now - gen) / 3600000 > STALE_HOURS) {
    var ageH = ((now - gen) / 3600000).toFixed(1);
    var rgen = remote ? Date.parse(remote.generated_at || '') : NaN;

    if (!rgen) {
      /* Which of the two happened is exactly what origin would have told us,
         so without it there is no verdict to give. Failing here would be the
         old wrong answer with a hedge attached. */
      return verdict('NOT CHECKED', 'the local wire.yml is ' + ageH + ' hours ' +
        'old, past the ' + STALE_HOURS + '-hour limit, but origin could not be ' +
        'read, so this run cannot tell a clone that needs pulling from a ' +
        /* T-0842 (card R8-04): _data/wire.yml is untracked (.gitignore:20), so no git
           pull or git fetch writes the working-tree file; the remedy that does is the
           one the absent-file path already names: npm run wire:pull. */
        'generator that has stopped. Run `npm run wire:pull` in tools/report-tooling ' +
        'to refresh the untracked _data/wire.yml from origin/wire-data, then re-run.');
    }

    if ((now - rgen) / 3600000 <= STALE_HOURS) {
      /* Origin is current, so the generator ran and this checkout simply did
         not follow it. Nothing was verified about the published page, which is
         NOT CHECKED rather than a pass, but nothing is wrong with it either. */
      return verdict('NOT CHECKED', 'this clone is behind, and the generator is ' +
        'healthy: the local wire.yml is ' + ageH + ' hours old while origin ' +
        /* T-0842 (card R8-04): same as the origin-unreadable path above: git pull cannot
           refresh the untracked _data/wire.yml. */
        'holds one generated ' + remote.generated_at + '. Run `npm run wire:pull` in ' +
        'tools/report-tooling and re-run; nothing here says anything about LXC-102.');
    }

    /* Origin is stale too, so pulling would change nothing and the timer is
       the thing that stopped. This is the case the gate was built for. */
    problems.push('stale: generated_at is ' + ageH +
      ' hours old, over the ' + STALE_HOURS + '-hour limit, and origin is no ' +
      'fresher (' + remote.generated_at + '). The generator on ' +
      'LXC-102 has missed at least four consecutive runs.');
  }

  var windowDays = Number(doc.window_days);
  if (!windowDays) problems.push('window_days is missing or not a number');
  var oldestAllowed = gen && windowDays ? gen - windowDays * 86400000 : null;

  var seen = Object.create(null);
  var labelsPresent = Object.create(null);
  var nResearch = 0;
  var nVuln = 0;

  for (var i = 0; i < items.length; i++) {
    var it = items[i] || {};
    var where = 'item ' + (i + 1) + ' (' + String(it.title || '?').slice(0, 48) + ')';

    if (Object.prototype.hasOwnProperty.call(it, 'description')) {
      problems.push(where + ' carries a description field. The Wire aggregates ' +
        'by headline and attribution only; publisher article text must never ship.');
    }

    for (var f = 0; f < REQUIRED.length; f++) {
      if (!it[REQUIRED[f]]) problems.push(where + ' is missing ' + REQUIRED[f]);
    }

    if (it.url && String(it.url).indexOf('https://') !== 0) {
      problems.push(where + ' has a non-https url: ' + it.url);
    }

    if (it.kind && !KINDS[it.kind]) {
      problems.push(where + ' has an unknown kind: ' + it.kind);
    }
    if (it.kind === 'research') nResearch++;
    if (it.kind === 'vuln') nVuln++;

    var d = Date.parse(it.date || '');
    if (it.date && !d) {
      problems.push(where + ' has an unparseable date: ' + it.date);
    } else if (d && oldestAllowed && d < oldestAllowed) {
      problems.push(where + ' is outside the declared ' + windowDays +
        '-day window (' + it.date + ')');
    }

    var key = normTitle(it.title);
    if (key && seen[key]) problems.push(where + ' is a duplicate title');
    if (key) seen[key] = 1;

    /* T-0842 (card R8-03): a non-list labels value is a data problem, not a crash.
       Every handled value fault is a data FAIL (which pages.yml answers by dropping
       the file); a throw here landed in the CLI's crash handler, printed
       all-NOT-CHECKED and let the build publish the very file a data FAIL drops. */
    var itLabels = Array.isArray(it.labels) ? it.labels : (hasKey(it, 'labels') ? null : []);
    if (itLabels === null) {
      problems.push(where + ' has labels that are not a list');
    } else {
      itLabels.forEach(function (l) { labelsPresent[String(l)] = 1; });
    }

    // A digest row's source is VulnCheck, never a feed in wire-sources.yml.
    if (sources && it.source && it.kind !== 'vuln' &&
        !Object.prototype.hasOwnProperty.call(sources, it.source) &&
        warnings.indexOf(it.source) === -1) {
      warnings.push(it.source);
    }
  }

  /* The page renders chips straight from `topics` without checking them against
     the items, so a chip naming a label nothing carries is a control that
     selects an empty page. */
  var lc = doc.label_colors || {};
  (doc.topics || []).forEach(function (t) {
    var lab = t && t.label;
    if (lab && !labelsPresent[String(lab)]) {
      problems.push('topic chip "' + lab + '" matches no item label, so the ' +
        'chip would filter the page to nothing');
    }
    /* The colour is a class suffix the CSS palette defines for 1..PALETTE_SIZE.
       Anything outside that renders a chip with no colour variable set, which
       is a silent visual regression: the chip still works, it just goes grey
       while its siblings are coloured. */
    var col = t && t.color;
    if (!Number.isInteger(col) || col < 1 || col > PALETTE_SIZE) {
      problems.push('topic chip "' + lab + '" has colour ' + JSON.stringify(col) +
        ', which is outside the 1-' + PALETTE_SIZE + ' palette the CSS defines');
    } else if (lab && lc[lab] !== col) {
      problems.push('topic chip "' + lab + '" is colour ' + col +
        ' but label_colors says ' + JSON.stringify(lc[lab]) +
        ', so its tags would not match its chip');
    }
  });

  Object.keys(lc).forEach(function (lab) {
    var v = lc[lab];
    if (!Number.isInteger(v) || v < 1 || v > PALETTE_SIZE) {
      problems.push('label_colors["' + lab + '"] is ' + JSON.stringify(v) +
        ', outside the 1-' + PALETTE_SIZE + ' palette the CSS defines');
    }
  });

  /* A displayed label with no colour renders grey among coloured siblings.
     521 of the 532 labels this page draws are not chip topics, and leaving them
     uncoloured is precisely what made the first build look flat, so an
     unmapped one is a defect rather than a cosmetic gap. */
  var uncoloured = [];
  items.forEach(function (it) {
    // T-0842 (card R8-03): the non-list case is already a data FAIL above; never slice it.
    (Array.isArray(it.labels) ? it.labels : []).slice(0, DISPLAYED_LABELS).forEach(function (l) {
      if (!Object.prototype.hasOwnProperty.call(lc, String(l)) &&
          uncoloured.indexOf(String(l)) === -1) {
        uncoloured.push(String(l));
      }
    });
  });
  if (uncoloured.length) {
    problems.push(uncoloured.length + ' displayed label(s) have no colour in ' +
      'label_colors, so they would render grey among coloured siblings: ' +
      uncoloured.slice(0, 6).join(', ') +
      (uncoloured.length > 6 ? ', …' : ''));
  }

  /* `vuln` is absent from a wire.yml written before T-0396 and counts as 0,
     so an older file still checks clean. */
  var c = doc.counts || {};
  var nNews = items.length - nResearch - nVuln;
  if (Number(c.total) !== items.length ||
      Number(c.research) !== nResearch ||
      Number(c.news) !== nNews ||
      Number(c.vuln || 0) !== nVuln) {
    problems.push('counts disagree with the item list: declared total=' +
      c.total + ' research=' + c.research + ' news=' + c.news + ' vuln=' + c.vuln +
      ', actual total=' + items.length + ' research=' + nResearch +
      ' news=' + nNews + ' vuln=' + nVuln);
  }

  var v = checkVulns(doc, now);
  problems = problems.concat(v.problems);
  var cv = checkCves(doc, now);
  problems = problems.concat(cv.problems);
  /* Revision 2 (Joseph, 2026-11-01): nKEVs and CVEs are disjoint, so the same information is never
     printed on both tabs. The exporter asserts it before writing; this is the second check, and a
     FAIL (the file is dropped, as for any data FAIL) because a repeat is a defect, not noise. */
  var nkevIds = Object.create(null);
  (Array.isArray(doc.vulns) ? doc.vulns : []).forEach(function (r) { if (r && r.cve) nkevIds[r.cve] = 1; });
  var both = Object.create(null);
  (Array.isArray(doc.cves) ? doc.cves : []).forEach(function (r) {
    if (r && r.cve && nkevIds[r.cve] && !both[r.cve]) {
      both[r.cve] = 1;
      problems.push('CVE id ' + r.cve + ' is in both the vulns and the cves sections. The nKEVs and CVEs tabs must not repeat a CVE.');
    }
  });

  /* Three kinds of fault in one list. `stale:` is the age check. An out-of-range VEDAS value is filed
     under the PAGE class, not the data class (Joseph's design, 2026-11-11): the Vulnerabilities tab draws it,
     the build must fail on it, and wire.yml must be kept, whereas a data FAIL drops the file and blanks the
     Wire. Every other value fault stays data. */
  var isStale = function (x) { return x.indexOf('stale:') === 0; };
  var isVedas = function (x) { return / has vedas /.test(x); };
  var staleFail = problems.some(isStale);
  var vedasFail = problems.some(isVedas);
  var dataFail = problems.some(function (x) { return !isStale(x) && !isVedas(x); });
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, warnings.sort(), {
    total: items.length, research: nResearch, news: nNews, vuln: nVuln, vulns: v.total, cves: cv.total
  }, v.warnings, cv.warnings, {
    // No parseable generated_at means the age check could not run: NOT CHECKED, not a pass.
    stale: staleFail ? 'FAIL' : (gen ? 'PASS' : 'NOT CHECKED'),
    data: dataFail ? 'FAIL' : 'PASS',
    page: vedasFail ? 'FAIL' : 'PASS'
  });
}

/* Verifies wire/index.md still derives each row's day EXACTLY ONCE.

   The page groups rows under a day heading and the filter narrows to a picked
   day. Both need the same answer to "which day is this row". _config.yml sets no
   `timezone:`, so a second derivation elsewhere in the stack would not merely be
   redundant, it would disagree: Liquid's `date:` filter formats in the build
   host's zone while `new Date(iso)` in a browser is always UTC, and any headline
   filed within a few hours of midnight would sit under one day's heading and
   inside another day's filter results with nothing to report it.

   So the rule is that `data-day` carries the SAME `day` variable the grouping
   already computed. Re-deriving it in the template would still be internally
   consistent today and would still be a second definition of one rule, which is
   this codebase's signature failure and has now cost four separate defects.

   `src` is the text of wire/index.md, or null when it could not be read. This
   pins template STRUCTURE, not rendered output; that a reader's browser then
   filters correctly is the browser check. */
/* T-1160: /wire/ is four page files (the hub and the three pages) plus the wire-*
   includes they name. The old single page held every row template inline, and the page
   gate's pins read one `src`; so the gate's template corpus is the pages joined with
   every wire-* include reachable from them, walked once (an include named twice is read
   once). The page-level region check (checkTabNav) still runs on the page files, with the
   nav and prelude includes appended, so it sees the same page-level surface the old
   single page gave it and not the row templates. */
function wireCorpus(src, includes) {
  var seen = Object.create(null);
  var out = [src];
  function walk(text) {
    (String(text).match(/\{%-?\s*include\s+(wire-[\w.-]+)/g) || []).forEach(function (m) {
      var name = m.replace(/^\{%-?\s*include\s+/, '');
      if (seen[name]) return;
      seen[name] = 1;
      var inc = includes && includes[name];
      if (typeof inc !== 'string') return;   // the escape walk says NOT CHECKED for this name
      out.push(inc);
      walk(inc);
    });
  }
  walk(src);
  return out.join('\n');
}

/* T-1160: the day-derivation pins, run on the template that draws the headline rows (and on
   the corpus, so a missing pin is named once however the files are laid out). */
function dayDerivationProblems(text, where) {
  var out = [];
  // The single derivation that both the heading and the filter must share.
  if (!/\{%-?\s*assign\s+day\s*=\s*i\.date\s*\|\s*date:\s*["']%Y-%m-%d["']/.test(text)) {
    out.push(where + ': the `day` assign from i.date is missing or changed shape, so ' +
      'the grouping and the day filter no longer share one derivation');
  }
  // The row must carry that variable, not its own copy of the expression.
  if (!/data-day="\{\{-?\s*day\s*-?\}\}"/.test(text)) {
    if (/data-day="\{\{[^}]*i\.date/.test(text)) {
      out.push(where + ': data-day re-derives the day from i.date instead of carrying ' +
        'the `day` variable the heading grouping already computed. Two ' +
        'definitions of one rule; use {{ day }}');
    } else {
      out.push(where + ': rows carry no data-day="{{ day }}", so the day filter on ' +
        '/wire/ has nothing to match against and silently shows everything');
    }
  }
  // The heading grouping must still be driven by that same variable.
  if (!/\{%-?\s*if\s+day\s*!=\s*current_day\s*-?%\}/.test(text)) {
    out.push(where + ': day headings are no longer grouped on the `day` variable, so ' +
      'a heading and the rows beneath it can disagree about the date');
  }
  return out;
}

function checkPage(src, includes, agentPages) {
  var roots = Array.isArray(src) ? src : [src];
  for (var ri = 0; ri < roots.length; ri++) {
    if (typeof roots[ri] !== 'string') {
      return verdict('NOT CHECKED', 'one of the Wire page files is absent or unreadable, so ' +
        'nothing was verified about how the pages derive each row\'s day.');
    }
  }
  if (!roots.length || roots[0] === null || roots[0] === undefined) {
    return verdict('NOT CHECKED', 'wire/index.md is absent or unreadable, so ' +
      'nothing was verified about how the page derives each row\'s day.');
  }
  var pageRoots = roots.join('\n');
  var src = wireCorpus(pageRoots, includes);

  var problems = [];
  problems = problems.concat(dayDerivationProblems(src, 'the Wire template corpus'));
  /* T-1160: the headline rows and their grouping moved into two includes. The corpus
     check above only says the pins exist somewhere; this one binds them to the template
     that actually draws the rows, so a broken day derivation there cannot hide behind a
     second copy elsewhere (the hub's 24h loop carries one too). */
  var hlTemplate = '';
  if (includes && typeof includes['wire-sec-headlines.html'] === 'string') {
    hlTemplate += includes['wire-sec-headlines.html'] + '\n' +
      (typeof includes['wire-headline-row.html'] === 'string' ? includes['wire-headline-row.html'] : '');
  }
  if (hlTemplate) problems = problems.concat(dayDerivationProblems(hlTemplate, 'the Headlines page'));

  /* The filter module reaches the reader through a versioned URL. Shipping new
     markup against a cached older script is invisible on a fresh browser and
     total on a returning one, which has already happened once here. */
  var v = src.match(/listing-filter\.js[^"]*\?v=(\d+)/);
  if (!v) {
    problems.push('the listing-filter.js tag carries no ?v= cache-bust, so a ' +
      'returning reader can get new markup against the old script');
  }

  problems = problems.concat(checkExplanations(src));
  /* The day layout is the only layout the page has had since T-0569. Its marker going missing must
     fail, not select an older set of checks (T-0603 C25 removed the old legend and CVEs-tab checks). */
  if (!src.includes('data-wire-layout="days"')) {
    problems.push('the page lost data-wire-layout="days", the marker of the day layout every pin below is written for');
  }
  problems = problems.concat(checkDayLayout(src, includes, agentPages));
  /* T-1160, T-1169: the count strip region is the page files plus the includes that carry the strip (wire-kpis.html) and
     the count assigns; the row templates' sections stay out of it, as they did. */
  var navRegion = pageRoots + '\n' +
    (typeof (includes && includes['wire-kpis.html']) === 'string' ? includes['wire-kpis.html'] : '') + '\n' +
    (typeof (includes && includes['wire-prelude.html']) === 'string' ? includes['wire-prelude.html'] : '');
  problems = problems.concat(checkTabNav(navRegion));
  problems = problems.concat(checkNkevRow(src));
  problems = problems.concat(checkHeadlineRow(src));

  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], null);
}

/* The Headlines row (T-0532, review_8c50e5967cc944d4 P1). Its text comes from
   publishers' feeds, so every output is escaped like the vuln rows'. The exporter
   decodes feed entities first (flatten), so escaping here prints them correctly.
   Bare prints allowed: `tgt` (a fixed attribute string the template assigns),
   `day` (pinned bare above: a date-filter output), and `i.source | slugify`
   (letters, digits and hyphens only). */
var HEADLINE_BARE = /^(?:tgt|day|i\.source\s*\|\s*slugify)$/;
function checkHeadlineRow(src) {
  var line = (src.split('\n').filter(function (l) { return l.indexOf('<div class="hl-wire__row"') === 0; }))[0];
  // No row line: nothing to escape here. The Details structure check requires the
  // wrapper on the real page, and the partial pages the other tests feed have none.
  if (!line) { return []; }
  return unescapedOutputs(line).filter(function (m) {
    var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    return !HEADLINE_BARE.test(inner);
  }).map(function (m) {
    return 'the Headlines row prints ' + m + ' unescaped; feed text must reach the page through | escape';
  });
}

/* The nKEVs legend (T-0468.1). The explanatory text left the top of the tab and
   moved into a side legend, so three guarantees now live in the template's
   structure and nothing else would notice one breaking:

   1. The attribution stays where a reader cannot miss it. The short line above
      the filter bar names VulnCheck KEV, FIRST EPSS and the nKEV feed; the same
      links inside a legend that opens on demand would not count.
   2. The legend's samples are pictures of chips. listing-filter.js counts and
      filters whatever sits in the grid or carries a data-* attribute, so the
      legend must stay out of the grid and its captured markup must carry no
      data-*, no control and no id (it is printed twice, so an id would repeat).
   3. The legend is printed twice, once as the report-TOC aside and once as the
      narrow-screen details, from one capture, so the two cannot drift.

   Structure, not output: that the browser then hides one copy and shows the
   other is the browser check. */
function checkVedasCopy(legend, label) {
  var out = [];
  ["VEDAS (exploit maturity)", "Estimation of Vulnerability Prevalence &amp; Exploit Maturity",
    "A.R.P. Syndicate", "150+ identifiers", "every 6 to 8 hours", "The source publishes no formula.",
    "On the CVEs page, I pair EPSS at least 1% with VEDAS at least 80% and CVSS at least 7.0 for the EPSS + VEDAS reason.",
    "A high score is not evidence that working exploit code exists or that the CVE has been exploited",
    "exploitation is what the nKEVs page and CISA KEV are for", "An unscored CVE shows no VEDAS chip.",
    'href="https://www.exploit.observer/"', 'href="https://github.com/ARPSyndicate/cve-scores"'
  ].forEach(function (pin) {
    if (legend.indexOf(pin) < 0) out.push(label + ' lost VEDAS copy or credit: ' + pin);
  });
  if (!/VEDAS exploit maturity from <a [^>]*href="https:\/\/github\.com\/ARPSyndicate\/cve-scores"[^>]*>A\.R\.P\. Syndicate<\/a>/.test(legend)) {
    out.push(label + ' lost the VEDAS source credit');
  }
  return out;
}

/* T-0899 (R8-06): the one explanation-panel locator. The class may sit anywhere in the tag
   (an attribute reorder must not hide a panel), and a tab's panels are read inside that tab's own
   <section id> span, never by file order. checkExplanations and checkDayLayout both use it. */
function explanationPanels(src, tab) {
  var section = src.match(new RegExp('<section id="' + tab + '"[^>]*>([\\s\\S]*?)</section>'));
  var panels = section ? section[1].match(/<details\b[^>]*class="hl-wire-explanation"[^>]*>[\s\S]*?<\/details>/g) || [] : [];
  return { section: section, panels: panels };
}

/* T-0565 W3c: exactly one collapsed, native explanation in each tab. These
   checks pin structure and dash-free copy; the browser checks exercise native
   keyboard behavior and filter/anchor isolation. They do not validate claims. */
function checkExplanations(src) {
  var problems = [];
  ['vulns', 'cves'].forEach(function (tab) {
    var found = explanationPanels(src, tab), section = found.section, panels = found.panels;
    if (panels.length !== 1) {
      problems.push(tab + ' needs exactly one Explanation and data used panel');
      return;
    }
    var panel = panels[0];
    if (/^<details\b[^>]*\sopen(?:\s|=|>)/.test(panel)) problems.push(tab + ' explanation must be collapsed by default');
    if (!/<summary>Explanation and data used<\/summary>/.test(panel)) problems.push(tab + ' explanation lost its native summary title');
    // Strip Liquid and tags to scope the punctuation check to public copy.
    var copy = panel.replace(/\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\}|<[^>]*>/g, '');
    if (/[\u2013\u2014]|&(?:mdash|ndash|#0*(?:8211|8212)|#x0*201[34]);/i.test(copy)) problems.push(tab + ' explanation copy contains an em or en dash');
    var before = section[1].slice(0, section[1].indexOf(panel));
    if (/data-filter-grid|data-listing-filter/.test(before)) problems.push(tab + ' explanation must precede filter controls and grids');
  });
  return problems;
}


/* Liquid outputs a wire template may print without `escape`: names the template builds as numbers or
   literals itself (T-0522). unescapedOutputs() flags every other {{ }} output. */
var SAFE_OUT = /^(?:c_[a-z]+|ex_n|msf_len|edb_len|kn|w_pc|ep_pct|pc_n|pc_sfx|st_n|rn_rules|sev|sev\s*\|\s*upcase|vc|cves_legend_html|wire\.window_days|wire\.cves\.size|g\.items\.size|forloop\.index|sg\s*\|\s*join:\s*'\|'|'[^']*'\s*\|\s*relative_url)$/;
// An expression ending in a numeric filter yields a number whatever the data held.
var NUMERIC_END = /\|\s*(?:round(?::\s*\d+)?|times:\s*[\d.]+|plus:\s*\d+|minus:\s*\d+|size|floor|modulo:\s*\d+)\s*$/;
function unescapedOutputs(text) {
  var bad = [];
  (text.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (m) {
    var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (/\|\s*escape\b/.test(inner)) return;
    if (SAFE_OUT.test(inner)) return;
    if (NUMERIC_END.test(inner)) return;
    bad.push(m);
  });
  return bad;
}

/* The nKEV row template (ESC lane, T-0522). The same rule the CVEs tab is held to holds for the
   row's own markup: every {{ }} output either carries `escape` or is a number the template forced.
   The four bare prints below are number-forced in their assigns, and are allowed bare only while
   that forcing is still there, so a refactor that prints the value unforced is caught outright. */
var NKEV_FORCED = [
  ['n_more', /\{%-?\s*assign\s+n_more\s*=\s*r\.reports_more\s*\|\s*default:\s*0\s*\|\s*plus:\s*0\s*-?%\}/,
    'reports_more'],
  ['gap_n', /\{%-?\s*assign\s+gap_n\s*=\s*r\.gap\s*\|\s*plus:\s*0\s*-?%\}/, 'gap'],
  ['gap_abs', /\{%-?\s*assign\s+gap_abs\s*=\s*gap_n\s*\|\s*times:\s*-1\s*-?%\}/, 'the gap'],
  ['n_src', /\{%-?\s*assign\s+n_src\s*=\s*n_reps\s*\|\s*plus:\s*n_more\s*-?%\}/, 'the report count']
];
function checkNkevRow(src) {
  if (src === null || src === undefined) {
    return ['NOT CHECKED: wire/index.md is absent, so the nKEV row template could not be verified'];
  }
  var m = /\{%-?\s*for r in (?:wire\.vulns|unit_rows|group_rows) -?%\}[\s\S]*?(?:\{%-?\s*endcapture\s*-?%\}|\{%-?\s*endfor\s*-?%\}\s*<\/div>)/.exec(src);
  if (!m) {
    return ['could not find the nKEV row template (for r in wire.vulns), so its outputs were not verified'];
  }
  var slice = m[0].replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '')
    .replace(/\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}/g, '');
  var problems = [];
  (slice.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (out) {
    var inner = out.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (/\|\s*escape\b/.test(inner)) return;
    if (NUMERIC_END.test(inner)) return;
    if (/\.size\s*$/.test(inner)) return;   // Liquid's MethodLiteral: array/string size is a number
    for (var i = 0; i < NKEV_FORCED.length; i++) {
      if (new RegExp('^(?:' + NKEV_FORCED[i][0] + ')$').test(inner)) {
        if (!NKEV_FORCED[i][1].test(slice)) {
          problems.push('the nKEV row template does not force ' + inner + ' (' + NKEV_FORCED[i][2] +
            ') to a number: the pin for it changed or is missing, and a hostile value there breaks a filter attribute or the build');
        }
        return;
      }
    }
    problems.push('the nKEV row template prints ' + out + ' without escape, and it is not a number the template forced');
  });
  return problems;
}

/* The tab nav (G3, r2). The three tab counts (n_headlines, n_vulns, n_cves) print in
   the count strip (hl-d-kpis--wire, T-1169), outside every <section>, so the section-scoped checkers never read them and
   the gate passed a hostile count straight through. Coverage here is the whole page outside
   the sections - the page header, the tab nav, the no-data else branches, the script tag and
   the footer include - held to the same rule the row templates are: every {{ }} output must
   carry `escape`, end in a numeric filter, or be one of the three tab counts, allowed only
   while its assign still forces the value to a number (the pin; reverting the forcing is
   caught even if the print moves). n_headlines' forcing is Liquid's own `plus`: it coerces a
   hostile string to a number (0), so nothing but a number prints from that assign. */
var TAB_FORCED = [
  ['n_headlines', /\{%-?\s*assign\s+n_headlines\s*=\s*wire\.counts\.research\s*\|\s*plus:\s*wire\.counts\.news\s*-?%\}/,
    'the headline count (plus, which coerces)'],
  ['n_vulns', /\{%-?\s*assign\s+n_vulns\s*=\s*wire\.vulns_counts\.total\s*\|\s*default:\s*0\s*\|\s*plus:\s*0\s*-?%\}/,
    'vulns_counts.total'],
  ['n_cves', /\{%-?\s*assign\s+n_cves\s*=\s*wire\.cves_counts\.total\s*\|\s*default:\s*0\s*\|\s*plus:\s*0\s*-?%\}/,
    'cves_counts.total']
];
function checkTabNav(src) {
  if (src === null || src === undefined) {
    return ['NOT CHECKED: wire/index.md is absent, so the tab nav was not verified'];
  }
  var problems = [];
  for (var i = 0; i < TAB_FORCED.length; i++) {
    if (!TAB_FORCED[i][1].test(src)) {
      problems.push('the tab count ' + TAB_FORCED[i][0] + ' (' + TAB_FORCED[i][2] +
        ') is no longer forced to a number in its assign: a hostile value in that count ' +
        'prints as raw markup in the tab nav, which sits outside the sections every ' +
        'other page check covers');
    }
  }
  if (!/<div class="hl-d-kpis hl-d-kpis--wire"/.test(src)) {
    problems.push('the count strip (hl-d-kpis--wire, T-1169) is missing, so the page has no visible page list');
    return problems;
  }
  // Everything outside a section: strip each marked <section> ... </section> span, leaving the
  // header, the nav, the else branches, the script tag and the includes. A section opened but
  // never closed cannot silently widen the checked region: the strip only removes a complete
  // span, so anything outside it - or a dangling <section> with no close - stays in scope.
  var outside = src.replace(/<section\b[\s\S]*?<\/section>/g, '\n')
    .replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '')
    .replace(/\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}/g, '');
  (outside.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (out) {
    var inner = out.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (/\|\s*escape\b/.test(inner)) return;
    if (NUMERIC_END.test(inner)) return;
    if (/\.size\s*$/.test(inner)) return;   // Liquid's MethodLiteral: an array's size is a number
    if (/^'[^']*'\s*\|\s*relative_url$/.test(inner)) return;   // a quoted site path, not data
    for (var i = 0; i < TAB_FORCED.length; i++) {
      if (new RegExp('^(?:' + TAB_FORCED[i][0] + ')$').test(inner)) return; // pin checked unconditionally above
    }
    problems.push('the tab nav region (the page outside its sections) prints ' + out +
      ' without escape, and it is not a number the template forced');
  });
  return problems;
}
/* Which links each tab include may build (review F4). An include not listed may build none. */
var INCLUDE_LINKS = {
  'wire-vuln-new.html': [
    /^href="https:\/\/github\.com\/advisories\//, /^href="https:\/\/euvd\.enisa\.europa\.eu\/vulnerability\//,
    /^href="https:\/\/github\.com\/rapid7\/metasploit-framework\/blob\/master\//, /^href="https:\/\/www\.exploit-db\.com\/exploits\//
  ],
  'wire-vuln-rules.html': [
    /^href="https:\/\/github\.com\/projectdiscovery\/nuclei-templates\/blob\/main\//, /^href="https:\/\/github\.com\/cisagov\/SIGMA_Rules\/blob\/develop\//,
    /^href="https:\/\/www\.snort\.org\/rule_docs\//
  ],
  'wire-vuln-news.html': [/^href="\{\{ '\/wire\/headlines\/' \| relative_url \}\}\?q=/],
  /* T-1160: the split-out page chrome and shared row/strip includes. These hold markup
     the old single page carried inline, so they are allowed the links the page built:
     the three page routes (nav), each row's own anchor on its page (strips), and a
     headline's publisher url (the row). Nothing else. */
  'wire-kpis.html': [
    /^href="\{\{ '\/wire\/headlines\/' \| relative_url \}\}"/,
    /^href="\{\{ '\/wire\/nkevs\/' \| relative_url \}\}"/,
    /^href="\{\{ '\/wire\/cves\/' \| relative_url \}\}"/
  ],
  'wire-headline-row.html': [/^href="\{\{ href \| escape \}\}"/],
  'wire-nkev-strip.html': [/^href="\{\{ include\.base \| escape \}\}#cve-/],
  'wire-cve-strip.html': [/^href="\{\{ include\.base \| escape \}\}#cves-/],
  /* T-0842 (card R8-01): the agent surface's includes, reached by walking the
     wire/agent/*.html pages. Their links are the same classes /wire/ links:
     the detail pages (by bucket slug), NVD, the row on /wire/ itself, and the
     exploitation citations VulnCheck gives (the exporter's https shape). */
  'wire-agent-list.html': [/^href="\{\{ '\/wire\/agent\/detail\/' \| relative_url \}\}/],
  'wire-agent-bucket.html': [/^href="\{\{ '\/wire\/agent\/detail\/' \| relative_url \}\}/],
  'wire-agent-detail.html': [
    /^href="https:\/\/nvd\.nist\.gov\/vuln\/detail\//,
    /^href="\{\{ d_page \| relative_url \| escape \}\}\{\{ d_anchor \| escape \}\}"/,
    /^href="\{\{ rp\.url \| escape \}\}"/
  ]
};

/* T-0842 (card R8-01): the agent includes' bare prints, allowed only while the thing
   that makes each one safe is still pinned where it is forced, in the NKEV_FORCED style.
   bb_k/bb_c are forced numbers (assign 0, incremented with plus: 1); d_more is forced
   with plus: 0; bk_slug is a literal bucket name assigned in wire-agent-bucketof.html by
   the include this file itself names before its rows print; b.slug is committed site data
   (_data/wire_agent_buckets.yml) the loop must still walk; bb_kev/bb_cve are captured rows
   built from wire-agent-detail.html's escaped outputs, the wire-fold.html exception's class.
   Returns true when the print is allowed, a string (the problem) when its pin broke, and
   false when the print was never one of the agent surface's. */
function agentBarePin(name, inner, clean, includes) {
  if (name === 'wire-agent-bucket.html') {
    if (inner === 'bb_kev' || inner === 'bb_cve') return true;
    if (inner === 'bb_k' || inner === 'bb_c') {
      return new RegExp('\\{%-?\\s*assign\\s+' + inner + '\\s*=\\s*0\\s*-?%\\}').test(clean) ? true :
        'the pin that forces it to a number (assign ' + inner + ' = 0, incremented with plus: 1) changed or is missing in _includes/' + name;
    }
    if (inner === 'b.slug') {
      return /for b in site\.data\.wire_agent_buckets/.test(clean) ? true :
        'it is committed site data (_data/wire_agent_buckets.yml) only while the loop still walks site.data.wire_agent_buckets';
    }
  }
  if (name === 'wire-agent-detail.html' && inner === 'd_more') {
    return /\{%-?\s*assign\s+d_more\s*=\s*dr\.reports_more\s*\|\s*plus:\s*0\s*-?%\}/.test(clean) ? true :
      'the pin that forces it to a number (assign d_more = dr.reports_more | plus: 0) changed or is missing in _includes/' + name;
  }
  if (name === 'wire-agent-list.html' && inner === 'bk_slug') {
    var bo = includes && includes['wire-agent-bucketof.html'];
    return typeof bo === 'string' &&
      /\{%-?\s*assign\s+bk_slug\s*=\s*"other"\s*-?%\}/.test(bo) &&
      /include wire-agent-bucketof\.html vendor=r\.vendor/.test(clean) ? true :
        'it is a literal bucket name only while _includes/wire-agent-bucketof.html still assigns it and this file still includes that before its rows print';
  }
  return false;
}

/* The CVEs Atom feed (review F4 and F3). Every output is escaped for XML or is a number, a site constant
   or a date the Atom date filter formats; nothing mentions a GitHub proof of concept; the feed says scores
   may come from cve.now and credits the right sources. `xml` is wire/cves.xml, or null. */
var SAFE_FEED_OUT = /^(?:site\.url|site\.time\s*\|\s*date_to_xmlschema|wire\.(?:cves_)?generated_at\s*\|\s*date_to_xmlschema|msf_len|edb_len|kn)$/;
function checkCvesFeed(xml) {
  if (typeof xml !== 'string') return verdict('NOT CHECKED', 'wire/cves.xml is absent or unreadable, so the feed was not verified.');
  var problems = [];
  var body = xml.replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '').replace(/\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}/g, '');
  (body.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (m) {
    var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (/\|\s*xml_escape\b/.test(inner)) return;
    if (/\|\s*(?:round:\s*\d+|times:\s*[\d.]+|plus:\s*\d+|size|floor)\s*$/.test(inner)) return;
    if (SAFE_FEED_OUT.test(inner)) return;
    problems.push('wire/cves.xml prints ' + m + ' without xml_escape, and it is not a number or a site constant');
  });
  if (/\bpocs?\b|\bpoc_n\b|proof[- ]of[- ]concept/i.test(body)) problems.push('wire/cves.xml mentions a GitHub proof of concept');
  if (!/scored_by == "cve\.now"/.test(body)) problems.push('wire/cves.xml no longer says when a score came from cve.now');
  if ((body.match(/unless a row says cve\.now/g) || []).length < 2) {
    problems.push('wire/cves.xml no longer qualifies "scores from NVD through VulnCheck" with "unless a row says cve.now" in both the subtitle and the rights line');
  }
  if (!/Rapid7/.test(body) || !/Exploit-DB/.test(body)) problems.push('wire/cves.xml no longer credits Rapid7 and Exploit-DB for the exploits');
  if (/carries[^.]{0,160}(?:Metasploit|Exploit-DB)/i.test(body)) problems.push('wire/cves.xml says cve.now carries Metasploit or Exploit-DB data');
  if (/critical flaw in a product|critical-no-login-kev-product|w_ab|crit_noauth_kev_product/.test(body)) problems.push('wire/cves.xml carries the retired reason');
  if (!/a Nuclei template, an ET Open rule/.test(body)) problems.push('wire/cves.xml lost tooling reasons');
  /* T-0564: the feed states the same cap as the page and the exporter, and credits VEDAS wherever it carries the pairing. */
  var feedCap = body.match(/at most (\d+) CVEs/);
  if (!feedCap || Number(feedCap[1]) !== CVES_CAP) problems.push('wire/cves.xml does not say "at most ' + CVES_CAP + ' CVEs" (the cap the page and exporter use)');
  if (/w_vedas/.test(body) && !['subtitle', 'rights'].every(function (t) { var m = body.match(new RegExp('<' + t + '>([\\s\\S]*?)</' + t + '>')); return m && /A\.R\.P\. Syndicate/.test(m[1]); })) problems.push('wire/cves.xml carries the EPSS + VEDAS reason but does not credit A.R.P. Syndicate in both the subtitle and the rights line');
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], null);
}

/* The nKEV Atom feed (ESC lane, T-0522): wire/vulns.xml. The same escaping guarantee the CVEs feed is
   held to: every output is escaped for XML or is a number the template forced, a site constant or an
   Atom date filter's output. `gap_n` is `r.gap | plus: 0` in the template, so a number. `xml` is
   wire/vulns.xml, or null. */
var SAFE_VULNS_FEED_OUT = /^(?:site\.url|site\.time\s*\|\s*date_to_xmlschema|wire\.vulns_generated_at\s*\|\s*date_to_xmlschema|wire\.generated_at\s*\|\s*date_to_xmlschema|gap_n)$/;
function checkVulnsFeed(xml) {
  if (typeof xml !== 'string') {
    return verdict('NOT CHECKED', 'wire/vulns.xml is absent or unreadable, so the nKEV feed was not verified.');
  }
  var problems = [];
  var body = xml.replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '').replace(/\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}/g, '');
  (body.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (m) {
    var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (/\|\s*xml_escape\b/.test(inner)) return;
    if (/\|\s*(?:round:\s*\d+|times:\s*[\d.]+|plus:\s*\d+|size|floor)\s*$/.test(inner)) return;
    if (SAFE_VULNS_FEED_OUT.test(inner)) return;
    problems.push('wire/vulns.xml prints ' + m + ' without xml_escape, and it is not a number, a site constant or an Atom date');
  });
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], null);
}

/* The tab CSS (T-0522 made it three tabs). The no-:has fallback is a property of the whole block:
   every rule that hides a section or a tab's selected state is itself a :has() selector, so a
   browser without :has() drops them all and shows every section stacked, with every anchor still
   landing on its row. A hiding rule written without :has() would hide a section for those
   browsers with no way back. `scss` is the text of assets/css/custom.scss, or null. */
function checkTabCss(scss) {
  if (typeof scss !== 'string') {
    return verdict('NOT CHECKED', 'assets/css/custom.scss is absent or unreadable, so the tab fallback rule was not verified.');
  }
  var problems = [];
  var i = scss.indexOf('.hl-wtabs__sec { display: block; }');
  var j = scss.indexOf('Anchors must not land under the 70px sticky site header');
  if (i < 0 || j < i) {
    return verdict('NOT CHECKED', 'could not find the tab rules block in custom.scss, so the fallback rule was not verified.');
  }
  var block = scss.slice(i, j);
  var rules = block.match(/[^{}]+\{[^}]*\}/g) || [];
  var hides = 0;
  rules.forEach(function (rule) {
    var sel = rule.slice(0, rule.indexOf('{')).replace(/\/\*[\s\S]*?\*\//g, '').trim();
    var body = rule.slice(rule.indexOf('{'));
    if (/display:\s*none/.test(body) && sel.indexOf(':has(') < 0) {
      problems.push('the tab rule "' + sel.replace(/\s+/g, ' ') + '" hides a section without :has(), so a browser without :has() could not show it');
    }
    if (/display:\s*none/.test(body)) hides++;
  });
  // Every tab that can be targeted must be able to hide the Headlines section.
  ['#vulns:target', '#vulns :target', '#cves:target', '#cves :target'].forEach(function (t) {
    var re = new RegExp('\\.hl-wtabs:has\\(' + t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\)\\s+#headlines\\s*\\{\\s*display:\\s*none');
    if (!re.test(block)) problems.push('no rule hides #headlines when ' + t + ' is targeted');
  });
  ['#vulns', '#cves'].forEach(function (id) {
    if (!new RegExp('\\.hl-wtabs:has\\(#headlines\\)\\s+' + id + ':target\\s*\\{\\s*display:\\s*block').test(block)) {
      problems.push('no rule shows ' + id + ' when it is the target');
    }
    if (!new RegExp('\\.hl-wtabs:has\\(' + id + ' :target\\)\\s+' + id + '\\s*\\{\\s*display:\\s*block').test(block)) {
      problems.push('no rule shows ' + id + ' when an anchor inside it is the target');
    }
  });
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], { hides: hides });
}

/* T-0532 part S: the Details dropdown, as structure. The guarantees the gates and the
   tests below cannot see some other way:

   1. The two JSON pages (and the row include they share) emit every value through
      | jsonify: no raw {{ r.x }} output reaches a file a reader can fetch.
   2. wire-details.js contains no markup-injection sink at all: panels are built with
      createElement and set text only through textContent, so a value that sneaks
      through the JSON pages' validation cannot become markup.
   3. The nKEV and CVEs row templates carry the server-rendered toggle, exactly this
      markup (hidden until the script removes it), first in the row, before the CVE
      id link; the Headlines row carries none (Joseph, 2026-11-01).
   4. The headlines grid's filter item is the wrapper (data-filter-item=".hl-wire__row"),
      and no grid still names the old ".hl-wire__item": the wrapper is what the filter
      shows and hides, so a hidden row takes its panel with it.
   5. Both tab sections carry a versioned data-details URL, and the renderer loads
      deferred, after listing-filter.js, with a cache-bust of its own.

   Each of these functions takes the file text, or null when unreadable, which is
   NOT CHECKED, said in a problem line, never a pass. */
var DETAILS_TOGGLE = /<button type="button" class="hl-dt" aria-expanded="false" hidden title="Show details"><span class="hl-dt__sr">Details<\/span><\/button>/;
var TOGGLE_FIRST = /<button type="button" class="hl-dt"[^>]*>[\s\S]*?<\/button><a class="hl-vuln__cve"/;
/* T-0842 (card R8-08): checkDetailsScript scans the RAW file, comments included, by
   design. Every Liquid-side check strips {% comment %} blocks first; this one does not,
   because the obvious fix - stripping JS comments before matching - would eat `//`
   inside URL strings, and a sink check must stay fail-closed: a prose mention such as
   "we deliberately never use innerHTML here" FAILs on purpose, never a false PASS. Do
   not "fix" this into a comment strip. */
var DETAILS_SINK = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|(?:^|[^A-Za-z$_.])eval\s*\(/;
function lineWith(src, needle) {
  var lines = src.split('\n');
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].indexOf(needle) !== -1) { return lines[i]; }
  }
  return null;
}
function checkDetailsScript(src) {
  if (!src) {
    return verdict('NOT CHECKED', 'assets/js/wire-details.js is absent or unreadable, so the no-markup rule was not verified.');
  }
  var m = src.match(DETAILS_SINK);
  if (m) {
    return verdict('FAIL', null, [
      JSON.stringify(m[0]) + ' in wire-details.js. The Details renderer builds elements only ' +
      'with createElement, sets text only through textContent, and never hands the browser a ' +
      'markup string or reads a markup property.'], [], null);
  }
  return verdict('PASS', null, [], [], null);
}
function checkDetailsJsonPage(src) {
  if (!src) {
    return verdict('NOT CHECKED', 'the Details details JSON page is absent or unreadable, so its escaping was not verified.');
  }
  var body = src.replace(/^---\n[\s\S]*?\n---\n?/, '')
    .replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '')
    .replace(/\{%\s*comment\s*%\}[\s\S]*?\{%\s*endcomment\s*%\}/g, '');
  var problems = [];
  (body.match(/\{\{-?[\s\S]*?-?\}\}/g) || []).forEach(function (m) {
    var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
    if (!/\|\s*jsonify\s*$/.test(inner)) {
      problems.push('a Details JSON page prints ' + m + ' without | jsonify. Every value in ' +
        'wire/details-nkev.json and wire/details-cves.json (and the row include they share) ' +
        'must be emitted through jsonify, or a value holding a quote or a backslash changes the JSON shape.');
    }
  });
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], null);
}
function checkDetailsPage(src) {
  if (!src) {
    return verdict('NOT CHECKED', 'wire/index.md is absent or unreadable, so the Details dropdown structure was not verified.');
  }
  var problems = [];
  // 3. the two vulnerability row templates carry the toggle, first in the row
  var nToggles = src.split(DETAILS_TOGGLE).length - 1;
  if (nToggles !== 2) {
    problems.push('the Details toggle markup appears ' + nToggles + ' time(s), expected 2: one in ' +
      'the nKEV row template, one in the CVEs row template');
  }
  var nkevSlice = (src.match(/\{%-?\s*for r in (?:wire\.vulns|unit_rows|group_rows) -?%\}[\s\S]*?(?:\{%-?\s*endcapture\s*-?%\}|\{%-?\s*endfor\s*-?%\}\s*<\/div>)/) || [''])[0];
  if (!nkevSlice) {
    problems.push('could not find the nKEV row template (for r in wire.vulns), so its Details toggle could not be verified');
  } else if (!DETAILS_TOGGLE.test(nkevSlice)) {
    problems.push('the nKEV row template carries no Details toggle');
  } else if (!TOGGLE_FIRST.test(nkevSlice)) {
    problems.push('the nKEV row template\'s Details toggle is not directly before the CVE id link');
  }
  var cvesLine = lineWith(src, 'hl-vuln hl-vuln--cve');
  if (!cvesLine) {
    problems.push('could not find the CVEs row template line (the hl-vuln--cve row), so its Details toggle could not be verified');
  } else if (!DETAILS_TOGGLE.test(cvesLine)) {
    problems.push('the CVEs row template carries no Details toggle');
  } else if (!TOGGLE_FIRST.test(cvesLine)) {
    problems.push('the CVEs row template\'s Details toggle is not directly before the CVE id link');
  }
  var headLine = lineWith(src, 'class="hl-wire__row"');
  if (!headLine) {
    problems.push('no headline row wrapper (hl-wire__row) is in the page, so the filter item pattern cannot be verified');
  } else if (headLine.indexOf('class="hl-dt"') !== -1) {
    problems.push('the headline row carries a Details toggle; the Headlines tab has none (Joseph, 2026-11-01)');
  }
  // 4. the headlines grid's filter item is the wrapper
  if (src.indexOf('data-filter-item=".hl-wire__row"') === -1) {
    problems.push('the headlines grid names no wrapper (data-filter-item=".hl-wire__row"), so the filter would show or hide the anchor and leave its Details panel on the other side of it');
  }
  if (src.indexOf('data-filter-item=".hl-wire__item"') !== -1) {
    problems.push('a grid still names data-filter-item=".hl-wire__item", which the Details restructure replaced with the wrapper');
  }
  // 5. versioned data-details on both sections, the renderer deferred after the filter
  ['vulns', 'cves'].forEach(function (id) {
    var secOpen = lineWith(src, '<section id="' + id + '"');
    if (!secOpen) { problems.push('the ' + id + ' section tag is missing'); return; }
    if (!/data-details="[^"]+\?v=[^"]*"/.test(secOpen)) {
      problems.push('the ' + id + ' section carries no versioned data-details URL (?v=), so a ' +
        'browser could pair one build\u2019s page with another build\u2019s details file');
    }
  });
  var filterAt = src.indexOf('listing-filter.js');
  var detailsAt = src.indexOf('wire-details.js');
  if (detailsAt === -1) {
    problems.push('the page loads no wire-details.js, so no Details toggle could remove hidden or build a panel');
  } else {
    if (filterAt > -1 && detailsAt < filterAt) {
      problems.push('wire-details.js loads before listing-filter.js: the filter module must come first');
    }
    if (!/<script defer src="\{\{-?\s*'\/assets\/js\/wire-details\.js'\s*\|\s*relative_url\s*-?\}\}\?v=\d+"/.test(src)) {
      problems.push('the wire-details.js tag is not the deferred, versioned form the Details toggle relies on (script defer, ?v= number)');
    }
  }
  return verdict(problems.length ? 'FAIL' : 'PASS', null, problems, [], null);
}

module.exports = { keyGroup: keyGroup, reasonOrderProblems: reasonOrderProblems, reconcileCount: reconcileCount, explanationPanels: explanationPanels, checkHeadlineRow: checkHeadlineRow, check: check, checkPage: checkPage, checkTabCss: checkTabCss, checkCvesFeed: checkCvesFeed, checkVulnsFeed: checkVulnsFeed, checkTabNav: checkTabNav, checkDetailsPage: checkDetailsPage, checkDetailsScript: checkDetailsScript, checkDetailsJsonPage: checkDetailsJsonPage, wireCorpus: wireCorpus, STALE_HOURS: STALE_HOURS,
  VULNS_STALE_HOURS: VULNS_STALE_HOURS };


/* T-1160: the includes that are the page body P1 moved out of wire/index.md unchanged.
   Their escaping, links and copy are held by the section-specific checks the page always
   had (checkNkevRow, the CVEs section scan, checkHeadlineRow, checkDayLayout's pins and
   checkTabNav); the include-wide row-renderer rules below were never applied to page body
   and applying them now would change the strength rather than keep it. The walk still
   follows the includes they name, so a nested include is checked as the include it is. */
var PAGE_BODY_INCLUDES = {
  'wire-sec-headlines.html': 1, 'wire-sec-nkevs.html': 1, 'wire-sec-cves.html': 1,
  'wire-prelude.html': 1, 'wire-np-rows.html': 1, 'wire-cve-picks.html': 1
};
function checkDayLayout(src, includes, extraRoots) {
  var out = [];
  var n = explanationPanels(src, 'vulns').panels[0] || '', c = explanationPanels(src, 'cves').panels[0] || '';
  if (n) out = out.concat(checkVedasCopy(n, 'nKEVs explanation'));
  if (c) out = out.concat(checkVedasCopy(c, 'CVEs explanation'));
  /* T-1169: the Wire is pages now, not tabs. Reader-visible copy (comments stripped) in the
     page files and the section and strip includes must not call a Wire page a tab; "opens in
     a new tab" (a browser tab) is not matched. */
  var tabRe = /\b(?:this|that) tab\b|\bthe (?:nKEVs|CVEs|Headlines) tab\b|\bnKEVs tab\b/i;
  var visible = [src].concat(['wire-sec-headlines.html', 'wire-sec-nkevs.html', 'wire-sec-cves.html',
    'wire-nkev-strip.html', 'wire-cve-strip.html', 'wire-cve-picks.html', 'wire-kpis.html', 'wire-prelude.html']
    .map(function (k) { return typeof (includes && includes[k]) === 'string' ? includes[k] : ''; })).join('\n')
    .replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '').replace(/<!--[\s\S]*?-->/g, '');
  var tabHit = visible.match(tabRe);
  if (tabHit) out.push('reader-visible Wire copy still calls a page a tab (T-1169): "' + tabHit[0] + '"');
  ["I do not curate", 'Empirical Security', 'Every VulnCheck KEV entry stays visible.',
   'Filters open matching batches and counts show matching rows.', 'newest day first', 'at least 5 entries', 'A row in the Priority strip is never folded.',
   // T-0638: the Priority group's rule and its limit. T-0641: the strip, and that the rows stay in their days.
   'my patch-first order', 'needs 5 points', 'product classes are my judgment', 'I have not measured it',
   // T-0667: the Priority rule with no cap (new data) and without a number (data from before it), the event-day dating and the flags.
   'The strip holds every row that scores 5 or more points, with no cap, and lists one row per product', 'The strip holds the highest-scoring rows',
   'I group rows by the day of the latest exploitation event I know of for the CVE', 'I group rows by the day VulnCheck added them',
   'CISA KEV 17 Nov &middot; VulnCheck 4 Nov', 'First seen here 17 Nov &middot; VulnCheck dated 25 Oct', 'not in VulnCheck KEV',
   'canary network recorded exploitation of the CVE', 'Neither adds Priority points.',
   'The Priority strip at the top of this page', 'the row stays in its own day with its Priority badge'
  ].forEach(function (pin) { if (!n.includes(pin)) out.push('nKEVs explanation lost: ' + pin); });
  ['seven reasons', 'WordPress-class', 'unauthenticated', 'five weakness groups', '8.3%', '7.0%', '6.4%',
   'after seeing the data', '6.3%', '8.6%', '3.7%', '123 of 244', '50%', 'one-third trigger', 'does not admit',
   'CC0', 'at most 250', 'with baseline-admitted rows first', 'sources and left them out', 'CC BY 4.0', 'Empirical Security',
   // T-0628: the priority picks rule, its measured results and its limits.
   'three new picks', 'last 30 days', '10.3%', '3.3%', 'about 4 in 10', 'CVSS 7.0 floor', 'was not blind',
   'A pick is a priority, not evidence of exploitation', 'outside that cap', 'exploit evidence',
   // T-0641: the strip links to the latest picks; every pick stays in its publication day.
   'The strip at the top of this page links to my latest daily picks', 'every pick stays in the day its CVE was published',
   'The Priority picks are my daily shortlist', 'sit in their own days',
   // T-0665: the Just published rows, what they are and that they are not evidence of exploitation.
   'each of the last seven published days shows its three highest ranked CVEs as Just published rows', 'These rows are new and unproven',
   'there is no evidence of exploitation for them yet', 'not a sign that anyone is attacking it', 'The rows sit outside the cap of 250'
  ].forEach(function (pin) { if (!c.includes(pin)) out.push('CVEs explanation lost: ' + pin); });
  if (/data-age-group=|data-age="recent">Recent|data-age="">Include older/.test(src)) out.push('nKEVs must use day groups and no age filter');
  ['group_by_exp: "gr", "gr.event | default: gr.added"', 'sort: "prio"', 'id="vulns-{{ day_group.name | escape }}"', 'data-sig="wp_unauth"',
   'w_wp', 'r.nomi == true', 'https://github.com/nomi-sec/PoC-in-GitHub/blob/master/', 'wire-chips.js',
   // T-0565.2: the KEV-product filter narrows the CVEs tab; it is never an admission reason.
   // T-0628: the Priority picks group, its filter chip and the pick strip on a row.
   // T-0638: the nKEVs Priority filter chip and the reason strip on a row.
   // T-0641: the Priority strip on each tab (rows stay in their days), its new marker and the All picks button.
   'class="hl-pstrip" id="{{ include.id | default: \'vulns-priority\' | escape }}"', 'data-sig="np">Priority group', 'assign np_rows = np_rows | push: nrow', 'sort: "np_rank"', 'hl-vuln__np',
   'class="hl-pstrip hl-pstrip--cves" id="{{ include.id | default: \'cves-priority-picks\' | escape }}"', 'data-sig="pick">Priority picks', 'class="hl-vuln__pick"',
   'href="{{ include.base | escape }}#cve-{{ r.cve | downcase | escape }}"', 'href="{{ include.base | escape }}#cves-{{ r.cve | downcase | escape }}"', 'class="hl-pstrip__new">new</span>',
   'class="hl-pstrip__new">new today</span>', 'data-pstrip-chip="pick"', 'assign latest_pick_day = picks_raw | group_by: "pick_day"',
   'data-sig="kev_product">Product exploited before', 'kev_product{% endif %}"', 'Product exploited before</dt><dd>Filter only, never admits',
   // T-0667: the event day on the row (both dates, worded by source), the canary and ransomware chips and their filter chips, the count of each from the rows.
   'assign vday = r.event | default: r.added', 'hl-wire__dayalias', 'hl-vuln__ev hl-vuln__dates', 'First seen here {{ dt_ev | escape }} &middot; VulnCheck dated {{ dt_vc | escape }}',
   'CISA KEV {{ dt_ev | escape }} &middot; VulnCheck {{ dt_vc | escape }}', 'hl-vuln__b hl-vuln__b--canary', 'hl-vuln__b hl-vuln__b--ransom',
   'data-sig="canary">VulnCheck canary', 'data-sig="ransomware">Ransomware', 'assign n_canary = n_canary | plus: 1', 'assign n_ransom = n_ransom | plus: 1',
   'assign np_evd = r.event | default: r.added', '{{ ev_legend }}', 'r.evidence < r.added',
   // T-0665: the Just published rows: the filter chip, its count from the rows, the data-sig token, the marker strip and the legend key.
   'data-sig="fresh">Just published', 'assign c_fresh = c_fresh | plus: 1', 'fresh{% endif %}', 'class="hl-vuln__pick hl-vuln__fresh"',
   'hl-pick__score hl-pick__score--fresh" title="Just published.', 'hl-pick__score--fresh">Just published</span></dt><dd>',
   // T-0842 (card R8-02): the displayed-label count is defined twice - this template
   // form and the gate's DISPLAYED_LABELS (the uncoloured-label check slices it) - and
   // the pin ties them: a changed limit or a rewritten loop fails here and forces the
   // constant to be revisited with it, so the gate never checks two labels the page
   // no longer draws (or passes three it never checked).
   'for l in i.labels limit: 2'
  ].forEach(function (pin) { if (!src.includes(pin)) out.push('Wire layout lost: ' + pin); });
  // T-0665: a Just published row stays in its day, so the fold policy must skip it, as it skips a pick.
  if (includes && typeof includes['wire-fold-keys.html'] === 'string' && includes['wire-fold-keys.html'].indexOf('fold_row.fresh == true') === -1) {
    out.push('Wire fold contract lost: a Just published row (fresh true) must never be folded into a batch');
  }
  // T-0667 (R3): a batch is the event day's, so its label reads the event day, not the VulnCheck add day.
  if (includes && typeof includes['wire-fold-keys.html'] === 'string' && includes['wire-fold-keys.html'].indexOf('fold_row.event | default: fold_row.added') === -1) {
    out.push('Wire fold contract lost: the WordPress batch label must read the row\'s event day (fold_row.event | default: fold_row.added)');
  }
  // T-0641: the groups are gone; a priority row renders in its day only.
  if (/hl-wire__day--np|hl-wire__day--picks|'__np'|'__picks'/.test(src)) out.push('Wire layout: a Priority group is back; priority rows belong in their day groups, with a strip above');
  if (/nomi_poc/.test(src)) out.push('nomi_poc is not an admission reason');
  // T-0605 L57: the page-side copy of the guard wire/cves.xml has (checkCvesFeed): cve.now supplies SSVC, fixed version and advisory ids, never the exploit chips.
  if (/carries[^.]{0,160}(?:Metasploit|Exploit-DB)/i.test(src)) out.push('the page says cve.now carries Metasploit or Exploit-DB data');
  // T-0569: the CVEs short line's VEDAS credit is checked here.
  var cLine = src.match(/<p class="hl-wire__freshness hl-wire__freshness--c">[\s\S]*?<\/p>/);
  if (!cLine || !/VEDAS exploit maturity from <a [^>]*href="https:\/\/github\.com\/ARPSyndicate\/cve-scores"[^>]*>A\.R\.P\. Syndicate<\/a>/.test(cLine[0])) out.push('the short CVEs line lost VEDAS credit to A.R.P. Syndicate');
  if (/hl-wire__callout--c/.test(src.replace(/\{%[\s\S]*?%\}/g, ''))) out.push('CVEs intro must be in explanation');
  ['legend_html', 'cves_legend_html'].forEach(function (name) {
    var m = src.match(new RegExp('capture '+name+'[\\s\\S]*?%\\}([\\s\\S]*?)\\{%-? endcapture'));
    if (!m) { out.push(name+' missing'); return; }
    if (/\d|%|<p\b|\bwhy\b/i.test(m[1])) out.push(name+' must be a key without figures or explanations');
    if (/\sdata-|\sid=|<(?:button|details|input|a)\b/.test(m[1])) out.push(name+' samples must be inert');
    if ((src.match(new RegExp('\\{\\{\\s*'+name+'\\s*\\}\\}', 'g')) || []).length !== 2) out.push(name+' must print twice');
  });
  var heading = src.match(/<h2 class="hl-wire__day"[\s\S]*?<\/h2>/);
  if (heading) unescapedOutputs(heading[0]).filter(function(m) { return !/\.size\s*\}\}$/.test(m); }).forEach(function (m) { out.push('the nKEV row template prints '+m+' without escape'); });
  var sec = src.slice(src.indexOf('<section id="cves"'), src.indexOf('</section>', src.indexOf('<section id="cves"')));
  unescapedOutputs(sec).forEach(function (m) { out.push('CVEs prints '+m+' without escape'); });
  ['assign wp_unauth_group_min = 2', 'assign product_group_min = 5', 'assign wp_batch_group_min = 5',
   'id="cves-{{ gname | escape }}" data-day-target="{{ gname | escape }}"',
   'include wire-fold-keys.html rows=group_rows mode="nkev"',
   'include wire-fold-keys.html rows=g.items mode="cves"',
   'include wire-fold.html rows=rendered_rows keys=fold_keys labels=fold_labels thresholds=fold_thresholds'
  ].forEach(function (pin) { if (!src.includes(pin)) out.push('Wire fold contract lost: '+pin); });
  ['fold five or more same-day CVEs for the same product into one line'].forEach(function (pin) {
    if (!n.includes(pin) || !c.includes(pin)) out.push('Both panels must explain product folds: '+pin);
  });
  if (!c.includes('I fold two or more WordPress plugin CVEs admitted only by the no login rule')) out.push('CVEs lost WordPress fold explanation');
  var seen = new Set();
  function walk(text) {
    (text.match(/\{%-?\s*include\s+(wire-[\w.-]+)/g) || []).forEach(function (match) {
      var name = match.replace(/^\{%-?\s*include\s+/, '');
      if (seen.has(name)) return; seen.add(name);
      var inc = includes && includes[name];
      if (typeof inc !== 'string') { out.push('NOT CHECKED: _includes/'+name+' could not be read'); return; }
      var clean = inc.replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/g, '');
      if (!PAGE_BODY_INCLUDES[name]) {
      // Only captured, already-audited row HTML may bypass escaping here.
      unescapedOutputs(clean).filter(function (m) {
        if (name === 'wire-fold.html' && /^\{\{ (?:member_html|row_html) \}\}$/.test(m)) return false;
        var inner = m.replace(/^\{\{-?\s*/, '').replace(/\s*-?\}\}$/, '');
        /* T-1160: the headline row's bare prints are the ones checkHeadlineRow allows
           (HEADLINE_BARE: tgt, day, i.source | slugify), read from the same list. */
        if (name === 'wire-headline-row.html' && HEADLINE_BARE.test(inner)) return false;
        /* T-0842 (card R8-01): the agent feed's JSON includes (wire-agent-row/brief) are
           checkDetailsJsonPage's surface, held by AGENT_FILES to | jsonify on every value;
           they are not held to this walk's escape rule as well. A bare, non-jsonify print
           in them still falls through and fails. */
        if ((name === 'wire-agent-row.html' || name === 'wire-agent-brief.html') && /\|\s*jsonify\b/.test(inner)) return false;
        var pin = agentBarePin(name, inner, clean, includes);
        if (pin === true) return false;
        if (typeof pin === 'string') { out.push('_includes/' + name + ' prints ' + m + ' bare, but ' + pin); return false; }
        return true;
      }).forEach(function (m) { out.push('_includes/'+name+' prints '+m+' without escape'); });
      if (/\bpocs?\b|proof[- ]of[- ]concept/i.test(clean)) out.push('_includes/'+name+' mentions a GitHub proof of concept outside the nomi index chip');
      if (/nomi_poc|crit_noauth_kev_product|w_ab/.test(clean)) out.push('_includes/'+name+' carries a retired reason');
      (clean.match(/href="[^"]*"/g) || []).forEach(function (href) {
        if (!(INCLUDE_LINKS[name] || []).some(function (re) { return re.test(href); })) out.push('_includes/'+name+' links to '+href+' outside its allowed targets');
      });
      }
      walk(clean);
    });
  }
  walk(src);
  /* T-0842 (card R8-01): the wire/agent/*.html pages are walk roots too, so the
     includes only they name (wire-agent-{list,bucket,bucketof,detail}.html) meet this
     same walk and the pins above. A root that could not be read is NOT CHECKED, never
     a pass; the includes it would have reached stay checked if another root reaches
     them, because `seen` never records a root it did not walk. */
  (extraRoots || []).forEach(function (pg) {
    if (typeof pg.src !== 'string') {
      out.push('NOT CHECKED: ' + pg.name + ' could not be read, so the templates it names were not verified');
      return;
    }
    walk(pg.src);
  });
  ["a ProjectDiscovery Nuclei template", "Nuclei templates come from ProjectDiscovery's template index; ET Open rules come from Emerging Threats' Suricata ruleset.",
   'the tooling reasons together admitted 53 CVEs, eight later listed on VulnCheck KEV; Nuclei accounted for seven of 34.'
  ].forEach(function (pin) { if (!c.includes(pin)) out.push('CVEs explanation lost tooling copy: '+pin); });
  // A source URL mutated into XXhref is no longer an attribution link.
  // T-0569: four, the CVEs short line credits A.R.P. Syndicate again beside the nKEVs line and both panels.
  if ((src.match(/href="https:\/\/github.com\/ARPSyndicate\/cve-scores"/g) || []).length !== 4) out.push('Wire lost VEDAS source href');
  return out;
}
