'use strict';

/* The catalog `kind` gate (T-0721 P4c). A `_data/catalog.yml` entry may declare `kind: vulnerability-research`; the card on /reports/
   and the home page then carries a "Vulnerability research" badge. The badge, the entry's `severity` and the report page itself say
   the same thing three times, so this gate checks they agree:

     1. `kind`, when present, is one of KINDS (today only `vulnerability-research`). Anything else FAILs: no layout reads it.
     2. The entry's kind and its report's header agree both ways. A report whose header block opens on `**Advisory:**` is that kind
        (report-structure-template, "Vulnerability research reports"; check-tabs.js `kindOf` reads the same line), so an entry that
        declares the kind for a report with no Advisory header FAILs, and an Advisory report whose entry declares no kind FAILs.
     3. `severity` of a vulnerability research entry is DERIVED from the report's `Highest Severity:` line: CRITICAL critical, HIGH high,
        MEDIUM med, LOW low (the four CVSS 3.1 qualitative bands, as the rule defines them). A different value FAILs, and so does a
        header with no readable severity word.
     4. A threat report entry is checked for 2 only. Its `severity` is not compared here (it follows Threat Level through the
        publish procedure, which this gate does not own).

   An entry whose report file cannot be read is NOT CHECKED, named, and never counted as a pass. The result prints how many entries it
   looked at and how many were vulnerability research, so a run over an empty catalog cannot read as clean. */

var CT = require('../check-tabs.js');

var KINDS = ['vulnerability-research'];
var SEVERITY_OF = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'med', LOW: 'low' };

function slugOf(url) {
  var parts = String(url || '').split('/').filter(Boolean);
  return parts.length ? parts[parts.length - 1] : null;
}

function highestSeverity(md) {
  var m = /^\*\*Highest Severity:\*\*\s*(\S+)/m.exec(String(md));
  return m ? m[1].replace(/[^A-Za-z]/g, '').toUpperCase() : null;
}

/* entries: the parsed `entries:` list. readReport(slug) returns the report markdown, or null when there is none to read. */
function check(entries, readReport) {
  if (!Array.isArray(entries)) return { status: 'NOT CHECKED', reason: 'the catalog has no entries list', problems: [], notChecked: [], looked: 0, vuln: 0 };
  var problems = [], notChecked = [], looked = 0, vuln = 0, withReport = 0;
  entries.forEach(function (e) {
    if (!e || !e.report_url) return;
    withReport++;
    var slug = slugOf(e.report_url), label = (e.title || slug);
    if (e.kind !== undefined && KINDS.indexOf(e.kind) === -1) {
      problems.push(label + ': kind "' + e.kind + '" is not one of ' + KINDS.join(', ') + '; no layout reads any other value');
      return;
    }
    var md = readReport(slug);
    if (md === null || md === undefined) { notChecked.push(label + ' (no report file for ' + slug + ')'); return; }
    looked++;
    var reportKind = CT.kindOf(md) === CT.KIND_VULN ? 'vulnerability-research' : null;
    if (e.kind === 'vulnerability-research') vuln++;
    if (e.kind === 'vulnerability-research' && reportKind === null) {
      problems.push(label + ': the entry says kind: vulnerability-research but its report has no **Advisory:** header block');
      return;
    }
    if (e.kind !== 'vulnerability-research' && reportKind !== null) {
      problems.push(label + ': the report\'s header opens on **Advisory:** (a vulnerability research report) but the entry declares no kind, so its card carries no badge');
      return;
    }
    if (e.kind === 'vulnerability-research') {
      var word = highestSeverity(md), want = SEVERITY_OF[word];
      if (!want) problems.push(label + ': the report has no readable Highest Severity word (found ' + JSON.stringify(word) + '), so the entry\'s severity cannot be derived');
      else if (e.severity !== want) problems.push(label + ': severity is "' + e.severity + '" but the report\'s Highest Severity is ' + word + ', which derives "' + want + '"');
    }
  });
  var status = problems.length ? 'FAIL' : (notChecked.length ? 'NOT CHECKED' : 'PASS');
  if (!withReport) return { status: 'NOT CHECKED', reason: 'no catalog entry has a report_url, so nothing was looked at', problems: [], notChecked: [], looked: 0, vuln: 0 };
  return { status: status, reason: null, problems: problems, notChecked: notChecked, looked: looked, vuln: vuln, entries: withReport };
}

module.exports = { check: check, KINDS: KINDS, SEVERITY_OF: SEVERITY_OF, highestSeverity: highestSeverity, slugOf: slugOf };
