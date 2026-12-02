'use strict';
var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var P = require('../propose-tabs.js');

/* The pilot's own headings and tiers (reports/opendirectory-38-180-16-98-...).
   The design-v4 section 3 pilot mapping is the expected answer, section by
   section: 1-2 Overview; 3 and 17 Victims; 4, 5 and 8-13 Attack chain; 6-7
   Infrastructure and timeline; 14 Attribution; 15-16 Indicators; 18, 19 and
   Acknowledgements Confidence. */
var PILOT = [
  ['1. Executive Summary', '1', 'overview'],
  ['2. Risk Assessment', '1', 'overview'],
  ['3. Who Was Hit, and How Far the Operator Got', '2', 'victims'],
  ['4. Technical Classification', '2', 'chain'],
  ['5. The Attack Chain at a Glance', '2', 'chain'],
  ['6. Infrastructure', '2', 'timeline'],
  ['7. What the Public Record Holds', '2', 'timeline'],
  ['8. The Social-Security Agency: From a Help-Desk Test Page to the Internal Package Store', '3', 'chain'],
  ['9. The Development Bank: An API Gateway and a Tunnel Out Through the Bank\'s Own Proxy', '3', 'chain'],
  ['10. The Finance Secretariat, the Saved-Page Victims and the Suppliers', '3', 'chain'],
  ['11. The Monitoring Server as a Command Plane', '3', 'chain'],
  ['12. The Port 53 Relay, and the WebLogic Scripts That Would Deliver It', '3', 'chain'],
  ['13. MITRE ATT&CK Mapping', '2', 'chain'],
  ['14. Threat Actor Assessment', '2', 'attribution'],
  ['15. Indicators of Compromise', '2', 'indicators'],
  ['16. Detection and Hunting Guidance', '2', 'indicators'],
  ['17. Notification', '2', 'victims'],
  ['18. Confidence Summary, Gaps, and What Would Change This', '2', 'confidence'],
  ['19. References', '2', 'confidence'],
  ['Acknowledgements', '2', 'confidence']
];

function pilotMd() {
  return '---\ntitle: "pilot"\n---\n\n' + PILOT.map(function (p) {
    return '## ' + p[0] + '\n{: .hl-tier-' + p[1] + '}\n\nBody text.\n';
  }).join('\n');
}

test('the pilot gets the design-v4 section 3 pilot mapping, section for section', function () {
  var props = P.proposeFor(pilotMd());
  assert.strictEqual(props.length, 20);
  assert.deepStrictEqual(props.map(function (p) { return p.tab; }),
    PILOT.map(function (p) { return p[2]; }));
  assert.ok(props.every(function (p) { return p.how === 'name' || p.how === 'tier3'; }));
});

test('the Tier 3 walkthroughs are labelled tier3, not name, so the writer sees the weaker basis', function () {
  var props = P.proposeFor(pilotMd());
  props.forEach(function (p) {
    if (/^(8|9|10|11|12)\./.test(p.text)) {
      assert.strictEqual(p.how, 'tier3', p.text);
    }
  });
});

test('an existing tag is reported as set and never re-proposed', function () {
  var md = pilotMd().replace('## 14. Threat Actor Assessment\n{: .hl-tier-2}',
    '## 14. Threat Actor Assessment\n{: .hl-tier-2}\n{: .hl-tab-confidence}');
  var p = P.proposeFor(md).filter(function (x) { return /Threat Actor/.test(x.text); })[0];
  assert.strictEqual(p.tab, 'confidence');
  assert.strictEqual(p.how, 'set');
});

test('an unplaceable heading gets no proposal at all', function () {
  var md = '---\ntitle: "x"\n---\n\n## 1. Executive Summary\n{: .hl-tier-1}\n\nx\n\n' +
    '## Zorblax Quux\n{: .hl-tier-2}\n\nx\n';
  var props = P.proposeFor(md);
  assert.strictEqual(props[0].tab, 'overview');
  assert.strictEqual(props[1].tab, null);
  assert.strictEqual(props[1].how, null);
});

test('the span rule only fills between two neighbours on the same tab', function () {
  var md = '---\ntitle: "x"\n---\n\n## 1. Technical Classification\n{: .hl-tier-2}\n\nx\n\n' +
    '## Zorblax Quux\n{: .hl-tier-2}\n\nx\n\n' +
    '## 2. MITRE ATT&CK Mapping\n{: .hl-tier-2}\n\nx\n';
  var props = P.proposeFor(md);
  assert.strictEqual(props[1].tab, 'chain');
  assert.strictEqual(props[1].how, 'span');

  var split = md.replace('## 2. MITRE ATT&CK Mapping', '## 2. Indicators of Compromise');
  assert.strictEqual(P.proposeFor(split)[1].tab, null);
});

test('writeTabs inserts the line directly after the tier line, and is idempotent', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  fs.writeFileSync(file, pilotMd(), 'utf8');

  var w = P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  assert.deepStrictEqual(w, { added: 20, kept: 0, unplaced: 0, detached: 0, eol: 'LF' });
  var after = fs.readFileSync(file, 'utf8');
  assert.match(after, /## 1\. Executive Summary\n\{: \.hl-tier-1\}\n\{: \.hl-tab-overview\}/);
  assert.match(after, /## 13\. MITRE ATT&CK Mapping\n\{: \.hl-tier-2\}\n\{: \.hl-tab-chain\}/);

  var again = P.writeTabs(file, P.proposeFor(after));
  assert.deepStrictEqual(again, { added: 0, kept: 20, unplaced: 0, detached: 0, eol: 'LF' });
  assert.strictEqual(fs.readFileSync(file, 'utf8'), after);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('writeTabs leaves an unplaceable section alone and counts it', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  fs.writeFileSync(file, '---\ntitle: "x"\n---\n\n## Zorblax Quux\n{: .hl-tier-2}\n\nx\n', 'utf8');
  var w = P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  assert.deepStrictEqual(w, { added: 0, kept: 0, unplaced: 1, detached: 0, eol: 'LF' });
  assert.strictEqual(fs.readFileSync(file, 'utf8'), '---\ntitle: "x"\n---\n\n## Zorblax Quux\n{: .hl-tier-2}\n\nx\n');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('writeTabs puts the line under the heading when there is no tier line', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  fs.writeFileSync(file, '---\ntitle: "x"\n---\n\n## Executive Summary\n\nx\n', 'utf8');
  P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  assert.strictEqual(fs.readFileSync(file, 'utf8'),
    '---\ntitle: "x"\n---\n\n## Executive Summary\n{: .hl-tab-overview}\n\nx\n');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a written pilot copy passes check-tabs', function () {
  var CT = require('../check-tabs.js');
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  fs.writeFileSync(file, pilotMd(), 'utf8');
  P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  var r = CT.checkMarkdown(fs.readFileSync(file, 'utf8'), file);
  assert.strictEqual(r.status, 'PASS', JSON.stringify(r.problems));
  assert.strictEqual(r.tagged, 20);
  fs.rmSync(dir, { recursive: true, force: true });
});

/* Round-1 review, propose-tabs rubric: a CRLF report was rewritten line by line
   (770 of 770 lines changed, every CR gone) because the reader split on /\r?\n/
   and the writer joined with '\n'. A Windows-saved report must not come back as a
   whole-file diff. */
test('detectEol reads LF, CRLF and refuses a mixed file', function () {
  assert.strictEqual(P.detectEol('a\nb\n'), '\n');
  assert.strictEqual(P.detectEol('a\r\nb\r\n'), '\r\n');
  assert.strictEqual(P.detectEol('a\r\nb\n'), null);
  assert.strictEqual(P.detectEol('a\rb\r\n'), null);
});

test('writeTabs preserves CRLF and changes only the inserted lines', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  var crlf = pilotMd().replace(/\n/g, '\r\n');
  fs.writeFileSync(file, crlf, 'utf8');

  var w = P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  assert.strictEqual(w.added, 20);
  assert.strictEqual(w.eol, 'CRLF');

  var after = fs.readFileSync(file, 'utf8');
  var crlfCount = (after.match(/\r\n/g) || []).length;
  var lfCount = (after.match(/\n/g) || []).length;
  assert.strictEqual(crlfCount, lfCount, 'every newline must still be CRLF');
  // Removing the inserted lines gives the pristine file back, byte for byte.
  var stripped = after.split('\r\n').filter(function (l) { return !/^\{: \.hl-tab-/.test(l); })
    .join('\r\n');
  assert.strictEqual(stripped, crlf);
  assert.match(after, /## 1\. Executive Summary\r\n\{: \.hl-tier-1\}\r\n\{: \.hl-tab-overview\}\r\n/);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('writeTabs refuses a file that mixes CRLF and LF', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  var mixed = '---\ntitle: "x"\n---\n\n## Executive Summary\r\n{: .hl-tier-1}\r\n\r\nx\n';
  fs.writeFileSync(file, mixed, 'utf8');
  var before = fs.readFileSync(file, 'utf8');
  var w = P.writeTabs(file, P.proposeFor(before));
  assert.strictEqual(w.error, true);
  assert.strictEqual(fs.readFileSync(file, 'utf8'), before, 'a refused write leaves the file untouched');
  fs.rmSync(dir, { recursive: true, force: true });
});

/* Round-2 review F3: a blank line between the heading and its tier line means
   kramdown attaches both classes to the paragraph below, so a tab line written
   after the tier line cannot stick. The old write reported success and check-tabs
   then FAILed the file. It must refuse that section, say why, and count it. */
test('writeTabs writes no tab line when a blank line separates the heading from its tier line', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  var md = '---\ntitle: "x"\n---\n\n## Executive Summary\n\n{: .hl-tier-1}\n\nx\n\n' +
    '## 2. Risk Assessment\n{: .hl-tier-2}\n\nx\n';
  fs.writeFileSync(file, md, 'utf8');
  var props = P.proposeFor(md);
  assert.strictEqual(props[0].detachedTier, true, 'the detached tier line is detected');
  assert.strictEqual(props[1].detachedTier, false);

  var w = P.writeTabs(file, props);
  assert.strictEqual(w.error, undefined);
  assert.strictEqual(w.detached, 1);
  assert.strictEqual(w.added, 1);
  var after = fs.readFileSync(file, 'utf8');
  assert.ok(after.indexOf('## Executive Summary\n\n{: .hl-tier-1}\n') !== -1,
    'the detached section is left exactly as it was');
  assert.match(after, /## 2\. Risk Assessment\n\{: \.hl-tier-2\}\n\{: \.hl-tab-overview\}/);
  fs.rmSync(dir, { recursive: true, force: true });
});

/* Round-2 review F4: the header promised two refusals and the code had three,
   and a lone carriage return was refused with a "mixes CRLF and LF" message. */
test('a lone carriage return is refused with its own reason, not as a mixed file', function () {
  assert.match(P.eolRefusal('a\rb\r\n'), /lone carriage return/);
  assert.match(P.eolRefusal('a\r\nb\n'), /mixes CRLF and LF/);
  assert.strictEqual(P.eolRefusal('a\nb\n'), null);

  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  var lone = '---\ntitle: "x"\n---\n\n## Executive Summary\n{: .hl-tier-1}\r\n\nx\n';
  fs.writeFileSync(file, lone, 'utf8');
  var before = fs.readFileSync(file, 'utf8');
  assert.strictEqual(P.writeTabs(file, P.proposeFor(before)).error, true);
  assert.strictEqual(fs.readFileSync(file, 'utf8'), before);
  fs.rmSync(dir, { recursive: true, force: true });
});

/* Joseph, 2026-10-31: a section telling how the investigation unfolded defaults
   to Overview. Control: before the rule these printed no tab. */
test('an investigation-narrative section is placed to overview by name', function () {
  var md = '---\ntitle: "x"\n---\n\n## 1. Executive Summary\n{: .hl-tier-1}\n\nb\n\n' +
    '## 2. How This Investigation Unfolded\n{: .hl-tier-1}\n\nb\n\n' +
    '## 3. The Investigation Narrative\n{: .hl-tier-1}\n\nb\n\n' +
    '## 4. How We Found the Second Host\n{: .hl-tier-2}\n\nb\n';
  var props = P.proposeFor(md);
  assert.deepStrictEqual(props.map(function (p) { return p.tab; }), ['overview', 'overview', 'overview', 'overview']);
  assert.strictEqual(props[1].how, 'name');
  assert.strictEqual(P.byName('2. How This Investigation Unfolded'), 'overview');
});

test('the narrative rule does not catch non-narrative headings that share a word', function () {
  ['6. Discovery Method: hunt.io Open Directory Capture', '13. Ongoing Investigation: Expanded Toolkit Discovery',
   '3. What Was Found on This Infrastructure', '4. What Was Found: Malware Classification',
   'Investigation Timeline', 'How We Hunted the Operator Across Providers'].forEach(function (h) {
    assert.notStrictEqual(P.byName(h), 'overview', h);
  });
});

/* R2-07 (T-0842): writeTabs took the first `---` line ANYWHERE for the front-matter
   closing delimiter, assuming lines[0] had opened it. A file with no front matter
   and a `---` thematic break therefore lost every heading above the break from the
   head count, and --write refused with "has 1 sections but 2 were proposed. Re-run
   and check the file." — a message that claims the file changed under the run when
   it did not (re-running reproduces it). scanMarkdown (check-tabs.js) anchors front
   matter at the file's start, and writeTabs now mirrors that: only lines[0] === '---'
   opens front matter. */
test('writeTabs does not take a body --- thematic break for front matter', function () {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-tabs-'));
  var file = path.join(dir, 'index.md');
  fs.writeFileSync(file,
    '# Title\n\n## Executive Summary\n\nx\n\n---\n\n## Indicators of Compromise\n\ny\n', 'utf8');
  var w = P.writeTabs(file, P.proposeFor(fs.readFileSync(file, 'utf8')));
  assert.strictEqual(w.error, undefined,
    'no refusal: the head count must match the scan the proposals came from');
  assert.strictEqual(w.added, 2, 'both sections get their tab line');
  var after = fs.readFileSync(file, 'utf8');
  assert.match(after, /## Executive Summary\n\{: \.hl-tab-[a-z]+\}/);
  assert.match(after, /## Indicators of Compromise\n\{: \.hl-tab-[a-z]+\}/);
  fs.rmSync(dir, { recursive: true, force: true });
});
