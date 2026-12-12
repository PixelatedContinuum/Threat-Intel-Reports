'use strict';
/* T-0721 P4c: the catalog `kind` gate. Known positive: a vulnerability research entry whose severity follows the report's Highest Severity
   passes. Known negatives: a wrong severity, an unknown kind, a kind with no Advisory header, an Advisory report with no kind. Control: a
   threat entry is not compared on severity, and the real catalog (no `kind` entries yet) passes with its denominator printed. The card
   include is checked as text: a threat entry's markup is byte-for-byte the pre-change markup. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const yaml = require('js-yaml');
const CK = require('../lib/check-catalog-kind.js');

const ADV = (sev) => '---\ntitle: t\n---\n\n**Advisory:** x<br>\n**Fixed In:** 1<br>\n**Tested Vulnerable:** 1<br>\n**Credit:** y<br>\n**Last Updated:** June 1, 2026<br>\n**Highest Severity:** ' + sev + '\n';
const THR = '---\ntitle: t\n---\n\n**Campaign Identifier:** X<br>\n**Last Updated:** June 1, 2026<br>\n**Threat Level:** HIGH\n';
const reports = { 'vr-crit': ADV('CRITICAL'), 'vr-med': ADV('MEDIUM'), thr: THR, 'vr-nokind': ADV('HIGH') };
const read = (slug) => (slug in reports ? reports[slug] : null);
const E = (slug, extra) => Object.assign({ title: slug, report_url: '/reports/' + slug + '/', severity: 'high' }, extra);

test('known positive: a vulnerability research entry whose severity is the derived word passes, and the run says how many it read', () => {
  const r = CK.check([E('vr-crit', { kind: 'vulnerability-research', severity: 'critical' }), E('vr-med', { kind: 'vulnerability-research', severity: 'med' }), E('thr', { severity: 'critical' })], read);
  assert.equal(r.status, 'PASS');
  assert.equal(r.looked, 3);
  assert.equal(r.vuln, 2);
});

test('the four bands map to the catalog words', () => {
  assert.deepEqual(CK.SEVERITY_OF, { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'med', LOW: 'low' });
});

test('known negative: a severity that is not the derived word FAILS and names both', () => {
  const r = CK.check([E('vr-crit', { kind: 'vulnerability-research', severity: 'high' })], read);
  assert.equal(r.status, 'FAIL');
  assert.match(r.problems[0], /severity is "high" but .* Highest Severity is CRITICAL, which derives "critical"/);
});

test('known negative: an unknown kind FAILS', () => {
  assert.equal(CK.check([E('thr', { kind: 'advisory' })], read).status, 'FAIL');
});

test('known negative: kind vulnerability-research on a report with no Advisory header FAILS, and an Advisory report with no kind FAILS', () => {
  assert.match(CK.check([E('thr', { kind: 'vulnerability-research' })], read).problems[0], /no \*\*Advisory:\*\* header block/);
  assert.match(CK.check([E('vr-nokind')], read).problems[0], /declares no kind, so its card carries no badge/);
});

test('a report that cannot be read is NOT CHECKED and named, never a pass', () => {
  const r = CK.check([E('gone', { kind: 'vulnerability-research' })], read);
  assert.equal(r.status, 'NOT CHECKED');
  assert.match(r.notChecked[0], /no report file for gone/);
  assert.equal(r.looked, 0);
});

test('control: a threat entry\'s severity is not compared (it follows Threat Level through the publish procedure)', () => {
  assert.equal(CK.check([E('thr', { severity: 'low' })], read).status, 'PASS');
});

test('an empty catalog is NOT CHECKED, not a clean run', () => {
  assert.equal(CK.check([], read).status, 'NOT CHECKED');
  assert.equal(CK.check([{ title: 'no url' }], read).status, 'NOT CHECKED');
});

test('the real catalog: every report entry whose report file is present is read, and exactly one real report (pgAdmin, live 2026-12-12) is a vulnerability research entry', () => {
  const root = path.join(__dirname, '..', '..', '..');
  const doc = yaml.load(fs.readFileSync(path.join(root, '_data', 'catalog.yml'), 'utf8'));
  const r = CK.check(doc.entries, (slug) => { try { return fs.readFileSync(path.join(root, 'reports', slug, 'index.md'), 'utf8'); } catch (e) { return null; } });
  assert.notEqual(r.status, 'FAIL', r.problems.join('; '));
  assert.ok(r.looked > 40, 'looked at ' + r.looked);
  assert.equal(r.vuln, 1);
  const vr = doc.entries.filter((e) => e.kind === 'vulnerability-research').map((e) => e.report_url);
  assert.deepEqual(vr, ['/reports/pgadmin4-four-cves-2026/']);
});

test('catalog-card.html: a threat entry renders the pre-change meta line, a vulnerability research entry adds the badge after the date', () => {
  const card = fs.readFileSync(path.join(__dirname, '..', '..', '..', '_includes', 'catalog-card.html'), 'utf8');
  assert.ok(card.includes('{{ sevlabel }} &middot; {{ include.date | date: "%b %Y" }}{% if include.kind == "vulnerability-research" %}'), 'the badge sits inline, so a false test emits no byte');
  assert.ok(card.includes('<span class="hl-kind-badge hl-kind-badge--vr">Vulnerability research</span>'));
  const idx = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'reports', 'index.md'), 'utf8');
  assert.ok(idx.includes('tags=e.tags kind=e.kind'));
});
