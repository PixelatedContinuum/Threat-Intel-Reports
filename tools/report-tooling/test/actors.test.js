'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const A = require('../lib/actors.js');

const GOOD = `
actors:
  - id: UTA-2026-001
    status: active
    first_observed: 2026-02-28
    last_updated: 2026-03-01
    type: Sliver operator
    motivation: Cybercrime
    targeting: { regions: [United States], sectors: [Healthcare] }
    confidence: { distinct_actor: MODERATE, distinct_actor_pct: 68, named_actor: INSUFFICIENT }
    summary: One.
    primary_host: 203.0.113.1
    tooling: [Sliver]
    identifiers:
      - { kind: brand, value: SELFBRAND, context: operator self-name }
    reports:
      primary: [/reports/one/]
    related:
      - id: UTA-2026-002
        relation: Shares a provider only.
  - id: UTA-2026-002
    status: active
    first_observed: 2026-04-03
    last_updated: 2026-04-03
    type: Second operator
    motivation: Unknown
    targeting: { note: No targeting evidence recovered. }
    confidence: { distinct_actor: null, distinct_actor_pct: null, named_actor: INSUFFICIENT }
    summary: Two.
    primary_host: 203.0.113.2
    reports:
      primary: [/reports/two/]
`;

const CATALOG = `
entries:
  - title: "Report One"
    date: 2026-03-01
    severity: high
    report_url: /reports/one/
    detection_url: /hunting-detections/one-detections
    ioc_url: /ioc-feeds/one-iocs.json
  - title: "Report Two"
    date: 2026-04-03
    severity: med
    report_url: /reports/two/
  # - title: "Embargoed"
  #   report_url: /reports/three/
`;

function report(slug, body, fm) {
  const head = Object.assign({ title: 'T ' + slug, date: '2026-01-01', permalink: '/reports/' + slug + '/' }, fm || {});
  const fmText = Object.keys(head).map(k => k + ': ' + (head[k] === true ? 'true' : JSON.stringify(head[k]))).join('\n');
  return A.describeReport(slug, '---\n' + fmText + '\n---\n' + body);
}

test('parseActors accepts a well-formed record and rejects the shapes that matter', () => {
  const ok = A.parseActors(GOOD);
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.actors.length, 2);

  const bad = A.parseActors(`
actors:
  - id: UTA-26-1
    status: live
    first_observed: yesterday
    last_updated: 2026-01-01
    type: x
    summary: y
    confidence: { distinct_actor: MAYBE, named_actor: INSUFFICIENT }
    reports: { primary: [] }
    related: [{ id: UTA-2026-099, relation: r }]
`);
  const text = bad.problems.join('\n');
  assert.match(text, /id must look like/);
  assert.match(text, /status must be one of/);
  assert.match(text, /first_observed must be/);
  assert.match(text, /distinct_actor must be one of/);
  assert.match(text, /reports.primary must list/);
  assert.match(text, /related UTA-2026-099 has no entry/);
});

test('publication reads both signals and never guesses', () => {
  const cat = A.parseCatalog(CATALOG);
  assert.equal(A.publication(report('one', 'x'), cat), 'published');
  assert.equal(A.publication(report('three', 'x', { unlisted: true }), cat), 'embargoed');
  assert.equal(A.publication(report('four', 'x'), cat), 'unknown');
  assert.equal(A.publication(report('one', 'x', { unlisted: true }), cat), 'conflict');
});

test('build lists primary reports first, discovers mentions, and withholds an embargoed designation', () => {
  const actors = A.parseActors(GOOD).actors;
  const cat = A.parseCatalog(CATALOG);
  const reports = [
    report('one', 'about UTA-2026-001, UTA-2026-001 again, a nod to UTA-2026-002, and SELFBRAND'),
    report('two', 'about UTA-2026-002 only'),
    report('three', 'embargoed UTA-2026-003 and UTA-2026-001', { unlisted: true })
  ];
  const ix = A.build(actors, reports, cat, {
    attack: body => body.indexOf('UTA-2026-001') > -1 ? [{ id: 'T1059.001', tactic: 'Execution', name: 'PowerShell' }] : [],
    catalogNames: { 'T1059.001': 'Command and Scripting Interpreter: PowerShell' }
  });
  assert.deepEqual(ix.problems, []);
  assert.deepEqual(ix.embargoed, ['UTA-2026-003']);
  const one = ix.entries[0];
  assert.equal(one.id, 'UTA-2026-001');
  // The unlisted report names it too, and must not appear.
  assert.deepEqual(one.reports.map(r => r.url), ['/reports/one/']);
  assert.equal(one.reports[0].role, 'primary');
  assert.equal(one.reports[0].mentions, 2);
  assert.equal(one.reports[0].title, 'Report One');
  assert.equal(one.reports[0].detection_url, '/hunting-detections/one-detections');
  assert.equal(one.attack.length, 1);
  assert.equal(one.attack[0].name, 'Command and Scripting Interpreter: PowerShell');
  assert.deepEqual(one.tactics, ['Execution']);
  const two = ix.entries[1];
  assert.deepEqual(two.reports.map(r => r.url + ':' + r.role), ['/reports/two/:primary', '/reports/one/:mentions']);
  // Techniques come from primary reports only; report one is a mention for two.
  assert.equal(two.attack.length, 0);
});

test('build fails on a primary report that is unlisted or never names the actor, and on an unknown designation in a published report', () => {
  const actors = A.parseActors(GOOD).actors;
  const cat = A.parseCatalog(CATALOG);
  const ix = A.build(actors, [
    report('one', 'names nobody'),
    report('two', 'UTA-2026-002 and the stray UTA-2026-077')
  ], cat);
  const text = ix.problems.join('\n');
  assert.match(text, /UTA-2026-001: primary report \/reports\/one\/ never names/);
  assert.match(text, /UTA-2026-077 is named in \/reports\/two\/ but has no entry/);

  const ix2 = A.build(actors, [report('one', 'UTA-2026-001', { unlisted: true }), report('two', 'UTA-2026-002')], cat);
  assert.match(ix2.problems.join('\n'), /publication signals disagree for \/reports\/one\//);
});

test('toYaml is deterministic and carries the generated marker; stub carries the layout marker', () => {
  const actors = A.parseActors(GOOD).actors;
  const cat = A.parseCatalog(CATALOG);
  const reports = [report('one', 'UTA-2026-001 SELFBRAND'), report('two', 'UTA-2026-002')];
  const a = A.toYaml(A.build(actors, reports, cat));
  const b = A.toYaml(A.build(actors, reports, cat));
  assert.equal(a, b);
  assert.match(a, /^# Auto-generated/);
  const s = A.stub(actors[0]);
  assert.ok(s.indexOf(A.STUB_MARKER) > -1);
  assert.match(s, /permalink: \/actors\/UTA-2026-001\//);
  assert.match(s, /actor_id: "UTA-2026-001"/);
});

test('navigatorLayer carries one entry per technique, scored by report count, with the profile url and the layer path', () => {
  const actors = A.parseActors(GOOD).actors;
  const cat = A.parseCatalog(CATALOG);
  const reports = [report('one', 'UTA-2026-001 SELFBRAND'), report('two', 'UTA-2026-002')];
  const ix = A.build(actors, reports, cat, {
    attack: body => body.indexOf('UTA-2026-001') > -1
      ? [{ id: 'T1059.001', tactic: 'Execution', name: 'PowerShell' }, { id: 'T1027', tactic: 'Defense Evasion', name: 'Obfuscated Files' }]
      : [],
    catalogNames: { 'T1059.001': 'Command and Scripting Interpreter: PowerShell' }
  });
  const layer = A.navigatorLayer(ix.entries[0], { site: 'https://example.test', attackVersion: '19.1' });
  assert.equal(layer.domain, 'enterprise-attack');
  assert.equal(layer.versions.attack, '19');
  assert.match(layer.name, /UTA-2026-001$/);
  assert.match(layer.description, /https:\/\/example\.test\/actors\/UTA-2026-001\//);
  assert.equal(layer.techniques.length, 2);
  const ps = layer.techniques[0];
  assert.equal(ps.techniqueID, 'T1027', 'the index sorts by id, so the layer does');
  assert.equal(ps.tactic, 'defense-evasion', 'the default slug is the tactic name lowercased and hyphenated');
  assert.equal(ps.score, 1, 'one primary report maps it');
  assert.match(ps.comment, /Obfuscated Files\. 1 report\(s\) about UTA-2026-001, mapped in https:\/\/example\.test\/reports\/one\//);
  assert.match(ps.comment, /https:\/\/example\.test\/actors\/UTA-2026-001\/$/);
  assert.equal(layer.gradient.maxValue, 1);
  // A supplied slug function wins, as the site-wide layer's does.
  const slugged = A.navigatorLayer(ix.entries[0], { tacticSlug: t => t === 'Defense Evasion' ? 'stealth' : 'x' });
  assert.equal(slugged.techniques[0].tactic, 'stealth');
  assert.match(slugged.description, /the-hunters-ledger\.com/);
  // An actor whose primary reports map nothing still gets a well-formed, empty layer.
  const empty = A.navigatorLayer(ix.entries[1]);
  assert.deepEqual(empty.techniques, []);
  assert.equal(empty.gradient.maxValue, 1);
  // Serialised deterministically, with the trailing newline the generator writes.
  assert.equal(A.layerJson(ix.entries[0]), A.layerJson(ix.entries[0]));
  assert.match(A.layerJson(ix.entries[0]), /\n$/);
  assert.equal(A.layerUrl('UTA-2026-001'), '/actors/UTA-2026-001/attack-navigator-layer.json');
  assert.ok(A.layerPath('UTA-2026-001').endsWith('/actors/UTA-2026-001/attack-navigator-layer.json'));
});

/* ---- named actors ----------------------------------------------------- */

const NAMED = GOOD + `
  - id: kit-author
    kind: named
    name: KitAuthor
    status: active
    first_observed: 2026-03-01
    last_updated: 2026-03-01
    type: Kit author
    motivation: Financial
    targeting: { note: Sells the kit. }
    confidence: { named_actor: HIGH, named_actor_pct: 88 }
    summary: Named.
    tooling: [Kit]
    identifiers:
      - { kind: handle, value: KitAuthor, context: the handle }
    reports:
      primary: [/reports/one/]
    related:
      - id: UTA-2026-001
        relation: Customer of the kit.
`;

test('a named actor parses with a slug id, a name and a HIGH or DEFINITE attribution, and nothing less', () => {
  const ok = A.parseActors(NAMED);
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.actors[2].kind, 'named');
  assert.equal(ok.actors[0].kind, 'uta', 'the default kind');

  const bad = A.parseActors(NAMED
    .replace('id: kit-author', 'id: UTA-2026-009')
    .replace('name: KitAuthor', 'name: ""')
    .replace('named_actor: HIGH', 'named_actor: MODERATE'));
  const text = bad.problems.join('\n');
  assert.match(text, /named actor's id must be a lowercase slug/);
  assert.match(text, /needs name/);
  assert.match(text, /attributes at DEFINITE or HIGH; at MODERATE/);

  const uta = A.parseActors(GOOD.replace('type: Sliver operator', 'type: Sliver operator\n    name: Nope'));
  assert.match(uta.problems.join(' '), /name and mentions belong to a named actor only/);
});

test('namedMentions counts only token-boundary occurrences, not slugs and compounds', () => {
  // R5-02: a handle inside a URL slug or joined into a longer token is not a
  // mention; plain punctuation around it keeps it one.
  assert.equal(A.namedMentions('github.com/Vova75Rus/repo and Vova75Rus.', ['Vova75Rus']), 1);
  assert.equal(A.namedMentions('OpenDirectory-GHOST-Cryptojacker-Vova75Rus-77.110.96.200', ['Vova75Rus']), 0);
  assert.equal(A.namedMentions('Vova75Rus, Vova75Rus!', ['Vova75Rus']), 2);
  assert.equal(A.namedMentions('xVova75Rus tail and Vova75Rus_x', ['Vova75Rus']), 0);
  assert.equal(A.namedMentions('see Vova75Rus.', ['Vova75Rus']), 1);
  assert.equal(A.namedMentions('no name here', ['Vova75Rus']), 0);
});

test('a named actor is found by its exact strings, never the UTA pattern, and a UTA may relate to it', () => {
  const actors = A.parseActors(NAMED).actors;
  const cat = A.parseCatalog(CATALOG);
  const reports = [
    report('one', 'UTA-2026-001 SELFBRAND and the kit author KitAuthor, KitAuthor again'),
    report('two', 'UTA-2026-002 mentions kitauthor in a url slug only /reports/kitauthor-kit/')
  ];
  const ix = A.build(actors, reports, cat, { attack: () => [] });
  assert.deepEqual(ix.problems, []);
  const named = ix.entries[2];
  assert.equal(named.kind, 'named');
  assert.equal(named.name, 'KitAuthor');
  assert.deepEqual(named.reports.map(r => r.url + ':' + r.role + ':' + r.mentions), ['/reports/one/:primary:2'],
    'the lowercase slug in report two is not a mention');
  // The layer and the stub use the display name.
  assert.match(A.navigatorLayer(named).name, /KitAuthor$/);
  assert.match(A.stub(actors[2]), /title: "KitAuthor"/);
  assert.match(A.stub(actors[2]), /permalink: \/actors\/kit-author\//);
  // A UTA entry may point at the named actor and the generated yaml carries kind and name.
  assert.match(A.toYaml(ix), /kind: named/);
  // Linking never touches a handle: only the designation is linked.
  const linked = A.linkify('KitAuthor sold to UTA-2026-001.', { 'UTA-2026-001': true });
  assert.equal(linked.count, 1);
  assert.doesNotMatch(linked.text, /actors\/kit-author/);
});

test('a named actor whose primary report never names it fails, and its identifiers follow the printed rule', () => {
  const actors = A.parseActors(NAMED).actors;
  const cat = A.parseCatalog(CATALOG);
  const ix = A.build(actors, [report('one', 'UTA-2026-001 SELFBRAND only'), report('two', 'UTA-2026-002')], cat, { attack: () => [] });
  const text = ix.problems.join('\n');
  assert.match(text, /kit-author: primary report \/reports\/one\/ never names the actor/);
  assert.match(text, /kit-author: identifier "KitAuthor" is not printed/);
});

test('linkify links bare mentions of known designations and nothing else', () => {
  const known = { 'UTA-2026-001': true };
  const md = [
    '---', 'title: UTA-2026-001 in the front matter', '---',
    'Plain UTA-2026-001 here, **bold UTA-2026-001**, (UTA-2026-001).',
    '## Heading UTA-2026-001',
    'Linked [UTA-2026-001](/x/) and <a href="/y/">UTA-2026-001</a> stay.',
    'Code `UTA-2026-001` stays; INSUFFICIENT (<50%) then UTA-2026-001 links.',
    '<img alt="alt text UTA-2026-001',
    'continued UTA-2026-001" src="x"> after UTA-2026-001',
    '| UTA-2026-001 | in a table cell |',
    '```yara', 'campaign = "UTA-2026-001"', '```',
    'Unknown UTA-2026-002 stays; XUTA-2026-001 stays; UTA-2026-0011 stays.'
  ].join('\n');
  const r = A.linkify(md, known);
  assert.equal(r.count, 6);
  const L = '<a href="/actors/UTA-2026-001/">UTA-2026-001</a>';
  assert.ok(r.text.indexOf('Plain ' + L + ' here, **bold ' + L + '**, (' + L + ').') > -1);
  assert.ok(r.text.indexOf('## Heading UTA-2026-001') > -1);
  assert.ok(r.text.indexOf('[UTA-2026-001](/x/)') > -1);
  assert.ok(r.text.indexOf('<a href="/y/">UTA-2026-001</a>') > -1);
  assert.ok(r.text.indexOf('`UTA-2026-001`') > -1);
  assert.ok(r.text.indexOf('(<50%) then ' + L) > -1);
  assert.ok(r.text.indexOf('alt="alt text UTA-2026-001\ncontinued UTA-2026-001" src="x"> after ' + L) > -1);
  assert.ok(r.text.indexOf('| ' + L + ' | in a table cell |') > -1);
  assert.ok(r.text.indexOf('campaign = "UTA-2026-001"') > -1);
  assert.ok(r.text.indexOf('Unknown UTA-2026-002 stays; XUTA-2026-001 stays; UTA-2026-0011 stays.') > -1);
  assert.ok(r.text.indexOf('title: UTA-2026-001 in the front matter') > -1);
  const again = A.linkify(r.text, known);
  assert.equal(again.count, 0);
  assert.equal(again.text, r.text);
});

test('a primary report without its own ATT&CK table falls back to its detection page mapping', () => {
  const actors = A.parseActors(GOOD).actors;
  const cat = A.parseCatalog(CATALOG);
  const reports = [report('one', 'UTA-2026-001 SELFBRAND'), report('two', 'UTA-2026-002')];
  const ix = A.build(actors, reports, cat, {
    attack: () => [],
    detectionAttack: { 'one-detections': { rows: [{ tactic: 'Execution', id: 'T1059', name: 'Command and Scripting Interpreter' }] } }
  });
  const one = ix.entries[0];
  assert.equal(one.attack.length, 1);
  assert.equal(one.attack[0].source, 'detections');
  assert.equal(one.attack[0].link, '/hunting-detections/one-detections');
  // Report two has no detection page, so nothing to fall back to.
  assert.equal(ix.entries[1].attack.length, 0);
});

test('an identifier not printed in a published report fails; a withheld value stays off', () => {
  const src = `
actors:
  - id: UTA-2026-001
    status: active
    first_observed: 2026-02-28
    last_updated: 2026-03-01
    type: t
    motivation: m
    targeting: { note: n }
    confidence: { named_actor: INSUFFICIENT }
    summary: s
    primary_host: 203.0.113.1
    identifiers:
      - { kind: handle, value: PRINTED, context: in the report }
      - { kind: handle, value: WITHHELD, context: not in the report }
    reports:
      primary: [/reports/one/]`;
  const actors = A.parseActors(src).actors;
  const cat = A.parseCatalog(CATALOG);
  const ix = A.build(actors, [report('one', 'names UTA-2026-001 and prints PRINTED only')], cat);
  const text = ix.problems.join('\n');
  assert.match(text, /identifier "WITHHELD" is not printed/);
  assert.doesNotMatch(text, /identifier "PRINTED"/);
});

test('identifier and targeting shapes are validated', () => {
  const bad = A.parseActors(`
actors:
  - id: UTA-2026-001
    status: active
    first_observed: 2026-01-01
    last_updated: 2026-01-01
    type: t
    summary: s
    confidence: { named_actor: INSUFFICIENT }
    reports: { primary: [/reports/one/] }
    identifiers: [{ kind: handle }]
    targeting: {}`);
  const text = bad.problems.join('\n');
  assert.match(text, /identifiers\[0\] needs kind, value and context/);
  assert.match(text, /targeting must carry at least a region, a sector, or a note/);
});

test('an unlisted report does not satisfy an identifier (it must be printed publicly)', () => {
  const src = `
actors:
  - id: UTA-2026-001
    status: active
    first_observed: 2026-02-28
    last_updated: 2026-03-01
    type: t
    motivation: m
    targeting: { note: n }
    confidence: { named_actor: INSUFFICIENT }
    summary: s
    primary_host: 203.0.113.1
    identifiers:
      - { kind: handle, value: ONLYINEMBARGO, context: x }
    reports:
      primary: [/reports/one/]`;
  const actors = A.parseActors(src).actors;
  const cat = A.parseCatalog(CATALOG);
  // report one is published but does not print the value; an unlisted report does.
  const ix = A.build(actors, [
    report('one', 'UTA-2026-001 here'),
    report('three', 'UTA-2026-001 and ONLYINEMBARGO', { unlisted: true })
  ], cat);
  assert.match(ix.problems.join('\n'), /identifier "ONLYINEMBARGO" is not printed in any published/);
});

test('an identifier printed defanged in a published report counts as printed (T-0500.1.12)', () => {
  const src = `
actors:
  - id: UTA-2026-001
    status: active
    first_observed: 2026-02-28
    last_updated: 2026-03-01
    type: t
    motivation: m
    targeting: { note: n }
    confidence: { named_actor: INSUFFICIENT }
    summary: s
    primary_host: 203.0.113.1
    identifiers:
      - { kind: domain, value: evil.example-attacker.com, context: in the report, defanged }
      - { kind: ip, value: 198.51.100.17, context: in the report, defanged }
      - { kind: email, value: ops@evil.example-attacker.com, context: in the report, defanged }
      - { kind: domain, value: other.example-attacker.com, context: not in the report }
    reports:
      primary: [/reports/one/]`;
  const actors = A.parseActors(src).actors;
  const cat = A.parseCatalog(CATALOG);
  const ix = A.build(actors, [report('one', 'names UTA-2026-001 and prints evil[.]example-attacker[.]com, 198[.]51[.]100[.]17 and ops[@]evil[.]example-attacker[.]com')], cat);
  const text = ix.problems.join('\n');
  assert.match(text, /identifier "other.example-attacker.com" is not printed/);
  assert.doesNotMatch(text, /identifier "evil.example-attacker.com"/);
  assert.doesNotMatch(text, /identifier "198.51.100.17"/);
  assert.doesNotMatch(text, /identifier "ops@evil/);
});
