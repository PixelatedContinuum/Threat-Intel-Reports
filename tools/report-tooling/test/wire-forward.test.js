'use strict';
/* T-1160 C4: every old single-page /wire/ address forwards to the page and row that now hold it.
   Part 1 (always runs): the forwarding function, one row per old hash form and query form, with controls
   that must NOT forward (a hub address that names nothing old) and the script's own run-on-load path.
   Part 2 (needs HL_WIRE_SITE, the Jekyll _site dir of a build with a real wire.yml): each forwarded hash
   is looked up in the destination page's built HTML, so "lands on the right row" is read from the real
   page, with a bogus id as the negative control; and each bar's key prefix is read from the built page.
   Without HL_WIRE_SITE part 2 is NOT CHECKED, never a pass. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..', '..', '..');
const SRC = fs.readFileSync(path.join(root, 'assets/js/wire-forward.js'), 'utf8');
const { target } = require(path.join(root, 'assets/js/wire-forward.js'));

// [label, search, hash, expected]
const FORMS = [
  ['tab: #headlines', '', '#headlines', '/wire/headlines/'],
  ['tab: #vulns', '', '#vulns', '/wire/nkevs/'],
  ['tab: #cves', '', '#cves', '/wire/cves/'],
  ['digest day: #vulns-DAY', '', '#vulns-2026-12-03', '/wire/nkevs/#vulns-2026-12-03'],
  ['nKEV row: #cve-cve-...', '', '#cve-cve-2026-1234', '/wire/nkevs/#cve-cve-2026-1234'],
  ['CVE day: #cves-DAY', '', '#cves-2026-12-01', '/wire/cves/#cves-2026-12-01'],
  ['CVE row: #cves-cve-...', '', '#cves-cve-2026-5678', '/wire/cves/#cves-cve-2026-5678'],
  ['headline row: #h-...', '', '#h-202612070900-bleepingcomputer-some-article', '/wire/headlines/#h-202612070900-bleepingcomputer-some-article'],
  ['nKEV priority strip', '', '#vulns-priority', '/wire/nkevs/#vulns-priority'],
  ['CVE picks strip', '', '#cves-priority-picks', '/wire/cves/#cves-priority-picks'],
  ['nKEV explanation', '', '#nkev-explanation', '/wire/nkevs/#nkev-explanation'],
  ['CVE explanation', '', '#cves-explanation', '/wire/cves/#cves-explanation'],
  ['upper-case CVE row id still lands', '', '#CVE-CVE-2026-1234', '/wire/nkevs/#cve-cve-2026-1234'],
  ['legacy Headlines filter hash', '', '#tag=ransomware&kind=news', '/wire/headlines/?tag=ransomware&kind=news'],
  ['"N headlines" link: ?q=&#headlines', '?q=cve-2026-1', '#headlines', '/wire/headlines/?q=cve-2026-1'],
  ['Headlines query only', '?tag=ransomware&kind=research&date=2026-12-01', '', '/wire/headlines/?tag=ransomware&kind=research&date=2026-12-01'],
  ['nKEVs query only', '?vq=apache&vsev=high&vlist=cisa&vadded=7', '', '/wire/nkevs/?vq=apache&vsev=high&vlist=cisa&vadded=7'],
  ['CVEs query only', '?cq=pnpm&csig=pick&cvendor=Apache', '', '/wire/cves/?cq=pnpm&csig=pick&cvendor=Apache'],
  ['nKEVs query with its tab hash', '?vsev=high', '#vulns', '/wire/nkevs/?vsev=high'],
  ['CVEs query with a day hash', '?cq=x', '#cves-2026-12-01', '/wire/cves/?cq=x#cves-2026-12-01'],
  ['only the destination bar\'s keys travel', '?q=a&vq=b&cq=c', '#vulns', '/wire/nkevs/?vq=b'],
  ['site under a base path', '', '#vulns', '/base/wire/nkevs/', '/base/wire/'],
];
// Controls: a hub address that names nothing old stays on the hub.
const STAY = [['no hash, no query', '', ''], ['#main', '', '#main'], ['a hub section id', '', '#hub-headlines'], ['an unrelated query', '?utm_source=x', '']];

for (const [label, search, hash, want, pathname] of FORMS) {
  test('forwards: ' + label, () => {
    assert.strictEqual(target(pathname || '/wire/', search, hash), want);
  });
}
for (const [label, search, hash] of STAY) {
  test('control, stays on the hub: ' + label, () => {
    assert.strictEqual(target('/wire/', search, hash), null);
  });
}

test('the script calls location.replace on load for an old link, and not for a bare hub address', () => {
  function run(search, hash) {
    const calls = [];
    const win = { location: { pathname: '/wire/', search, hash, replace: (u) => calls.push(u) }, document: {} };
    vm.runInNewContext(SRC, { window: win });
    return calls;
  }
  assert.deepStrictEqual(run('', '#vulns-2026-12-03'), ['/wire/nkevs/#vulns-2026-12-03']);
  assert.deepStrictEqual(run('', ''), []);
});

const SITE = process.env.HL_WIRE_SITE;
const skip = SITE ? false : 'NOT CHECKED: set HL_WIRE_SITE to the _site dir of a Jekyll build with a real wire.yml';
const page = (p) => fs.readFileSync(path.join(SITE, 'wire', p, 'index.html'), 'utf8');
const hasId = (html, id) => html.includes('id="' + id + '"');

test('landing: a real row on each page is found at the address its old hash forwards to', { skip }, () => {
  const pages = { headlines: page('headlines'), nkevs: page('nkevs'), cves: page('cves') };
  const real = {
    headline: /id="(h-[^"]+)"/.exec(pages.headlines)[1],
    nkev: /id="(cve-cve-[^"]+)"/.exec(pages.nkevs)[1],
    nkevDay: /id="(vulns-\d{4}-\d{2}-\d{2})"/.exec(pages.nkevs)[1],
    cve: /id="(cves-cve-[^"]+)"/.exec(pages.cves)[1],
    cveDay: /id="(cves-\d{4}-\d{2}-\d{2})"/.exec(pages.cves)[1],
  };
  const cases = [['headlines', real.headline], ['nkevs', real.nkev], ['nkevs', real.nkevDay], ['cves', real.cve], ['cves', real.cveDay],
    ['headlines', 'headlines'], ['nkevs', 'vulns'], ['cves', 'cves'], ['nkevs', 'vulns-priority'], ['cves', 'cves-priority-picks'], ['nkevs', 'nkev-explanation'], ['cves', 'cves-explanation']];
  let landed = 0;
  for (const [pg, id] of cases) {
    const to = target('/wire/', '', '#' + id);
    assert.ok(to && to.startsWith('/wire/' + pg + '/'), id + ' forwards to ' + pg + ', got ' + to);
    assert.ok(hasId(pages[pg], id), id + ' is on /wire/' + pg + '/');
    landed++;
  }
  assert.strictEqual(landed, cases.length);
  // negative control: the check can fail
  assert.strictEqual(hasId(pages.nkevs, 'cve-cve-1999-0000'), false);
  assert.strictEqual(hasId(pages.nkevs, real.cve), false, 'a CVEs row id is not on the nKEVs page');
});

test('the hub carries no row ids, so an old row hash is only ever served by the page it forwards to', { skip }, () => {
  const hub = page('');
  assert.strictEqual((hub.match(/id="(h-|cve-|cves-|vulns-)/g) || []).length, 0);
});

test('each bar\'s key prefix in the built pages is the one the forwarder assumes (none, v, c)', { skip }, () => {
  assert.match(page('nkevs'), /data-filter-prefix="v"/);
  assert.match(page('cves'), /data-filter-prefix="c"/);
  assert.doesNotMatch(page('headlines'), /data-filter-prefix=/);
  assert.match(page('headlines'), /data-filter-state="query"/);
});
