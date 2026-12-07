'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const CW = require('../lib/check-wire');
const root = path.resolve(__dirname, '../../..');
/* T-1160: the panels live in the nKEVs and CVEs section includes; the control is the whole
   four-page corpus the gate composes. A mutation lands in the include that holds the panel. */
const pages = ['wire/index.md', 'wire/headlines.md', 'wire/nkevs.md', 'wire/cves.md'].map(f => fs.readFileSync(path.join(root, f), 'utf8'));
const includes = Object.fromEntries(fs.readdirSync(path.join(root, '_includes')).filter(n => /^wire-.*\.html$/.test(n)).map(n => [n, fs.readFileSync(path.join(root, '_includes', n), 'utf8')]));
const src = CW.wireCorpus(pages.join('\n'), includes);
const check = (s, inc) => CW.checkPage(pages, inc || includes);
function mutateIn(name, from, to) {
  const inc = Object.assign({}, includes);
  inc[name] = inc[name].replace(from, to);
  return check(pages, inc);
}
test('both explanation panels pass check-wire with the full page as control', () => {
  assert.equal(check(src).status, 'PASS');
  assert.equal((src.match(/<summary>Explanation and data used<\/summary>/g) || []).length, 2);
});
for (const id of ['nkev-explanation', 'cves-explanation']) {
  const panelSrc = includes[id === 'nkev-explanation' ? 'wire-sec-nkevs.html' : 'wire-sec-cves.html'];
  const panel = panelSrc.match(new RegExp('<details class="hl-wire-explanation" id="' + id + '"[^>]*>[\\s\\S]*?</details>'))[0];
  test(id + ' removal, duplication, open default, wrong title and dash controls fail', () => {
    for (const changed of ['', panel + panel, panel.replace('<details ', '<details open '), panel.replace('Explanation and data used', 'More'), ...['—', '–', '&mdash;', '&#8211;', '&#x2014;'].map(dash => panel.replace('</p>', dash + '</p>'))]) {
      const name = id === 'nkev-explanation' ? 'wire-sec-nkevs.html' : 'wire-sec-cves.html';
      const result = mutateIn(name, panel, changed);
      assert.equal(result.status, 'FAIL');
      assert.match(result.problems.join(' '), /explanation|Explanation/);
    }
  });
}
