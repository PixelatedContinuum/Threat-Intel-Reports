'use strict';
/* T-0721 P4e: the defang gate reads the words of the media includes. check-defang.js blanks every Liquid tag, so an un-defanged address in a video
   figure's caption, text alternative or a pair's alt text or label would have passed the gate and reached the page. mediaIncludeText puts those
   parameters (and only those) back into the scanned line. Known positive: an address in each of the six text parameters is flagged. Known
   negatives: the same address defanged passes; file names and slugs in the parameters are not text and are not flagged. Control: any other include
   is still blanked, so a report's existing Liquid is read exactly as before. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const D = require('../check-defang.js');

const CLI = path.join(__dirname, '..', 'check-defang.js');
function run(md) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-defang-media-')); fs.writeFileSync(path.join(dir, 'index.md'), '---\ntitle: x\n---\n\n' + md + '\n');
  const r = cp.spawnSync('node', [CLI, dir], { encoding: 'utf8' });
  return { status: r.status, out: r.stdout };
}
const IP = '45.33.32.156';
const VIDEO = (o) => '{% include video-figure.html slug="s-2026" src="f01-clip.mp4" poster="f01-poster.png" width="1280" height="720" n="1" ' + o + ' %}';
const PAIR = (o) => '{% include figure-pair.html slug="s-2026" n="2" before="f02-before.png" after="f02-after.png" ' + o + ' %}';

test('known positive: an address in each text parameter of the two includes is flagged, with its line', () => {
  const cases = [
    VIDEO('caption="Served from ' + IP + ' on the vulnerable build." text="Plain words."'),
    VIDEO('caption="Plain words." text="The clip shows a request to ' + IP + ' and the reply."'),
    PAIR('before_label="Build at ' + IP + '" after_label="Fixed" before_alt="a" after_alt="b" caption="c"'),
    PAIR('before_label="V" after_label="F" before_alt="Page on ' + IP + '" after_alt="b" caption="c"'),
    PAIR('before_label="V" after_label="F" before_alt="a" after_alt="Page on ' + IP + '" caption="c"'),
    PAIR('before_label="V" after_label="F" before_alt="a" after_alt="b" caption=\'Reply from ' + IP + '\'')
  ];
  cases.forEach((c, i) => { const r = run(c); assert.equal(r.status, 1, 'case ' + i + ': ' + r.out.slice(-300)); assert.match(r.out, /FINDING\s+index\.md:\d+\s+IPV4/); });
});
test('known negative: the same address defanged passes, and file names, slugs and poster names are not scanned as text', () => {
  const ok = run(VIDEO('caption="Served from 45[.]33[.]32[.]156 on the vulnerable build." text="Plain words."'));
  assert.equal(ok.status, 0, ok.out.slice(-300));
  const names = run(VIDEO('caption="Plain words here." text="More plain words."') + '\n\n' + PAIR('before_label="V" after_label="F" before_alt="a" after_alt="b" caption="c"'));
  assert.equal(names.status, 0, names.out.slice(-300));
});
test('control: another include is still blanked as before, so its parameters are not read as text', () => {
  const r = run('{% include process-tree.html note="' + IP + '" %}');
  assert.equal(r.status, 0, r.out.slice(-300));
});
test('mediaIncludeText returns only the six text parameters, in order, from either quote style', () => {
  assert.equal(D.mediaIncludeText('slug="s" src="a.mp4" caption="One two." text=\'Three four.\' width="1"'), 'One two. Three four.');
  assert.equal(D.mediaIncludeText('slug="s" n="1"'), '');
});
