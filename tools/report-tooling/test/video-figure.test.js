'use strict';
/* T-0721 P4e: video figures and before/after pairs on a report page. Four things are tested here, each with a known positive and a known negative:
   1. the two includes (_includes/video-figure.html, figure-pair.html), executed by Liquid (ruby): the attributes the standard asks for are on the
      <video>, a missing parameter prints a visible build error and no <video>, an angle bracket in a caption cannot open a tag, a placeholder already
      written as &lt;pid&gt; is not escaped twice;
   2. hl-report-tabs.js in jsdom: a clip playing in a tab that is left is paused, a clip in the open tab is not, the lightbox control skips the print
      poster and names the side of a pair, the header block of this kind is labelled ADVISORY and a threat report's is still CAMPAIGN RECORD;
   3. lib/serve-file.js: a Range request gets 206 and the bytes asked for, an unsatisfiable one 416, a request with no Range the whole file (what every
      image, script and style got before);
   4. the stylesheets: print swaps the video for its poster, the pair is one column under 700px, the print poster is hidden on screen.
   The in-browser rows (the gate's mediaRows) are tested in media-gate.test.js and run for real by check-browser-report.js. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const http = require('node:http');
const { JSDOM } = require('jsdom');
const root = path.join(__dirname, '..', '..', '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const script = read('assets/js/hl-report-tabs.js');

const RUBY = 'begin; require "liquid"; require "json"; rescue LoadError; exit 3; end\nmodule HlF; def relative_url(x); x.to_s; end; end\nLiquid::Template.register_filter(HlF)\n' +
  't = Liquid::Template.parse(File.read(ENV["SRC"])); JSON.parse(ENV["CASES"]).each { |c| puts JSON.generate(t.render("include" => c)) }';
const haveLiquid = (() => { const r = cp.spawnSync('/usr/bin/ruby', ['-e', 'require "liquid"'], { encoding: 'utf8' }); return !r.error && r.status === 0; })();
function render(file, cases) {
  const r = cp.spawnSync('/usr/bin/ruby', ['-e', RUBY], { encoding: 'utf8', env: Object.assign({}, process.env, { SRC: path.join(root, '_includes', file), CASES: JSON.stringify(cases) }) });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim().split('\n').map((l) => JSON.parse(l));
}
const V = (o) => Object.assign({ slug: 'demo-2026', src: 'f01-clip.mp4', webm: 'f01-clip.webm', poster: 'f01-poster.png', width: '1280', height: '720', n: '3', seconds: '8',
  caption: 'What the clip shows and why it matters.', text: 'The clip opens on a sign-in page, sends one request and ends on the signed-in page.' }, o);
const P = (o) => Object.assign({ slug: 'demo-2026', n: '4', before: 'b.png', after: 'a.png', before_label: 'Vulnerable build 9.19', after_label: 'Fixed build 9.20',
  before_alt: 'The page before the fix, answering with status 200.', after_alt: 'The page after the fix, answering with status 403.', caption: 'The same request, two answers.' }, o);

test('video-figure include, known positive: controls, muted, playsinline, preload none, no autoplay, no loop, a poster, both sources, the caption and a text alternative the video points at', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing, so the include was not executed');
  const [html] = render('video-figure.html', [V()]);
  const d = new JSDOM(html).window.document, v = d.querySelector('figure.hl-vfig > video');
  assert.ok(v, 'a <video> in a <figure class="hl-vfig">');
  for (const a of ['controls', 'muted', 'playsinline']) assert.ok(v.hasAttribute(a), a);
  for (const a of ['autoplay', 'loop']) assert.equal(v.hasAttribute(a), false, a + ' must not be set');
  assert.equal(v.getAttribute('preload'), 'none');
  assert.equal(v.getAttribute('poster'), '/assets/images/demo-2026/f01-poster.png');
  assert.deepEqual([...v.querySelectorAll('source')].map((s) => s.getAttribute('type') + ' ' + s.getAttribute('src')), ['video/webm /assets/images/demo-2026/f01-clip.webm', 'video/mp4 /assets/images/demo-2026/f01-clip.mp4']);
  assert.equal(v.getAttribute('width'), '1280'); assert.equal(v.getAttribute('height'), '720'); assert.match(v.getAttribute('style'), /aspect-ratio: 1280 \/ 720/);
  const text = d.getElementById(v.getAttribute('aria-describedby'));
  assert.ok(text && /sign-in page/.test(text.textContent), 'aria-describedby reaches the text alternative');
  assert.match(text.textContent, /^Video, 8 seconds\./);
  assert.match(d.querySelector('figcaption').textContent, /^Figure 3: What the clip shows/);
  assert.ok(d.querySelector('img.hl-vfig__print[alt=""]'), 'the print poster');
  assert.ok(d.querySelector('video a[href$="f01-clip.mp4"]'), 'a download link inside the video for a browser that cannot play it');
});
test('video-figure include, known negative: no poster, no text, no size prints a visible build error and no <video>', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [html] = render('video-figure.html', [V({ poster: '', text: null, width: null })]);
  assert.match(html, /<p class="hl-vf-error" role="alert"><strong>Video figure not built:<\/strong> missing poster width text\.<\/p>/);
  assert.equal(/<video|<figure/.test(html), false);
});
test('video-figure include: a WebM is optional (one source then), and a bare angle bracket in a caption is escaped while an escaped one is left alone', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [one, esc] = render('video-figure.html', [V({ webm: null }), V({ caption: 'The <pid> placeholder and &lt;arch&gt; stay text.', text: 'A <b>tag</b> in the text is shown as text, in order, for a reader who cannot see the clip.' })]);
  assert.equal(new JSDOM(one).window.document.querySelectorAll('source').length, 1);
  const d = new JSDOM(esc).window.document;
  assert.equal(d.querySelector('figcaption').textContent, 'Figure 3: The <pid> placeholder and <arch> stay text.');
  assert.equal(d.querySelector('figure b'), null, 'no <b> element was created from the text');
  assert.equal(/&amp;lt;/.test(esc), false, 'no double escape');
});
test('figure-pair include, known positive: one figure, one caption, two labelled images with alt text, before first', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [html] = render('figure-pair.html', [P()]);
  const d = new JSDOM(html).window.document;
  assert.equal(d.querySelectorAll('figure').length, 1); assert.equal(d.querySelectorAll('figcaption').length, 1);
  const items = [...d.querySelectorAll('.hl-fpair__item')];
  assert.deepEqual(items.map((i) => i.querySelector('.hl-fpair__label').textContent), ['Vulnerable build 9.19', 'Fixed build 9.20']);
  assert.deepEqual(items.map((i) => i.className.split(' ')[1]), ['hl-fpair__item--before', 'hl-fpair__item--after']);
  assert.deepEqual(items.map((i) => i.querySelector('img').getAttribute('src')), ['/assets/images/demo-2026/b.png', '/assets/images/demo-2026/a.png']);
  assert.ok(items.every((i) => i.querySelector('img').getAttribute('alt').length > 20));
  assert.equal(d.querySelector('figure').getAttribute('role'), 'group');
  assert.match(d.querySelector('figcaption').textContent, /^Figure 4: /);
});
test('figure-pair include, known negative: a missing alt or label prints a visible build error and no figure', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [html] = render('figure-pair.html', [P({ after_alt: null, before_label: '' })]);
  assert.match(html, /Figure pair not built:<\/strong> missing after_alt before_label\./);
  assert.equal(/<figure|<img/.test(html), false);
});

/* ---- 2. the tab script ---- */
function page(sections, header) {
  const dom = new JSDOM('<div class="hl-post-header"><div class="hl-post-header__eyebrow"></div></div><div class="hl-report-page hl-figs-inline"><div class="hl-post-content">' + (header || '') + sections + '</div></div>',
    { url: 'https://example.test/report/', runScripts: 'outside-only' });
  const w = dom.window; w.matchMedia = () => ({ matches: false, addEventListener() {} }); w.ResizeObserver = class { observe() {} }; w.HTMLElement.prototype.scrollIntoView = function () {};
  w.eval(script);
  return { w, d: w.document };
}
const VID = '<figure class="hl-vfig" id="figure-1"><video controls muted playsinline preload="none" poster="/p.png" width="640" height="360" aria-describedby="figure-1-text"><source src="/c.mp4" type="video/mp4"></video><img class="hl-vfig__print" src="/p.png" alt=""><figcaption><em>Figure 1: x</em></figcaption><p class="hl-vfig__text" id="figure-1-text">text</p></figure>';
const PAIRHTML = '<figure class="hl-fpair" id="figure-2"><div class="hl-fpair__cols"><div class="hl-fpair__item hl-fpair__item--before"><p class="hl-fpair__label">Vulnerable build 9.19</p><img src="/b.png" alt="before"></div><div class="hl-fpair__item hl-fpair__item--after"><p class="hl-fpair__label">Fixed build 9.20</p><img src="/a.png" alt="after"></div></div><figcaption><em>Figure 2: y</em></figcaption></figure>';
const HEAD = '<p><strong>Advisory:</strong> One thing: CVE-2026-1<br /><strong>Highest Severity:</strong> HIGH</p>';
const SECTIONS = '<h2 class="hl-tab-overview" id="s1">1. Summary</h2><p>Bottom line.</p><h2 class="hl-tab-defend" id="s2">2. Defend</h2><p>Upgrade.</p><h2 class="hl-tab-findings" id="s3">3. Findings</h2><p>Intro.</p>' + VID + PAIRHTML;
function playing(v, on) { Object.defineProperty(v, 'paused', { configurable: true, get: () => !on.value }); v.pause = () => { on.value = false; on.calls++; }; }

test('tab script, known positive: a clip that is playing when its tab is left is paused; the pair is untouched', () => {
  const f = page(SECTIONS, HEAD);
  try {
    assert.ok(f.d.documentElement.classList.contains('hl-rv-ready'));
    const v = f.d.querySelector('video'), on = { value: true, calls: 0 };
    f.d.querySelector('#tabbtn-findings').click();
    playing(v, on);
    assert.equal(v.closest('[hidden]'), null, 'its tab is open');
    f.d.querySelector('#tabbtn-overview').click();
    assert.equal(on.calls, 1, 'paused once when its tab was left'); assert.equal(on.value, false);
    assert.equal(f.d.querySelectorAll('figure.hl-fpair').length, 1);
  } finally { f.w.close(); }
});
test('tab script, known negative: a clip in the tab that stays open is not paused, and a clip that is not playing is not touched', () => {
  const f = page(SECTIONS, HEAD);
  try {
    f.d.querySelector('#tabbtn-findings').click();
    const v = f.d.querySelector('video'), on = { value: true, calls: 0 }; playing(v, on);
    f.d.querySelector('#tabbtn-findings').click();   // select the tab it is already on
    assert.equal(on.calls, 0, 'the open tab keeps its clip playing');
    on.value = false; f.d.querySelector('#tabbtn-defend').click();
    assert.equal(on.calls, 0, 'a paused clip is not paused again');
  } finally { f.w.close(); }
});
test('tab script: the pause hook is the text the gate control removes (MUT_NO_PAUSE finds it exactly once, so the control cannot silently stop mutating)', () => {
  const G = require('../check-browser-report.js');
  assert.equal(script.split(G.MUT_NO_PAUSE[0]).length - 1, 1);
  assert.ok(G.mutatedTabsScript([G.MUT_NO_PAUSE]) && G.mutatedTabsScript([G.MUT_NO_PAUSE]).length < script.length);
});
test('tab script: the full-screen control skips the print poster, and each side of a pair carries its label in its accessible name', () => {
  const f = page(SECTIONS, HEAD);
  try {
    const btns = [...f.d.querySelectorAll('.hl-rv-figure-open')];
    assert.equal(btns.length, 2, 'two pair images, no print poster: ' + btns.length);
    assert.deepEqual(btns.map((b) => b.getAttribute('aria-label')), ['Open figure full screen: Vulnerable build 9.19', 'Open figure full screen: Fixed build 9.20']);
    assert.ok(btns.every((b) => /Open figure full screen/.test(b.textContent)), 'the visible words are inside the accessible name');
  } finally { f.w.close(); }
});
test('tab script: the header block of a vulnerability research report is labelled ADVISORY; a threat report is still CAMPAIGN RECORD (control)', () => {
  const vuln = page(SECTIONS, HEAD), threat = page('<h2 class="hl-tab-overview" id="s1">1. Summary</h2><p>x</p><h2 class="hl-tab-victims" id="s2">2. Victims</h2><p>y</p>', '<p><strong>Campaign Identifier:</strong> X<br /><strong>Threat Level:</strong> HIGH</p>');
  try {
    assert.equal(vuln.d.querySelector('.hl-rv-nohead').dataset.rvSec, 'ADVISORY');
    assert.equal(threat.d.querySelector('.hl-rv-nohead').dataset.rvSec, 'CAMPAIGN RECORD');
  } finally { vuln.w.close(); threat.w.close(); }
});

/* ---- 3. Range serving ---- */
test('serve-file: no Range gets 200 and the whole file; a range gets 206 with content-range; a range past the end gets 416; a suffix range reads the tail', async () => {
  const SF = require('../lib/serve-file.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-range-')), file = path.join(dir, 'x.mp4'); const body = Buffer.from('0123456789abcdefghij'); fs.writeFileSync(file, body);
  const srv = http.createServer((req, res) => SF.serveFile(req, res, file, 'video/mp4')); await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const get = (range) => new Promise((resolve) => http.get({ host: '127.0.0.1', port: srv.address().port, headers: range ? { range } : {} }, (res) => { const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => resolve({ status: res.statusCode, h: res.headers, body: Buffer.concat(c).toString() })); }));
  try {
    const all = await get(); assert.equal(all.status, 200); assert.equal(all.body, body.toString()); assert.equal(all.h['accept-ranges'], 'bytes'); assert.equal(all.h['content-length'], '20');
    const mid = await get('bytes=5-9'); assert.equal(mid.status, 206); assert.equal(mid.body, '56789'); assert.equal(mid.h['content-range'], 'bytes 5-9/20');
    const open = await get('bytes=15-'); assert.equal(open.body, 'fghij');
    const tail = await get('bytes=-3'); assert.equal(tail.status, 206); assert.equal(tail.body, 'hij');
    const bad = await get('bytes=40-50'); assert.equal(bad.status, 416); assert.equal(bad.h['content-range'], 'bytes */20');
    assert.deepEqual(SF.parseRange('bytes=0-0', 20), { start: 0, end: 0 }); assert.equal(SF.parseRange('items=1-2', 20), null);
  } finally { srv.close(); }
});
test('the gate servers know the video types and use the Range-aware reader (known positive); a server that does not would answer 200 to a range (negative: parseRange of a bad header is null, not a crash)', () => {
  const PS = require('../lib/page-server.js');
  assert.equal(PS.contentType('a/clip.mp4'), 'video/mp4'); assert.equal(PS.contentType('a/clip.webm'), 'video/webm'); assert.equal(PS.contentType('a/x.png'), 'image/png');
  assert.match(read('tools/report-tooling/lib/page-server.js'), /serveFile\(req, res, file, contentType\(file\)\)/);
  assert.match(read('tools/report-tooling/lib/gate-server.js'), /--overlay|a\.overlay/);
  assert.equal(require('../lib/serve-file.js').parseRange('bytes=garbage', 10), null);
});

/* ---- 4. the stylesheets ---- */
test('stylesheets: print swaps the video for its poster; the poster is hidden on screen; the pair is one column under 700px; both sheets say the same', () => {
  const pairs = [['custom.scss', read('assets/css/custom.scss'), '\\.hl-post-content'], ['hl-report-tabs.css', read('assets/css/hl-report-tabs.css'), '\\.hl-report-page \\.hl-post-content']];
  for (const [name, css, sc] of pairs) {
    assert.match(css, new RegExp(sc + '[^{}]*\\.hl-vfig__print \\{ display: none !important;'), name + ': the print poster is hidden on screen');
    const print = css.slice(css.indexOf('@media print {', css.indexOf('hl-vfig__print')));
    assert.match(print.slice(0, 900), new RegExp(sc + ' \\.hl-vfig__video \\{ display: none !important; \\}'), name + ': print hides the video');
    assert.match(print.slice(0, 900), new RegExp(sc + '[^{}]*\\.hl-vfig__print \\{ display: block !important;'), name + ': print shows the poster');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__video \\{[^}]*padding: 0;'), name + ': the video drops the theme padding (main.css pads every video 0 9%)');
    assert.match(css, new RegExp('@media \\(max-width: 699px\\) \\{ ' + sc + ' \\.hl-fpair__cols \\{ grid-template-columns: minmax\\(0, 1fr\\); \\}'), name + ': one column under 700px');
    assert.match(css, new RegExp(sc + ' \\.hl-fpair__cols \\{ display: grid; grid-template-columns: minmax\\(0, 1fr\\) minmax\\(0, 1fr\\);'), name + ': two columns above');
  }
});
