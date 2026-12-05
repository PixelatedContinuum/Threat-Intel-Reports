'use strict';
/* T-0721 P4e (inline clip as the default form, P4f): video figures and before/after pairs on a report page. Five things are tested here, each with a known positive and a known negative:
   1. the two includes (_includes/video-figure.html, figure-pair.html), executed by Liquid (ruby): the attributes the standard asks for are on the
      <video>, a missing parameter prints a visible build error and no <video>, an angle bracket in a caption cannot open a tag, a placeholder already
      written as &lt;pid&gt; is not escaped twice;
   2. hl-report-tabs.js in jsdom: a clip playing in a tab that is left is paused, a clip in the open tab is not, the lightbox control skips the print
      poster and names the side of a pair, the header block of this kind is labelled ADVISORY and a threat report's is still CAMPAIGN RECORD;
   3. lib/serve-file.js: a Range request gets 206 and the bytes asked for, an unsatisfiable one 416, a request with no Range the whole file (what every
      image, script and style got before);
   4. the stylesheets: print swaps the video for its poster, the pair is one column under 700px, the print poster is hidden on screen;
   5. (P4f) hl-clips.js in jsdom with a stub IntersectionObserver: a clip in view plays, one out of view pauses, one below the fold is not fetched, a reduced-motion
      reader gets no autoplay and a Play button, a paused clip stays paused, one observer serves every clip, a full player is never touched.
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
const PL = (o) => V(Object.assign({ player: 'true', player_why: 'one continuous flow whose state builds up and is lost if it is cut into steps' }, o));
const P = (o) => Object.assign({ slug: 'demo-2026', n: '4', before: 'b.png', after: 'a.png', before_label: 'Vulnerable build 9.19', after_label: 'Fixed build 9.20',
  before_alt: 'The page before the fix, answering with status 200.', after_alt: 'The page after the fix, answering with status 403.', caption: 'The same request, two answers.' }, o);

test('video-figure include, known positive, the full player (player="true"): controls, muted, playsinline, preload none, no autoplay, no loop, a poster, both sources, the caption and a text alternative the video points at', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing, so the include was not executed');
  const [html, boolTrue] = render('video-figure.html', [PL(), V({ player: true })]);
  const d = new JSDOM(html).window.document, v = d.querySelector('figure.hl-vfig.hl-vfig--player > video');
  assert.ok(v, 'a <video> in a <figure class="hl-vfig hl-vfig--player">');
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
  assert.equal(d.querySelector('button'), null, 'a full player has no clip button');
  assert.equal(/one continuous flow/.test(html), false, 'player_why is the media record, not report text: it is not printed');
  assert.ok(new JSDOM(boolTrue).window.document.querySelector('figure.hl-vfig--player'), 'player=true (a Liquid boolean) is the same opt-in as player="true"');
});
test('video-figure include, known positive, the inline clip (the default): muted, loop, playsinline, preload none, no controls, no autoplay, a hidden Pause/Play button, a poster, the caption and a text alternative', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [html, no, off] = render('video-figure.html', [V(), V({ player: 'no' }), V({ player: 'false' })]);
  const d = new JSDOM(html).window.document, f = d.querySelector('figure.hl-vfig.hl-vfig--clip'), v = f && f.querySelector('.hl-vfig__frame > video');
  assert.ok(v, 'a <video> in a <figure class="hl-vfig hl-vfig--clip"> frame'); assert.ok(f.hasAttribute('data-hl-clip'));
  for (const a of ['muted', 'loop', 'playsinline']) assert.ok(v.hasAttribute(a), a);
  for (const a of ['controls', 'autoplay']) assert.equal(v.hasAttribute(a), false, a + ' must not be set');
  assert.equal(v.getAttribute('preload'), 'none');
  assert.ok(v.hasAttribute('disablepictureinpicture'), 'no picture-in-picture overlay on a clip that has no controls');
  assert.equal(v.getAttribute('poster'), '/assets/images/demo-2026/f01-poster.png');
  assert.equal(v.getAttribute('width'), '1280'); assert.match(v.getAttribute('style'), /aspect-ratio: 1280 \/ 720/);
  const b = f.querySelector('.hl-vfig__frame > button.hl-vfig__toggle');
  assert.ok(b && b.hasAttribute('hidden') && b.getAttribute('type') === 'button', 'a real button, hidden until the script has run');
  assert.equal(b.textContent, 'Play'); assert.equal(b.getAttribute('aria-label'), 'Play clip, figure 3'); assert.ok(b.hasAttribute('data-rv-chrome'), 'chrome, not report text');
  assert.match(d.getElementById(v.getAttribute('aria-describedby')).textContent, /^Video, 8 seconds\./);
  assert.match(d.querySelector('figcaption').textContent, /^Figure 3: What the clip shows/);
  assert.ok(d.querySelector('img.hl-vfig__print[alt=""]'), 'the print poster');
  for (const other of [no, off]) assert.ok(new JSDOM(other).window.document.querySelector('figure.hl-vfig--clip'), 'any value but "true" is the default clip (the lint refuses a stray value)');
});
test('video-figure include, known negative: no poster, no text, no size prints a visible build error and no <video>, in both forms', (t) => {
  if (!haveLiquid) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const [html, player] = render('video-figure.html', [V({ poster: '', text: null, width: null }), PL({ poster: '', text: null, width: null })]);
  for (const h of [html, player]) {
    assert.match(h, /<p class="hl-vf-error" role="alert"><strong>Video figure not built:<\/strong> missing poster width text\.<\/p>/);
    assert.equal(/<video|<figure/.test(h), false);
  }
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
test('serve-file: a read error mid-transfer drops the connection instead of killing the process (T-0842 R7-15)', async () => {
  /* createReadStream was piped with no error handler, so a vanished or truncated file, or an
     EIO, was an uncaught exception that ended the whole gate with no verdict. Both gate servers
     (page-server.js, gate-server.js) serve every disk file through this path, against a working
     tree a concurrent Jekyll rebuild can be rewriting. The child process serves a DIRECTORY
     path: statSync succeeds (headers are written) and the read fails with EISDIR on Linux —
     the same unhandled-error path a vanished file takes, without needing a race to hit it.
     The child is separate because on unfixed code the crash takes down the process that made
     the request, and that process must not be the test runner. */
  const cp = require('node:child_process');
  const libPath = JSON.stringify(path.join(__dirname, '..', 'lib', 'serve-file.js'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-sf-err-'));
  const script = 'var sf = require(' + libPath + ');' +
    'var http = require("node:http");' +
    'var srv = http.createServer(function (req, res) { sf.serveFile(req, res, ' + JSON.stringify(dir) + ', "text/plain"); });' +
    'srv.listen(0, "127.0.0.1", function () {' +
    '  http.get("http://127.0.0.1:" + srv.address().port + "/x", function (res) {' +
    '    res.resume();' +
    '    res.on("end", function () { console.log("REQUEST-COMPLETED " + res.statusCode); srv.close(); });' +
    '  }).on("error", function (e) { console.log("REQUEST-ERRORED " + e.code); srv.close(); });' +
    '});';
  const out = await new Promise((resolve) => cp.execFile(process.execPath, ['-e', script], { timeout: 10000 }, (e, stdout, stderr) => resolve({ e: e, stdout: String(stdout), stderr: String(stderr) })));
  assert.ok(!out.e, 'the server process must survive a read error mid-transfer; it exited ' +
    JSON.stringify(out.e && out.e.code) + ' stderr: ' + out.stderr.slice(0, 300));
  assert.match(out.stdout, /REQUEST-(COMPLETED|ERRORED)/, 'the failed transfer ends as a dropped or short response the browser can report, not a dead gate');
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
    assert.match(print.slice(0, 900), new RegExp(sc + ' \\.hl-vfig__video, ' + sc + ' \\.hl-vfig__toggle \\{ display: none !important; \\}'), name + ': print hides the video and the clip button');
    assert.match(print.slice(0, 900), new RegExp(sc + '[^{}]*\\.hl-vfig__print \\{ display: block !important;'), name + ': print shows the poster');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__video \\{[^}]*padding: 0;'), name + ': the video drops the theme padding (main.css pads every video 0 9%)');
    assert.match(css, new RegExp('@media \\(max-width: 699px\\) \\{ ' + sc + ' \\.hl-fpair__cols \\{ grid-template-columns: minmax\\(0, 1fr\\); \\}'), name + ': one column under 700px');
    assert.match(css, new RegExp(sc + ' \\.hl-fpair__cols \\{ display: grid; grid-template-columns: minmax\\(0, 1fr\\) minmax\\(0, 1fr\\);'), name + ': two columns above');
  }
});

/* ---- 5. hl-clips.js (P4f) in jsdom, with a stub IntersectionObserver the test drives ---- */
const clipsSrc = read('assets/js/hl-clips.js');
const CLIP = (n) => '<figure class="hl-vfig hl-vfig--clip" id="figure-' + n + '" data-hl-clip><div class="hl-vfig__frame"><video class="hl-vfig__video" muted loop playsinline preload="none" poster="/p.png" width="640" height="360"><source src="/c.mp4" type="video/mp4"></video><button type="button" class="hl-vfig__toggle" hidden aria-label="Play clip, figure ' + n + '">Play</button></div></figure>';
const PLAYER = '<figure class="hl-vfig hl-vfig--player" id="figure-9"><video controls muted playsinline preload="none" poster="/p.png" width="640" height="360"></video></figure>';
function clipPage(o) {
  o = o || {};
  const dom = new JSDOM('<div id="c">' + CLIP(1) + CLIP(3) + (o.player ? PLAYER : '') + '</div>', { url: 'https://example.test/r/', runScripts: 'outside-only', pretendToBeVisual: true });
  const w = dom.window, calls = { ctor: 0, observe: [], unobserve: [], mq: null, rejected: 0 }; let cb = null;
  if (o.io !== false) w.IntersectionObserver = class { constructor(f, opts) { calls.ctor++; cb = f; calls.opts = opts; } observe(e) { calls.observe.push(e); } unobserve(e) { calls.unobserve.push(e); } };
  w.matchMedia = () => ({ matches: !!o.reduced, addEventListener(t, f) { calls.mq = f; } });
  w.document.querySelectorAll('video').forEach((v) => {
    v._n = { play: 0, pause: 0, load: 0 }; v._on = false;
    Object.defineProperty(v, 'paused', { configurable: true, get() { return !v._on; } });
    v.play = () => { v._n.play++; if (o.refuse) { calls.rejected++; return Promise.reject(new Error('NotAllowedError')); } v._on = true; v.dispatchEvent(new w.Event('play')); return Promise.resolve(); };
    v.pause = () => { v._n.pause++; if (v._on) { v._on = false; v.dispatchEvent(new w.Event('pause')); } };
    v.load = () => { v._n.load++; };
  });
  w.eval(clipsSrc);
  const entry = (v, p) => Object.assign({ target: v, isIntersecting: true, intersectionRatio: 1, intersectionRect: { height: 300 }, rootBounds: { height: 800 } }, p);
  return { w, d: w.document, calls, entry, fire: (v, p) => cb([entry(v, p)]), clip: (n) => w.document.querySelector('#figure-' + n + ' video'), btn: (n) => w.document.querySelector('#figure-' + n + ' .hl-vfig__toggle') };
}
test('hl-clips.js, known positive: one shared observer for every clip; a clip half in view is armed (preload auto, loaded) and played; scrolled out it is paused', () => {
  const f = clipPage();
  try {
    assert.equal(f.calls.ctor, 1, 'one observer, not one per clip'); assert.equal(JSON.stringify(f.calls.opts.threshold), '[0,0.5]');
    assert.ok(f.calls.observe.includes(f.clip(1)), 'the first clip is watched'); assert.ok(f.calls.observe.includes(f.clip(3)), 'the second clip is watched by the same observer');
    const v = f.clip(1);
    assert.equal(v.getAttribute('preload'), 'none', 'nothing is armed before it is seen');
    f.fire(v, { intersectionRatio: 0.6 });
    assert.equal(v.getAttribute('preload'), 'auto'); assert.equal(v._n.load, 1); assert.equal(v._n.play, 1); assert.equal(v.paused, false);
    assert.equal(f.btn(1).textContent, 'Pause'); assert.equal(f.btn(1).getAttribute('aria-label'), 'Pause clip, figure 1'); assert.equal(f.btn(1).hidden, false, 'the script un-hides the button');
    f.fire(v, { isIntersecting: false, intersectionRatio: 0 });
    assert.equal(v.paused, true); assert.equal(f.btn(1).textContent, 'Play');
    assert.equal(f.clip(3)._n.play, 0, 'the other clip was never started');
  } finally { f.w.close(); }
});
test('hl-clips.js, known negative: a clip with only its first pixel in view is armed but not played; one that was never seen is not armed; a tall clip counts half the viewport as half', () => {
  const f = clipPage();
  try {
    const v = f.clip(1);
    f.fire(v, { intersectionRatio: 0.05, intersectionRect: { height: 20 } });
    assert.equal(v.getAttribute('preload'), 'auto', 'fetched at the first pixel'); assert.equal(v._n.play, 0, 'not played at the first pixel'); assert.equal(v.paused, true);
    assert.equal(f.clip(3).getAttribute('preload'), 'none'); assert.equal(f.clip(3)._n.load, 0, 'control: a clip nobody scrolled to is not fetched');
    f.fire(v, { intersectionRatio: 0.3, intersectionRect: { height: 420 } });   // a clip taller than the viewport: 420 of 800 is over half the viewport
    assert.equal(v._n.play, 1);
  } finally { f.w.close(); }
});
test('hl-clips.js, reduced motion: no arming and no autoplay when a clip is in view; the Play button (centred by data-clip-reduced) starts it once, without loop; the preference is followed live', () => {
  const f = clipPage({ reduced: true });
  try {
    const v = f.clip(1);
    assert.ok(f.d.querySelector('#figure-1').hasAttribute('data-clip-reduced')); assert.equal(v.loop, false);
    f.fire(v, { intersectionRatio: 1 });
    assert.equal(v._n.play, 0); assert.equal(v._n.load, 0); assert.equal(v.getAttribute('preload'), 'none', 'nothing is fetched until the reader asks');
    assert.equal(f.btn(1).hidden, false); assert.equal(f.btn(1).textContent, 'Play');
    f.btn(1).click();
    assert.equal(v._n.play, 1); assert.equal(v._n.load, 1); assert.equal(v.paused, false); assert.equal(f.btn(1).textContent, 'Pause');
    f.fire(v, { isIntersecting: false, intersectionRatio: 0 }); assert.equal(v.paused, true, 'it still stops when it leaves the view');
    f.fire(v, { intersectionRatio: 1 }); assert.equal(v.paused, true, 'and does not restart itself on the way back');
  } finally { f.w.close(); }
});
test('hl-clips.js, reduced motion changes live: a change event that turns it on stops a playing clip and removes the loop; turning it off restores the loop and observes again', () => {
  const state = { matches: false }; let listener = null;
  const dom = new JSDOM('<div>' + CLIP(1) + '</div>', { url: 'https://example.test/r/', runScripts: 'outside-only', pretendToBeVisual: true }), w = dom.window; let observed = 0;
  w.IntersectionObserver = class { constructor(f) {} observe() { observed++; } unobserve() {} };
  w.matchMedia = () => ({ get matches() { return state.matches; }, addEventListener(t, f) { listener = f; } });
  const v = w.document.querySelector('video'); v._on = true; let pauses = 0;
  Object.defineProperty(v, 'paused', { configurable: true, get() { return !v._on; } }); v.pause = () => { pauses++; v._on = false; };
  try {
    w.eval(clipsSrc); assert.equal(v.loop, true);
    state.matches = true; listener(); assert.equal(pauses, 1, 'a playing clip stops when reduced motion is turned on'); assert.equal(v.loop, false);
    assert.ok(w.document.querySelector('figure').hasAttribute('data-clip-reduced'));
    const n = observed; state.matches = false; listener(); assert.equal(v.loop, true); assert.equal(w.document.querySelector('figure').hasAttribute('data-clip-reduced'), false); assert.ok(observed > n, 'watched again');
  } finally { w.close(); }
});
test('hl-clips.js: a clip the reader paused stays paused when it scrolls out and back in; Play starts it again (WCAG 2.2.2)', () => {
  const f = clipPage();
  try {
    const v = f.clip(1);
    f.fire(v, { intersectionRatio: 1 }); assert.equal(v.paused, false);
    f.btn(1).click(); assert.equal(v.paused, true); assert.equal(f.d.querySelector('#figure-1').getAttribute('data-clip-user'), 'paused');
    f.fire(v, { isIntersecting: false, intersectionRatio: 0 }); f.fire(v, { intersectionRatio: 1 });
    assert.equal(v.paused, true, 'it did not restart itself'); assert.equal(v._n.play, 1);
    f.btn(1).click(); assert.equal(v.paused, false); assert.equal(f.btn(1).textContent, 'Pause');
  } finally { f.w.close(); }
});
test('hl-clips.js: the layout event (a tab opened, the one-page switch) observes every clip afresh; a hidden document pauses every clip and is read again when shown; a refused play() does not throw', async () => {
  const f = clipPage();
  try {
    f.fire(f.clip(1), { intersectionRatio: 1 });
    const o0 = f.calls.observe.length, u0 = f.calls.unobserve.length;
    f.d.dispatchEvent(new f.w.Event('hl:layout'));
    assert.equal(f.calls.unobserve.length - u0, 2); assert.equal(f.calls.observe.length - o0, 2, 'each clip unobserved and observed again');
    Object.defineProperty(f.d, 'hidden', { configurable: true, get: () => true });
    f.d.dispatchEvent(new f.w.Event('visibilitychange'));
    assert.equal(f.clip(1).paused, true, 'a page that is not shown pauses its clips');
    f.fire(f.clip(3), { intersectionRatio: 1 }); assert.equal(f.clip(3)._n.play, 0, 'and starts none while hidden');
  } finally { f.w.close(); }
  const r = clipPage({ refuse: true });
  try { r.fire(r.clip(1), { intersectionRatio: 1 }); await new Promise((res) => setImmediate(res)); assert.equal(r.calls.rejected, 1); assert.equal(r.btn(1).textContent, 'Play', 'the poster stays and the button says Play'); } finally { r.w.close(); }
});
test('hl-clips.js: a full player is never observed or touched; a page with no clip does nothing; no IntersectionObserver means no autoplay and a Play button', () => {
  const f = clipPage({ player: true });
  try { assert.equal(f.calls.observe.some((e) => e.closest('figure').id === 'figure-9'), false); assert.equal(f.d.querySelector('#figure-9 video').hasAttribute('data-clip-armed'), false); } finally { f.w.close(); }
  const none = new JSDOM('<p>no clip</p>', { runScripts: 'outside-only' }); let threw = false;
  try { none.window.IntersectionObserver = class { constructor() { throw new Error('must not be built'); } }; none.window.eval(clipsSrc); } catch (e) { threw = true; } finally { none.window.close(); }
  assert.equal(threw, false, 'control: no clip, no observer built');
  const noio = clipPage({ io: false });
  try { assert.equal(noio.btn(1).hidden, false); assert.ok(noio.d.querySelector('#figure-1').hasAttribute('data-clip-reduced')); noio.btn(1).click(); assert.equal(noio.clip(1)._n.play, 1, 'the button still works'); assert.equal(noio.clip(3)._n.play, 0); } finally { noio.w.close(); }
});
test('tab script: opening a tab and the one-page switch announce hl:layout so hl-clips.js reads every clip again; the hook sits on its own line (the gate control mutates the line before it)', () => {
  const f = page(SECTIONS, HEAD);
  try {
    let n = 0; f.d.addEventListener('hl:layout', () => n++);
    f.d.querySelector('#tabbtn-findings').click(); assert.ok(n >= 1, 'a tab change announces');
    const n1 = n; f.d.querySelector('#tabbtn-overview').click(); assert.ok(n > n1);
  } finally { f.w.close(); }
  assert.match(script, /\n    pauseHiddenVideos\(\);\n    announceLayout\(\);\n/);
});
test('stylesheets (P4f): the clip frame and button are styled on both sheets, the button is hidden by the attribute even though the class sets a display, it moves to the middle for reduced motion, and print hides it', () => {
  for (const [name, css, sc] of [['custom.scss', read('assets/css/custom.scss'), '\\.hl-post-content'], ['hl-report-tabs.css', read('assets/css/hl-report-tabs.css'), '\\.hl-report-page \\.hl-post-content']]) {
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__frame \\{ position: relative;'), name + ': the frame is the button\'s anchor');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__toggle \\{ position: absolute;'), name + ': the button sits on the clip');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__toggle\\[hidden\\] \\{ display: none !important; \\}'), name + ': hidden means hidden');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig--clip\\[data-clip-reduced\\] \\.hl-vfig__toggle \\{ right: 50%; bottom: 50%;'), name + ': reduced motion centres the Play button on the poster');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__toggle:focus-visible \\{ outline: 2px solid'), name + ': a visible focus ring');
    assert.match(css, new RegExp(sc + ' \\.hl-vfig__toggle \\{ position: absolute;[^}]*min-height: 44px;'), name + ': a 44px target at every width (the gate wants chrome targets at least 44 by 44)');
  }
});
test('layout: hl-clips.js is loaded only on a page that holds an inline clip, so a threat report\'s page does not change; the script is marked chrome', () => {
  const layout = read('_layouts/post.html');
  assert.match(layout, /\{% if content contains 'hl-vfig--clip' %\}<script src="\{\{ '\/assets\/js\/hl-clips\.js' \| relative_url \}\}\?v=1" defer data-rv-chrome data-pagefind-ignore><\/script>\{% endif %\}/);
  assert.equal((layout.match(/hl-clips\.js/g) || []).length >= 1, true);
  assert.ok(layout.indexOf("hl-facts.js' | relative_url }}?v=1\" defer></script>{% if content contains") > 0, 'on the same line as hl-facts.js: with no clip the output is byte-identical to before');
});
