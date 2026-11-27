'use strict';
/* T-0721 P4e (extended in P4f for the inline clip, the default video form): the source lint for proof media (lib/check-media.js, check-media.js). Known positive: a vulnerability research report with
   one video figure, one before/after pair and one screenshot figure, every file present, PASSES with its denominators. Known negatives:
   one fault each (a missing poster, a GIF poster, a raw <video>, the wrong asset folder, a thin caption, a text alternative that repeats the
   caption, a figure number used twice, a missing file, a renamed file whose bytes are not what its extension says, an oversize clip,
   a Liquid variable where a literal belongs, equal labels). Controls: a threat report is not held to the screenshot rules (its 571 KB JPG
   figure PASSES), and a report with no media is PASS with media 0 (the CLI prints the zero). Files are written to a temp folder; no
   ffprobe is needed (the duration, codec and audio track are counted as not read when it is absent, and checked when it is present). */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const CM = require('../lib/check-media.js');

const SLUG = 'example-vuln-2026';
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 4, 0xb0, 0, 0, 2, 0x58]), Buffer.alloc(2000)]);   // 1200 x 600
const MP4 = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from('ftypisom'), Buffer.alloc(4000)]);
const WEBM = Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.alloc(4000)]);

function assets(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-media-'));
  const d = path.join(dir, 'assets', 'images', SLUG); fs.mkdirSync(d, { recursive: true });
  for (const [name, buf] of Object.entries(files)) fs.writeFileSync(path.join(d, name), buf);
  return dir;
}
const GOOD_FILES = () => ({ 'clip.mp4': MP4, 'clip.webm': WEBM, 'poster.png': PNG, 'before.png': PNG, 'after.png': PNG, 'shot.png': PNG });
const VIDEO = (o) => { o = Object.assign({ slug: SLUG, src: 'clip.mp4', webm: 'clip.webm', poster: 'poster.png', width: '1280', height: '720', n: '1', seconds: '8',
  caption: 'A request with no credential returns the signed-in page on the vulnerable build, which is the whole impact of the finding.',
  text: 'The clip opens on the sign-in page of the vulnerable build, a request is sent without a credential, the server answers 200 and shows the signed-in landing page.' }, o);
  return '{% include video-figure.html ' + Object.entries(o).filter(([, v]) => v !== null).map(([k, v]) => k + '="' + v + '"').join(' ') + ' %}'; };
const PAIR = (o) => { o = Object.assign({ slug: SLUG, n: '2', before: 'before.png', after: 'after.png', before_label: 'Vulnerable build 9.19', after_label: 'Fixed build 9.20',
  before_alt: 'The page on the vulnerable build after the permission was removed, still answering the query with status 200 and the result rows.',
  after_alt: 'The same page on the fixed build after the permission was removed, answering the same query with status 403 and no rows.',
  caption: 'The same request returns 200 on the vulnerable build and 403 on the fixed build, which is the whole of the fix.' }, o);
  return '{% include figure-pair.html ' + Object.entries(o).filter(([, v]) => v !== null).map(([k, v]) => k + '="' + v + '"').join(' ') + ' %}'; };
const SHOT = (n) => '<figure style="text-align: center; margin: 2em 0;">\n  <img loading="lazy" src="{{ "/assets/images/' + SLUG + '/shot.png" | relative_url }}" alt="The settings page of the fixed build with the option set to off and the save button greyed out in the lower right corner.">\n  <figcaption><em>Figure ' + n + ': The option is off on the fixed build, which is the setting the defender guidance names.</em></figcaption>\n</figure>';
const REPORT = (blocks, header) => '---\ntitle: "x"\npermalink: /reports/' + SLUG + '/\n---\n\n' + (header === undefined ? '**Advisory:** One thing in ExampleServer: CVE-2026-1<br>\n**Highest Severity:** HIGH\n\n---\n\n' : header) + '## 3. The Findings\n\n' + blocks.join('\n\n') + '\n';
const run = (blocks, files, header) => CM.check(REPORT(blocks, header), { assetDirs: [assets(files || GOOD_FILES())] });
const has = (r, re) => r.problems.some((p) => re.test(p));

test('known positive: a video figure, a pair and a screenshot figure with every file present PASS, with their denominators', () => {
  const r = run([VIDEO(), PAIR(), SHOT(3)]);
  assert.equal(r.status, 'PASS', r.problems.join(' | '));
  assert.equal(r.counts.videos, 1); assert.equal(r.counts.pairs, 1); assert.equal(r.counts.screenshots, 1);
  assert.equal(r.counts.media, 3); assert.equal(r.counts.files, 6, 'mp4, webm, poster, the two pair images and the screenshot');
  assert.equal(r.kind, 'vulnerability-research');
});
test('control: a report with no media is PASS with media 0 (the denominator is printed, not implied)', () => {
  const r = run([]);
  assert.equal(r.status, 'PASS'); assert.equal(r.counts.media, 0); assert.equal(r.counts.files, 0);
});
test('control: a threat report is not held to the screenshot rules (an old figure with a thin alt and a 571 KB JPG passes), and a raw video is still refused', () => {
  const old = '<figure>\n  <img loading="lazy" src="{{ "/assets/images/' + SLUG + '/big.jpg" | relative_url }}" alt="short">\n  <figcaption><em>Figure 9: x</em></figcaption>\n</figure>';
  const threat = '**Campaign Identifier:** X<br>\n**Threat Level:** HIGH\n\n---\n\n';
  const r = run([old], GOOD_FILES(), threat);
  assert.equal(r.status, 'PASS', r.problems.join(' | ')); assert.equal(r.kind, 'threat'); assert.equal(r.counts.screenshots, 0);
  const r2 = run(['<video src="x.mp4"></video>'], GOOD_FILES(), threat);
  assert.equal(r2.status, 'FAIL'); assert.ok(has(r2, /raw <video>/));
});
test('known negative: a missing poster, a missing text alternative and a missing width each FAIL and name the parameter', () => {
  const r = run([VIDEO({ poster: null, text: null, width: null })]);
  assert.equal(r.status, 'FAIL'); assert.ok(has(r, /missing .*poster/)); assert.ok(has(r, /missing .*text/)); assert.ok(has(r, /missing .*width/));
});
test('known negative: a GIF poster, a GIF screenshot and an MPEG source are not accepted file names', () => {
  assert.ok(has(run([VIDEO({ poster: 'poster.gif' })]), /poster\.gif is a GIF: not accepted/));
  assert.ok(has(run([PAIR({ before: 'before.gif' })]), /before\.gif is a GIF: not accepted/));
  assert.ok(has(run([VIDEO({ src: 'clip.mov' })]), /clip\.mov is not an MP4/));
  /* P4f: a GIF as the clip itself, and as a raw screenshot figure, are named as GIFs with the reason */
  const gifClip = run([VIDEO({ src: 'demo.gif', webm: null })], Object.assign(GOOD_FILES(), { 'demo.gif': Buffer.from('GIF89a') }));
  assert.equal(gifClip.status, 'FAIL'); assert.ok(has(gifClip, /demo\.gif is a GIF: not accepted, a clip is MP4 or WebM/), gifClip.problems.join(' | '));
  assert.ok(has(run([SHOT(3).replace('shot.png', 'shot.gif')]), /shot\.gif is a GIF: not accepted/));
  assert.equal(run([VIDEO()]).status, 'PASS', 'control: the same report with an MP4 PASSES');
});
test('known negative: a raw <video>, <iframe> or <source> in the report FAILS (the include carries the poster, controls, muted and text alternative)', () => {
  for (const tag of ['<video controls src="x.mp4"></video>', '<iframe src="x"></iframe>', '<source src="x.mp4">']) assert.ok(has(run([tag]), /raw </), tag);
});
test('known negative: another report\'s asset folder, a thin caption, and a text alternative that repeats the caption', () => {
  assert.ok(has(run([VIDEO({ slug: 'other-report-2026' })]), /slug other-report-2026 is not this report's/));
  assert.ok(has(run([VIDEO({ caption: 'A short one' })]), /caption is 3 words/));
  const same = 'The request with no credential is answered with the signed-in page on the vulnerable build and that is the impact.';
  assert.ok(has(run([VIDEO({ caption: same, text: same })]), /text alternative repeats the caption/));
});
test('known negative: a figure number used twice (a video and a screenshot) FAILS and names the first use', () => {
  const r = run([VIDEO({ n: '3' }), SHOT(3)]);
  assert.ok(has(r, /Figure 3 is numbered twice/), r.problems.join(' | '));
});
test('known negative: a file that is not there FAILS and names the folder it looked in', () => {
  const f = GOOD_FILES(); delete f['poster.png'];
  const r = run([VIDEO()], f); assert.ok(has(r, /poster\.png is not in .*assets\/images\/example-vuln-2026/), r.problems.join(' | '));
});
test('known negative: a PNG renamed to .mp4 and a clip whose bytes are not a WebM FAIL on the magic bytes, not the name', () => {
  const f = GOOD_FILES(); f['clip.mp4'] = PNG; f['clip.webm'] = MP4;
  const r = run([VIDEO()], f);
  assert.ok(has(r, /clip\.mp4 is not an MP4/)); assert.ok(has(r, /clip\.webm is not a WebM/));
});
test('size limits: a clip warns above 768 KB and FAILS above 1536 KB; a full player warns above 1536 KB and FAILS above 3072 KB; 250 KB of PNG is a warning, 700 KB is a FAIL', () => {
  const big = (n) => Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from('ftypisom'), Buffer.alloc(n)]);
  const kb = (n) => n * 1024;
  const cw = run([VIDEO()], Object.assign(GOOD_FILES(), { 'clip.mp4': big(kb(800)) })); assert.equal(cw.status, 'PASS'); assert.ok(cw.warnings.some((x) => /clip\.mp4 is 8\d\d KB, over the 768 KB target/.test(x)), cw.warnings.join('|'));
  const cf = run([VIDEO()], Object.assign(GOOD_FILES(), { 'clip.mp4': big(kb(1600)) })); assert.ok(has(cf, /clip\.mp4 is \d+ KB, over the 1536 KB limit/), cf.problems.join('|'));
  const cok = run([VIDEO()], Object.assign(GOOD_FILES(), { 'clip.mp4': big(kb(700)) })); assert.equal(cok.status, 'PASS'); assert.ok(!cok.warnings.some((x) => /clip\.mp4/.test(x)), 'control: 700 KB is inside the clip target');
  const W = 'this demo is one continuous login flow that cannot be cut without losing the state it builds up';
  const pw = run([VIDEO({ player: 'true', player_why: W })], Object.assign(GOOD_FILES(), { 'clip.mp4': big(kb(1600)) })); assert.equal(pw.status, 'PASS', pw.problems.join('|')); assert.ok(pw.warnings.some((x) => /clip\.mp4 is 1\d{3} KB, over the 1536 KB target/.test(x)), pw.warnings.join('|'));
  const pf = run([VIDEO({ player: 'true', player_why: W })], Object.assign(GOOD_FILES(), { 'clip.mp4': big(kb(3200)) })); assert.ok(has(pf, /clip\.mp4 is \d+ KB, over the 3072 KB limit/));
  const png = (n) => Buffer.concat([PNG, Buffer.alloc(n)]);
  const iw = run([PAIR()], Object.assign(GOOD_FILES(), { 'before.png': png(250 * 1024) })); assert.equal(iw.status, 'PASS'); assert.ok(iw.warnings.some((x) => /before\.png .* over the 200 KB target/.test(x)));
  const imf = run([PAIR()], Object.assign(GOOD_FILES(), { 'before.png': png(700 * 1024) })); assert.ok(has(imf, /before\.png is \d+ KB, over the 600 KB limit/));
});
test('P4f form: the default is the inline clip; player="true" is the full player and needs player_why; a stray value is refused', () => {
  const W = 'this demo is one continuous login flow that cannot be cut without losing the state it builds up';
  const clip = run([VIDEO()]); assert.equal(clip.status, 'PASS', clip.problems.join('|')); assert.equal(clip.counts.clips, 1); assert.equal(clip.counts.players, 0);
  const pl = run([VIDEO({ player: 'true', player_why: W })]); assert.equal(pl.status, 'PASS', pl.problems.join('|')); assert.equal(pl.counts.clips, 0); assert.equal(pl.counts.players, 1);
  const bare = CM.check(REPORT(['{% include video-figure.html slug="' + SLUG + '" src="clip.mp4" poster="poster.png" width="1280" height="720" n="1" player=true player_why="' + W + '" caption="A request with no credential returns the signed-in page on the vulnerable build." text="The clip opens on the sign-in page of the vulnerable build, a request is sent, the server answers 200 and shows the page." %}']), { assetDirs: [assets(GOOD_FILES())] });
  assert.equal(bare.status, 'PASS', bare.problems.join('|')); assert.equal(bare.counts.players, 1, 'the bare word true is a literal, not a Liquid variable');
  const noWhy = run([VIDEO({ player: 'true' })]); assert.equal(noWhy.status, 'FAIL'); assert.ok(has(noWhy, /a full player needs player_why/));
  assert.ok(has(run([VIDEO({ player: 'true', player_why: 'too long' })]), /needs player_why/), 'a two word reason is not a reason');
  assert.ok(has(run([VIDEO({ player: 'yes', player_why: W })]), /player is "yes"; the only value is "true"/));
  assert.ok(run([VIDEO({ player_why: W })]).warnings.some((w) => /player_why is set but this is an inline clip/.test(w)));
});
test('P4f length: a clip declared over 20 s FAILS, over 15 s warns, under 5 s warns; the same 25 s as a full player is not held to the clip length', () => {
  const W = 'this demo is one continuous login flow that cannot be cut without losing the state it builds up';
  const f = run([VIDEO({ seconds: '25' })]); assert.equal(f.status, 'FAIL'); assert.ok(has(f, /seconds says 25, over 20 s: an inline clip is 5 to 15 s.*player="true" with player_why/), f.problems.join('|'));
  const w = run([VIDEO({ seconds: '18' })]); assert.equal(w.status, 'PASS'); assert.ok(w.warnings.some((x) => /seconds says 18, over the 15 s/.test(x)));
  const sh = run([VIDEO({ seconds: '3' })]); assert.equal(sh.status, 'PASS'); assert.ok(sh.warnings.some((x) => /seconds says 3, under the 5 s/.test(x)));
  const ok = run([VIDEO({ seconds: '12' })]); assert.equal(ok.status, 'PASS'); assert.deepEqual(ok.warnings, [], 'control: 12 s is a clip, with no warning');
  const pl = run([VIDEO({ seconds: '25', player: 'true', player_why: W })]); assert.equal(pl.status, 'PASS', pl.problems.join('|'));
});
test('P4f stacking: two clips with no text between them warn (one clip per step, beside the paragraph it proves); with a paragraph between them there is no warning', () => {
  const stacked = run([VIDEO({ n: '1' }) + '\n\n' + VIDEO({ n: '2' })]);
  assert.equal(stacked.status, 'PASS'); assert.ok(stacked.warnings.some((x) => /follows another video-figure with no text between them/.test(x)), stacked.warnings.join('|'));
  const spaced = run([VIDEO({ n: '1' }), 'The second step sends the same request after the permission is removed.', VIDEO({ n: '2' })]);
  assert.equal(spaced.status, 'PASS'); assert.ok(!spaced.warnings.some((x) => /no text between/.test(x)), 'control');
});
test('P4f total: six 760 KB clips add up to more than 4 MB and warn once; three do not', () => {
  const big = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from('ftypisom'), Buffer.alloc(760 * 1024)]);
  const files = Object.assign(GOOD_FILES(), { 'clip.mp4': big, 'clip.webm': WEBM });
  const mk = (k) => Array.from({ length: k }, (_, i) => (i ? 'Step text ' + i + '.\n\n' : '') + VIDEO({ n: String(i + 1) }));
  const six = run(mk(6), files); assert.equal(six.status, 'PASS', six.problems.join('|')); assert.equal(six.counts.clips, 6); assert.ok(six.warnings.some((x) => /inline clips add up to \d+ KB, over the 4096 KB/.test(x)), six.warnings.join('|'));
  const three = run(mk(3), files); assert.ok(!three.warnings.some((x) => /add up to/.test(x)), 'control: three clips (2.2 MB) do not warn');
});
test('known negative: a Liquid variable where a literal belongs, equal labels, the same file twice, a thin alt', () => {
  const r = CM.check(REPORT(['{% include video-figure.html slug=page.slug src="clip.mp4" poster="poster.png" width="1280" height="720" n="1" caption="A request with no credential returns the signed-in page on the vulnerable build." text="The clip opens on the sign-in page of the vulnerable build, a request is sent, the server answers 200 and shows the page." %}']), { assetDirs: [assets(GOOD_FILES())] });
  assert.ok(has(r, /slug=page\.slug is a Liquid variable/));
  assert.ok(has(run([PAIR({ after_label: 'vulnerable build 9.19' })]), /the two labels are the same/));
  assert.ok(has(run([PAIR({ after: 'before.png' })]), /before and after are the same file/));
  assert.ok(has(run([PAIR({ before_alt: 'a screenshot' })]), /before_alt is 2 words/));
});
test('known negative: a screenshot figure of this kind with a thin alt, no caption number or a foreign folder FAILS', () => {
  const thin = SHOT(3).replace(/alt="[^"]*"/, 'alt="settings page"');
  assert.ok(has(run([thin]), /alt text is 2 words/));
  assert.ok(has(run([SHOT(3).replace('Figure 3:', 'Fig:')]), /does not start "Figure N:"/));
  assert.ok(has(run([SHOT(3).replace(SLUG + '/shot.png', 'elsewhere-2026/shot.png')]), /image folder elsewhere-2026 is not this report's/));
});
test('with no asset folder given the files are counted as not read, never as found', () => {
  const r = CM.check(REPORT([VIDEO()]), {});
  assert.equal(r.status, 'PASS'); assert.equal(r.counts.files, 0); assert.ok(r.counts.notRead.length >= 3, 'mp4, webm and poster are named as not read');
});
test('the CLI prints one verdict line with the denominators and exits 0 on PASS and 1 on FAIL, 2 when the file cannot be read', () => {
  const dir = assets(GOOD_FILES()); const f = path.join(dir, 'index.md'); fs.writeFileSync(f, REPORT([VIDEO(), PAIR()]));
  const cli = path.join(__dirname, '..', 'check-media.js');
  const ok = cp.spawnSync('node', [cli, f, '--assets', dir], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stdout); assert.match(ok.stdout, /^PASS  media in .* 1 video figure\(s\) \(1 inline clip, 0 full player\), 1 before\/after pair\(s\), 0 screenshot figure\(s\); 5 file\(s\) read/);
  fs.writeFileSync(f, REPORT([VIDEO({ poster: null })]));
  const bad = cp.spawnSync('node', [cli, f, '--assets', dir], { encoding: 'utf8' });
  assert.equal(bad.status, 1); assert.match(bad.stdout, /FAIL .*FAIL  video-figure at line \d+: missing poster/s);
  const nf = cp.spawnSync('node', [cli, path.join(dir, 'absent.md')], { encoding: 'utf8' });
  assert.equal(nf.status, 2); assert.match(nf.stdout, /^NOT CHECKED/);
});
test('ffprobe, when present: a clip that is not H.264, or whose size differs from the figure, FAILS (skipped when ffprobe is not installed)', (t) => {
  if (cp.spawnSync('ffprobe', ['-version']).status !== 0 || cp.spawnSync('ffmpeg', ['-version']).status !== 0) return t.skip('NOT CHECKED: ffmpeg or ffprobe is not installed');
  const dir = assets(GOOD_FILES()); const d = path.join(dir, 'assets', 'images', SLUG);
  const mk = (out, codec, size) => cp.spawnSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', 'color=c=blue:s=' + size + ':r=10:d=1', '-c:v', codec, '-pix_fmt', 'yuv420p', '-an', path.join(d, out)]);
  assert.equal(mk('good.mp4', 'libx264', '640x360').status, 0); assert.equal(mk('mpeg.mp4', 'mpeg4', '640x360').status, 0);
  const rep = (src, w, h) => CM.check(REPORT([VIDEO({ src, webm: null, width: w, height: h })]), { assetDirs: [dir] });
  assert.equal(rep('good.mp4', '640', '360').status, 'PASS', rep('good.mp4', '640', '360').problems.join('|'));
  assert.ok(has(rep('mpeg.mp4', '640', '360'), /mpeg4, not H\.264/));
  assert.ok(has(rep('good.mp4', '1280', '720'), /is 640x360 but the figure says 1280x720/));
});
test('P4f ffprobe, when present: a 22 s clip FAILS, an 18 s clip warns, a 2 s clip warns, a clip with an audio track warns; a 10 s silent clip is clean (skipped without ffmpeg)', (t) => {
  if (cp.spawnSync('ffprobe', ['-version']).status !== 0 || cp.spawnSync('ffmpeg', ['-version']).status !== 0) return t.skip('NOT CHECKED: ffmpeg or ffprobe is not installed');
  const dir = assets(GOOD_FILES()); const d = path.join(dir, 'assets', 'images', SLUG);
  const mk = (out, secs, audio) => cp.spawnSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', 'color=c=blue:s=640x360:r=2:d=' + secs].concat(audio ? ['-f', 'lavfi', '-i', 'sine=d=' + secs, '-c:a', 'aac', '-shortest'] : ['-an'], ['-c:v', 'libx264', '-pix_fmt', 'yuv420p', path.join(d, out)]));
  for (const [f, secs, au] of [['s10.mp4', 10, false], ['s22.mp4', 22, false], ['s18.mp4', 18, false], ['s2.mp4', 2, false], ['aud.mp4', 8, true]]) assert.equal(mk(f, secs, au).status, 0, f);
  const rep = (src) => CM.check(REPORT([VIDEO({ src, webm: null, width: '640', height: '360', seconds: null })]), { assetDirs: [dir] });
  const ok = rep('s10.mp4'); assert.equal(ok.status, 'PASS', ok.problems.join('|')); assert.deepEqual(ok.warnings, []);
  const over = rep('s22.mp4'); assert.equal(over.status, 'FAIL'); assert.ok(has(over, /s22\.mp4 runs 22 s, over 20 s: an inline clip is 5 to 15 s/), over.problems.join('|'));
  assert.ok(rep('s18.mp4').warnings.some((x) => /s18\.mp4 runs 18 s, over the 15 s an inline clip should run/.test(x)));
  assert.ok(rep('s2.mp4').warnings.some((x) => /s2\.mp4 runs 2\.0 s, under the 5 s/.test(x)));
  assert.ok(rep('aud.mp4').warnings.some((x) => /aud\.mp4 carries an audio track/.test(x)));
  const WY = 'this demo is one continuous login flow that cannot be cut without losing the state it builds up';
  const pl = CM.check(REPORT([VIDEO({ src: 's22.mp4', webm: null, width: '640', height: '360', seconds: null, player: 'true', player_why: WY })]), { assetDirs: [dir] });
  assert.equal(pl.status, 'PASS', 'control: the same 22 s file as a full player is inside the player limit: ' + pl.problems.join('|'));
});
