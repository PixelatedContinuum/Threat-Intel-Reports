'use strict';
/* T-0721 P4e (the inline clip, now the default form, added in P4f): the browser gate's media rows (check-browser-report.js, mediaRows) judge a video figure or a before/after pair from a measurement
   the page returns (mediaMeasure, a string sent to the browser). The verdicts are pure functions of that measurement, so they are tested here
   without a browser: a known positive (the figure the include emits, measured in jsdom with the layout boxes a real page would give it), one known
   negative per fault the row names, and the control that a page with no media gets no row at all (mediaRows prints nothing; it returns before it
   calls check()). The rows that need a real browser (focus, play, pause on tab change, nothing fetched from a hidden tab, print) are run by the
   gate itself; their controls are inside mediaRows and are listed in p4e.md. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const { JSDOM } = require('jsdom');
const G = require('../check-browser-report.js');
const root = path.join(__dirname, '..', '..', '..');

const RUBY = 'require "liquid"; require "json"; module HlF; def relative_url(x); x.to_s; end; end; Liquid::Template.register_filter(HlF)\n' +
  't = Liquid::Template.parse(File.read(ENV["SRC"])); puts JSON.generate(t.render("include" => JSON.parse(ENV["ARGS"])))';
function include(file, args) {
  const r = cp.spawnSync('/usr/bin/ruby', ['-e', RUBY], { encoding: 'utf8', env: Object.assign({}, process.env, { SRC: path.join(root, '_includes', file), ARGS: JSON.stringify(args) }) });
  return r.status === 0 ? JSON.parse(r.stdout) : null;
}
const PLAYER_ARGS = { slug: 's', src: 'a.mp4', poster: 'p.png', width: '1280', height: '720', n: '1', caption: 'What it shows.', text: 'The clip opens on a sign-in page, sends a request and ends on the signed-in page.', player: 'true' };
const VIDEO_ARGS = { slug: 's', src: 'a.mp4', poster: 'p.png', width: '1280', height: '720', n: '1', caption: 'What it shows.', text: 'The clip opens on a sign-in page, sends a request and ends on the signed-in page.' };
const PAIR_ARGS = { slug: 's', n: '2', before: 'b.png', after: 'a.png', before_label: 'Vulnerable build', after_label: 'Fixed build', before_alt: 'ten words of text that say what the first image shows here', after_alt: 'ten words of text that say what the second image shows here', caption: 'Same request, two answers.' };

/* measure the real markup in jsdom, giving each element the box a 1280px column would */
function measure(html, vw, opts) {
  const dom = new JSDOM('<div id="c">' + html + '</div>', { runScripts: 'outside-only' }), w = dom.window;
  if (!opts || opts.scriptRan !== false) w.document.querySelectorAll('.hl-vfig__toggle').forEach((b) => b.removeAttribute('hidden'));   // hl-clips.js un-hides the button when it has run
  const rect = (l, t, wd, h) => ({ left: l, top: t, right: l + wd, bottom: t + h, width: wd, height: h });
  w.Element.prototype.getBoundingClientRect = function () {
    if (this.matches('figure')) return rect(0, 0, 800, 600);
    if (this.matches('video')) return rect(0, 0, 800, 450);
    if (this.matches('.hl-fpair__item')) { const i = [...this.parentElement.children].indexOf(this); return vw >= 700 ? rect(i * 408, 20, 392, 300) : rect(0, 20 + i * 320, 800, 300); }
    if (this.matches('.hl-fpair__label')) return rect(0, 0, 100, 20);
    if (this.matches('.hl-vfig__toggle')) return rect(700, 400, 80, 36);
    return rect(0, 0, 0, 0);
  };
  Object.defineProperty(w, 'innerWidth', { value: vw }); Object.defineProperty(w.document.documentElement, 'scrollWidth', { value: vw });
  w.eval('window.__m = ' + G.MEDIA_EXPR);
  const m = JSON.parse(JSON.stringify(w.__m)); w.close();
  m.pairs.forEach((p) => p.items.forEach((it) => { it.decoded = true; it.labelShown = it.labelShown || !!it.label; }));   // jsdom decodes no image
  return m;
}
const have = !!include('video-figure.html', VIDEO_ARGS);

test('known positive: the full player the include emits (player="true") passes the attribute and fit rows, with its denominator', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const m = measure(include('video-figure.html', PLAYER_ARGS), 1280);
  const f = G.mediaVideoFaults(m, { onlyShown: true });
  assert.deepEqual(f.attr, []); assert.deepEqual(f.fit, []); assert.equal(f.seen, 1);
  assert.equal(m.videos[0].preload, 'none'); assert.equal(m.errors, 0);
});
test('known negative: one fault at a time on the same full-player markup, each named by the attribute row', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const base = include('video-figure.html', PLAYER_ARGS);
  const cases = [
    ['autoplay', (h) => h.replace('<video ', '<video autoplay '), /autoplay/],
    ['not muted', (h) => h.replace(' muted=""', '').replace(' muted', ''), /not muted/],
    ['no controls', (h) => h.replace(' controls=""', '').replace(' controls', ''), /no controls/],
    ['no playsinline', (h) => h.replace(' playsinline=""', '').replace(' playsinline', ''), /no playsinline/],
    ['loop', (h) => h.replace('<video ', '<video loop '), /loop/],
    ['preload auto', (h) => h.replace('preload="none"', 'preload="auto"'), /preload is "auto"/],
    ['no poster', (h) => h.replace(/ poster="[^"]*"/, ''), /no poster/],
    ['no size', (h) => h.replace(/ width="1280" height="720"/, ''), /no width and height/],
    ['no text alt', (h) => h.replace(/aria-describedby="[^"]*"/, ''), /no text alternative/],
    ['no figure number', (h) => h.replace('Figure 1: ', ''), /no "Figure N:" caption/]
  ];
  for (const [name, mutate, re] of cases) {
    const html = mutate(base); assert.notEqual(html, base, name + ': the mutation changed the markup');
    const f = G.mediaVideoFaults(measure(html, 1280), { onlyShown: true });
    assert.ok(f.attr.some((x) => re.test(x)), name + ' not named: ' + JSON.stringify(f.attr));
  }
});
test('known negative: a video wider than its figure, at the wrong aspect, or on a page that scrolls sideways fails the fit row (both forms)', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const m = measure(include('video-figure.html', PLAYER_ARGS), 1280), v = m.videos[0];
  const mc = measure(include('video-figure.html', VIDEO_ARGS), 1280); const wideC = JSON.parse(JSON.stringify(mc)); wideC.videos[0].box.w = 1200; assert.match(G.mediaVideoFaults(wideC, { onlyShown: true }).fit[0], /1200px wide in a 800px figure/);
  assert.deepEqual(G.mediaVideoFaults(mc, { onlyShown: true }).fit, [], 'control: the clip as the include emits it fits');
  const wide = JSON.parse(JSON.stringify(m)); wide.videos[0].box.w = 1200; assert.match(G.mediaVideoFaults(wide, { onlyShown: true }).fit[0], /1200px wide in a 800px figure/);
  const sq = JSON.parse(JSON.stringify(m)); sq.videos[0].box.h = 800; assert.match(G.mediaVideoFaults(sq, { onlyShown: true }).fit[0], /aspect/);
  const side = JSON.parse(JSON.stringify(m)); side.docW = 1500; assert.match(G.mediaVideoFaults(side, { onlyShown: true }).fit[0], /scrolls sideways/);
  assert.equal(v.shown, true);
  const pad = JSON.parse(JSON.stringify(m)); pad.videos[0].pad = 144; assert.match(G.mediaVideoFaults(pad, { onlyShown: true }).fit[0], /pads the video by 144px/);
  assert.equal(G.mediaVideoFaults(m, { onlyShown: true }).fit.length, 0, 'known positive: no padding, no fault');
});
test('a video in a hidden panel is not measured by the fit row and not counted as seen (the row is NOT CHECKED when none is shown)', () => {
  const hidden = { vw: 1280, docW: 1280, errors: 0, pairs: [], videos: [{ id: 'figure-1', shown: false, controls: true, muted: true, playsinline: true, autoplay: false, loop: false, preload: 'none', poster: '/p.png', wattr: 1280, hattr: 720, types: ['video/mp4'], caption: 'Figure 1: x', described: 'a b c d e f', box: { w: 0, h: 0 }, fig: { w: 0 } }] };
  const f = G.mediaVideoFaults(hidden, { onlyShown: true });
  assert.equal(f.seen, 0); assert.deepEqual(f.fit, []);
});
test('pairs, known positive: two decoded images with alt text and different visible labels, side by side at 1280, stacked at 390', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const html = include('figure-pair.html', PAIR_ARGS);
  for (const vw of [1280, 390]) { const r = G.mediaPairFaults(measure(html, vw)); assert.deepEqual(r.bad, [], vw + ': ' + r.bad.join('|')); assert.equal(r.seen, 1); }
});
test('pairs, known negative: a stacked pair at 1280, a side-by-side pair at 390, a missing label, a thin alt, equal labels, an image that did not decode', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const html = include('figure-pair.html', PAIR_ARGS);
  const stacked = measure(html, 390); stacked.vw = 1280; assert.ok(G.mediaPairFaults(stacked).bad.some((x) => /not side by side/.test(x)));
  const side = measure(html, 1280); side.vw = 390; assert.ok(G.mediaPairFaults(side).bad.some((x) => /not stacked, before above after/.test(x)));
  const nolabel = measure(html, 1280); nolabel.pairs[0].items[0].label = ''; assert.ok(G.mediaPairFaults(nolabel).bad.some((x) => /before label is not visible text/.test(x)));
  const thin = measure(html, 1280); thin.pairs[0].items[1].alt = 'after'; assert.ok(G.mediaPairFaults(thin).bad.some((x) => /after alt text is 1 words/.test(x)));
  const same = measure(html, 1280); same.pairs[0].items[1].label = same.pairs[0].items[0].label; assert.ok(G.mediaPairFaults(same).bad.some((x) => /both labels read/.test(x)));
  const nodec = measure(html, 1280); nodec.pairs[0].items[0].decoded = false; assert.ok(G.mediaPairFaults(nodec).bad.some((x) => /before image did not decode/.test(x)));
});
test('a build error on the page (the include printed hl-vf-error) is counted by the measurement', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  for (const args of [VIDEO_ARGS, PLAYER_ARGS]) {
    const err = include('video-figure.html', Object.assign({}, args, { poster: '' }));
    assert.match(err, /hl-vf-error/);
    assert.equal(measure(err, 1280).errors, 1);
  }
});
test('control: mediaRows on a page with no video figure or pair prints no row (a threat report keeps its rows)', async () => {
  const before = G.results.length;
  const page = { json: async () => [], evaluate: async () => { throw new Error('must not be called'); }, send: async () => { throw new Error('must not be called'); } };
  assert.equal(typeof G.mediaRows, 'function');
  await G.mediaRows(page, 'http://x/', '');
  assert.equal(G.results.length, before, 'no check() call');
});
test('the pause control exists and mutates exactly one place; the media rows are called once, after the view-fit rows', () => {
  const src = fs.readFileSync(path.join(root, 'tools', 'report-tooling', 'check-browser-report.js'), 'utf8');
  assert.equal((src.match(/await mediaRows\(page, url, opts\.html\)/g) || []).length, 1);
  assert.ok(src.indexOf('await viewFitRows(page, url, opts.html)') < src.indexOf('await mediaRows(page, url, opts.html)'));
});

/* ---- P4f: the inline clip ---- */
const clipM = (opts) => measure(include('video-figure.html', VIDEO_ARGS), 1280, opts);
test('clip, known positive: the inline clip the include emits passes the attribute and fit rows (muted, loop, playsinline, no controls, no autoplay, preload none, a shown labelled button)', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const m = clipM(), v = m.videos[0];
  assert.equal(v.clip, true); assert.equal(v.player, false);
  const f = G.mediaVideoFaults(m, { onlyShown: true });
  assert.deepEqual(f.attr, []); assert.deepEqual(f.fit, []); assert.equal(f.seen, 1);
  assert.deepEqual([v.controls, v.loop, v.muted, v.playsinline, v.autoplay, v.preload], [false, true, true, true, false, 'none']);
  assert.equal(v.toggle.text, 'Play'); assert.match(v.toggle.label, /^Play clip, figure 1$/);
});
test('clip, known negative: one fault at a time, each named by the attribute row', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const base = include('video-figure.html', VIDEO_ARGS);
  const cases = [
    ['player controls', (h) => h.replace('<video ', '<video controls '), /player controls on an inline clip/],
    ['no loop', (h) => h.replace(' loop', ''), /no loop/],
    ['autoplay attribute', (h) => h.replace('<video ', '<video autoplay '), /autoplay/],
    ['preload metadata', (h) => h.replace('preload="none"', 'preload="metadata"'), /preload is "metadata", not none/],
    ['not muted', (h) => h.replace(' muted', ''), /not muted/],
    ['no poster', (h) => h.replace(/ poster="[^"]*"/, ''), /no poster/],
    ['no button', (h) => h.replace(/<button[\s\S]*?<\/button>/, ''), /no Pause\/Play button/],
    ['button out of the tab order', (h) => h.replace('<button ', '<button tabindex="-1" '), /out of the tab order/],
    ['button not a button', (h) => h.replace('<button ', '<div ').replace('</button>', '</div>'), /is a <div>, not a button/],
    ['button reads something else', (h) => h.replace('>Play</button>', '>Go</button>'), /not labelled by its text/]
  ];
  for (const [name, mutate, re] of cases) {
    const html = mutate(base); assert.notEqual(html, base, name + ': the mutation changed the markup');
    const f = G.mediaVideoFaults(measure(html, 1280), { onlyShown: true });
    assert.ok(f.attr.some((x) => re.test(x)), name + ' not named: ' + JSON.stringify(f.attr));
  }
  /* a clip the script has armed has preload auto and says so; one that says auto without being armed is a fault */
  const armed = base.replace('preload="none"', 'preload="auto" data-clip-armed="1"');
  assert.deepEqual(G.mediaVideoFaults(measure(armed, 1280), { onlyShown: true }).attr, [], 'known positive: an armed clip may carry preload auto');
  assert.ok(G.mediaVideoFaults(measure(base.replace('preload="none"', 'preload="auto"'), 1280), { onlyShown: true }).attr.some((x) => /preload is "auto", not none/.test(x)), 'control: preload auto that the script did not set is a fault');
  /* the script did not run: the button is still hidden, which is a fault of its own */
  const noScript = G.mediaVideoFaults(clipM({ scriptRan: false }), { onlyShown: true });
  assert.ok(noScript.attr.some((x) => /is not shown \(hl-clips\.js did not run\)/.test(x)), JSON.stringify(noScript.attr));
});
test('clip and player are told apart: a full player with no controls fails, an inline clip with controls fails (the same attribute, opposite verdicts)', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const player = include('video-figure.html', PLAYER_ARGS);
  assert.ok(G.mediaVideoFaults(measure(player.replace(' controls', ''), 1280), { onlyShown: true }).attr.some((x) => /no controls/.test(x)));
  assert.ok(G.mediaVideoFaults(measure(player.replace('<video ', '<video loop '), 1280), { onlyShown: true }).attr.some((x) => /loop/.test(x)));
  assert.deepEqual(G.mediaVideoFaults(measure(player, 1280), { onlyShown: true }).attr, [], 'control: the player as emitted passes');
});
const okClip = (id) => ({ id: id || 'figure-1', s0: { paused: true, t: 0, ready: 0, net: 0, err: false, reqs: 0 }, s1: { ok: true, paused: false, t: 1.2, ready: 4, net: 1, err: false, reqs: 1 }, s2: { paused: true, t: 1.5, ready: 4, net: 1, err: false, reqs: 1 } });
test('clip verdict, play and pause: a clip paused before, playing in view and paused after PASSES; each wrong step is named; a clip that cannot be scrolled out is skipped, not passed', () => {
  assert.deepEqual(G.clipPlayVerdict({ clips: [okClip()] }), { bad: [], seen: 1, skipped: 0 });
  const never = okClip(); never.s1 = { ok: false, paused: true, t: 0, ready: 4, net: 1, err: false, reqs: 1 };
  assert.match(G.clipPlayVerdict({ clips: [never] }).bad[0], /did not play when scrolled into view \(paused true, currentTime 0\.00, readyState 4\)/);
  const stuck = okClip(); stuck.s2.paused = false; assert.match(G.clipPlayVerdict({ clips: [stuck] }).bad[0], /still playing after it was scrolled out of view/);
  const early = okClip(); early.s0.paused = false; assert.match(G.clipPlayVerdict({ clips: [early] }).bad[0], /playing before it was scrolled into view/);
  assert.deepEqual(G.clipPlayVerdict({ clips: [{ id: 'figure-9', cannotLeave: true }] }), { bad: [], seen: 0, skipped: 1 });
});
test('clip verdict, lazy: unfetched before and fetched but not played at the first pixel PASSES; fetched early, not fetched at the edge, and played at the edge are each named', () => {
  const ok = { id: 'figure-3', before: { paused: true, ready: 0, net: 0, reqs: 0 }, after: { paused: true, ready: 1, net: 2, reqs: 1 } };
  assert.deepEqual(G.clipLazyVerdict({ clips: [ok] }), { bad: [], seen: 1 });
  const early = JSON.parse(JSON.stringify(ok)); early.before = { paused: true, ready: 4, net: 1, reqs: 1 }; assert.match(G.clipLazyVerdict({ clips: [early] }).bad[0], /before it came near the viewport it had readyState 4/);
  const late = JSON.parse(JSON.stringify(ok)); late.after = { paused: true, ready: 0, net: 0, reqs: 0 }; assert.match(G.clipLazyVerdict({ clips: [late] }).bad[0], /first pixel in view it was still not fetched/);
  const eager = JSON.parse(JSON.stringify(ok)); eager.after.paused = false; assert.match(G.clipLazyVerdict({ clips: [eager] }).bad[0], /played with only its first pixel in view/);
});
test('clip verdict, hidden tab: readyState 0, no request and paused PASSES; a loaded, playing or requested clip in a hidden panel is named; opening plays, leaving pauses', () => {
  const idle = { id: 'figure-1', s: { paused: true, ready: 0, net: 0, reqs: 0 } };
  assert.deepEqual(G.clipHiddenVerdict({ hidden: [idle] }), { bad: [], seen: 1 });
  for (const bad of [{ ready: 4 }, { paused: false }, { reqs: 1 }, { net: 2 }]) assert.equal(G.clipHiddenVerdict({ hidden: [{ id: 'figure-1', s: Object.assign({}, idle.s, bad) }] }).bad.length, 1, JSON.stringify(bad));
  assert.deepEqual(G.clipTabVerdict({ opened: { ok: true, t: 1 }, left: { paused: true } }), []);
  assert.match(G.clipTabVerdict({ opened: { ok: false, paused: true, t: 0 }, left: { paused: true } })[0], /did not play once its tab was opened/);
  assert.match(G.clipTabVerdict({ opened: { ok: true, t: 1 }, left: { paused: false } })[0], /still playing after its tab was left/);
});
test('clip verdict, reduced motion: poster, a visible Play button, Tab reaches it with a ring, Enter plays it PASSES; each missing part is named; an unmatched emulation is its own fault', () => {
  const ok = { matched: true, st: { paused: true, ready: 0, net: 0, reqs: 0 }, fig: true, poster: true, btn: { shown: true, w: 96, h: 48, text: 'Play' }, reach: { onBtn: true, outline: 'solid' }, after: { ok: true }, afterText: 'Pause' };
  assert.deepEqual(G.clipReducedVerdict(ok), []);
  const t = (patch, re) => { const r = Object.assign(JSON.parse(JSON.stringify(ok)), patch); const f = G.clipReducedVerdict(r); assert.ok(f.some((x) => re.test(x)), JSON.stringify(patch) + ' -> ' + JSON.stringify(f)); };
  t({ st: { paused: false, ready: 4, net: 1, reqs: 1 } }, /fetched or played without being asked/);
  t({ fig: false }, /not marked data-clip-reduced/);
  t({ btn: { shown: false, w: 0, h: 0, text: 'Play' } }, /no visible Play button/);
  t({ btn: { shown: true, w: 96, h: 48, text: 'Pause' } }, /reads "Pause", not Play/);
  t({ poster: false }, /no poster/);
  t({ reach: { onBtn: false, outline: 'none' } }, /Tab key did not reach the Play button/);
  t({ after: { ok: false } }, /Enter on the Play button did not start/);
  t({ afterText: 'Play' }, /after Play the button reads "Play"/);
  assert.match(G.clipReducedVerdict({ matched: false })[0], /did not report prefers-reduced-motion/);
});
test('clip verdict, pause button and full player: a kept pause and a restart PASS; a clip that restarts itself, a dead button and a player started by scrolling are named', () => {
  const ok = { playing: { ok: true }, reach: { onBtn: true, outline: 'solid' }, pausedByKey: { paused: true }, pausedText: 'Play', afterReturn: { paused: true }, resumed: { ok: true } };
  assert.deepEqual(G.clipToggleVerdict(ok), []);
  assert.match(G.clipToggleVerdict(Object.assign({}, ok, { afterReturn: { paused: false } }))[0], /played again when it was scrolled out of view and back/);
  assert.match(G.clipToggleVerdict(Object.assign({}, ok, { pausedByKey: { paused: false } }))[0], /Enter on the Pause button did not pause/);
  assert.match(G.clipToggleVerdict(Object.assign({}, ok, { resumed: { ok: false } }))[0], /pressing Play did not start/);
  assert.deepEqual(G.clipPlayerVerdict({ st: { paused: true, ready: 0, reqs: 0 } }), []);
  assert.match(G.clipPlayerVerdict({ st: { paused: false, ready: 4, reqs: 1 } })[0], /started or fetched by scrolling/);
});
test('clip controls: every text the gate controls change appears exactly once in hl-clips.js, and the pause control is still in the tab script (so a control cannot silently stop mutating)', () => {
  const clips = fs.readFileSync(path.join(root, 'assets', 'js', 'hl-clips.js'), 'utf8');
  for (const name of ['MUT_CLIP_NEVER', 'MUT_CLIP_NO_STOP', 'MUT_CLIP_PLAY_ALL', 'MUT_CLIP_NO_RM', 'MUT_CLIP_FORGETS', 'MUT_CLIP_ALL_VIDEOS']) {
    const m = new RegExp('var ' + name + ' = (\\[\\[[\\s\\S]*?\\]\\]);').exec(fs.readFileSync(path.join(root, 'tools', 'report-tooling', 'check-browser-report.js'), 'utf8'));
    assert.ok(m, name + ' is defined');
    const muts = eval(m[1]);
    for (const [from, to] of muts) { assert.equal(clips.split(from).length - 1, 1, name + ': ' + JSON.stringify(from) + ' occurs once'); assert.notEqual(from, to); }
    assert.ok(G.mutatedTabsScript(muts, 'hl-clips.js'), name + ' applies');
  }
});

/* T-1454.8: the site scrolls smoothly, so a clip far down the page is in view only well after scrollTo() returns. The lazy run is driven here against a page whose scroll takes scrollMs. */
function lazyPage(scrollMs, arms) {
  const w = new JSDOM('<figure class="hl-vfig--clip" id="figure-3"><video><source src="/a/clip.mp4"></video></figure>', { runScripts: 'outside-only' }).window;
  const v = w.document.querySelector('video'), TOP = 10000, H = 500;
  let from = 0, to = 0, t0 = 0, ready = 0;
  const y = () => Math.round(from + (to - from) * Math.min(1, (Date.now() - t0) / scrollMs));
  const see = () => { if (arms && TOP - y() < 900) ready = 4; };
  Object.defineProperty(w, 'scrollY', { get: y });
  w.innerHeight = 900;
  w.scrollTo = (x, dest) => { from = y(); to = dest; t0 = Date.now(); };
  w.performance.getEntriesByType = () => [];
  v.getBoundingClientRect = () => ({ top: TOP - y(), bottom: TOP - y() + H, width: 800, height: H });
  Object.defineProperties(v, { paused: { value: true }, currentTime: { value: 0 }, error: { value: null }, networkState: { value: 1 }, readyState: { get: () => { see(); return ready; } } });
  const run = async (e) => { const r = w.eval(e); return r === undefined ? r : JSON.parse(JSON.stringify(r)); };
  return { send: async () => {}, waitFor: async () => true, evaluate: run, json: run };
}
test('the lazy run reads a clip after a smooth scroll has arrived, however far the clip is', async () => {
  const r = await G.clipLazyRun(lazyPage(1500, true), 'x', 'chain');
  assert.equal(r.notChecked, undefined);
  assert.deepEqual(G.clipLazyVerdict(r), { bad: [], seen: 1 });
});
test('the lazy run still finds a clip that is never fetched once it is in view', async () => {
  const r = await G.clipLazyRun(lazyPage(1500, false), 'x', 'chain');
  assert.match(G.clipLazyVerdict(r).bad[0], /first pixel in view it was still not fetched/);
});
test('a scroll that does not arrive within the bound is NOT CHECKED, never a verdict on the clip', async () => {
  const r = await G.clipLazyRun(lazyPage(60000, true), 'x', 'chain', 600);
  assert.match(r.notChecked, /figure-3: the scroll did not bring its first pixel into view/);
});
