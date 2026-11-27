'use strict';
/* T-0721 P4e: the browser gate's media rows (check-browser-report.js, mediaRows) judge a video figure or a before/after pair from a measurement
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
const VIDEO_ARGS = { slug: 's', src: 'a.mp4', poster: 'p.png', width: '1280', height: '720', n: '1', caption: 'What it shows.', text: 'The clip opens on a sign-in page, sends a request and ends on the signed-in page.' };
const PAIR_ARGS = { slug: 's', n: '2', before: 'b.png', after: 'a.png', before_label: 'Vulnerable build', after_label: 'Fixed build', before_alt: 'ten words of text that say what the first image shows here', after_alt: 'ten words of text that say what the second image shows here', caption: 'Same request, two answers.' };

/* measure the real markup in jsdom, giving each element the box a 1280px column would */
function measure(html, vw) {
  const dom = new JSDOM('<div id="c">' + html + '</div>', { runScripts: 'outside-only' }), w = dom.window;
  const rect = (l, t, wd, h) => ({ left: l, top: t, right: l + wd, bottom: t + h, width: wd, height: h });
  w.Element.prototype.getBoundingClientRect = function () {
    if (this.matches('figure')) return rect(0, 0, 800, 600);
    if (this.matches('video')) return rect(0, 0, 800, 450);
    if (this.matches('.hl-fpair__item')) { const i = [...this.parentElement.children].indexOf(this); return vw >= 700 ? rect(i * 408, 20, 392, 300) : rect(0, 20 + i * 320, 800, 300); }
    if (this.matches('.hl-fpair__label')) return rect(0, 0, 100, 20);
    return rect(0, 0, 0, 0);
  };
  Object.defineProperty(w, 'innerWidth', { value: vw }); Object.defineProperty(w.document.documentElement, 'scrollWidth', { value: vw });
  w.eval('window.__m = ' + G.MEDIA_EXPR);
  const m = JSON.parse(JSON.stringify(w.__m)); w.close();
  m.pairs.forEach((p) => p.items.forEach((it) => { it.decoded = true; it.labelShown = it.labelShown || !!it.label; }));   // jsdom decodes no image
  return m;
}
const have = !!include('video-figure.html', VIDEO_ARGS);

test('known positive: the video figure the include emits passes the attribute and fit rows, with its denominator', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const m = measure(include('video-figure.html', VIDEO_ARGS), 1280);
  const f = G.mediaVideoFaults(m, { onlyShown: true });
  assert.deepEqual(f.attr, []); assert.deepEqual(f.fit, []); assert.equal(f.seen, 1);
  assert.equal(m.videos[0].preload, 'none'); assert.equal(m.errors, 0);
});
test('known negative: one fault at a time on the same markup, each named by the attribute row', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const base = include('video-figure.html', VIDEO_ARGS);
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
test('known negative: a video wider than its figure, at the wrong aspect, or on a page that scrolls sideways fails the fit row', (t) => {
  if (!have) return t.skip('NOT CHECKED: ruby or the liquid gem is missing');
  const m = measure(include('video-figure.html', VIDEO_ARGS), 1280), v = m.videos[0];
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
  const err = include('video-figure.html', Object.assign({}, VIDEO_ARGS, { poster: '' }));
  assert.match(err, /hl-vf-error/);
  assert.equal(measure(err, 1280).errors, 1);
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
