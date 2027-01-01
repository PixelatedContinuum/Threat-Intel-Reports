/* T-0899.1 P1 (R6-05): the gate's shared helpers have one definition each: pressEnter, the node-side colour parser, and the
   once-per-run read of _data/misp_events.yml. */
'use strict';
var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var G = require('../check-browser-report.js');
var CDP = require('../lib/cdp.js');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'check-browser-report.js'), 'utf8');

test('pressEnter is defined once; Enter is keyDown with its text, then keyUp, then 150 ms', async (t) => {
  assert.equal(SOURCE.match(/function pressEnter\b/g).length, 1);
  var sent = [];
  t.mock.method(CDP, 'sleep', async (ms) => { sent.push(['sleep', ms]); });
  await G.pressEnter({ send: async (method, params) => { sent.push([method, JSON.parse(JSON.stringify(params))]); } });
  var key = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
  assert.deepStrictEqual(sent, [
    ['Input.dispatchKeyEvent', Object.assign({ type: 'keyDown', text: '\r' }, key)],
    ['Input.dispatchKeyEvent', Object.assign({ type: 'keyUp' }, key)],
    ['sleep', 150]
  ]);
});

test('cssRgb reads {r,g,b,a} from both serialisations; rgbaOf is the same reading, whole strings only', () => {
  assert.deepStrictEqual(G.cssRgb('rgb(1, 2, 3)'), { r: 1, g: 2, b: 3, a: 1 });
  assert.deepStrictEqual(G.cssRgb('rgba(1, 2, 3, 0.5)'), { r: 1, g: 2, b: 3, a: 0.5 });
  assert.deepStrictEqual(G.cssRgb('rgb(1 2 3 / 50%)'), { r: 1, g: 2, b: 3, a: 0.5 });
  assert.deepStrictEqual(G.cssRgb('color(srgb 1 0 0.2 / 25%)'), { r: 255, g: 0, b: 51, a: 0.25 });
  for (var whole of ['rgb(1, 2, 3)', 'color(srgb 1 0 0.2)']) assert.deepStrictEqual(G.rgbaOf(whole), G.cssRgb(whole));
  /* a string that only starts as a colour: the channels are read, the whole-string reading refuses it */
  for (var cut of ['rgb(1, 2, 3', 'rgb(1, 2, 3) none', 'color(srgb 1 0 0.2 / none)']) {
    assert.equal(G.cssRgb(cut).a, null, cut);
    assert.equal(G.rgbaOf(cut), null, cut);
  }
  for (var bad of ['', 'red', ' rgb(1, 2, 3)', null, undefined]) {
    assert.equal(G.cssRgb(bad), null, String(bad));
    assert.equal(G.rgbaOf(bad), null, String(bad));
  }
});

test('mispEventFor reads an unchanged file once, a changed or another file again, and an unreadable one as unknown', (t) => {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'misp-memo-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  var yml = (url) => 'events:\n  - report_url: /reports/x/\n    event_url: ' + url + '\n';
  var one = path.join(dir, 'one.yml'), two = path.join(dir, 'two.yml');
  fs.writeFileSync(one, yml('https://example.invalid/1'));
  fs.writeFileSync(two, yml('https://example.invalid/2'));
  var reads = t.mock.method(fs, 'readFileSync');

  assert.equal(G.mispEventFor('/reports/x/', one), 'https://example.invalid/1');
  assert.equal(G.mispEventFor('/reports/x/', one), 'https://example.invalid/1');
  assert.equal(G.mispEventFor('/reports/none/', one), null);
  assert.equal(reads.mock.callCount(), 1);

  assert.equal(G.mispEventFor('/reports/x/', two), 'https://example.invalid/2');
  assert.equal(reads.mock.callCount(), 2);

  fs.writeFileSync(two, yml('https://example.invalid/changed'));
  assert.equal(G.mispEventFor('/reports/x/', two), 'https://example.invalid/changed');
  assert.equal(reads.mock.callCount(), 3);

  assert.equal(G.mispEventFor('/reports/x/', path.join(dir, 'absent.yml')), undefined);
  assert.equal(G.mispEventFor('/reports/x/', dir), undefined, 'the path can be stat-ed but not read');
  fs.writeFileSync(two, 'events: [unclosed\n');
  assert.equal(G.mispEventFor('/reports/x/', two), undefined);
  assert.equal(G.mispEventFor('/reports/x/', two), undefined, 'a failed parse is not remembered as an answer');
});
