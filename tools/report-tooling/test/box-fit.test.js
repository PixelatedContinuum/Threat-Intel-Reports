'use strict';
/* T-0500.1.9.1: the box-fit rows of the browser gate (lib/box-fit.js, boxFitRows in check-browser-report.js) and the CSS fixes they
   found. jsdom has no layout, so the in-page expression is run over a page whose boxes are DECLARED (data-box="left,top,right,bottom",
   data-cw/ch/sw/sh for client and scroll sizes): the expression's own logic is real, the geometry is stipulated. A live browser run of the
   same expression is the gate itself, with its three controls. */
const { test } = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const { JSDOM } = require('jsdom');
const B = require('../lib/box-fit.js');
const G = require('../check-browser-report.js');
const SITE = path.join(__dirname, '../../..');
const CSS = fs.readFileSync(path.join(SITE, 'assets/css/hl-report-tabs.css'), 'utf8');

function layout(html) {
  const dom = new JSDOM('<body><div class="hl-report-page" data-box="0,0,400,2000">' + html + '</div></body>', { runScripts: 'outside-only' });
  const w = dom.window, E = w.Element.prototype, num = (el, k, d) => { const v = el.getAttribute(k); return v === null ? d : Number(v); };
  const box = (el) => { const v = el.getAttribute('data-box'); return v ? v.split(',').map(Number) : null; };
  E.getBoundingClientRect = function () { const b = box(this) || [0, 0, 0, 0]; return { left: b[0], top: b[1], right: b[2], bottom: b[3], width: b[2] - b[0], height: b[3] - b[1] }; };
  E.getClientRects = function () { return box(this) ? [this.getBoundingClientRect()] : []; };
  const def = (name, key, f) => Object.defineProperty(E, name, { configurable: true, get() { const b = box(this); return b ? num(this, key, f(b)) : 0; } });
  def('clientWidth', 'data-cw', b => b[2] - b[0]); def('clientHeight', 'data-ch', b => b[3] - b[1]);
  def('scrollWidth', 'data-sw', b => b[2] - b[0]); def('scrollHeight', 'data-sh', b => b[3] - b[1]);
  /* a text run lies where its parent element's declared box is */
  w.Range.prototype.getClientRects = function () { const n = this.startContainer, el = n.nodeType === 3 ? n.parentElement : n; return box(el) ? [el.getBoundingClientRect()] : []; };
  const real = w.getComputedStyle.bind(w);
  /* jsdom's cascade is partial (no text-overflow, a bare overflow shorthand), so a box may also declare data-cs='{"overflowX":"hidden",...}', laid over what jsdom computes */
  const PROPS = ['backgroundColor', 'backgroundImage', 'boxShadow', 'display', 'position', 'visibility', 'overflowX', 'overflowY', 'textOverflow', 'whiteSpace', 'webkitLineClamp', 'lineClamp', 'marginLeft', 'marginRight', 'marginTop', 'marginBottom',
    'borderLeftWidth', 'borderRightWidth', 'borderTopWidth', 'borderBottomWidth', 'borderLeftStyle', 'borderRightStyle', 'borderTopStyle', 'borderBottomStyle',
    'borderLeftColor', 'borderRightColor', 'borderTopColor', 'borderBottomColor'];
  w.getComputedStyle = (el, pe) => {
    if (pe) return { content: 'none' };
    const r = real(el), o = {};
    PROPS.forEach(k => { o[k] = r[k]; });
    o.overflowX = o.overflowX || 'visible'; o.overflowY = o.overflowY || 'visible';
    return Object.assign(o, JSON.parse(el.getAttribute('data-cs') || '{}'));
  };
  return { w, run: (opt) => JSON.parse(JSON.stringify(w.eval(opt ? B.exprFor('.hl-report-page', opt) : B.EXPR))), close: () => w.close() };
}
const kinds = (m, key) => m[key].map(f => f.kind + ':' + f.sig);

test('the expression compiles and, on a page with no layout (jsdom), measures nothing and says NOT CHECKED, never a pass', () => {
  const dom = new JSDOM('<div class="hl-report-page"><p>x</p></div>', { runScripts: 'outside-only' });
  const m = JSON.parse(JSON.stringify(dom.window.eval(B.EXPR)));
  assert.equal(m.measured, 0);
  const v = B.verdict([Object.assign({ label: 'x' }, m)], 'hang');
  assert.equal(v.notChecked, true); assert.equal(v.ok, false);
  assert.equal(B.verdict([], 'bar').notChecked, true);
});
test('a page without .hl-report-page is not measured', () => {
  const dom = new JSDOM('<p>x</p>', { runScripts: 'outside-only' });
  assert.match(JSON.parse(JSON.stringify(dom.window.eval(B.EXPR))).notChecked, /no \.hl-report-page/);
});
test('a card whose children lie inside it has no hang-out and no short bar', () => {
  const f = layout('<div class="card" data-box="10,10,390,150" style="border-left:3px solid #f00"><p data-box="20,20,380,60">a</p><p data-box="20,70,380,140">b</p></div>');
  try { const m = f.run(); assert.ok(m.measured >= 3); assert.deepEqual(m.hang, []); assert.deepEqual(m.bars, []); assert.equal(m.barsMeasured, 1); } finally { f.close(); }
});
test('a child outside its parent is a hang-out on the side it leaves by; 1px is tolerated, 1.5px is not', () => {
  const f = layout('<div class="card" data-box="10,10,200,100"><p data-box="20,20,200.9,60">in</p><p class="out" data-box="20,60,260,90">out</p></div>');
  try { const m = f.run(); assert.deepEqual(kinds(m, 'hang'), ['out-of-parent:p.out']); assert.equal(m.hang[0].side, 'right'); assert.equal(m.hang[0].by, 60); } finally { f.close(); }
  const g = layout('<div class="card" data-box="10,10,200,100"><p class="t" data-box="20,20,201.5,60">x</p></div>');
  try { assert.deepEqual(kinds(g.run(), 'hang'), ['out-of-parent:p.t']); } finally { g.close(); }
});
test('a box whose content is wider or taller than it is a spill; 2px of line-box leading is not; a scroller is excluded and counted', () => {
  const f = layout('<div class="a" data-box="0,0,100,50" data-sw="250"><span data-box="0,0,250,20">a long line</span></div>' +
    '<div class="b" data-box="0,60,100,110" data-sh="130"><span data-box="0,60,100,190">a tall block</span></div>' +
    '<div class="lead" data-box="0,120,100,170" data-sh="52"><span data-box="0,120,100,171">text</span></div>' +
    '<div class="scroll" data-box="0,180,100,230" data-sw="900" data-cs="{&quot;overflowX&quot;:&quot;auto&quot;}"></div>');
  try {
    const m = f.run();
    assert.deepEqual(kinds(m, 'hang').filter(k => /^spill/.test(k)).sort(), ['spill-x:div.a', 'spill-y:div.b']);
    assert.equal(m.excluded['scroll container'], 1); assert.equal(m.scrollers, 1);
  } finally { f.close(); }
});
test('ellipsis truncation is excluded and counted, and a hidden clip without an ellipsis is a fault', () => {
  const f = layout('<span class="e" data-cs="{&quot;display&quot;:&quot;block&quot;,&quot;overflowX&quot;:&quot;hidden&quot;,&quot;textOverflow&quot;:&quot;ellipsis&quot;,&quot;whiteSpace&quot;:&quot;nowrap&quot;}" data-box="0,0,100,20" data-sw="300"></span>' +
    '<div class="c" data-cs="{&quot;overflowX&quot;:&quot;hidden&quot;}" data-box="0,30,100,50" data-sw="300"></div>');
  try { const m = f.run(); assert.deepEqual(kinds(m, 'hang'), ['clipped-x:div.c']); assert.equal(m.excluded.ellipsis, 1); } finally { f.close(); }
});
test('a line-clamped box (overflow hidden, line-clamp 2) is excluded and counted; the same box without a clamp is a clipped-y fault', () => {
  const f = layout('<span class="t" data-cs="{&quot;display&quot;:&quot;block&quot;,&quot;overflowY&quot;:&quot;hidden&quot;,&quot;webkitLineClamp&quot;:&quot;2&quot;}" data-box="0,0,100,38" data-sh="57"></span>' +
    '<span class="u" data-cs="{&quot;display&quot;:&quot;block&quot;,&quot;overflowY&quot;:&quot;hidden&quot;,&quot;webkitLineClamp&quot;:&quot;none&quot;}" data-box="0,50,100,88" data-sh="57"></span>');
  try { const m = f.run(); assert.deepEqual(kinds(m, 'hang'), ['clipped-y:span.u']); assert.equal(m.excluded['line clamp'], 1); } finally { f.close(); }
});
test('an unpainted hit area that overhangs its heading is excluded and counted; the same box with a background is a fault', () => {
  const f = layout('<h3 class="h" data-box="0,0,300,40" data-sh="50" style="border-top:1px solid #333"><span data-box="0,10,100,30">Title</span><a class="perma" data-box="100,5,144,49"><span data-box="112,14,128,32">§</span></a></h3>');
  try { const m = f.run(); assert.deepEqual(m.hang, []); assert.equal(m.excluded['unpainted overhang'], 1); } finally { f.close(); }
  const g = layout('<h3 class="h" data-box="0,0,300,40" data-sh="50"><span data-box="0,10,100,30">Title</span><a class="perma" data-cs="{&quot;backgroundColor&quot;:&quot;rgb(40, 40, 40)&quot;}" data-box="100,5,144,49"><span data-box="112,14,128,32">§</span></a></h3>');
  try { const m = g.run(); assert.deepEqual(kinds(m, 'hang').sort(), ['out-of-parent:a.perma', 'spill-y:h3.h']); } finally { g.close(); }
});
test('an unpainted wrapper whose descendant scrolls or clips is judged by that descendant\'s box, not by the text beyond it', () => {
  const f = layout('<section class="wrap" data-box="0,0,300,100"><div class="scroll" data-cs="{&quot;overflowX&quot;:&quot;auto&quot;}" data-box="0,0,300,100" data-sw="900"><span data-box="0,0,900,20">a very wide table row</span></div>' +
    '<span class="cut" data-cs="{&quot;display&quot;:&quot;block&quot;,&quot;overflowX&quot;:&quot;hidden&quot;,&quot;textOverflow&quot;:&quot;ellipsis&quot;,&quot;whiteSpace&quot;:&quot;nowrap&quot;}" data-box="0,60,300,80" data-sw="700"><span data-box="0,60,700,80">a long label</span></span></section>');
  try { const m = f.run(); assert.deepEqual(m.hang, []); assert.equal(m.excluded['child inside an ellipsis box'], 1); assert.equal(m.excluded['scroll container'], 1); assert.equal(m.excluded.ellipsis, 1); } finally { f.close(); }
});
test('text that lies outside a painted card is a fault on the text and on the card, whatever box its own element has', () => {
  const f = layout('<a class="card" data-cs="{&quot;borderLeftWidth&quot;:&quot;3px&quot;,&quot;borderLeftStyle&quot;:&quot;solid&quot;,&quot;borderLeftColor&quot;:&quot;rgb(1, 2, 3)&quot;}" data-box="0,0,300,44" data-sh="150"><strong data-box="10,10,200,150">title</strong></a>');
  try { const m = f.run(); assert.deepEqual(kinds(m, 'hang').sort(), ['out-of-parent:strong', 'spill-y:a.card']); assert.equal(m.bars.length, 1); } finally { f.close(); }
});
test('an accent edge shorter than its content is a short bar, with how far the content lies past it; a longer edge is not a fault', () => {
  const f = layout('<div class="card" data-box="10,10,390,54" style="border-left:3px solid #f00"><p data-box="20,10,380,60">t</p><p data-box="20,60,380,150">u</p></div>' +
    '<div class="roomy" data-box="10,200,390,300" style="border-left:3px solid #f00"><p data-box="20,210,380,240">t</p></div>');
  try {
    const m = f.run();
    assert.deepEqual(kinds(m, 'bars'), ['bar-short:div.card']);
    assert.equal(m.bars[0].barLen, 44); assert.equal(m.bars[0].after, 96); assert.equal(m.barsMeasured, 2);
  } finally { f.close(); }
});
test('a transparent or frame-like border is not an accent edge', () => {
  const f = layout('<div data-box="10,10,390,54" style="border-left:3px solid transparent"><p data-box="20,10,380,150">t</p></div>' +
    '<div data-box="10,200,390,244" style="border:3px solid #f00"><p data-box="20,210,380,230">t</p></div>');
  try { assert.equal(f.run().barsMeasured, 0); } finally { f.close(); }
});

const st = (label, extra) => Object.assign({ label, measured: 100, scrollers: 0, excluded: {}, hang: [], bars: [], barsMeasured: 5, stripsMeasured: 0 }, extra);
test('verdict: clean states PASS with the unit and the exclusions; a fault FAILS naming the deepest element first; an unmeasured state is reported', () => {
  const ok = B.verdict([st('1280x900 chain', { excluded: { ellipsis: 2, 'scroll container': 3 } }), st('390x844 chain', { excluded: { ellipsis: 1 } })], 'hang');
  assert.equal(ok.ok, true); assert.match(ok.detail, /^0 faults; 200 element measurements in 2 tab\/viewport states with every teardown open; excluded: 3 ellipsis, 3 scroll container/);
  const bad = B.verdict([st('390x844 chain', { hang: [{ kind: 'spill-y', sig: 'div.hl-post-body', path: 'div.hl-post-body', client: 10, scroll: 60 }, { kind: 'out-of-parent', sig: 'strong', path: 'nav.hl-rv-nextprev > a > strong', side: 'bottom', by: 25, parent: 'a' }] }), { label: '360x800', notChecked: 'never built' }], 'hang');
  assert.equal(bad.ok, false); assert.equal(bad.count, 2); assert.match(bad.detail, /^2 fault\(s\) in 2 place\(s\): 390x844 chain: strong \(nav\.hl-rv-nextprev > a > strong\): 25px past the bottom of its a \| 390x844 chain: div\.hl-post-body/);
  assert.match(bad.detail, /NOT MEASURED: 1 state\(s\)/);
});
test('verdict: the bar row counts edges and strips, and a short bar FAILS with its length and how far the content lies past it', () => {
  const ok = B.verdict([st('a', { barsMeasured: 7, stripsMeasured: 2 })], 'bar');
  assert.equal(ok.ok, true); assert.match(ok.detail, /7 accent edges and 2 pseudo-element strips/);
  const bad = B.verdict([st('390x844 chain', { bars: [{ kind: 'bar-short', sig: 'a', path: 'nav.hl-rv-nextprev > a', side: 'left', barLen: 44, before: 0, after: 77.6 }, { kind: 'strip-mismatch', sig: 'a::before', path: 'nav > a', side: 'vertical', barLen: 20, hostLen: 138 }] })], 'bar');
  assert.equal(bad.ok, false); assert.match(bad.detail, /its left edge is 44px long and its content lies 0px before and 77\.6px after it/); assert.match(bad.detail, /a vertical strip 20px long on a host 138px long/);
});
/* T-0842 R7-05: the header's rule ("an unmeasured state is NOT CHECKED, never a pass") held only when NO state measured; a
   mixed set (some good, some never built) returned ok:true with the unmeasured ones buried in the detail, and the report
   gate printed the row PASS. viewVerdict in the same file already enforced the rule; verdict() now mirrors it. */
test('verdict: a clean measurement over SOME states is NOT CHECKED when others were never measured, never a PASS with the caveat buried (T-0842 R7-05)', () => {
  const v = B.verdict([st('1280x900 chain', { measured: 50 }), { label: '390x844 chain', notChecked: 'the tab never built' }], 'hang');
  assert.equal(v.notChecked, true, 'an unmeasured state makes the row NOT CHECKED, the mirror of viewVerdict');
  assert.equal(v.ok, false);
  assert.equal(v.count, 0);
  assert.match(v.detail, /^0 faults in what was measured, but not everything shown was/);
  assert.match(v.detail, /NOT MEASURED: 1 state\(s\)/);
});
test('verdict control: findings in the measured states still FAIL alongside unmeasured ones, never NOT CHECKED (T-0842 R7-05)', () => {
  const v = B.verdict([st('1280x900 chain', { hang: [{ kind: 'spill-x', sig: 'div.a', path: 'div.a', client: 100, scroll: 250, over: 150 }] }), { label: '390x844', notChecked: 'never built' }], 'hang');
  assert.equal(v.ok, false); assert.equal(v.notChecked, undefined); assert.equal(v.count, 1);
});

test('verdict: a repeated fault on the same element is one place', () => {
  const f = { kind: 'bar-short', sig: 'a', path: 'p > a', side: 'left', barLen: 44, before: 0, after: 9 };
  const v = B.verdict([st('390x844 chain', { bars: [f] }), st('390x844 chain', { bars: [f] })], 'bar');
  assert.equal(v.count, 2); assert.match(v.detail, /^2 fault\(s\) in 1 place\(s\)/);
});

test('the gate carries the two rows and three controls, each control naming the next/previous card and what each row must do', () => {
  const src = fs.readFileSync(path.join(__dirname, '../check-browser-report.js'), 'utf8');
  assert.ok(src.includes('no element on any tab hangs out of its box, at the five tab viewports with every teardown open'));
  assert.ok(src.includes('every accent edge is as long as the block it marks, at the five tab viewports with every teardown open'));
  assert.ok(/await boxFitRows\(page, url, opts\.html\);/.test(src), 'tabbedChecks calls the rows');
  assert.deepEqual(G.BOX_CONTROLS.map(c => [c.key, c.vp[0], c.hang, c.bar]), [['wide', 1280, false, true], ['short', 1280, true, false], ['shipped', 390, false, false]]);
  G.BOX_CONTROLS.forEach(c => assert.ok(c.css.includes('.hl-rv-nextprev a'), c.key));
});

test('CSS fix 1: in the column list (699px and below) a next/previous card takes its content\'s height, not flex 1 1 0 under a 44px floor', () => {
  const block = CSS.slice(CSS.indexOf('@media (max-width: 699px) {\n  html:has(.hl-report-page) { --rv-pad: 16px;'));
  const end = block.indexOf('\n}\n');
  const m = block.slice(0, end);
  assert.match(m, /\.hl-rv-nextprev \{ flex-direction: column; \}/);
  assert.match(m, /\.hl-report-page \.hl-rv-nextprev a \{ flex: 0 0 auto; \}/);
  assert.match(CSS, /\.hl-report-page \.hl-rv-nextprev a \{ flex: 1 1 0;/, 'the row layout keeps its equal columns');
});
test('CSS: the h3 spacing is untouched (the permalink overhang is judged by the gate as an unpainted hit area, not padded away)', () => {
  assert.match(CSS, /\.hl-rv-source h3 \{[^}]*margin: 36px 0 12px !important; padding-top: 24px !important; border-top: 1px solid/);
  assert.match(CSS, /\.hl-rv-source > h2 \+ h3 \{ margin-top: 0 !important; border-top: 0 !important; padding-top: 0 !important; \}/);
});
test('CSS fix 3: the first and last timeline date labels start and end at the rail ends, and a label has no 160px cap it overflows', () => {
  assert.match(CSS, /\.hl-rv-axis span:first-child \{ transform: none; text-align: left; \}/);
  assert.match(CSS, /\.hl-rv-axis span:last-child \{ transform: translateX\(-100%\); text-align: right; \}/);
  assert.doesNotMatch(CSS.match(/\.hl-rv-axis span \{[^}]*\}/)[0], /max-width/);
});
test('CSS fix 4 (design D, T-0500.1.7.3): from 700 to 1179px the seven chips stack the icon over the short label and the row scrolls sideways if it must', () => {
  assert.match(CSS, /@media \(min-width: 700px\) and \(max-width: 1179px\) \{\n  \.hl-report-page \.hl-rv-tabs button \{ flex: 1 0 auto !important; flex-direction: column;/);
  assert.match(CSS, /\.hl-rv-tabs \{\n  display: flex; gap: 6px;[^}]*overflow-x: auto;/);
});

/* T-0500.1.11 (PULSAR-RAT): a table cell with rowspan > 1 lies over the rows it spans, so neither its row's scroll height nor its own rect is a
   hang-out of the row it starts in. The cell is still measured against the rows it spans. */
const SPAN_TABLE = (rowspan, cellBottom, trScroll) => '<table data-box="0,0,400,135"><tbody data-box="0,0,400,135">' +
  '<tr data-box="0,0,400,45" data-ch="45" data-sh="' + trScroll + '"><td rowspan="' + rowspan + '" data-box="0,0,100,' + cellBottom + '">Initial Access</td><td data-box="100,0,400,45">a</td></tr>' +
  '<tr data-box="0,45,400,90"><td data-box="100,45,400,90">b</td></tr>' +
  '<tr data-box="0,90,400,135"><td data-box="100,90,400,135">c</td></tr></tbody></table>';
test('a rowspan cell that lies inside the rows it spans is not a hang-out of its row (the PULSAR-RAT shape: 135px of content in a 45px row)', () => {
  const f = layout(SPAN_TABLE(3, 135, 135));
  try { const m = f.run(); assert.deepEqual(m.hang, []); assert.ok(m.excluded['row holding a rowspan cell that lies inside the rows it spans'] >= 1); assert.ok(m.excluded['rowspan cell measured against the rows it spans'] >= 1); } finally { f.close(); }
});
test('a rowspan cell that hangs out of the rows it spans is still a fault, on the row and on the cell', () => {
  const f = layout(SPAN_TABLE(3, 220, 220));
  try { const m = f.run(); const k = kinds(m, 'hang'); assert.ok(k.some(x => x.startsWith('spill-y:tr')), JSON.stringify(k)); assert.ok(k.some(x => x.startsWith('out-of-parent:td')), JSON.stringify(k)); } finally { f.close(); }
});
test('without a rowspan the same 135px cell in a 45px row is a fault (the exemption is the span, not the size)', () => {
  const f = layout(SPAN_TABLE(1, 135, 135));
  try { const k = kinds(f.run(), 'hang'); assert.ok(k.some(x => x.startsWith('spill-y:tr')), JSON.stringify(k)); assert.ok(k.some(x => x.startsWith('out-of-parent:td')), JSON.stringify(k)); } finally { f.close(); }
});
test('a rowspan cell that fits its span does not excuse another cell of the row that lies past the row', () => {
  const f = layout(SPAN_TABLE(3, 135, 135).replace('<td data-box="100,0,400,45">a</td>', '<td data-box="100,0,400,120">a</td>'));
  try { const k = kinds(f.run(), 'hang'); assert.ok(k.some(x => x.startsWith('spill-y:tr')), JSON.stringify(k)); } finally { f.close(); }
});
test('the stylesheet gives a stage card a break for one unbroken token (opendirectory-45: 421px of content in a 242px card), and the gate carries the two controls', () => {
  assert.match(CSS, /\.hl-rv-stage \{[^}]*overflow-wrap: anywhere;/);
  const src = fs.readFileSync(path.join(__dirname, '../check-browser-report.js'), 'utf8');
  assert.match(src, /control: the hang row ignores a row-spanning table cell that lies inside the rows it spans/);
  assert.match(src, /control: a stage card holding one unbroken 90-character token stays inside its box/);
  assert.match(src, /control: the strip row FAILS on a copy of the page whose strips are hidden/);
});

/* T-0500.1.11 fix5a: the centred mark. jsdom has no offsetParent, so the fixture says a mark's offset parent is its parent element. */
function markPage(inner) {
  const f = layout(inner);
  Object.defineProperty(f.w.HTMLElement.prototype, 'offsetParent', { configurable: true, get() { return this.parentElement; } });
  return f;
}
const ABS = '&quot;position&quot;:&quot;absolute&quot;,&quot;backgroundColor&quot;:&quot;rgb(153, 153, 153)&quot;';
function track(bead, host) {
  return '<div class="row" data-box="0,0,400,40"><span class="trk" ' + (host || 'aria-hidden="true"') + ' data-cs="{&quot;position&quot;:&quot;relative&quot;}" data-box="50,20,350,23">' +
    '<i class="bead" data-cs="{' + ABS + '}" data-box="' + bead + '"></i></span></div>';
}
test('a bead centred on the left end of its aria-hidden track (3.5px past it, 2px above and below) is excused and counted; with the exclusion off it is a fault', () => {
  const f = markPage(track('46.5,18,53.5,25'));
  try {
    const m = f.run();
    assert.deepEqual(m.hang, []); assert.equal(m.excluded['centred mark on a decorative track'], 1);
    const old = JSON.parse(JSON.stringify(f.w.eval(B.EXPR_NO_MARK)));
    assert.deepEqual(kinds(old, 'hang').length, 1); assert.equal(old.hang[0].kind, 'abs-out-of-container'); assert.equal(old.hang[0].side, 'left'); assert.equal(old.hang[0].by, 3.5);
  } finally { f.close(); }
});
test('a bead whose centre is off the track (a real overflow of the same element) is a fault', () => {
  const f = markPage(track('380,18,387,25'));
  try { const m = f.run(); assert.deepEqual(kinds(m, 'hang'), ['abs-out-of-container:i.bead']); assert.equal(m.hang[0].side, 'right'); assert.equal(m.excluded['centred mark on a decorative track'], undefined); } finally { f.close(); }
});
test('a bead centred on the track but so large that it leaves the track\'s row is a fault', () => {
  const f = markPage(track('105,-30,195,60'));
  try { assert.deepEqual(kinds(f.run(), 'hang').length, 1); } finally { f.close(); }
});
test('the exclusion needs a decorative container: the same bead on a track that is not aria-hidden is a fault, and so is a mark that carries text', () => {
  const f = markPage(track('46.5,18,53.5,25', 'data-x="1"'));
  try { assert.deepEqual(kinds(f.run(), 'hang').length, 1); } finally { f.close(); }
  const g = markPage('<div class="row" data-box="0,0,400,40"><span class="trk" aria-hidden="true" data-cs="{&quot;position&quot;:&quot;relative&quot;}" data-box="50,20,350,23"><i class="bead" data-cs="{' + ABS + '}" data-box="46.5,18,53.5,25">x</i></span></div>');
  try { assert.deepEqual(kinds(g.run(), 'hang').length, 1); } finally { g.close(); }
});
test('the gate injects the three tracks of the bead control with the widget\'s own class names, and the shipped stylesheet places the bead from them', () => {
  const src = fs.readFileSync(path.join(SITE, 'tools/report-tooling/check-browser-report.js'), 'utf8');
  assert.match(src, /hl-gate-mark-fit/); assert.match(src, /hl-gate-mark-off/); assert.match(src, /hl-gate-mark-big/);
  const scss = fs.readFileSync(path.join(SITE, 'assets/css/custom.scss'), 'utf8');
  assert.match(scss, /\.hl-ptree \.pt-track > i \{[^}]*position: absolute;[^}]*translateX\(-50%\)/);
});
test('a paragraph, list item or definition that holds an inline code chip reserves the chip\'s 6px closing edge (padding 5px + border 1px)', () => {
  assert.match(CSS, /\.hl-report-page \.hl-post-content :is\(p, li, dd\):has\(code\) \{ padding-right: 6px; \}/);
  const scss = fs.readFileSync(path.join(SITE, 'assets/css/custom.scss'), 'utf8');
  assert.match(scss, /\.hl-post-content code \{[^}]*border: 1px solid[^}]*padding: 2px 5px/);
});

test('the process tree\'s kind chip wraps in its column on a phone (the widget\'s sheet says nowrap), and the gate carries the control with the old nowrap', () => {
  assert.match(CSS, /@media \(max-width: 720px\) \{ \.hl-report-page \.hl-ptree \.pt-kind \{ white-space: normal; max-width: 100%; overflow-wrap: anywhere; \} \}/);
  const scss = fs.readFileSync(path.join(SITE, 'assets/css/custom.scss'), 'utf8');
  assert.match(scss, /\.hl-ptree \.pt-kind \{[^}]*white-space: nowrap/);
  const src = fs.readFileSync(path.join(SITE, 'tools/report-tooling/check-browser-report.js'), 'utf8');
  assert.match(src, /hl-gate-kind-ctl/); assert.match(src, /BOX_OLD_KIND_CSS/);
});

test('a sticky header cell is displaced by design and counted; the same cell, not sticky, hanging out of its row still faults (T-0500.1.7.3 c3)', () => {
  const html = (pos) => '<table data-box="10,10,390,400"><thead data-box="10,10,390,50"><tr data-box="10,10,390,50"><th data-box="10,10,200,50" data-cs=\'{"position":"' + pos + '"}\'>A</th></tr></thead></table>';
  // the header cell has been carried 150px below its row by the scroll
  const moved = (pos) => html(pos).replace('<th data-box="10,10,200,50"', '<th data-box="10,160,200,200"');
  const sticky = layout(moved('sticky'));
  try { const m = sticky.run(); assert.equal(m.hang.filter(f => /th|tr/.test(f.sig)).length, 0, JSON.stringify(m.hang)); assert.ok(m.excluded['sticky header cell'] >= 1, 'counted, not silent'); assert.ok(m.excluded['row of sticky header cells'] >= 1); } finally { sticky.close(); }
  const plain = layout(moved('static'));
  try { const m = plain.run(); assert.ok(m.hang.some(f => /^th/.test(f.sig)), 'a th that is not sticky and lies outside its row faults: ' + JSON.stringify(m.hang)); } finally { plain.close(); }
});

test('a sticky header cell is excused only for the vertical displacement sticky causes: the same sticky cell hanging 80px out of its row sideways still faults, and so does the row that holds it (T-0500.1.7.3 c5, review F1)', () => {
  const html = (box) => '<table data-box="10,10,390,400"><thead data-box="10,10,390,50"><tr data-box="10,10,390,50"><th data-box="' + box + '" data-cs=\'{"position":"sticky"}\'>A</th></tr></thead></table>';
  // vertical carry only (the scroll moved the cell 150px down): excused and counted, as before
  const down = layout(html('10,160,200,200'));
  try { const m = down.run(); assert.equal(m.hang.filter(f => /th|tr/.test(f.sig)).length, 0, JSON.stringify(m.hang)); assert.ok(m.excluded['sticky header cell'] >= 1); } finally { down.close(); }
  // 80px past the row on the right: not sticky displacement, a fault
  const right = layout(html('10,10,470,50'));
  try { const m = right.run(); assert.ok(m.hang.some(f => /^th(\b|$)(?!ead)/.test(f.sig) && f.side === 'right'), 'sticky cell overhanging right faults: ' + JSON.stringify(m.hang)); } finally { right.close(); }
  // 80px past the row on the left
  const left = layout(html('-70,10,200,50'));
  try { const m = left.run(); assert.ok(m.hang.some(f => /^th(\b|$)(?!ead)/.test(f.sig) && f.side === 'left'), 'sticky cell overhanging left faults: ' + JSON.stringify(m.hang)); } finally { left.close(); }
  // both at once: carried down AND overhanging right: still a fault
  const both = layout(html('10,160,470,200'));
  try { const m = both.run(); assert.ok(m.hang.some(f => /^th(\b|$)(?!ead)/.test(f.sig) && f.side === 'right'), JSON.stringify(m.hang)); } finally { both.close(); }
});

test('T-0556 w6a: a clipped cover texture is excluded and counted; the same clipped box of another class is a clipped-y fault', () => {
  const cs = 'data-cs="{&quot;overflowY&quot;:&quot;hidden&quot;}"';
  const f = layout('<div data-box="0,0,300,100"><pre class="c3-cover__tex" ' + cs + ' data-box="0,0,300,100" data-sh="160">hex</pre></div>');
  try { const m = f.run(); assert.deepEqual(m.hang, []); assert.equal(m.excluded['decorative cover texture'], 1); } finally { f.close(); }
  const g = layout('<div data-box="0,0,300,100"><pre class="other" ' + cs + ' data-box="0,0,300,100" data-sh="160">hex</pre></div>');
  try { const m = g.run(); assert.deepEqual(kinds(m, 'hang'), ['clipped-y:pre.other']); } finally { g.close(); }
});

/* T-0842 R7-11: the 1500-node walk caps (paintRects line ~123, the accent-edge TreeWalker line ~246) were silent: an element
   with more than 1500 descendants was judged on a partial walk with nothing saying the measurement was truncated, against
   the file's own rule ("WHAT IS EXCLUDED, each with a count, never silently"). A truncation is now a counted exclusion, and
   a truncated accent edge is not measured at all rather than measured on partial content. */
test('T-0842 R7-11: a paint-rects walk that stops at the 1500-node cap records the truncation as a counted exclusion; a small tree records nothing', () => {
  const wide = (n) => layout('<div class="card" data-box="0,0,100,50" data-sw="250">' + '<span data-box="0,0,40,10">x</span>'.repeat(n) + '</div>');
  const many = wide(1600);
  try { const m = many.run(); assert.ok(m.excluded['walk truncated at 1500 nodes'] >= 1, 'the truncation is counted, never silent: ' + JSON.stringify(m.excluded)); } finally { many.close(); }
  const few = wide(10);
  try { const m = few.run(); assert.equal(m.excluded['walk truncated at 1500 nodes'], undefined, 'a walk that finished records no truncation'); } finally { few.close(); }
});
test('T-0842 R7-11: an accent edge whose content walk stops at the 1500-node cap is excluded as not-measured, never judged on partial content', () => {
  const big = (n) => layout('<div class="bar" data-box="10,10,390,54" style="border-left:3px solid #f00">' + '<span data-box="20,10,380,20">x</span>'.repeat(n) + '</div>');
  const many = big(1600);
  try {
    const m = many.run();
    assert.ok(m.excluded['accent edge walk truncated at 1500 nodes'] >= 1, 'counted: ' + JSON.stringify(m.excluded));
    assert.equal(m.barsMeasured, 0, 'a truncated edge is not measured');
    assert.deepEqual(m.bars, [], 'partial content cannot produce a fault or a pass');
  } finally { many.close(); }
  const few = big(2);
  try { const m = few.run(); assert.equal(m.excluded['accent edge walk truncated at 1500 nodes'], undefined); assert.equal(m.barsMeasured, 1); } finally { few.close(); }
});

/* T-0842 RV-S2 (review round 1): R7-11 counted the truncated accent-edge walk as an exclusion, but the BAR verdict still said
   ok over the edges it never saw — with every walk truncated it read "0 accent edges and 0 pseudo-element strips checked" and
   PASS, a zero denominator as a clean result, and the exclusion reached the output only through the hang row's detail. The bar
   verdict now consumes the truncation: an incomplete edge measurement is NOT CHECKED, and observed failures still FAIL. */
test('T-0842 RV-S2: a bar verdict whose edge walks stopped at the cap is NOT CHECKED, never PASS over the edges it never saw', () => {
  const big = (n) => layout('<div class="bar" data-box="10,10,390,54" style="border-left:3px solid #f00">' + '<span data-box="20,10,380,20">x</span>'.repeat(n) + '</div>');
  const many = big(1600);
  try {
    const v = B.verdict([Object.assign({ label: '1280x900 chain' }, many.run())], 'bar');
    assert.equal(v.ok, false, 'a truncated walk is not a clean result');
    assert.equal(v.notChecked, true, 'an incomplete edge measurement makes the bar verdict NOT CHECKED');
    assert.match(v.detail, /not every accent edge was/);
    assert.match(v.detail, /NOT MEASURED: 1 accent edge walk\(s\) truncated at the 1500-node cap/, 'the exclusion is printed in the bar row\'s own detail');
    assert.match(v.detail, /0 accent edges and 0 pseudo-element strips/, 'the real denominator is kept: zero edges measured is said, never hidden behind a PASS');
  } finally { many.close(); }
  const few = big(2);
  try {
    const v = B.verdict([Object.assign({ label: '1280x900 chain' }, few.run())], 'bar');
    assert.equal(v.ok, true, 'control: the complete walk still passes');
    assert.equal(v.notChecked, undefined);
    assert.doesNotMatch(v.detail, /NOT MEASURED/);
    assert.match(v.detail, /1 accent edges and 0 pseudo-element strips/);
  } finally { few.close(); }
});
test('T-0842 RV-S2: a truncated edge walk beside a real short bar still FAILs on the fault it did see, with the truncation named in the detail', () => {
  const f = { kind: 'bar-short', sig: 'a', path: 'nav.hl-rv-nextprev > a', side: 'left', barLen: 44, before: 0, after: 77.6 };
  const v = B.verdict([st('1280x900 chain', { barsMeasured: 1, excluded: { 'accent edge walk truncated at 1500 nodes': 2 } }), st('390x844 chain', { bars: [f], barsMeasured: 1 })], 'bar');
  assert.equal(v.ok, false); assert.equal(v.count, 1);
  assert.equal(v.notChecked, undefined, 'observed failures still FAIL, never softened into NOT CHECKED');
  assert.match(v.detail, /1 fault\(s\) in 1 place\(s\)/);
  assert.match(v.detail, /NOT MEASURED: 2 accent edge walk\(s\) truncated at the 1500-node cap/);
});

/* T-0842 RV-S3 (review round 1; F13's proposal, RV-S2's defect class): R7-11 counted paintRects' truncated walk as an exclusion,
   and RV-S2 made the BAR verdict consume the accent-edge truncation — but the HANG verdict still said ok over the painted boxes it
   never walked: the truncation reached the output only through the hang row's own 'excluded:' list while the row read PASS, and a
   partial painted-content walk can only under-report hangs (an unpainted overhang is decided on the rects the walk did see). The
   hang verdict now consumes the truncation too, mirroring the bar row: an incomplete painted-content walk is NOT CHECKED, and
   observed hangs still FAIL. */
test('T-0842 RV-S3: a hang verdict whose painted-content walks stopped at the cap is NOT CHECKED, never PASS over boxes it never walked', () => {
  const big = (n) => layout('<div class="card" data-box="0,0,100,50" data-sw="250">' + '<span data-box="0,0,40,10">x</span>'.repeat(n) + '</div>');
  const many = big(1600);
  try {
    const v = B.verdict([Object.assign({ label: '1280x900 chain' }, many.run())], 'hang');
    assert.equal(v.ok, false, 'a truncated walk is not a clean result');
    assert.equal(v.notChecked, true, 'an incomplete painted-content walk makes the hang verdict NOT CHECKED');
    assert.match(v.detail, /not every painted box was/);
    /* the element is painted-walked twice (A's paintedOk for the spill axis and B's unpainted-box list), so two truncated walks are counted */
    assert.match(v.detail, /NOT MEASURED: 2 painted-content walk\(s\) truncated at the 1500-node cap/, 'the exclusion is named in the hang row\'s own detail');
    assert.match(v.detail, /excluded: .*2 walk truncated at 1500 nodes/, 'the counted exclusion stays beside it');
  } finally { many.close(); }
  const few = big(10);
  try {
    const v = B.verdict([Object.assign({ label: '1280x900 chain' }, few.run())], 'hang');
    assert.equal(v.ok, true, 'control: the complete walk still passes');
    assert.equal(v.notChecked, undefined);
    assert.doesNotMatch(v.detail, /NOT MEASURED/);
  } finally { few.close(); }
});
test('T-0842 RV-S3: a truncated painted-content walk beside a real hang still FAILs on the fault it did see, with the truncation named in the detail', () => {
  const f = { kind: 'spill-x', sig: 'div.a', path: 'div.a', client: 100, scroll: 250, over: 150 };
  const v = B.verdict([st('1280x900 chain', { excluded: { 'walk truncated at 1500 nodes': 2 } }), st('390x844 chain', { hang: [f] })], 'hang');
  assert.equal(v.ok, false); assert.equal(v.count, 1);
  assert.equal(v.notChecked, undefined, 'observed hangs still FAIL, never softened into NOT CHECKED');
  assert.match(v.detail, /1 fault\(s\) in 1 place\(s\)/);
  assert.match(v.detail, /NOT MEASURED: 2 painted-content walk\(s\) truncated at the 1500-node cap/);
});

/* T-1106: the node cap is an option. The report gate passes a larger one because a report tab holds more than 1500 nodes and its panel is a pixel short of its content; the default (and the home gate) stays 1500. */
test('T-1106: walkCap raises the paint-rects cap: 1600 nodes truncate at the default and measure in full with a larger cap, with the key naming the cap in force', () => {
  const wide = (n) => layout('<div class="card" data-box="0,0,100,50" data-sw="250">' + '<span data-box="0,0,40,10">x</span>'.repeat(n) + '</div>');
  const t = wide(1600);
  try {
    assert.ok(t.run().excluded['walk truncated at 1500 nodes'] >= 1, 'the default cap still truncates');
    const m = t.run({ walkCap: 5000 });
    assert.equal(m.excluded['walk truncated at 1500 nodes'], undefined);
    assert.equal(m.excluded['walk truncated at 5000 nodes'], undefined, 'a walk that finished records no truncation');
    const small = t.run({ walkCap: 1000 });
    assert.ok(small.excluded['walk truncated at 1000 nodes'] >= 1, 'a smaller cap truncates and the key carries its number: ' + JSON.stringify(small.excluded));
  } finally { t.close(); }
});
test('T-1106: a truncation at a custom cap is still NOT CHECKED by the verdict, and its detail names that cap, not 1500', () => {
  const st = { label: '1280x900 chain', measured: 5, excluded: { 'walk truncated at 5000 nodes': 2 }, hang: [], bars: [], barsMeasured: 0, stripsMeasured: 0 };
  const v = B.verdict([st], 'hang');
  assert.equal(v.notChecked, true);
  assert.match(v.detail, /truncated at the 5000-node cap/);
  const st2 = { label: '1280x900 chain', measured: 5, excluded: { 'accent edge walk truncated at 5000 nodes': 1 }, hang: [], bars: [], barsMeasured: 1, stripsMeasured: 0 };
  const vb = B.verdict([st2], 'bar');
  assert.equal(vb.notChecked, true);
  assert.match(vb.detail, /truncated at the 5000-node cap/);
});
