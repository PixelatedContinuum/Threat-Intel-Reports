'use strict';

/* T-1160 (D3 and D6): the hub's headline order, exercised on data the snapshot could not give.
   P1's build of the real wire.yml had no research item inside the 24-hour window, so the
   research-above-news branch and the no-fallback branch were never rendered. This test renders
   the hub's own loop, cut from wire/index.md, with Ruby's Liquid (the test/design-d-*.test.js
   harness pattern) and a synthetic window holding both kinds.

   What it pins, and why each one can regress silently:
   1. D3: within the 24 hours before the last data update, the newest ten non-digest items, with
      every research item above every news item, each kind newest first. A plain date sort would
      interleave them and read as working while doing the opposite of the decision.
   2. D6: when no research item is in the window, none is shown and no research group appears -
      the hub does not fall back to older research (Joseph, 2026-12-07: the Wire is mainly news;
      his own research stays on the reports page).
   3. The 24-hour cut and the ten-item cap, and that a vuln digest item is not a headline.

   Skipped with its reason when ruby or the liquid gem is missing, never a pass. The only edit to
   the extracted template is the row include, replaced by the item's title so the output can be
   read without a Jekyll include file system; the test first pins that the include is still there.
*/

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var path = require('node:path');
var cp = require('node:child_process');

var root = path.join(__dirname, '..', '..', '..');
var hub = fs.readFileSync(path.join(root, 'wire', 'index.md'), 'utf8');

var RUBY_LIQUID = 'begin; require "liquid"; require "json"; rescue LoadError; exit 3; end';
var haveLiquid = (function () {
  var r = cp.spawnSync('/usr/bin/ruby', ['-e', RUBY_LIQUID], { encoding: 'utf8' });
  return !r.error && r.status === 0;
})();

/* The hub's headline block, from the 24-hour cut to the "See all headlines" link. */
function hubBlock() {
  var start = hub.indexOf('{%- assign cut_s');
  var end = hub.indexOf('<p><a class="hl-wire__more" href="{{ \'/wire/headlines/\'');
  assert.ok(start > -1 && end > start, 'the hub\'s headline block is in wire/index.md');
  var block = hub.slice(start, end);
  assert.ok(block.indexOf('"research,news" | split: ","') > -1, 'D3/D6 pin: the kind order is research, news');
  assert.ok(block.indexOf('{%- include wire-headline-row.html no_id=true -%}') > -1,
    'the block draws rows through the shared headline row include');
  // The include cannot render without Jekyll's file system: print the title instead.
  return block.replace('{%- include wire-headline-row.html no_id=true -%}', '[[{{ i.title | escape }}]]');
}

var RUNNER = [
  'require "liquid"; require "json"',
  'module HLHub; def push(input, item); (input || []) + [item]; end; end',
  'Liquid::Template.register_filter(HLHub)',
  'd = JSON.parse(STDIN.read)',
  'puts Liquid::Template.parse(d["tpl"]).render(d["data"])'
].join('; ');

function render(items, generatedAt) {
  var r = cp.spawnSync('/usr/bin/ruby', ['-e', RUNNER], {
    input: JSON.stringify({ tpl: hubBlock(), data: { wire: { generated_at: generatedAt, items: items } } }),
    encoding: 'utf8'
  });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

function item(title, kind, date) {
  return { title: title, kind: kind, date: date, url: 'https://publisher.test/' + title, source: 'Publisher', labels: [] };
}

var GEN = '2026-12-07T12:00:00Z';
var RESEARCH_IN = item('R-newest', 'research', '2026-12-07T11:00:00Z');
var RESEARCH_OLDER = item('R-older', 'research', '2026-12-07T09:00:00Z');
var NEWS_IN = item('N-newest', 'news', '2026-12-07T10:30:00Z');
var NEWS_OUT = item('N-outside-window', 'news', '2026-12-05T10:00:00Z');
var DIGEST = item('1 CVE added to VulnCheck KEV on 6 December', 'vuln', '2026-12-06T12:00:00Z');

test('D3: research sorts above news inside the 24-hour window, each kind newest first, and older items and digest rows stay out',
  { skip: haveLiquid ? false : 'NOT CHECKED: ruby or the liquid gem is absent, so the hub block was not rendered' },
  function () {
    var out = render([RESEARCH_OLDER, NEWS_IN, RESEARCH_IN, NEWS_OUT, DIGEST], GEN);
    var at = function (needle) {
      var i = out.indexOf('[[' + needle + ']]');
      assert.ok(i > -1, needle + ' is in the hub output: ' + out.replace(/\s+/g, ' ').slice(0, 400));
      return i;
    };
    // Both kinds carry their own group heading, research first (D6: research above news).
    var rHead = out.indexOf('Research &middot; 2');
    var nHead = out.indexOf('News &middot; 1');
    assert.ok(rHead > -1 && nHead > rHead, 'the research group and its count print above the news group');
    // Order: research newest first, then news; the older research item still outranks the newer news.
    assert.ok(at('R-newest') < at('R-older'), 'research is newest first');
    assert.ok(at('R-older') < at('N-newest'), 'every research item is above every news item');
    // The 24-hour cut and the digest rule.
    assert.equal(out.indexOf('N-outside-window'), -1, 'an item older than 24 hours is not a headline');
    assert.equal(out.indexOf('VulnCheck KEV on 6 December'), -1, 'a vuln digest row is not a hub headline');
  });

test('D6: with no research item in the window the hub shows none and adds no research group (no fallback)',
  { skip: haveLiquid ? false : 'NOT CHECKED: ruby or the liquid gem is absent, so the hub block was not rendered' },
  function () {
    var out = render([RESEARCH_OLDER, NEWS_IN, NEWS_OUT], '2026-12-07T12:00:00Z');
    // Move the only research item outside the window: it must not be shown, and no fallback group appears.
    var out2 = render([item('R-three-days-old', 'research', '2026-12-04T12:00:00Z'), NEWS_IN], GEN);
    assert.equal(out2.indexOf('R-three-days-old'), -1, 'no older research is pulled in when the window holds none');
    assert.equal(out2.indexOf('Research &middot;'), -1, 'no research group heading is drawn with no research item in the window');
    assert.ok(out2.indexOf('[[N-newest]]') > -1, 'the news headline still prints');
    // Control: the same data with research inside the window does draw the group, so the absence above is not a broken template.
    assert.ok(out.indexOf('Research &middot; 1') > -1, 'control: research inside the window draws its group');
  });

test('D3: the window holds at most ten items', { skip: haveLiquid ? false : 'NOT CHECKED: ruby or the liquid gem is absent, so the hub block was not rendered' },
  function () {
    var items = [];
    for (var i = 0; i < 14; i++) {
      var hh = String(11 - Math.floor(i / 2)).padStart(2, '0');
      var mm = (i % 2) ? '30' : '00';
      items.push(item('cap-' + i, 'news', '2026-12-07T' + hh + ':' + mm + ':00Z'));
    }
    var out = render(items, GEN);
    assert.equal((out.match(/\[\[cap-/g) || []).length, 10, 'the hub prints ten headline rows, not the whole window');
  });
