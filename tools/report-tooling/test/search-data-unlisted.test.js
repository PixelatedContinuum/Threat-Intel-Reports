'use strict';

/* T-1402.2.1: the site overrides the Type-on-Strap theme's public
   /assets/data/search.liquid with an empty JSON list.

   The theme builds that file from every page and post, including pages with
   `unlisted: true`, so a preview page's full text was readable at the public
   URL. Nothing on this site reads the file (the site's /search/ uses Pagefind
   and no page uses the theme's `search` layout), so the site owns the path and
   renders an empty JSON array. SimpleJekyllSearch can still parse an empty
   array as a valid result set if anything ever points at it. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var path = require('node:path');

var ROOT = path.join(__dirname, '..', '..', '..');

test('T-1402.2.1: the site search data override renders an empty JSON list, not page data', function () {
  var p = path.join(ROOT, 'assets', 'data', 'search.liquid');
  assert.ok(fs.existsSync(p),
    'assets/data/search.liquid must override the theme file so unlisted pages cannot leak');
  var src = fs.readFileSync(p, 'utf8');
  var body = src
    .replace(/^---\r?\n---\r?\n/, '')
    .replace(/\{%-?\s*comment\s*-?%\}[\s\S]*?\{%-?\s*endcomment\s*-?%\}/, '')
    .trim();
  assert.equal(body, '[]', 'the built file must be an empty JSON array');
  assert.doesNotMatch(src, /site\.pages|site\.posts|site\.collections|search_json/,
    'the override must not enumerate site pages or include the theme search_json');
});
