#!/usr/bin/env node
'use strict';

/* Proves the tabbed report holds every word of the report it replaces, in the
   report's order (design-v4 check 5.2; build-contract.md "Checks").

   The claim: the visible text of the tabbed page in ONE-PAGE MODE, minus
   everything the layout adds (marked `data-rv-chrome`: dashboard views, tab
   controls, masthead, hero, footer) and minus `script`, `style` and `title`,
   equals the baseline article, word for word and in order. Zero words missing,
   zero added. A paragraph lost while inserting tags therefore shows as missing,
   a moved paragraph shows as missing and added, and a section out of place
   FAILs, which is the whole point of the check.

   THE BASELINE is the report as published before tagging: for a migrated report
   the live page's article body fetched before its layout switches; for a new
   report the untagged render of the same markdown. `--page` is the tabbed page.
   Both may be a URL or a local file.

   IN CHROME, over lib/cdp.js, because the tabbed page's panels and views are
   built by JavaScript at runtime and jsdom has no layout, no computed styles and
   no real page. A missing browser is NOT CHECKED with the reason named, never a
   pass.

   ORDER IS THE VERDICT (fix round 1). One-page mode restores report order: the
   layout records each section's original index and puts every section back in
   that order (`_layouts/post.html` + `assets/js/hl-report-tabs.js`, `mode(true)`),
   so the comparison is ordered. Measured reasons, so nobody re-litigates it:

   - a tab-grouped DOM without an order restore reads 2,870 words out of report
     order on the full-text prototype, because its one-page mode re-appends the
     blocks in the order they were captured, which is tab order. The prototype is
     expected to FAIL this gate for that reason alone; part 1's tagged render is
     the page that must pass.
   - the multiset ("same words, anywhere") verdict let a moved paragraph, a moved
     section and a swapped "not X" PASS, which is what the round-1 review found.

   TOKENISATION. Text is the article root's `textContent` with runs of whitespace
   collapsed, which is exactly what BeautifulSoup's `get_text()` plus
   `' '.join(split())` produced when the prototype's completeness numbers were
   measured (tasks/runs/T-0500.1/proto-full-build/check_complete.py). Both
   documents are read the same way, so a token merge at an element boundary
   affects both equally and cannot hide a deleted paragraph; the `--control` run
   proves that on the real page. The alternative (insert a space at every block
   boundary) is a better tokeniser in the abstract and gives 15,669 words on this
   pair instead of the prototype's measured 15,648, so it would not reproduce the
   number this gate is required to reproduce.

   SCRIPTS OFF FOR THE BASELINE, ON FOR THE PAGE. The published article carries
   inline scripts that add a "Copy" button to every `<pre>` at runtime. With
   scripting on, the saved live page's article reads 15,648 words / 98,404 chars /
   43 links against the prototype's 15,648 / 98,400 / 19: the extra links are
   figure-nav chips and IOC copy buttons the script builds. "The report as
   published before tagging" is the server HTML, so the baseline is read with
   scripting disabled; the tabbed page is read with its own script running,
   because the panels and views it builds are what is being checked.

   IDS. Every `id` inside the baseline article must exist exactly once in the
   page's article (not only heading ids: the live article carries `cite` and
   `hl-cite-text`, and a heading-only rule let both vanish), must not also be
   carried by a generated `data-rv-chrome` element (that would steal the anchor),
   and the `h2`/`h3` id sequence must equal the baseline's, in order.

   NOTHING HIDDEN (fix round 2). `textContent` counts text the reader cannot see, so
   a section, table or paragraph marked `hidden` (or `display:none`,
   `visibility:hidden`, or with no rendered box) still balanced the word counts:
   the round-2 review's H1 (one table hidden) and H2 (one whole section hidden)
   both PASSed at 7b422d4. In one-page mode every non-chrome text node of the
   article must therefore be RENDERED: it is measured per text node, and the words
   under `display:none`, `visibility:hidden` or `visibility:collapse` FAIL the run
   with the hiding element and a sample of the words named. Text inside a CLOSED
   `<details>` BODY is exempt by design (the contract counts it and the reader
   opens the teardown), but the teardown's own `<summary>` is not exempt. A text
   node with no non-zero client rect is reported the same way, because a clipped
   or zero-sized box hides text as effectively as `display:none`.

   WIDGET CHROME (T-0500.1.11 fix5a). Two include widgets carry controls of their own, neither a report word:
     - the install-modes and capability-axes cards (`_includes/install-modes.html`, `capability-axes.html`) print a toggle label for each state,
       "Open for details" / "Close details" and "Open for evidence and limit" / "Close", and the stylesheet shows only the one that fits the card's state, so
       the other is `display:none`. They sit in `.im-toggle[aria-hidden="true"] > .im-toggle-text` and `.cx-toggle[aria-hidden="true"] > .cx-toggle-text`.
       The labels are in the baseline as well (the server HTML carries both), so the word diff balances; only the hidden-text check read them as a section
       hidden from the reader (gotenberg: 6 words in 4 nodes, on the live page too). A text node whose parent is such a label is counted as widget chrome, not hidden text.
     - the process tree (`assets/js/hl-process-tree.js`) appends a `button.pt-copy` ("copy") to every `.pt-fact` of a `.hl-ptree-node` at runtime. The baseline is
       read with scripting off, so each button reads as one added word glued to the value before it (opendirectory-62: 30 missing and 30 added words, live page too).
       Those buttons are removed before the text is read, like `data-rv-chrome`.
   Both are keyed on the widget's own markup, never on the word, and both are counted in the `widget` line. A real word lost inside a process-tree node, and a real
   sentence hidden anywhere (inside a widget included), still FAIL; `--control-widget` and `--control-hidden` prove that on the real page.

   THE 90% FLOOR. If the words left on the page after stripping `data-rv-chrome`
   fall under 90% of the baseline's, the page FAILs even when the strips happen to
   make both sides agree: a chrome mark on an element that holds report text
   removes it from the page only, and without the floor a badly marked panel can
   vanish from the page while the counts still line up.

   PANEL NAMES ARE NEVER READ. The check compares text, counts, ids and id order,
   not panel ids, so it is indifferent to the prototype's bare tokens and the
   build's `tab-` prefix.

   CONTROLS. `--control` deletes one paragraph from the body of the page under
   test and requires FAIL with exactly that paragraph's word count missing.
   `--control-teardown` deletes one block INSIDE a CLOSED
   `details.hl-teardown` and requires the same: text inside a closed details is
   still read by `textContent`, and the control proves the gate sees it. The block is the
   first paragraph of 20 words or more; when no teardown holds one (a teardown of lists, tables
   and code) it is the first leaf block (li, td, th, dd, dt, p, pre, blockquote) of 8 words or more
   (TEARDOWN_BLOCK_FLOOR, T-0721 P7b), and the CONTROL line names the block's tag. A control
   whose known positive does not fire is NOT CHECKED, never PASS. If the page has
   no closed teardown, `--control-teardown` is NOT CHECKED with that reason rather
   than silently deleting from an open one.

   Exit 0 PASS, 1 FAIL, 2 NOT CHECKED. With a control the mutated page's verdict
   is printed and the exit code follows that verdict (1), as the gate would for a
   real loss; the CONTROL line says whether the control fired as designed.

   DEFANG-AWARE MODE (T-0500.1.12, `--defang`; new-report-gates.sh passes it whenever it is given a baseline). The rules
   (tasks/runs/T-0500.1.12/defang-rules.md, rule 5): "The completeness check compares page and baseline after normalising the
   defang forms in rules 1 and 2 (and only those); any other difference is a FAIL." Both sides are normalised, in the
   whitespace-collapsed text, by `defangNormalise` and by nothing else:
     rule 1   hxxp:// -> http://   hxxps:// -> https://   fxp:// -> ftp://   [.] -> .   [@] -> @
     rule 2   a command name whose first character is bracketed: [p]owershell -> powershell. Only a bracketed single letter or
              digit that STARTS a token (after whitespace or one of ( " ' ` $ | ; & = ,) and is followed directly by a letter,
              digit, dot, underscore or hyphen. [1] (a citation), [x] and [p] on their own are left alone.
   Everything else is untouched, so a removed word, a reworded word, `[dot]`, `(.)` or a bracket anywhere else still FAILs.
   The number of tokens normalised on each side is printed (`defang` line) and kept in the result. The mode is symmetric by
   design (a baseline that is already defanged normalises the same way), so it cannot tell a REFANG from a defang: the
   direction is the lint's job (check-defang.js), not this gate's. Without the flag the comparison is exact, as before.

   Run: node check-report-text.js --baseline <url-or-file> --page <url-or-file>
          [--width 1280,390] [--control] [--control-teardown] [--defang]
   Env: HL_CHROME (see lib/cdp.js) */

var path = require('node:path');
var fs = require('node:fs');
var url = require('node:url');

var COUNTS = [
  ['headings', 'h1,h2,h3,h4,h5,h6'],
  ['tables', 'table'],
  ['rows', 'tr'],
  ['figures', 'figure'],
  ['images', 'img'],
  ['teardowns', 'details.hl-teardown'],
  ['details', 'details'],
  ['code blocks', 'pre'],
  ['links', 'a[href]'],
  ['lists', 'ul,ol']
];

var COUNTS_JSON = JSON.stringify(COUNTS);

/* One round trip per document. Removes what the layout adds, then reads the
   text, counts, ids and id order from the same DOM state, so a strip cannot be
   reported against a different tree than the one that was measured. */
var EXTRACT_JS = '(function(){' +
  'var root=document.querySelector(".hl-post-content")||document.querySelector("main")||document.body;' +
  'if(!root)return JSON.stringify({error:"no article root"});' +
  'var chrome=0,chromeIds=[];' +
  '[].slice.call(root.querySelectorAll("[data-rv-chrome]")).forEach(function(e){' +
  'if(e.id)chromeIds.push(e.id);' +
  '[].slice.call(e.querySelectorAll("[id]")).forEach(function(x){if(x.id)chromeIds.push(x.id);});' +
  'if(e.parentNode){e.parentNode.removeChild(e);chrome++;}});' +
  '[].slice.call(root.querySelectorAll("script,style,title")).forEach(function(e){' +
  'if(e.parentNode)e.parentNode.removeChild(e);});' +
  // the process tree's runtime copy buttons: the widget's own control, keyed on its markup (see WIDGET CHROME above)
  'var copyN=0;[].slice.call(root.querySelectorAll(".hl-ptree-node .pt-fact > button.pt-copy")).forEach(function(b){' +
  'if(b.parentNode){b.parentNode.removeChild(b);copyN++;}});' +
  'var seen={},chromeUnique=chromeIds.filter(function(id){if(seen[id])return false;seen[id]=1;return true;});' +
  'var counts={};' +
  COUNTS_JSON + '.forEach(function(p){counts[p[0]]=root.querySelectorAll(p[1]).length;});' +
  'var all=[].slice.call(root.querySelectorAll("[id]"));' +
  'var ids=all.map(function(e){return e.id;}).filter(Boolean);' +
  // The h2/h3 sequence is the report's section order, which one-page mode restores.
  'var idSeq=[].slice.call(root.querySelectorAll("h2[id],h3[id]")).map(function(h){return h.id;});' +
  'var text=(root.textContent||"").replace(/\\s+/g," ").trim();' +
  // Per text node: is the text rendered? Closed details BODIES are exempt by
  // design, their summaries are not. The whole walk runs after chrome and
  // scripts are gone, so nothing generated is measured.
  'var hiddenW=0,hiddenN=0,hiddenS=[],boxW=0,boxN=0,boxS=[],collapsedW=0,lblW=0,lblN=0;' +
  'var tw=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,null),tn;' +
  'while((tn=tw.nextNode())){' +
  'var p=tn.parentElement;if(!p)continue;' +
  'var tv=(tn.nodeValue||"").replace(/\\s+/g," ").trim();if(!tv)continue;' +
  'var w=tv.split(" ").length;' +
  // a toggle label of an include widget (see WIDGET CHROME above): the widget shows one per state and hides the other
  'var isLbl=!!p.closest(".im-toggle[aria-hidden=true] > .im-toggle-text,.cx-toggle[aria-hidden=true] > .cx-toggle-text");' +
  'var el=p,why=null,collapsed=false;' +
  'while(el&&el!==document.documentElement){' +
  'var cs=getComputedStyle(el);' +
  'if(cs.display==="none"||cs.visibility==="hidden"||cs.visibility==="collapse"){' +
  'why=el.tagName.toLowerCase()+(el.id?"#"+el.id:"")+(el.hidden?" [hidden]":"")+' +
  '" display="+cs.display+" visibility="+cs.visibility;break;}' +
  'if(el.tagName==="DETAILS"&&!el.open){var sm=el.querySelector(":scope > summary");' +
  'if(!(sm&&sm.contains(p)))collapsed=true;}' +
  'if(el===root)break;el=el.parentElement;}' +
  'if(why&&isLbl){lblW+=w;lblN++;}' +
  'else if(why){hiddenW+=w;hiddenN++;if(hiddenS.length<6)hiddenS.push(why+" :: "+tv.slice(0,60));}' +
  'else if(collapsed){collapsedW+=w;}' +
  'else{var rg=document.createRange();rg.selectNodeContents(tn);' +
  'var rs=rg.getClientRects(),boxed=false;' +
  'for(var ri=0;ri<rs.length;ri++){if(rs[ri].width>0&&rs[ri].height>0){boxed=true;break;}}' +
  'if(!boxed&&isLbl){lblW+=w;lblN++;}' +
  'else if(!boxed){boxW+=w;boxN++;if(boxS.length<6)boxS.push(p.tagName.toLowerCase()+' +
  '(p.id?"#"+p.id:"")+" :: "+tv.slice(0,60));}}' +
  '}' +
  'var where=root.tagName.toLowerCase()+(root.id?"#"+root.id:"")+' +
  '(root.className?"."+String(root.className).split(" ")[0]:"");' +
  'return JSON.stringify({text:text,counts:counts,ids:ids,idSeq:idSeq,chromeIds:chromeUnique,' +
  'root:where,chrome:chrome,href:location.href,' +
  'hidden:{words:hiddenW,nodes:hiddenN,samples:hiddenS,noBoxWords:boxW,noBoxNodes:boxN,' +
  'noBoxSamples:boxS,collapsedWords:collapsedW},' +
  'widget:{copyControls:copyN,labelWords:lblW,labelNodes:lblN},' +
  'words:text?text.split(" ").length:0,chars:text.length});' +
'})()';

var DELETE_PARA_JS = '(function(){' +
  'var root=document.querySelector(".hl-post-content")||document.querySelector("main")||document.body;' +
  'var ps=[].slice.call(root.querySelectorAll("p"));' +
  'for(var i=0;i<ps.length;i++){' +
  // A paragraph inside generated chrome (a dashboard view's "how counted" line)
  // is not report text: deleting it changes nothing the comparison reads, so the
  // control would not fire and would look like a broken gate.
  'if(ps[i].closest("[data-rv-chrome]"))continue;' +
  'var w=(ps[i].textContent||"").replace(/\\s+/g," ").trim();' +
  'var n=w?w.split(" ").length:0;' +
  'if(n>=20){ps[i].parentNode.removeChild(ps[i]);' +
  'return JSON.stringify({words:n,text:w.slice(0,120)});}}' +
  'return JSON.stringify({words:0,text:null,why:"the page has no report paragraph of 20 words or more"});' +
'})()';

/* The word floor of the teardown control's second pass (T-0721 P7b). The control removes text and requires the ordered word diff to lose
   exactly that many words, so any size would measure; the floor keeps the removed block a sentence of report text and not a label
   ("Yes", a CVE id, a version) whose few words could equally be read as chrome. 8 is the floor the widget controls below already use
   for a sentence (WIDGET_SENTENCE_JS), and the paragraph floor of 20 above is kept first, so a report that has such a paragraph is
   measured exactly as before. */
var TEARDOWN_BLOCK_FLOOR = 8;

/* The control for text a reader does not see until a teardown is opened. It must
   delete from a CLOSED details, because a gate that only reads rendered text
   would pass without it; textContent reads closed details, and this proves it on
   the real page. `wasOpen` is reported so an open teardown cannot stand in for a
   closed one. */
var DELETE_TEARDOWN_JS = '(function(){' +
  'var root=document.querySelector(".hl-post-content")||document.querySelector("main")||document.body;' +
  'var ds=[].slice.call(root.querySelectorAll("details.hl-teardown"));' +
  'ds=ds.filter(function(d){return !d.closest("[data-rv-chrome]");});' +
  'if(!ds.length)return JSON.stringify({words:0,text:null,why:"the page has no details.hl-teardown"});' +
  // closed teardowns first, in document order, then any open one: an open one is only ever used when no closed one has a block (wasOpen says so)
  'var order=ds.filter(function(d){return !d.open;}).concat(ds.filter(function(d){return d.open;}));' +
  'function words(e){var w=(e.textContent||"").replace(/\\s+/g," ").trim();return {w:w,n:w?w.split(" ").length:0};}' +
  // T-0637: a block the page generated (an "i" note, a toolbar count) is not report text: deleting it proves nothing
  'function usable(e){return !e.closest("[data-rv-chrome]");}' +
  // pass 1, unchanged: the first paragraph of 20 words or more in the first teardown that has one
  'for(var i=0;i<order.length;i++){' +
  'var ps=[].slice.call(order[i].querySelectorAll("p")).filter(usable);' +
  'for(var j=0;j<ps.length;j++){var x=words(ps[j]);' +
  'if(x.n>=20){ps[j].parentNode.removeChild(ps[j]);' +
  'return JSON.stringify({words:x.n,text:x.w.slice(0,120),wasOpen:!!order[i].open,block:"p"});}}}' +
  // pass 2 (T-0721 P7b): a teardown of lists, tables and code holds no 20-word paragraph, and it is still teardown text. Any LEAF block
  // (one that holds no other candidate block, so the words lost are exactly its own) of TEARDOWN_BLOCK_FLOOR words or more is removed.
  'var SEL="p,li,td,th,dd,dt,pre,blockquote";' +
  'for(var k=0;k<order.length;k++){' +
  'var bs=[].slice.call(order[k].querySelectorAll(SEL)).filter(usable);' +
  'for(var m=0;m<bs.length;m++){if(bs[m].querySelector(SEL))continue;var y=words(bs[m]);' +
  'if(y.n>=' + TEARDOWN_BLOCK_FLOOR + '){var tag=bs[m].tagName.toLowerCase();bs[m].parentNode.removeChild(bs[m]);' +
  'return JSON.stringify({words:y.n,text:y.w.slice(0,120),wasOpen:!!order[k].open,block:tag});}}}' +
  'return JSON.stringify({words:0,text:null,wasOpen:!!order[0].open,' +
  'why:"the page has " + ds.length + " teardown(s) but none holds a block (p, li, td, th, dd, dt, pre, blockquote) of ' + TEARDOWN_BLOCK_FLOOR + ' words or more"});' +
'})()';

/* The controls for the widget exemption (fix5a). Each varies what the exemption varies: text INSIDE a widget.
     widget  removes the last word of one real report sentence inside a process-tree node (or, on a page with none, inside an install-modes or capability-axes
             card). The comparison must lose exactly that word.
     hidden  hides one real report sentence inside such a widget (display:none), leaving every word in place. The hidden-text check must FAIL with that many words.
   A page with no widget holding a sentence of 8 words or more is NOT CHECKED, never a pass. */
var WIDGET_SENTENCE_JS = 'var root=document.querySelector(".hl-post-content")||document.querySelector("main")||document.body;' +
  'var ws=[].slice.call(root.querySelectorAll(".hl-ptree-node .pt-why,.hl-ptree-node .pt-caveat,.hl-ptree-node .pt-what,.im-why,.cx-block-val,.cx-headline"));' +
  'ws=ws.filter(function(e){return !e.closest("[data-rv-chrome]")&&(e.textContent||"").replace(/\\s+/g," ").trim().split(" ").length>=8;});';
var DELETE_WIDGET_WORD_JS = '(function(){' + WIDGET_SENTENCE_JS +
  'if(!ws.length)return JSON.stringify({words:0,text:null,why:"the page has no sentence of 8 words or more inside a process-tree node or an install-modes or capability-axes card"});' +
  'var e=ws[0],tw=document.createTreeWalker(e,NodeFilter.SHOW_TEXT,null),n,last=null;' +
  'while((n=tw.nextNode())){if(/\\S/.test(n.nodeValue))last=n;}' +
  'var v=last.nodeValue,m=v.match(/^([\\s\\S]*?)(\\S+)(\\s*)$/);' +
  'var gone=m[2];last.nodeValue=m[1].replace(/\\s+$/,"")+m[3];' +
  'return JSON.stringify({words:1,text:gone+" (last word of: "+(e.textContent||"").replace(/\\s+/g," ").trim().slice(0,70)+")"});})()';
var HIDE_WIDGET_SENTENCE_JS = '(function(){' + WIDGET_SENTENCE_JS +
  'if(!ws.length)return JSON.stringify({words:0,text:null,why:"the page has no sentence of 8 words or more inside a process-tree node or an install-modes or capability-axes card"});' +
  'var e=ws[0],t=(e.textContent||"").replace(/\\s+/g," ").trim();e.style.display="none";' +
  'return JSON.stringify({words:t.split(" ").length,text:t,hide:true});})()';

function withOnePage(target) {
  if (/^https?:\/\//.test(target)) return target.replace(/#.*$/, '') + '#one-page';
  var abs = path.resolve(target);
  return url.pathToFileURL(abs).href + '#one-page';
}

/* The ordered word diff is the verdict, so this is the number the gate prints.
   The multiset is kept beside it only to tell "these words are gone" from "these
   words are here but in the wrong place": when the multiset is clean and the
   ordered diff is not, every difference is a move. */
function multisetDiff(a, b) {
  var counts = new Map();
  for (var i = 0; i < a.length; i++) counts.set(a[i], (counts.get(a[i]) || 0) + 1);
  for (var j = 0; j < b.length; j++) counts.set(b[j], (counts.get(b[j]) || 0) - 1);

  var missing = 0, added = 0, missingSample = [], addedSample = [];
  counts.forEach(function (n, w) {
    if (n > 0) {
      missing += n;
      if (missingSample.length < 12) missingSample.push('"' + w + '" x' + n);
    } else if (n < 0) {
      added += -n;
      if (addedSample.length < 12) addedSample.push('"' + w + '" x' + (-n));
    }
  });
  return { missing: missing, added: added, missingSample: missingSample, addedSample: addedSample };
}

/* A word-level ordered diff: the report's words against the page's, in order.
   Common prefix and suffix are trimmed first (cheap, and it makes the identical
   case O(1)), then a Myers diff runs on the middle. Myers is bounded: a pair
   that differs in more than MAX_D places falls back to "the middle is all
   missing and added", flagged `approximate`, because a gate that hangs on a bad
   pair is worse than one that says how it counted. */
var MAX_D = 3000;

function diffWords(a, b) {
  var pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  var suf = 0;
  while (suf < a.length - pre && suf < b.length - pre &&
         a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;

  var am = a.slice(pre, a.length - suf);
  var bm = b.slice(pre, b.length - suf);

  if (!am.length && !bm.length) {
    return { missing: 0, added: 0, ops: [], approximate: false };
  }
  if (!am.length || !bm.length) {
    return {
      missing: am.length, added: bm.length,
      ops: am.length ? [{ op: 'del', words: am.slice(0, 12) }] : [{ op: 'add', words: bm.slice(0, 12) }],
      approximate: false
    };
  }

  var N = am.length, M = bm.length;
  var max = Math.min(N + M, MAX_D);
  var off = max + 1;
  var v = new Int32Array(2 * max + 3);
  var trace = [];

  for (var d = 0; d <= max; d++) {
    trace.push(v.slice());
    for (var k = -d; k <= d; k += 2) {
      var x;
      if (k === -d || (k !== d && v[off + k - 1] < v[off + k + 1])) x = v[off + k + 1];
      else x = v[off + k - 1] + 1;
      var y = x - k;
      while (x < N && y < M && am[x] === bm[y]) { x++; y++; }
      v[off + k] = x;
      if (x >= N && y >= M) {
        return backtrack(trace, am, bm, d, off);
      }
    }
  }

  return {
    missing: N, added: M,
    ops: [{ op: 'del', words: am.slice(0, 12) }, { op: 'add', words: bm.slice(0, 12) }],
    approximate: true
  };
}

function backtrack(trace, a, b, dEnd, off) {
  var x = a.length, y = b.length;
  var missing = 0, added = 0, ops = [];
  for (var d = dEnd; d > 0; d--) {
    var v = trace[d];
    var k = x - y;
    var prevK = (k === -d || (k !== d && v[off + k - 1] < v[off + k + 1])) ? k + 1 : k - 1;
    var prevX = v[off + prevK];
    var prevY = prevX - prevK;
    while (x > prevX && y > prevY) { x--; y--; }
    if (x === prevX) {
      added++;
      if (ops.length < 12) ops.push({ op: 'add', word: b[y - 1] });
      y--;
    } else {
      missing++;
      if (ops.length < 12) ops.push({ op: 'del', word: a[x - 1] });
      x--;
    }
    x = prevX;
    y = prevY;
  }
  return { missing: missing, added: added, ops: ops, approximate: false };
}

/* Every baseline id must exist exactly once on the page. Returned as a list of
   problems, empty when clean. */
function checkIds(baselineIds, pageIds) {
  var seen = {};
  pageIds.forEach(function (id) { seen[id] = (seen[id] || 0) + 1; });
  var problems = [];
  baselineIds.forEach(function (id) {
    var n = seen[id] || 0;
    if (n === 0) problems.push('id "' + id + '" is missing from the page');
    else if (n > 1) problems.push('id "' + id + '" appears ' + n + ' times on the page');
  });
  return problems;
}

/* The h2/h3 sequence is the section order one-page mode restores. A moved
   section, a swapped section and a deleted section all show here, whatever the
   word counts say. */
function checkSequence(baselineSeq, pageSeq) {
  if (!baselineSeq || !pageSeq) {
    return ['the h2/h3 id sequence was not measured on ' +
      (!baselineSeq ? 'the baseline' : 'the page') + ', so section order is NOT CHECKED'];
  }
  var i = 0;
  while (i < baselineSeq.length && i < pageSeq.length && baselineSeq[i] === pageSeq[i]) i++;
  if (i === baselineSeq.length && i === pageSeq.length) return [];
  return ['the h2/h3 id sequence differs at position ' + (i + 1) + ': baseline "' +
    (baselineSeq[i] === undefined ? '(end)' : baselineSeq[i]) + '" vs page "' +
    (pageSeq[i] === undefined ? '(end)' : pageSeq[i]) + '" (' + baselineSeq.length +
    ' baseline vs ' + pageSeq.length + ' page)'];
}

function hiddenProblems(hidden) {
  if (!hidden) {
    return ['visibility was not measured on the page, so text hidden from the reader is NOT CHECKED'];
  }
  var problems = [];
  if (hidden.words) {
    problems.push(hidden.words + ' words are hidden from the reader (' + hidden.nodes +
      ' non-chrome text node(s) under display:none, visibility:hidden or visibility:collapse): ' +
      (hidden.samples || []).join(' | '));
  }
  if (hidden.noBoxWords) {
    problems.push(hidden.noBoxWords + ' words have no rendered box (' + hidden.noBoxNodes +
      ' non-chrome text node(s) with no non-zero client rect): ' +
      (hidden.noBoxSamples || []).join(' | '));
  }
  return problems;
}

/* The ONLY normalisation --defang applies (rules 1 and 2 of defang-rules.md). Returns the text and the number of tokens changed. */
var DEFANG_FORMS = [
  [/\bhxxps:\/\//g, 'https://'],
  [/\bhxxp:\/\//g, 'http://'],
  [/\bfxp:\/\//g, 'ftp://'],
  [/\[\.\]/g, '.'],
  [/\[@\]/g, '@'],
  /* rule 1, IPv6: the colon of an address written [:] (2001[:]db8[:][:]7 -> 2001:db8::7). Only between hex digits, colons or the
     brackets of a neighbouring [:], so a lone [:] after a word is left alone. */
  [/(?<=[0-9A-Fa-f:\]])\[:\](?=[0-9A-Fa-f:\[])/g, ':']
];
var DEFANG_CMD = /(^|[\s("'`$|;&=,])\[([A-Za-z0-9])\](?=[A-Za-z0-9._-])/g;
function defangNormalise(text) {
  var n = 0, t = String(text || '');
  DEFANG_FORMS.forEach(function (f) { t = t.replace(f[0], function () { n++; return f[1]; }); });
  t = t.replace(DEFANG_CMD, function (m, pre, ch) { n++; return pre + ch; });
  return { text: t, tokens: n };
}

/* LINKS CONVERTED TO TEXT, derived from the markdown (T-0500.1.12 harden2). A report edit may turn a link to attacker
   material into plain defanged text (defang-rules.md rule 1). The rendered page then holds one link fewer, and that is the
   only difference allowed in the link count. The number is not a flag the caller sets: it is measured from the two markdown
   sources as the links of the baseline that the edited source no longer links and whose visible text it still carries.
   A link dropped from the page with no such change in the source (text kept, the source still links it) is not counted, so
   the link count still FAILs. Inline [text](target), [text][label] with its definition, <scheme://autolinks> and <a href>
   are read; fenced code, code spans and HTML comments are skipped (they render no link). A bare URL is not read: the report renderer does
   not link one. */
function stripCode(md) {
  var out = [], fence = null;
  String(md || '').split('\n').forEach(function (ln) {
    var m = /^\s{0,3}(`{3,}|~{3,})/.exec(ln);
    if (fence) { if (m && m[1][0] === fence[0] && m[1].length >= fence.length) fence = null; out.push(''); return; }
    if (m) { fence = m[1]; out.push(''); return; }
    out.push(ln.replace(/(`+)[^`\n]*?\1/g, function (c) { return ' '.repeat(c.length); }));
  });
  /* an HTML comment renders nothing: its links and its text are not on the page (T-0500.1.12 r2fix, F4); newlines kept */
  return out.join('\n').replace(/<!--[\s\S]*?(?:-->|$)/g, function (c) { return c.replace(/[^\n]/g, ' '); });
}
function markdownLinks(md) {
  var src = stripCode(md), links = [], defs = {}, i;
  src.replace(/^\s{0,3}\[([^\]\^][^\]]*)\]:\s*<?(\S+?)>?(?:\s+["'(].*)?$/gm, function (m, label, target) {
    defs[label.toLowerCase().replace(/\s+/g, ' ')] = target; return m;
  });
  for (i = 0; i < src.length; i++) {
    if (src[i] !== '[' || src[i - 1] === '!' || src[i - 1] === '\\') continue;
    var d = 1, j = i + 1;
    while (j < src.length && d > 0) { if (src[j] === '\\') j++; else if (src[j] === '[') d++; else if (src[j] === ']') d--; j++; }
    if (d !== 0) continue;
    var text = src.slice(i + 1, j - 1), target = null, end = j;
    if (src[j] === '(') {
      var pd = 1, k = j + 1;
      while (k < src.length && pd > 0) { if (src[k] === '\\') k++; else if (src[k] === '(') pd++; else if (src[k] === ')') pd--; k++; }
      if (pd === 0) { target = src.slice(j + 1, k - 1).trim().replace(/^<|>$/g, '').replace(/\s+["'].*$/, ''); end = k; }
    } else if (src[j] === '[') {
      var e = src.indexOf(']', j);
      if (e !== -1) {
        var lab = (src.slice(j + 1, e) || text).toLowerCase().replace(/\s+/g, ' ');
        if (defs[lab] !== undefined) { target = defs[lab]; end = e + 1; }
      }
    }
    if (target === null || /^\^/.test(text)) continue;
    links.push({ text: text, target: target });
    i = end - 1;
  }
  src.replace(/<((?:https?|ftp|mailto):[^>\s]+)>/gi, function (m, t) { links.push({ text: t, target: t }); return m; });
  src.replace(/<a\s[^>]*href\s*=\s*["']?([^"'\s>]+)["']?[^>]*>([\s\S]*?)<\/a>/gi, function (m, t, x) {
    links.push({ text: x.replace(/<[^>]*>/g, ''), target: t }); return m;
  });
  return links;
}
function plain(t) { return defangNormalise(String(t || '').replace(/[*_`]/g, '').replace(/\s+/g, ' ').trim()).text; }
function linksConverted(baseMd, pageMd) {
  var pageLinks = markdownLinks(pageMd), held = {}, pagePlain = plain(stripCode(pageMd).replace(/\[([^\]]*)\]\([^)]*\)/g, '$1'));
  pageLinks.forEach(function (l) { var k = plain(l.target); held[k] = (held[k] || 0) + 1; });
  var converted = [];
  markdownLinks(baseMd).forEach(function (l) {
    var k = plain(l.target);
    if (held[k] > 0) { held[k]--; return; }
    var t = plain(l.text);
    if (t && pagePlain.indexOf(t) !== -1) converted.push(l);
  });
  return { count: converted.length, converted: converted, baseline: markdownLinks(baseMd).length, page: pageLinks.length };
}

function compare(base, page, opts) {
  var defang = null;
  if (opts && opts.defang) {
    var nb = defangNormalise(base.text), np = defangNormalise(page.text);
    defang = { baseline: nb.tokens, page: np.tokens };
    base = Object.assign({}, base, { text: nb.text });
    page = Object.assign({}, page, { text: np.text });
  }
  var aw = base.text ? base.text.split(' ') : [];
  var bw = page.text ? page.text.split(' ') : [];
  var ms = multisetDiff(aw, bw);
  var seq = diffWords(aw, bw);

  /* Words held but not in report order: the multiset agrees and the sequence
     does not, so every difference is a move, not a loss. */
  var reordered = (!ms.missing && !ms.added && (seq.missing || seq.added))
    ? seq.missing + seq.added : 0;

  /* The floor is not a second opinion on the word diff: it is the tripwire for a
     chrome mark on an element that holds report text, which strips that text from
     the page only. Measured against the baseline, never against the page. */
  var floor = Math.ceil(aw.length * 0.9);
  var floorProblem = null;
  if (bw.length < floor) {
    floorProblem = 'the page holds ' + bw.length + ' words after stripping data-rv-chrome, ' +
      (aw.length ? (Math.round((bw.length / aw.length) * 1000) / 10) : 0) + '% of the baseline\'s ' +
      aw.length + ', under the 90% floor (' + floor + ' words): a data-rv-chrome mark on an ' +
      'element that holds report text strips it from the page only';
  }

  var countProblems = [];
  /* the only allowed drop in links: the links the source converted to text (opts.linksConverted, measured from the markdown) */
  var linkDrop = (opts && opts.defang && opts.linksConverted > 0) ? opts.linksConverted : 0;
  COUNTS.forEach(function (p) {
    var k = p[0];
    var expect = base.counts[k] - (k === 'links' ? linkDrop : 0);
    if (expect !== page.counts[k]) {
      countProblems.push(k + ' ' + base.counts[k] + ' baseline vs ' + page.counts[k] + ' page' +
        (k === 'links' && linkDrop ? ' (' + linkDrop + ' link(s) converted to text in the source allowed, so ' + expect + ' expected)' : ''));
    }
  });

  var idProblems = checkIds(base.ids, page.ids);
  (page.chromeIds || []).forEach(function (id) {
    if (base.ids.indexOf(id) !== -1) {
      idProblems.push('id "' + id + '" is carried by a generated (data-rv-chrome) element, so ' +
        'the link that should reach the report element lands on the layout\'s own control');
    }
  });

  var seqProblems = checkSequence(base.idSeq, page.idSeq);
  var visProblems = hiddenProblems(page.hidden);

  /* R2-05 (T-0842): an unmeasured visibility is NOT CHECKED, never a problem
     against the report. It used to be pushed into `problems`, which decide the
     status, so a page whose visibility was never measured came out FAIL: a
     caller reading the exit code called the report's completeness a FAIL when
     the truth was "the browser did not measure visibility". The sentence still
     travels in visProblems (the VISIBLE row prints it), and a page with a REAL
     loss still FAILs with the unmeasured state carried as that sub-verdict. */
  var visNotMeasured = !page.hidden;

  var problems = [];
  if (seq.missing || seq.added) {
    problems.push(seq.missing + ' words missing and ' + seq.added + ' added, in report order');
  }
  if (reordered) {
    problems.push(reordered + ' words out of report order: every word is still present, but ' +
      'a paragraph or section sits where the report does not put it');
  }
  if (floorProblem) problems.push(floorProblem);
  if (!visNotMeasured) visProblems.forEach(function (p) { problems.push(p); });
  countProblems.forEach(function (p) { problems.push('count: ' + p); });
  idProblems.forEach(function (p) { problems.push('id: ' + p); });
  seqProblems.forEach(function (p) { problems.push(p); });

  var status = problems.length ? 'FAIL' : visNotMeasured ? 'NOT CHECKED' : 'PASS';

  return {
    status: status,
    reason: visNotMeasured
      ? 'visibility was not measured on the page, so text hidden from the reader is NOT CHECKED'
      : null,
    problems: problems,
    missing: seq.missing,
    added: seq.added,
    multiset: { missing: ms.missing, added: ms.added },
    missingSample: ms.missingSample,
    addedSample: ms.addedSample,
    reordered: reordered,
    outOfOrder: reordered,
    approximate: seq.approximate,
    ops: seq.ops,
    words: { baseline: aw.length, page: bw.length },
    floor: floor,
    floorProblem: floorProblem,
    chars: { baseline: base.chars, page: page.chars },
    counts: { baseline: base.counts, page: page.counts },
    countProblems: countProblems,
    defang: defang,
    linksConverted: linkDrop,
    hidden: page.hidden || null,
    widget: page.widget || null,
    visProblems: visProblems,
    ids: { baseline: base.ids.length, page: page.ids.length, problems: idProblems },
    idSeq: { baseline: (base.idSeq || []).length, page: (page.idSeq || []).length, problems: seqProblems }
  };
}

function line(r, label) {
  console.log('  ' + label.padEnd(9) + r.words.baseline + ' words, ' + r.chars.baseline +
    ' chars  ->  ' + r.words.page + ' words, ' + r.chars.page + ' chars');
  if (r.defang) console.log('  defang    ' + r.defang.page + ' defang token(s) normalised on the page, ' + r.defang.baseline +
    ' on the baseline (rules 1 and 2 only; every other difference still counts)');
  if (r.defang) console.log('  links     ' + r.linksConverted + ' link(s) converted to text in the markdown source (derived from the two sources; any other change in the link count still FAILs)');
  console.log('  words     missing ' + r.missing + ', added ' + r.added +
    ' (ordered, in report order: a moved paragraph counts as both)' +
    (r.approximate ? '  [APPROXIMATE: the pair differs in more than ' + MAX_D + ' places]' : ''));
  if (r.reordered) {
    console.log('  order     ' + r.reordered + ' words out of report order, FAIL: the words are ' +
      'all present but not where the report puts them (same words: missing ' + r.multiset.missing +
      ', added ' + r.multiset.added + ')');
  }
  console.log('  floor     ' + r.words.page + ' of ' + r.words.baseline + ' words (' +
    (r.words.baseline ? (Math.round((r.words.page / r.words.baseline) * 1000) / 10) : 0) +
    '%), 90% floor is ' + r.floor + ' words');
  console.log('  visible   ' + (r.hidden
    ? (r.hidden.words ? r.hidden.words + ' hidden words in ' + r.hidden.nodes + ' text node(s)' :
        'every article word is rendered') +
      ', ' + (r.hidden.noBoxWords || 0) + ' with no box, ' +
      (r.hidden.collapsedWords || 0) + ' inside closed teardowns (exempt by design)'
    : 'NOT MEASURED, so hidden text is not checked'));
  console.log('  widget    ' + (r.widget
    ? r.widget.copyControls + ' process-tree copy button(s) and ' + r.widget.labelWords + ' toggle-label word(s) in ' + r.widget.labelNodes +
      ' node(s) are the include widgets\' own chrome (exempt, keyed on their markup)'
    : 'NOT MEASURED'));
  var pairs = COUNTS.map(function (p) {
    var k = p[0];
    return k + ' ' + r.counts.page[k] + '/' + r.counts.baseline[k];
  });
  console.log('  counts    page/baseline: ' + pairs.join(', '));
  console.log('  ids       ' + r.ids.page + ' on the page, ' + r.ids.baseline + ' in the baseline, ' +
    (r.ids.problems.length ? r.ids.problems.length + ' problem(s)' : 'all present exactly once'));
  console.log('  sequence  ' + r.idSeq.page + ' h2/h3 ids on the page, ' + r.idSeq.baseline +
    ' in the baseline' +
    (r.idSeq.problems.length ? ', order differs' : ', same ids in the same order'));
  r.countProblems.forEach(function (p) { console.log('  COUNT     ' + p); });
  r.visProblems.forEach(function (p) { console.log('  VISIBLE   ' + p); });
  r.ids.problems.forEach(function (p) { console.log('  ID        ' + p); });
  r.idSeq.problems.forEach(function (p) { console.log('  ORDER     ' + p); });
  if (r.floorProblem) console.log('  FLOOR     ' + r.floorProblem);
  if (r.missingSample.length || r.addedSample.length) {
    if (r.missingSample.length) console.log('  missing   ' + r.missingSample.join(' '));
    if (r.addedSample.length) console.log('  added     ' + r.addedSample.join(' '));
  }
  if (r.missing || r.added) {
    if (r.ops.length) {
      console.log('  diff      ' + r.ops.map(function (o) {
        return (o.op === 'del' ? '-' : '+') + (o.word !== undefined ? o.word : (o.words || []).join(' '));
      }).join(' | '));
    }
  }
}

async function main() {
  var argv = process.argv.slice(2);
  function arg(name) {
    var i = argv.indexOf(name);
    return i === -1 ? null : argv[i + 1];
  }
  var baselineArg = arg('--baseline');
  var pageArg = arg('--page');
  var widthArg = arg('--width') || '1280';
  var control = argv.indexOf('--control') !== -1;
  var controlTeardown = argv.indexOf('--control-teardown') !== -1;
  var controlWidget = argv.indexOf('--control-widget') !== -1;
  var controlHidden = argv.indexOf('--control-hidden') !== -1;
  var cmpOpts = { defang: argv.indexOf('--defang') !== -1, linksConverted: 0 };
  var baseMdArg = arg('--baseline-md'), pageMdArg = arg('--page-md');
  if (cmpOpts.defang && baseMdArg && pageMdArg) {
    if (!fs.existsSync(baseMdArg) || !fs.existsSync(pageMdArg)) {
      console.log('NOT CHECKED  --baseline-md / --page-md not found');
      process.exit(2);
    }
    var lc = linksConverted(fs.readFileSync(baseMdArg, 'utf8'), fs.readFileSync(pageMdArg, 'utf8'));
    cmpOpts.linksConverted = lc.count;
    console.log('links converted to text, from the markdown: ' + lc.count + ' (source links ' + lc.baseline + ' -> ' + lc.page + ')');
  }

  if (!baselineArg || !pageArg) {
    console.error('usage: node check-report-text.js --baseline <url-or-file> --page <url-or-file> ' +
      '[--width 1280,390] [--control] [--control-teardown] [--control-widget] [--control-hidden] [--defang [--baseline-md FILE --page-md FILE]]');
    process.exit(2);
  }
  if (!fs.existsSync(baselineArg) && !/^https?:\/\//.test(baselineArg)) {
    console.log('NOT CHECKED  baseline not found: ' + baselineArg);
    process.exit(2);
  }
  if (!fs.existsSync(pageArg) && !/^https?:\/\//.test(pageArg)) {
    console.log('NOT CHECKED  page not found: ' + pageArg);
    process.exit(2);
  }

  var CDP;
  try { CDP = require('./lib/cdp.js'); }
  catch (e) {
    console.log('NOT CHECKED  lib/cdp.js did not load: ' + e.message);
    process.exit(2);
  }

  var widths = String(widthArg).split(',').map(function (w) { return parseInt(w, 10); })
    .filter(function (w) { return w > 0; });
  if (!widths.length) {
    console.log('NOT CHECKED  --width carried no usable width');
    process.exit(2);
  }

  var controls = [];
  if (control) controls.push('paragraph');
  if (controlTeardown) controls.push('teardown');
  if (controlWidget) controls.push('widget');
  if (controlHidden) controls.push('hidden');

  var all = [];

  /* One browser at a time, each started by this run on a port the browser
     chooses itself (lib/cdp.js; no port is passed here).

     MEASURED 2026-10-29: opening the baseline and the page in two browsers that
     both defaulted to port 9377 made the second launch attach to the FIRST
     browser's target list, because the first had not finished exiting and the
     port was still held. Both extractions then ran against the same document and
     the check reported a perfect match between a page and itself, which is the
     worst possible false pass. A counter of fixed ports (9401, 9402, ...) only
     moved the collision: a browser left over from another run still answered on
     one of them (2026-10-31, T-0505). lib/cdp.js now asks the browser for a free
     port and reads it from the browser's own profile, refuses a different
     browser answering there, and kills its browser on every exit path; the
     location check below stays as the tripwire for the same fault.

     SCRIPTS OFF FOR THE BASELINE, ON FOR THE PAGE, and both halves are measured.
     The live page carries inline scripts inside the article that add a "Copy"
     button to every <pre> and the figure-nav chips at runtime: with scripting on,
     its article reads 15,648 words / 98,404 chars / 43 links, against the
     prototype's 15,648 / 98,400 / 19. Those numbers came from the SERVER HTML,
     which is what "the report as published before tagging" means, and they are
     what the prototype's own completeness run measured with BeautifulSoup. So
     the baseline is read with scripting disabled (the article exactly as
     published), and the page is read with its own script running, because the
     tabbed page builds its panels and views at runtime and that is what is being
     checked. */
  for (var wi = 0; wi < widths.length; wi++) {
    var width = widths[wi];
    console.log('');
    console.log('== ' + width + 'px ==');

    async function openDoc(target, scripts) {
      var pg;
      try {
        pg = await CDP.open(scripts ? withOnePage(target) : 'about:blank',
          { width: width, height: 1400, settle: scripts ? 3000 : 500 });
        if (!scripts) {
          await pg.send('Emulation.setScriptExecutionDisabled', { value: true });
          await pg.send('Page.navigate', { url: withOnePage(target) });
          await CDP.sleep(2500);
        }
      } catch (e) {
        console.log('NOT CHECKED  ' + e.message);
        process.exit(2);
      }
      return pg;
    }

    var base, pg;
    try {
      var bp = await openDoc(baselineArg, false);
      try {
        base = JSON.parse(await bp.evaluate(EXTRACT_JS));
      } finally { bp.close(); }
      if (base.error) { console.log('NOT CHECKED  baseline: ' + base.error); process.exit(2); }

      var pp = await openDoc(pageArg, true);
      try {
        pg = JSON.parse(await pp.evaluate(EXTRACT_JS));
        if (pg.error) { console.log('NOT CHECKED  page: ' + pg.error); process.exit(2); }
      } finally { pp.close(); }
    } catch (e) {
      console.log('NOT CHECKED  ' + String(e.message || e).split('\n')[0]);
      process.exit(2);
    }

    console.log('  baseline  ' + base.root + '  (' + base.chrome + ' chrome nodes stripped)');
    console.log('  page      ' + pg.root + '  (' + pg.chrome + ' chrome nodes stripped)');
    if (base.href === pg.href) {
      console.log('NOT CHECKED  both browsers read ' + base.href + '; one launch attached to the ' +
        'other\'s target, so this run compared a document with itself');
      process.exit(2);
    }

    var r = compare(base, pg, cmpOpts);
    line(r, 'text');
    console.log('  ' + r.status);

    /* Each control runs on its own fresh load of the page, because deleting two
       paragraphs from one document would conflate the two known positives. */
    if (controls.length) {
      var ctrl = [];
      for (var ci = 0; ci < controls.length; ci++) {
        var kind = controls[ci];
        var del, rc;
        try {
          var cp = await openDoc(pageArg, true);
          try {
            del = JSON.parse(await cp.evaluate(kind === 'teardown' ? DELETE_TEARDOWN_JS
              : kind === 'widget' ? DELETE_WIDGET_WORD_JS : kind === 'hidden' ? HIDE_WIDGET_SENTENCE_JS : DELETE_PARA_JS));
            if (!del.words) {
              console.log('CONTROL NOT CHECKED  ' + del.why);
              process.exit(2);
            }
            if (kind === 'teardown' && del.wasOpen) {
              console.log('CONTROL NOT CHECKED  the only teardown on the page was already open, so ' +
                'this control cannot show that text inside a CLOSED details is counted');
              process.exit(2);
            }
            rc = compare(base, JSON.parse(await cp.evaluate(EXTRACT_JS)), cmpOpts);
          } finally { cp.close(); }
        } catch (e) {
          console.log('NOT CHECKED  ' + String(e.message || e).split('\n')[0]);
          process.exit(2);
        }

        line(rc, 'control');
        /* The control must lose exactly the deleted paragraph and nothing else.
           Measured against the clean run on the same page, not against zero:
           on a page that already fails order (the prototype's one-page mode
           re-appends blocks in tab order) the absolute count is not the
           paragraph's length, but the DELTA is. When the ordered diff hits its
           bound, the multiset delta carries the control and says so: a deleted
           contiguous paragraph adds exactly its word count to `missing` there,
           where the ordered diff can no longer localise it. */
        var byMultiset = rc.approximate;
        var beforeMissing = byMultiset ? r.multiset.missing : r.missing;
        var beforeAdded = byMultiset ? r.multiset.added : r.added;
        var afterMissing = byMultiset ? rc.multiset.missing : rc.missing;
        var afterAdded = byMultiset ? rc.multiset.added : rc.added;
        var fired = kind === 'hidden'
          ? (rc.status === 'FAIL' && afterMissing === beforeMissing && afterAdded === beforeAdded &&
             (rc.hidden ? rc.hidden.words : 0) >= (r.hidden ? r.hidden.words : 0) + del.words)
          : (rc.status === 'FAIL' && afterMissing === beforeMissing + del.words && afterAdded === beforeAdded);
        console.log('  CONTROL   [' + kind + '] ' + (kind === 'hidden'
          ? 'hid a ' + del.words + '-word sentence inside a widget (display:none), ' + (rc.hidden ? rc.hidden.words : 0) + ' hidden words (' + (r.hidden ? r.hidden.words : 0) + ' before)'
          : kind === 'widget' ? 'removed one word inside a widget'
          : 'deleted a ' + del.words + '-word ' + (kind === 'teardown' && del.block && del.block !== 'p' ? '<' + del.block + '> block' : 'paragraph') + ' ' +
            (kind === 'teardown' ? 'inside a ' + (del.wasOpen ? 'OPEN' : 'CLOSED') + ' details.hl-teardown' : 'from the body')) +
          ' ("' + String(del.text).slice(0, 60) + '..."): verdict ' + rc.status + ', ' +
          afterMissing + ' missing (' + beforeMissing + ' before the delete), ' + afterAdded +
          ' added  ->  ' + (fired ? 'FIRED' : 'DID NOT FIRE') +
          (byMultiset ? '  [word order was already out by more than ' + MAX_D +
            ' places, so the control is read on the word counts]' : ''));
        if (!fired) {
          console.log('NOT CHECKED  the control did not fire: this check cannot be trusted on this pair');
          process.exit(2);
        }
        rc.control = { kind: kind, deleted: del.words, fired: true };
        ctrl.push(rc);
      }
      r = ctrl[ctrl.length - 1];
      r.controls = ctrl.map(function (c) { return c.control; });
    }

    all.push({ width: width, r: r });
  }

  /* R2-05 (T-0842): NOT CHECKED is its own answer and its own exit code (2),
     which new-report-gates.sh already labels NOT CHECKED. It used to be folded
     into the `status !== 'PASS'` bucket that exits 1, so an unmeasured
     visibility read as a completeness FAIL. */
  var failed = all.filter(function (a) { return a.r.status === 'FAIL'; });
  var notChecked = all.filter(function (a) { return a.r.status === 'NOT CHECKED'; });
  console.log('');
  console.log((failed.length ? 'FAIL' : notChecked.length ? 'NOT CHECKED' : 'PASS') + '  ' +
    (failed.length
      ? failed.map(function (a) { return a.width + 'px: ' + a.r.missing + ' missing, ' +
          a.r.added + ' added' +
          (a.r.hidden && a.r.hidden.words ? ', ' + a.r.hidden.words + ' hidden from the reader' : '') +
          (a.r.hidden && a.r.hidden.noBoxWords ? ', ' + a.r.hidden.noBoxWords + ' with no box' : '') +
          (a.r.reordered ? ', ' + a.r.reordered + ' out of order' : '') +
          (a.r.controls ? ' (control: ' + a.r.controls.map(function (c) {
            return c.kind + ' ' + c.deleted + ' words';
          }).join(', ') + ')' : ''); }).join('; ')
      : notChecked.length
        ? notChecked.map(function (a) { return a.width + 'px: ' + a.r.reason; }).join('; ')
        : 'every word, in order and rendered, every count, every id and the h2/h3 sequence ' +
          'matches at ' + all.map(function (a) { return a.width + 'px'; }).join(' and ')));
  process.exit(failed.length ? 1 : notChecked.length ? 2 : 0);
}

module.exports = {
  COUNTS: COUNTS,
  EXTRACT_JS: EXTRACT_JS,
  DELETE_PARA_JS: DELETE_PARA_JS,
  DELETE_TEARDOWN_JS: DELETE_TEARDOWN_JS,
  DELETE_WIDGET_WORD_JS: DELETE_WIDGET_WORD_JS,
  HIDE_WIDGET_SENTENCE_JS: HIDE_WIDGET_SENTENCE_JS,
  diffWords: diffWords,
  multisetDiff: multisetDiff,
  hiddenProblems: hiddenProblems,
  checkIds: checkIds,
  checkSequence: checkSequence,
  compare: compare,
  defangNormalise: defangNormalise,
  markdownLinks: markdownLinks,
  linksConverted: linksConverted,
  withOnePage: withOnePage,
  MAX_D: MAX_D
};

if (require.main === module) {
  main().catch(function (e) {
    console.log('NOT CHECKED  ' + String(e.message || e).split('\n')[0]);
    process.exit(2);
  });
}
