---
title: Search
layout: page
permalink: /search/
description: "Full-text search across every published report, detection page and IOC feed on The Hunter's Ledger."
hl_idx: single
---

<header class="hl-page-header hl-d-plate" style="--ph-accent: #58a6ff;">
  <div class="hl-page-header__label hl-d-kicker">Search</div>
  <h1 class="hl-page-header__title">Search the Ledger</h1>
  <div class="hl-page-header__desc">Full-text search across every published report, detection page and IOC feed. Type an indicator, a technique, a tool name or a phrase, and narrow by section. Put a term in "quotes" to match it exactly.</div>
</header>

{%- comment -%}
  The index (/pagefind/, plus /pagefind-wire/ for the Wire rows, merged at query time
  with mergeIndex and indexWeight 0.3) is produced by Pagefind in the deploy workflow, after
  the Jekyll build and before the artifact upload. It does not exist in a local
  `jekyll build`, so the script's onerror shows a plain notice instead of an
  empty box. ?q= in the URL seeds the query and is kept in step with the input
  (replaceState, no history entries), so a result page can be shared or
  bookmarked.
{%- endcomment -%}
<link rel="stylesheet" href="{{ '/pagefind/pagefind-ui.css' | relative_url }}">
<p id="hl-search-tip" class="hl-search__tip" aria-live="polite" hidden></p>
<div id="hl-search" class="hl-search"></div>
<p id="hl-search-notice" class="hl-search__notice" hidden></p>
<script>
(function () {
  var mount = document.getElementById('hl-search');
  var notice = document.getElementById('hl-search-notice');
  var base = '{{ site.baseurl }}';

  function say(text) {
    if (!notice) return;
    notice.textContent = text;
    notice.hidden = false;
  }

  function queryFromUrl() {
    try {
      var q = new URLSearchParams(window.location.search).get('q');
      return q ? q.trim() : '';
    } catch (e) { return ''; }
  }

  function syncUrl(q) {
    try {
      var url = new URL(window.location.href);
      if (q) url.searchParams.set('q', q); else url.searchParams.delete('q');
      window.history.replaceState(null, '', url.toString());
    } catch (e) { /* URL API missing: the search still works, the address bar just does not follow it */ }
  }

  // Quoted search (T-0652). Unquoted, Pagefind splits 74.208.158.106 into 74, 208, 158, 106 and
  // prefix-matches each piece, so a search stays broad: it also returns hashes, version numbers and
  // dates that share those digits. That breadth is kept on purpose. A term the reader puts in quotes is
  // matched whole, fanged or defanged (Pagefind does this natively; measured on the live index
  // 2026-11-16: "87.106.143.220" 27 results, all right, against 29 with 2 wrong unquoted; an absent IP
  // quoted returns none). When the box holds one unquoted indicator, a tip above it offers the quoted
  // search in one click, since most readers will not know quotes do this.
  var INDICATOR = [
    /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/,                 // IPv4, optional port
    /^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]{1,62}$/i,               // domain
    /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i,          // MD5, SHA1, SHA256
    /^cve-\d{4}-\d{4,}$/i                                     // CVE id
  ];
  function isLoneIndicator(term) {
    var t = (term || '').trim();
    if (!t || /["\s]/.test(t)) return false;
    var plain = t.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.');
    for (var i = 0; i < INDICATOR.length; i++) {
      if (INDICATOR[i].test(plain)) return true;
    }
    return false;
  }

  var s = document.createElement('script');
  s.src = base + '/pagefind/pagefind-ui.js';
  s.onerror = function () {
    say('The search index is built when the site deploys; it is not available in a local preview.');
  };
  s.onload = function () {
    if (typeof PagefindUI === 'undefined') { s.onerror(); return; }
    var initial = queryFromUrl();
    var ui = new PagefindUI({
      element: '#hl-search',
      showSubResults: true,
      showImages: false,
      excerptLength: 30,
      resetStyles: false,
      // Several ticked Sections show the union of their results (T-0553). Pagefind ANDs an array of
      // values for one filter; this folder holds a front for pagefind.js that sends { any: [...] } instead.
      bundlePath: base + '/assets/js/pagefind-any/',
      // The Wire rows (T-0548) live in a second index, /pagefind-wire/, merged here at a
      // lower weight so a report or detection page outranks a Wire row that matches the
      // same term. Pagefind cannot weight individual records inside one index.
      mergeIndex: [{ bundlePath: base + '/pagefind-wire/', indexWeight: 0.3 }],
      // The Section filter starts open (T-0552); Pagefind compares this list with the filter's lower-cased name.
      openFilters: ['section'],
      translations: {
        placeholder: 'Search reports, detections, IOCs…',
        clear_search: 'Clear',
        load_more: 'Load more results',
        search_label: 'Search the site',
        filters_label: 'Sections',
        zero_results: 'No results for [SEARCH_TERM]',
        many_results: '[COUNT] results for [SEARCH_TERM]',
        one_result: '[COUNT] result for [SEARCH_TERM]',
        alt_search: 'No results for [SEARCH_TERM]. Showing results for [DIFFERENT_TERM] instead',
        search_suggestion: 'No results for [SEARCH_TERM]. Try one of the following searches:',
        searching: 'Searching for [SEARCH_TERM]…'
      }
    });
    // Keep ?q= in step with the box so a result page can be shared. Delegated
    // on the mount, so it does not matter when the UI renders its input.
    function currentTerm() {
      var input = mount ? mount.querySelector('input.pagefind-ui__search-input') : null;
      return input ? input.value.trim() : '';
    }
    // The quoted-search tip sits above the box; one click runs the exact search.
    var tip = document.getElementById('hl-search-tip');
    function updateTip(term) {
      if (!tip) return;
      if (!isLoneIndicator(term)) { tip.hidden = true; return; }
      var exact = '"' + term.trim() + '"';
      tip.textContent = 'Showing every page that shares part of this term. For an exact match, search ';
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'hl-search__tip-link';
      b.textContent = exact;
      b.addEventListener('click', function () {
        var input = mount.querySelector('input.pagefind-ui__search-input');
        if (input) input.value = exact;
        ui.triggerSearch(exact);
        syncUrl(exact);
        updateTip(exact);
      });
      tip.appendChild(b);
      tip.hidden = false;
    }
    if (mount) {
      mount.addEventListener('input', function () { syncUrl(currentTerm()); updateTip(currentTerm()); });
      mount.addEventListener('click', function (ev) {
        var t = ev.target;
        if (t && t.closest && t.closest('.pagefind-ui__search-clear')) {
          setTimeout(function () { syncUrl(currentTerm()); updateTip(currentTerm()); }, 0);
        }
      });
    }
    if (initial && typeof ui.triggerSearch === 'function') { ui.triggerSearch(initial); updateTip(initial); }

    // Colour each result by the section its URL belongs to, the same palette the
    // listing cards use, and prepend a section chip. Pagefind renders results
    // itself, so this watches the mount and decorates each new result once.
    var SECTIONS = [
      ['/reports/',            'reports',    'Report'],
      ['/hunting-detections/', 'detections', 'Detection Rules'],
      ['/ioc-feeds/',          'ioc',        'IOC Feed'],
      ['/stix/',               'stix',       'STIX'],
      ['/actors/',             'actors',     'Threat Actor'],
      ['/techniques/',         'techniques', 'ATT&CK Technique'],
      ['/families/',           'families',   'Family'],
      // T-1160: each Wire section has its own page; the hub (/wire/) is last, so a row
      // result takes its page's colour and chip and the hub keeps the generic one.
      ['/wire/nkevs/',         'wire-nkev',      'Wire: nKEV'],
      ['/wire/cves/',          'wire-cves',      'Wire: CVEs'],
      ['/wire/headlines/',     'wire-headlines', 'Wire: Headlines'],
      ['/wire/',               'wire',       'The Wire'],
      ['/behind-the-reports/', 'behind',     'Behind the Reports']
    ];
    function decorate(li) {
      if (li.getAttribute('data-hl-section')) return;
      var a = li.querySelector('.pagefind-ui__result-link');
      // The observer can see the <li> before Pagefind has filled it; leave it
      // unmarked so the next mutation, with the link present, decorates it.
      if (!a) return;
      var href = a.getAttribute('href') || '';
      var key = 'pages', label = 'Page';
      for (var i = 0; i < SECTIONS.length; i++) {
        if (href.indexOf(base + SECTIONS[i][0]) === 0) { key = SECTIONS[i][1]; label = SECTIONS[i][2]; break; }
      }
      li.setAttribute('data-hl-section', key);
      li.classList.add('hl-sr', 'hl-sr--' + key);
      var title = li.querySelector('.pagefind-ui__result-inner > .pagefind-ui__result-title');
      if (title) {
        var chip = document.createElement('span');
        chip.className = 'hl-sr__chip';
        chip.textContent = label;
        title.parentNode.insertBefore(chip, title);
      }
    }
    // On a phone the open filter panel pushes the first result below the fold,
    // so it starts collapsed there; one tap opens it. Done once per render.
    var narrow = window.matchMedia && window.matchMedia('(max-width: 640px)').matches;
    function collapseFilters() {
      if (!narrow) return;
      var blocks = mount.querySelectorAll('details.pagefind-ui__filter-block:not([data-hl-collapsed])');
      for (var i = 0; i < blocks.length; i++) { blocks[i].open = false; blocks[i].setAttribute('data-hl-collapsed', '1'); }
    }
    if (mount && window.MutationObserver) {
      var mo = new MutationObserver(function () {
        collapseFilters();
        var items = mount.querySelectorAll('.pagefind-ui__result');
        for (var i = 0; i < items.length; i++) decorate(items[i]);
      });
      mo.observe(mount, { childList: true, subtree: true });
    }
  };
  document.head.appendChild(s);
})();
</script>
