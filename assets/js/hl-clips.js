/* Inline proof clips (T-0721 P4f). Pairs with _includes/video-figure.html (the markup), the "VIDEO AND BEFORE/AFTER FIGURES" blocks of custom.scss and
   hl-report-tabs.css, and the clip rows of tools/report-tooling/check-browser-report.js.

   A clip is a <video> inside figure.hl-vfig--clip: muted, loop, playsinline, preload="none", no controls, no autoplay attribute. This script is what plays it:
     - ONE shared IntersectionObserver watches every clip. A clip is armed (preload set to auto and loaded) when its first pixel enters the viewport, plays while at least
       half of it is in view and is paused when less is. A clip in a hidden tab (display: none) never intersects, so it is never armed, never fetched, never played.
     - The tab controller announces every layout change (a tab opened, the one-page switch moves the sections, which pauses a moved video) with the "hl:layout" event;
       each clip is then observed afresh, so its state is read again from where it now is.
     - prefers-reduced-motion: reduce means no autoplay and no fetch until asked. The poster stays and the Play button, centred on it, is the way to start the clip; a clip
       started that way plays once (no loop) and the button returns. The preference is followed live, as it changes.
     - Every clip has a Pause/Play button (text, in the tab order): a clip that moves for longer than five seconds needs a way to stop it (WCAG 2.2.2). A clip the reader
       paused stays paused until the reader presses Play, however often it scrolls in and out.
     - A page that is not shown (document.hidden) pauses every clip; it is read again when the page is shown.
   Without this script a clip is its poster, the caption and the text alternative, and the button stays hidden. A browser without IntersectionObserver gets the poster and
   the Play button, no autoplay. A full-player figure (hl-vfig--player) is never touched here.

   The tab-aware pause in hl-report-tabs.js (pauseHiddenVideos) also covers the clips; this is the path that starts them. */
(function () {
  'use strict';
  var figures = [].slice.call(document.querySelectorAll('figure.hl-vfig--clip'));
  if (!figures.length) return;
  var mq = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var io = 'IntersectionObserver' in window ? new IntersectionObserver(onSeen, { threshold: [0, 0.5] }) : null;
  var clips = [];

  function reduced() { return !io || !!(mq && mq.matches); }
  function arm(v) {
    if (v.getAttribute('data-clip-armed')) return;
    v.setAttribute('data-clip-armed', '1');
    v.preload = 'auto';
    try { v.load(); } catch (e) { /* no media stack */ }
  }
  function start(v) {
    arm(v);
    var p;
    try { p = v.play(); } catch (e) { return; }
    if (p && p.catch) p.catch(function () { /* refused (no gesture, no codec): the poster stays and the button says Play */ });
  }
  function stop(v) { try { v.pause(); } catch (e) { /* no media stack */ } }
  function label(c) {
    var playing = !c.v.paused && !c.v.ended;
    c.b.textContent = playing ? 'Pause' : 'Play';
    c.b.setAttribute('aria-label', (playing ? 'Pause clip, ' : 'Play clip, ') + 'figure ' + c.n);
    c.f.setAttribute('data-clip-state', playing ? 'playing' : 'paused');
  }
  function onSeen(entries) {
    entries.forEach(function (e) {
      var c = find(e.target);
      if (!c) return;
      if (!e.isIntersecting) { stop(c.v); return; }
      if (reduced()) return;                       // a reduced-motion reader starts a clip with the button, and nothing is fetched before that
      arm(c.v);
      var rb = e.rootBounds, half = e.intersectionRatio >= 0.5 || (rb && e.intersectionRect.height >= 0.5 * rb.height);
      if (half && !document.hidden && c.f.getAttribute('data-clip-user') !== 'paused') start(c.v); else stop(c.v);
    });
  }
  function find(v) { for (var i = 0; i < clips.length; i++) if (clips[i].v === v) return clips[i]; return null; }
  function observeAll() { if (!io) return; clips.forEach(function (c) { io.unobserve(c.v); io.observe(c.v); }); }
  function applyMotion() {
    var r = reduced();
    clips.forEach(function (c) {
      c.f.toggleAttribute('data-clip-reduced', r);
      c.v.loop = !r;
      if (r) stop(c.v);
      label(c);
    });
    if (!r) observeAll();
  }

  figures.forEach(function (f) {
    var v = f.querySelector('video'), b = f.querySelector('.hl-vfig__toggle');
    if (!v || !b) return;
    var c = { f: f, v: v, b: b, n: (f.id || '').replace(/^figure-/, '') };
    clips.push(c);
    ['play', 'pause', 'ended'].forEach(function (t) { v.addEventListener(t, function () { label(c); }); });
    b.addEventListener('click', function () {
      if (v.paused || v.ended) { f.setAttribute('data-clip-user', 'played'); start(v); }
      else { f.setAttribute('data-clip-user', 'paused'); stop(v); }
      label(c);
    });
    b.hidden = false;
    if (io) io.observe(v);
  });
  if (!clips.length) return;
  applyMotion();
  if (mq && mq.addEventListener) mq.addEventListener('change', applyMotion);
  document.addEventListener('hl:layout', observeAll);
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) clips.forEach(function (c) { stop(c.v); }); else observeAll();
  });
})();
