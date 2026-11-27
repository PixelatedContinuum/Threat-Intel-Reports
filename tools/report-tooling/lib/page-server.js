'use strict';

/* A local HTTP server that stands a published page up against the working tree.

   WHY HTTP AND NOT file://. A published page's asset URLs are root-relative, so
   under file:// they resolve against the drive root, the font request fails CORS
   outright, and the console fills with errors that say nothing about the page.
   Masking those would mean a console check that could never fail.

   WHY IT SERVES THE WORKING TREE. Everything under /assets/ that exists in this
   repo is served from disk, so the page loads the CSS and JS being tested rather
   than the copies already deployed. That is the whole point: the page structure
   is real and published, the behaviour under test is local.

   WHY IT PROXIES THE REST. Not everything the page loads lives here. `main.css`
   is Jekyll-built, the theme's remaining files come out of the gem, and
   vendor bundles are copied at build time (the build prunes the theme files no page references, T-0605 L02). Those exist on the published site and
   nowhere in the working tree. Proxying them beats carving an exclusion into the
   console check, because an exclusion wide enough to cover them would also hide
   a genuinely missing asset. Anything missing in BOTH places is named. */

var http = require('node:http');
var https = require('node:https');
var path = require('node:path');
var fs = require('node:fs');
var serveFile = require('./serve-file.js').serveFile;

var TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm',
  '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf', '.eot': 'application/vnd.ms-fontobject',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.svg': 'image/svg+xml', '.gif': 'image/gif', '.ico': 'image/x-icon',
  '.mp4': 'video/mp4', '.m4v': 'video/mp4', '.webm': 'video/webm', '.vtt': 'text/vtt; charset=utf-8',
  '.json': 'application/json', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml'
};

/* T-1106: the base a miss is proxied to is https (the live site) or http on this machine (a local build served on 127.0.0.1, so a gate can judge markup that is not pushed).
   http is accepted for a loopback host only: a cleartext base on another host is refused by start() (through baseProblem()), never silently fetched. */
function isLoopbackHttp(base) {
  var m = /^http:\/\/([^/:]+|\[[^\]]+\])(?::\d+)?(?:\/|$)/i.exec(String(base || ''));
  return !!m && /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i.test(m[1]);
}
/* null when the base is usable, else the reason (a sentence the gate prints as its NOT CHECKED) */
function baseProblem(base) {
  var b = String(base || '');
  if (/^https:\/\//i.test(b)) return null;
  if (/^http:\/\//i.test(b)) return isLoopbackHttp(b) ? null : 'HL_SITE_BASE ' + b + ' is plain http on a host that is not this machine; only https, or http on 127.0.0.1 / localhost, is read';
  return 'HL_SITE_BASE ' + b + ' is neither https:// nor http://127.0.0.1';
}
function transportFor(base) { return /^http:/i.test(String(base || '')) ? http : https; }

function contentType(file) {
  return TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream';
}

/* `pages` maps a URL path to the HTML to serve there, e.g.
   { '/wire/': '<html>…' }. `opts.root` is the repo root, `opts.base` the live
   origin to proxy misses to. Resolves to a handle with `origin`, `misses` and
   `close()`.

   `opts.files` maps a URL path to a file served in place of the working tree's (or the live
   site's) copy, e.g. { '/assets/js/hl-report-tabs.js': '<mutated source>' }. A gate control
   uses it to serve the page with ONE script changed and asks the row under test to fail.

   `opts.overlay` is a folder laid out as the site lays its assets; it answers the paths the working tree lacks (the screenshots and video of a report that is not
   in this checkout yet) before the live site is asked. Every file served from disk goes through serve-file.js, so a Range request gets 206 as on the live host. */
function start(pages, opts) {
  opts = opts || {};
  var files = opts.files || {};
  var root = opts.root;
  var base = (opts.base || '').replace(/\/+$/, '');
  var misses = [];

  return new Promise(function (resolve, reject) {
    /* T-1106 r1: a base the gate may not read is refused before anything listens. Marked notChecked like a listen the machine refuses, so every caller reads it as NOT CHECKED (exit 2) with the reason. */
    var problem = base ? baseProblem(base) : null;
    if (problem) { var perr = new Error(problem); perr.notChecked = true; return reject(perr); }
    var srv = http.createServer(function (req, res) {
      var url = req.url.split('?')[0];

      if (Object.prototype.hasOwnProperty.call(pages, url)) {
        res.writeHead(200, { 'content-type': TYPES['.html'] });
        return res.end(pages[url]);
      }

      if (Object.prototype.hasOwnProperty.call(files, url)) {
        res.writeHead(200, { 'content-type': contentType(url) });
        return res.end(files[url]);
      }

      // A malformed percent escape is a miss, never a crash: startDir() wraps the identical call,
      // and an unhandled URIError here killed the whole gate with no verdict (T-0842 R7-02).
      var rel;
      try { rel = decodeURIComponent(url); } catch (e) { rel = null; }
      if (rel === null) { misses.push(url); res.writeHead(404); return res.end('not found'); }
      var file = path.join(root, rel.replace(/^\/+/, ''));
      // Never serve outside the repo, whatever the request says. The separator is part of the
      // comparison: a sibling whose name merely extends the root (<root>-sibling) is outside it,
      // the same rule startDir() below and the overlay check already enforce.
      var inRepo = file.indexOf(root + path.sep) === 0;
      if (inRepo && fs.existsSync(file) && !fs.statSync(file).isDirectory()) {
        return serveFile(req, res, file, contentType(file));   // Range-aware: a <video> seeks with byte ranges (T-0721 P4e)
      }

      /* opts.overlay: a folder laid out as the site lays its assets (<dir>/assets/images/<slug>/clip.mp4), for the media of a report that is not in this
         checkout yet (T-0721 P4e). The working tree wins; the overlay answers only what the tree does not have, before the live site is asked. */
      if (opts.overlay) {
        var ov = path.join(path.resolve(opts.overlay), rel);
        if (ov.indexOf(path.resolve(opts.overlay) + path.sep) === 0 && fs.existsSync(ov) && fs.statSync(ov).isFile()) return serveFile(req, res, ov, contentType(ov));
      }

      if (!base) {
        misses.push(url);
        res.writeHead(404); return res.end('not found');
      }
      // A live connection that accepts and never answers must not hold the gate open with no
      // verdict: cdp.js's getJSON added this bound for the same defect (T-0842 R7-08).
      var proxyTimeoutMs = opts.proxyTimeoutMs || 5000;
      var preq = transportFor(base).get(base + url, function (up) {
        if (up.statusCode !== 200) {
          up.resume();
          misses.push(url + ' (live ' + up.statusCode + ')');
          res.writeHead(404); return res.end('not found');
        }
        res.writeHead(200, { 'content-type': up.headers['content-type'] || contentType(url) });
        up.pipe(res);
      });
      preq.setTimeout(proxyTimeoutMs, function () {
        preq.destroy(new Error('no answer from ' + base + url + ' within ' + proxyTimeoutMs + 'ms'));
      });
      preq.on('error', function (e) {
        // After the head was written the miss cannot become a 404 any more; drop the transfer,
        // so the browser reports a failed request rather than a dead gate.
        if (res.headersSent) { try { res.destroy(); } catch (e2) { /* already gone */ } return; }
        misses.push(url + ' (proxy failed: ' + e.message + ')');
        res.writeHead(404); res.end('not found');
      });
      return preq;
    });

    // T-0500.1.7.6 finding 6 (review_731d8e368b194a90): a listen the machine refuses (EPERM, EADDRINUSE) emits 'error' asynchronously, and
    // with no handler that is an unhandled event: the process exits 1 with no verdict at all, which a gate reads as FAIL. Reject instead,
    // marked notChecked so the caller states NOT CHECKED (exit 2) rather than blaming the site for the machine.
    srv.on('error', function (e) {
      var err = new Error('could not listen on 127.0.0.1: ' + e.message);
      err.notChecked = true;
      reject(err);
    });
    srv.listen(0, '127.0.0.1', function () {
      resolve({
        origin: 'http://127.0.0.1:' + srv.address().port,
        misses: misses,
        close: function () { try { srv.close(); } catch (e) { /* already gone */ } }
      });
    });
  });
}

/* Serve a built Jekyll `_site` directory as it is, and nothing else.

   `start()` above stands a PUBLISHED page up against the working tree, which is
   right for a gate that tests local CSS/JS on a live page. A gate that tests a
   BUILD needs the opposite: every byte from the build, nothing from the working
   tree and nothing proxied from the live site, or the result describes a
   different artifact than the one handed in. A directory URL serves its
   index.html, as the site's host does. A path that resolves outside `dir` is a
   404 whatever the request says (symlinks inside the tree are followed on
   purpose: a scratch copy may link the parts it did not damage).

   Resolves to { origin, misses, close() } like `start()`. `misses` lists every
   URL answered 404, so a gate can say "assets not served" beside a console error. */
function startDir(dir) {
  var root = path.resolve(dir);
  var misses = [];
  return new Promise(function (resolve, reject) {
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
      return reject(new Error('HL_SITE_DIR ' + dir + ' is not a directory.'));
    }
    var srv = http.createServer(function (req, res) {
      var url = req.url.split('?')[0].split('#')[0];
      var rel;
      try { rel = decodeURIComponent(url); } catch (e) { rel = null; }
      var file = rel === null ? null : path.join(root, rel.replace(/^\/+/, ''));
      if (file && (file === root || file.indexOf(root + path.sep) === 0)) {
        try {
          if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, 'index.html');
          if (fs.existsSync(file) && fs.statSync(file).isFile()) return serveFile(req, res, file, contentType(file));
        } catch (e) { /* fall through to the 404 */ }
      }
      misses.push(url);
      res.writeHead(404); res.end('not found');
    });
    // the same handler as start(): a listener that cannot bind is a rejection the gate turns into NOT CHECKED, never an unhandled 'error' (T-0500.1.7.6 finding 6)
    srv.on('error', function (e) {
      var err = new Error('could not listen on 127.0.0.1: ' + e.message);
      err.notChecked = true;
      reject(err);
    });
    srv.listen(0, '127.0.0.1', function () {
      resolve({
        origin: 'http://127.0.0.1:' + srv.address().port,
        misses: misses,
        root: root,
        close: function () { try { srv.close(); } catch (e) { /* already gone */ } }
      });
    });
  });
}

module.exports = { baseProblem: baseProblem, transportFor: transportFor, isLoopbackHttp: isLoopbackHttp, start: start, startDir: startDir, contentType: contentType, TYPES: TYPES };
