'use strict';

/* Serve one file from disk with HTTP Range support (T-0721 P4e).

   Why it exists. A <video> asks for the file in byte ranges and seeks with them. A server that
   answers every request with 200 and the whole body plays a short clip once and cannot seek, so a
   gate that serves a video that way would measure a page that behaves differently from the live
   host (which answers 206). The gate servers (page-server.js, gate-server.js) use this for every
   file they serve from disk, so images, scripts and styles take the same path they always did:
   a request with no Range header gets 200 and the whole file, as before.

   serveFile(req, res, file, type, extraHeaders) returns nothing; it ends the response.
     no Range header            200, content-length, accept-ranges: bytes, the body
     Range: bytes=a-b | a- | -n 206 with content-range
     a range past the end       416 with content-range: bytes * / size
     a range it cannot read     200 and the whole file (RFC 7233 allows ignoring a Range)  */

var fs = require('node:fs');

function parseRange(header, size) {
  var m = /^bytes=(\d*)-(\d*)$/.exec(String(header || '').trim());
  if (!m || (m[1] === '' && m[2] === '')) return null;
  var start, end;
  if (m[1] === '') { var n = parseInt(m[2], 10); if (!n) return { bad: true }; start = Math.max(0, size - n); end = size - 1; }
  else { start = parseInt(m[1], 10); end = m[2] === '' ? size - 1 : Math.min(parseInt(m[2], 10), size - 1); }
  if (start >= size || start > end) return { bad: true };
  return { start: start, end: end };
}

function serveFile(req, res, file, type, extra) {
  var size;
  try { size = fs.statSync(file).size; } catch (e) { res.writeHead(404); return res.end('not found'); }
  var headers = Object.assign({ 'content-type': type, 'accept-ranges': 'bytes' }, extra || {});
  var r = req && req.headers && req.headers.range ? parseRange(req.headers.range, size) : null;
  if (r && r.bad) { res.writeHead(416, Object.assign(headers, { 'content-range': 'bytes */' + size })); return res.end(); }
  /* A read error mid-transfer (the file vanished or was truncated between statSync and the read,
     an EIO, a directory on Linux) must drop the transfer, never kill the gate: the head was
     already written, so the browser reports a failed request and the gate keeps running. An
     'error' event with no listener would be an uncaught exception that ends the process with no
     verdict (T-0842 R7-15); page-server.js and gate-server.js serve every disk file through here. */
  function stream(opts) {
    return fs.createReadStream(file, opts).on('error', function () {
      try { res.destroy(); } catch (e2) { /* already gone */ }
    }).pipe(res);
  }
  if (r) {
    res.writeHead(206, Object.assign(headers, { 'content-range': 'bytes ' + r.start + '-' + r.end + '/' + size, 'content-length': r.end - r.start + 1 }));
    return stream({ start: r.start, end: r.end });
  }
  res.writeHead(200, Object.assign(headers, { 'content-length': size }));
  if (req && req.method === 'HEAD') return res.end();
  return stream();
}

module.exports = { serveFile: serveFile, parseRange: parseRange };
