'use strict';

/* T-0913 A1: liveGet had no socket timeout, so a live host that accepts the connection and never
   answers hung the gate-server (and with it the browser gates) forever instead of failing
   loudly through cb(err). The timeout is injectable so the test does not wait 15 s. */

const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { liveGet } = require('../lib/gate-server.js');

test('liveGet fails through cb(err) when the server never answers', function (t, done) {
  const sockets = [];
  const srv = http.createServer(function () { /* never responds */ });
  srv.on('connection', function (s) { sockets.push(s); });
  srv.listen(0, '127.0.0.1', function () {
    const base = 'http://127.0.0.1:' + srv.address().port;
    const t0 = Date.now();
    liveGet(base, '/x', function (err, r) {
      sockets.forEach(function (s) { s.destroy(); });
      srv.close();
      try {
        assert.ok(err, 'an error, not a response: ' + JSON.stringify(r));
        assert.match(err.message, /timed out/);
        assert.ok(Date.now() - t0 < 5000, 'failed fast');
        done();
      } catch (e) { done(e); }
    }, { timeoutMs: 200, client: http });
  });
});

test('control: liveGet still returns a prompt answer', function (t, done) {
  const srv = http.createServer(function (q, s) { s.writeHead(200, { 'content-type': 'text/plain' }); s.end('ok'); });
  srv.listen(0, '127.0.0.1', function () {
    liveGet('http://127.0.0.1:' + srv.address().port, '/x', function (err, r) {
      srv.close();
      try {
        assert.ifError(err);
        assert.strictEqual(r.status, 200);
        assert.strictEqual(r.body.toString(), 'ok');
        done();
      } catch (e) { done(e); }
    }, { timeoutMs: 200, client: http });
  });
});
