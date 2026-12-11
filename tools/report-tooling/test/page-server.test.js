'use strict';

/* Tests for lib/page-server.js, the local server the browser checks run against.

   It decides which bytes the page under test actually receives, so its mistakes
   are the expensive kind: serving a DEPLOYED asset where the working-tree one
   was meant would make every check green while testing nothing that changed. */

var test = require('node:test');
var assert = require('node:assert');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var http = require('node:http');
var PS = require('../lib/page-server.js');

function get(origin, p) {
  return new Promise(function (resolve, reject) {
    http.get(origin + p, function (res) {
      var b = '';
      res.on('data', function (d) { b += d; });
      res.on('end', function () {
        resolve({ status: res.statusCode, type: res.headers['content-type'], body: b });
      });
    }).on('error', reject);
  });
}

function tmpRoot() {
  var d = fs.mkdtempSync(path.join(os.tmpdir(), 'hl-page-server-'));
  fs.mkdirSync(path.join(d, 'assets', 'js'), { recursive: true });
  fs.writeFileSync(path.join(d, 'assets', 'js', 'local.js'), 'window.__local=1;');
  fs.writeFileSync(path.join(d, 'assets', 'style.css'), 'body{color:red}');
  return d;
}

test('a registered page path is served as HTML', async function () {
  var root = tmpRoot();
  var srv = await PS.start({ '/wire/': '<html>hello</html>' }, { root: root });
  try {
    var r = await get(srv.origin, '/wire/');
    assert.equal(r.status, 200);
    assert.match(r.type, /text\/html/);
    assert.equal(r.body, '<html>hello</html>');
  } finally { srv.close(); }
});

test('an asset present in the working tree is served from disk, not proxied', async function () {
  /* This is the whole point of the harness. If the deployed copy were served
     instead, every check would pass while testing code that is already live. */
  var root = tmpRoot();
  var srv = await PS.start({ '/p/': 'x' }, { root: root, base: 'https://example.invalid' });
  try {
    var r = await get(srv.origin, '/assets/js/local.js');
    assert.equal(r.status, 200);
    assert.equal(r.body, 'window.__local=1;');
    assert.match(r.type, /javascript/);
    assert.deepEqual(srv.misses, [], 'a local hit must not be recorded as a miss');
  } finally { srv.close(); }
});

test('a query string does not defeat the lookup', async function () {
  // Every script on the site is cache-busted with ?v=N.
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root });
  try {
    var r = await get(srv.origin, '/assets/js/local.js?v=10');
    assert.equal(r.status, 200);
    assert.equal(r.body, 'window.__local=1;');
  } finally { srv.close(); }
});

test('an asset in neither place is a 404 AND is named', async function () {
  // A bare 404 in a console check says nothing about which asset went missing.
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root });
  try {
    var r = await get(srv.origin, '/assets/js/nope.js');
    assert.equal(r.status, 404);
    assert.deepEqual(srv.misses, ['/assets/js/nope.js']);
  } finally { srv.close(); }
});

test('a path escaping the root is refused rather than served', async function () {
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root });
  try {
    var r = await get(srv.origin, '/../../../etc/passwd');
    assert.equal(r.status, 404);
  } finally { srv.close(); }
});

test('a directory is not served as a file', async function () {
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root });
  try {
    var r = await get(srv.origin, '/assets/js');
    assert.equal(r.status, 404);
  } finally { srv.close(); }
});

test('content types cover the asset kinds a report page loads', function () {
  assert.match(PS.contentType('a.css'), /text\/css/);
  assert.match(PS.contentType('a.js'), /javascript/);
  assert.match(PS.contentType('a.woff2'), /font\/woff2/);
  assert.match(PS.contentType('a.svg'), /image\/svg/);
  assert.match(PS.contentType('a.png'), /image\/png/);
  // An unknown extension must not be guessed as HTML.
  assert.equal(PS.contentType('a.zzz'), 'application/octet-stream');
});

test('with no base configured, a miss is a plain 404 rather than a hang', async function () {
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root });
  try {
    var r = await get(srv.origin, '/assets/js/absent.js');
    assert.equal(r.status, 404);
    assert.equal(srv.misses.length, 1);
  } finally { srv.close(); }
});

test('a proxy failure is recorded as a named miss, not a silent success', async function () {
  // The theme's own fonts come from the Jekyll gem and exist only on the live
  // site; when that is unreachable the check must say which asset it lost.
  var root = tmpRoot();
  var srv = await PS.start({}, { root: root, base: 'https://no-such-host.invalid' });
  try {
    var r = await get(srv.origin, '/assets/fonts/theme.woff2');
    assert.equal(r.status, 404);
    assert.equal(srv.misses.length, 1);
    assert.match(srv.misses[0], /theme\.woff2/);
    assert.match(srv.misses[0], /proxy failed/);
  } finally { srv.close(); }
});

test('R7-01 (T-0842): a sibling directory whose name merely extends the root is refused, not served', async function () {
  /* The stated guarantee is "never serve outside the repo, whatever the request says",
     but `indexOf(root) === 0` accepts any path that string-extends the root, so a
     <root>-sibling directory lives "inside" it. startDir() in the same file already
     compares against `root + path.sep`; start() must too. A raw socket is the client
     here because http.get normalizes `..` (and %2e%2e) client-side, so the defect is
     only reachable by a client that writes the request line itself. */
  var net = require('node:net');
  function rawGet(origin, p) {
    var port = parseInt(origin.split(':')[2], 10);
    return new Promise(function (resolve, reject) {
      var s = net.connect(port, '127.0.0.1', function () {
        s.write('GET ' + p + ' HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
      });
      var b = '';
      s.setEncoding('utf8');
      s.on('data', function (d) { b += d; });
      s.on('end', function () { resolve({ status: parseInt(b.split(' ')[1], 10), body: b.split('\r\n\r\n')[1] }); });
      s.on('error', reject);
    });
  }
  var root = tmpRoot();
  var sib = root + '-sibling';
  fs.mkdirSync(sib);
  fs.writeFileSync(path.join(sib, 'secret.txt'), 'SIBLING-SECRET\n');
  var srv = await PS.start({}, { root: root });
  try {
    var suffix = path.basename(root) + '-sibling/secret.txt';
    var raw = await rawGet(srv.origin, '/../' + suffix);
    assert.equal(raw.status, 404, 'a raw .. traversal must not be served (got ' + raw.status + ' ' + JSON.stringify(raw.body) + ')');
    var enc = await rawGet(srv.origin, '/%2e%2e/' + suffix);
    assert.equal(enc.status, 404, 'a percent-encoded .. traversal must not be served either');
    var ok = await get(srv.origin, '/assets/js/local.js');
    assert.equal(ok.status, 200, 'control: a legitimate asset inside the root is still served');
  } finally { srv.close(); }
});

test('R7-02 (T-0842): a malformed percent escape is a 404 miss, not a process crash', async function () {
  /* start() decoded the request URL with no guard, so a raw `/%` killed the whole gate
     with a URIError and no verdict, while startDir() below already wrapped the identical
     call. The request is made in a child process because on unfixed code it kills the
     process that made it, and that process must not be the test runner. */
  var cp = require('node:child_process');
  var libPath = JSON.stringify(path.join(__dirname, '..', 'lib', 'page-server.js'));
  var root = JSON.stringify(tmpRoot());
  var script = 'var PS = require(' + libPath + ');' +
    'PS.start({}, { root: ' + root + ' }).then(function (s) {' +
    '  var net = require("node:net");' +
    '  var port = parseInt(s.origin.split(":")[2], 10);' +
    '  var done = 0;' +
    '  function ask(p, tag) {' +
    '    var sock = net.connect(port, "127.0.0.1", function () {' +
    '      sock.write("GET " + p + " HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n");' +
    '    });' +
    '    var b = "";' +
    '    sock.setEncoding("utf8");' +
    '    sock.on("data", function (d) { b += d; });' +
    '    sock.on("end", function () { console.log(tag + " " + (b.split(" ")[1] || "?")); if (++done === 2) { s.close(); } });' +
    '    sock.on("error", function (e) { console.log(tag + " SOCK-ERROR " + e.code); if (++done === 2) { s.close(); } });' +
    '  }' +
    '  ask("/assets/js/local.js", "CONTROL");' +
    '  ask("/%", "MALFORMED");' +
    '}).catch(function (e) { console.log("SERVER-REJECTED " + e.message); process.exit(3); });';
  var out = await new Promise(function (resolve) {
    cp.execFile(process.execPath, ['-e', script], { timeout: 15000 }, function (e, stdout, stderr) {
      resolve({ e: e, stdout: String(stdout), stderr: String(stderr) });
    });
  });
  assert.ok(!out.e, 'the server process must survive a malformed percent escape; it exited ' +
    JSON.stringify(out.e && out.e.code) + ' stderr: ' + out.stderr.slice(0, 400));
  assert.match(out.stdout, /CONTROL 200/, 'control: a well-formed request is still served');
  assert.match(out.stdout, /MALFORMED 404/, 'the malformed escape is a miss, not a crash');
});

test('R7-08 (T-0842): a proxied live-site request that never answers is bounded, not a hang', async function () {
  /* cdp.js's getJSON added a socket timeout for exactly this defect ("a listener that accepts
     and never answers must not hold the run"); start()'s proxy had no bound, so a wedged live
     connection held the gate open with no verdict. The child process keeps an unfixed hang from
     wedging the test runner; the watchdog turns "still hanging" into a failure. */
  var cp = require('node:child_process');
  var libPath = JSON.stringify(path.join(__dirname, '..', 'lib', 'page-server.js'));
  var root = JSON.stringify(tmpRoot());
  var script = 'var net = require("node:net");' +
    'var hang = net.createServer(function (s) { s.resume(); });' + // accepts, never answers
    'hang.listen(0, "127.0.0.1", function () {' +
    '  var PS = require(' + libPath + ');' +
    '  PS.start({}, { root: ' + root + ', base: "https://127.0.0.1:" + hang.address().port, proxyTimeoutMs: 300 }).then(function (s) {' +
    '    var http = require("node:http");' +
    '    http.get(s.origin + "/assets/fonts/theme.woff2", function (res) {' +
    '      res.resume();' +
    '      res.on("end", function () { console.log("STATUS " + res.statusCode); console.log("MISSES " + JSON.stringify(s.misses)); process.exit(0); });' +
    '    }).on("error", function (e) { console.log("CLIENT-ERROR " + e.code); process.exit(0); });' +
    '  });' +
    '});';
  var out = await new Promise(function (resolve) {
    cp.execFile(process.execPath, ['-e', script], { timeout: 8000 }, function (e, stdout, stderr) {
      resolve({ e: e, stdout: String(stdout), stderr: String(stderr) });
    });
  });
  assert.ok(!out.e, 'the proxy request must be bounded; the child ' +
    (out.e && out.e.killed ? 'was still hanging when the watchdog killed it' : 'errored: ' + out.stderr.slice(0, 300)));
  assert.match(out.stdout, /STATUS 404/, 'a wedged upstream is a miss the gate can name, and the gate keeps running');
  assert.match(out.stdout, /MISSES \[.*no answer/, 'the miss names the silent upstream');
});

test('opts.files serves a path from the given text in place of the working-tree file (a gate control serves one mutated script)', async () => {
  const S = require('../lib/page-server.js');
  const http = require('node:http');
  const srv = await S.start({ '/p/': '<html>page</html>' }, { root: require('node:path').join(__dirname, '..', '..', '..'), files: { '/assets/js/hl-report-tabs.js': '// mutated' } });
  const get = (u) => new Promise((resolve) => http.get(srv.origin + u, (r) => { let b = ''; r.on('data', (d) => { b += d; }); r.on('end', () => resolve({ status: r.statusCode, body: b, type: r.headers['content-type'] })); }));
  try {
    const mutated = await get('/assets/js/hl-report-tabs.js');
    assert.equal(mutated.body, '// mutated');
    assert.match(mutated.type, /javascript/);
    const real = await get('/assets/js/attack-coverage.js');
    assert.notEqual(real.body, '// mutated');
    assert.equal(real.status, 200);
  } finally { srv.close(); }
});

/* ---- T-0500.1.7.6 finding 6 (review_731d8e368b194a90): a listener that cannot bind is a rejection the gate can report as NOT CHECKED.
   http.createServer is replaced for the length of the test, because the fault is a machine that denies a loopback listen: the fake emits
   'error' on the next tick exactly as net.Server does, so what is exercised is the real startDir()/start() promise code. ---- */
function deniedListener(message) {
  var EventEmitter = require('node:events').EventEmitter;
  var srv = new EventEmitter();
  srv.listen = function () {
    process.nextTick(function () { var e = new Error(message); e.code = 'EPERM'; srv.emit('error', e); });
    return srv;
  };
  srv.close = function (cb) { if (cb) cb(); };
  srv.address = function () { return { port: 0 }; };
  return srv;
}

test('T-0500.1.7.6 finding 6: a denied loopback listen rejects (marked notChecked) instead of emitting an unhandled error that exits 1 with no verdict', async () => {
  const real = http.createServer;
  const unhandled = [];
  const onUncaught = (e) => unhandled.push(e);
  process.on('uncaughtException', onUncaught);
  http.createServer = () => deniedListener('listen EPERM: operation not permitted 127.0.0.1');
  const settle = (p) => Promise.race([
    p.then(() => 'resolved', (e) => ({ rejected: e.message, notChecked: !!e.notChecked })),
    new Promise((r) => setTimeout(() => r('still pending 1 s after the listen failed: the emitted error had no handler, so the caller waits for a server that will never exist'), 1000))
  ]);
  let dirOutcome, startOutcome;
  try {
    dirOutcome = await settle(PS.startDir(tmpRoot()));
    startOutcome = await settle(PS.start({ '/x/': '<html>x</html>' }, { root: tmpRoot() }));
  } finally {
    http.createServer = real;
    process.removeListener('uncaughtException', onUncaught);
  }
  assert.deepEqual(unhandled.map((e) => e.message), [], 'no unhandled error escaped');
  assert.match(dirOutcome.rejected || '', /could not listen on 127\.0\.0\.1: .*EPERM/, 'startDir: ' + JSON.stringify(dirOutcome));
  assert.equal(dirOutcome.notChecked, true, 'marked notChecked, so a gate reports NOT CHECKED (exit 2)');
  assert.match(startOutcome.rejected || '', /could not listen on 127\.0\.0\.1: .*EPERM/, 'start: ' + JSON.stringify(startOutcome));
});

/* T-1106: a local build on 127.0.0.1 can be the base. */
test('T-1106 baseProblem: https and loopback http are usable; other http and other schemes name their reason', function () {
  assert.strictEqual(PS.baseProblem('https://the-hunters-ledger.com'), null);
  assert.strictEqual(PS.baseProblem('http://127.0.0.1:8731'), null);
  assert.strictEqual(PS.baseProblem('http://localhost:4000'), null);
  assert.strictEqual(PS.baseProblem('http://127.0.0.1'), null);
  assert.match(PS.baseProblem('http://example.com'), /plain http on a host that is not this machine/);
  assert.match(PS.baseProblem('http://127.0.0.1.evil.example'), /not this machine/);
  assert.match(PS.baseProblem('ftp://127.0.0.1'), /neither https/);
  assert.match(PS.baseProblem(''), /neither https/);
});

test('T-1106 a miss is proxied over http to a loopback http base', async function () {
  var http2 = require('node:http');
  var up = http2.createServer(function (req, res) { res.writeHead(200, { 'content-type': 'text/css' }); res.end('/* built */'); });
  await new Promise(function (r) { up.listen(0, '127.0.0.1', r); });
  var base = 'http://127.0.0.1:' + up.address().port;
  var root = tmpRoot();
  var srv = await PS.start({ '/p/': 'x' }, { root: root, base: base });
  try {
    var r = await get(srv.origin, '/assets/css/main.css');
    assert.equal(r.status, 200);
    assert.equal(r.body, '/* built */');
    assert.deepEqual(srv.misses, []);
  } finally { srv.close(); up.close(); }
});

/* T-1106 review r1 finding 3: start() itself refuses a base that baseProblem() rejects, so no gate can proxy plain http to a host that is not this machine. */
test('T-1106 start() refuses a plain-http base on a non-loopback host, marked notChecked with the reason', async function () {
  var root = tmpRoot();
  var err = null;
  try { await PS.start({ '/p/': 'x' }, { root: root, base: 'http://example.invalid' }); } catch (e) { err = e; }
  assert.ok(err, 'start() rejected');
  assert.strictEqual(err.notChecked, true, 'marked notChecked so the gates read exit 2');
  assert.match(err.message, /plain http on a host that is not this machine/);
});
test('T-1106 start() still accepts an https base, a loopback http base and no base', async function () {
  var root = tmpRoot();
  for (var b of ['https://example.invalid', 'http://127.0.0.1:9', '']) {
    var srv = await PS.start({ '/p/': 'x' }, { root: root, base: b });
    srv.close();
  }
});
