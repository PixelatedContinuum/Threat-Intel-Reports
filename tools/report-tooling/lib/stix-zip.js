'use strict';

/* The all-bundles zip (stix/hunters-ledger-stix-bundles.zip) against the bundles beside it (T-1197).

   The zip is a copy of every stix/<slug>.json, so a bundle regenerated without the zip following it
   leaves the public download carrying text the bundle no longer has (T-1059: 9 of 48 members stale, one
   still holding removed victim values). This module reads the zip with no dependency, compares each
   member BYTE FOR BYTE with stix/<slug>.json (not canonical JSON: the bundles are served as-is, a
   subscriber who hashes either file gets those exact bytes, and a re-serialisation would hide a
   whitespace-only drift that still changes the manifest hash), and compares the member set with the
   stix/*.json set. stix/manifest.json indexes the bundles and is not one: it stays out of the zip and is
   excluded from the bundle set here, by name. Any other non-.json file in stix/ (index.md, the zip) is
   not a *.json file and so is outside the set by construction.

   It also builds the zip deterministically (sorted names, fixed timestamp, deflate), so a rebuild of an
   unchanged set is byte-identical and the manifest hash does not churn. */

var fs = require('node:fs');
var path = require('node:path');
var zlib = require('node:zlib');

var ZIP_NAME = 'hunters-ledger-stix-bundles.zip';
var NOT_A_BUNDLE = { 'manifest.json': true };

function ZipError(msg) { var e = new Error(msg); e.name = 'ZipError'; return e; }

var CRC_TABLE = (function () {
  var t = new Uint32Array(256), n, k, c;
  for (n = 0; n < 256; n++) { c = n; for (k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; }
  return t;
})();
function crc32(buf) {
  var c = 0xFFFFFFFF, i;
  for (i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

/* Returns { names: [in archive order], members: { name: Buffer } }. Throws ZipError when the archive cannot be read
   in full (truncated, bad signature, unsupported method, zip64, size or CRC mismatch): an unreadable zip is
   NOT CHECKED, never a pass. */
function readZip(buf) {
  var eocd = -1, i;
  for (i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw ZipError('no end-of-central-directory record: not a zip, or truncated');
  var total = buf.readUInt16LE(eocd + 10), cdSize = buf.readUInt32LE(eocd + 12), cdOff = buf.readUInt32LE(eocd + 16);
  if (total === 0xFFFF || cdOff === 0xFFFFFFFF || cdSize === 0xFFFFFFFF) throw ZipError('zip64 archive: not supported by this reader');
  if (cdOff + cdSize > buf.length) throw ZipError('central directory runs past the end of the file');
  var names = [], members = {}, dup = [], p = cdOff, n;
  for (n = 0; n < total; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw ZipError('bad central directory entry ' + n);
    var method = buf.readUInt16LE(p + 10), crc = buf.readUInt32LE(p + 16), csize = buf.readUInt32LE(p + 20), usize = buf.readUInt32LE(p + 24);
    var nl = buf.readUInt16LE(p + 28), el = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), lo = buf.readUInt32LE(p + 42);
    var name = buf.toString('utf8', p + 46, p + 46 + nl);
    p += 46 + nl + el + cl;
    if (lo + 30 > buf.length || buf.readUInt32LE(lo) !== 0x04034b50) throw ZipError('bad local header for ' + name);
    var start = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28);
    if (start + csize > buf.length) throw ZipError('data of ' + name + ' runs past the end of the file');
    var raw = buf.subarray(start, start + csize), data;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) { try { data = zlib.inflateRawSync(raw); } catch (e) { throw ZipError('cannot inflate ' + name + ': ' + e.message); } }
    else throw ZipError('unsupported compression method ' + method + ' for ' + name);
    if (data.length !== usize) throw ZipError('size mismatch inside the zip for ' + name);
    if (crc32(data) !== crc) throw ZipError('CRC mismatch inside the zip for ' + name);
    if (Object.prototype.hasOwnProperty.call(members, name)) dup.push(name);
    names.push(name); members[name] = data;
  }
  return { names: names, members: members, duplicates: dup };
}

/* entries: [{ name, data: Buffer }] -> deterministic zip Buffer. */
function buildZip(entries) {
  var sorted = entries.slice().sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });
  var locals = [], cds = [], off = 0;
  sorted.forEach(function (e) {
    var name = Buffer.from(e.name, 'utf8'), comp = zlib.deflateRawSync(e.data, { level: 9 }), crc = crc32(e.data);
    var lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6); lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0x0021, 12);          // 1980-01-01 00:00:00, fixed
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(e.data.length, 22);
    lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(0, 28);
    var ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8); ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(0, 12); ch.writeUInt16LE(0x0021, 14);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(e.data.length, 24);
    ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, name, comp); cds.push(ch, name);
    off += 30 + name.length + comp.length;
  });
  var cd = Buffer.concat(cds), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(sorted.length, 8); end.writeUInt16LE(sorted.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat(locals.concat([cd, end]));
}

/* The bundle set: stix/*.json minus manifest.json, as { name: Buffer }. */
function readBundles(stixDir) {
  var out = {};
  fs.readdirSync(stixDir).sort().forEach(function (f) {
    if (/\.json$/.test(f) && !NOT_A_BUNDLE[f]) out[f] = fs.readFileSync(path.join(stixDir, f));
  });
  return out;
}

/* -> { status: 'PASS'|'FAIL'|'NOT CHECKED', reason, problems: [], stale: [], missing: [], extra: [], members, bundles } */
function compare(stixDir, zipName) {
  var zipPath = path.join(stixDir, zipName || ZIP_NAME), bundles, zbuf, z;
  try { bundles = readBundles(stixDir); } catch (e) { return { status: 'NOT CHECKED', reason: 'cannot read ' + stixDir + ': ' + e.message, problems: [], stale: [], missing: [], extra: [], members: 0, bundles: 0 }; }
  try { zbuf = fs.readFileSync(zipPath); } catch (e) { return { status: 'NOT CHECKED', reason: 'cannot read ' + zipPath + ': ' + e.message, problems: [], stale: [], missing: [], extra: [], members: 0, bundles: Object.keys(bundles).length }; }
  try { z = readZip(zbuf); } catch (e) { return { status: 'NOT CHECKED', reason: zipPath + ' is unreadable: ' + e.message, problems: [], stale: [], missing: [], extra: [], members: 0, bundles: Object.keys(bundles).length }; }
  if (!Object.keys(bundles).length) return { status: 'NOT CHECKED', reason: 'no stix/*.json bundle in ' + stixDir + ' (manifest.json excluded): nothing to compare the zip against', problems: [], stale: [], missing: [], extra: [], members: z.names.length, bundles: 0 };
  var stale = [], missing = [], extra = [], problems = [];
  Object.keys(bundles).forEach(function (n) {
    if (!Object.prototype.hasOwnProperty.call(z.members, n)) missing.push(n);
    else if (!z.members[n].equals(bundles[n])) stale.push(n);
  });
  z.names.forEach(function (n) { if (!Object.prototype.hasOwnProperty.call(bundles, n)) extra.push(n); });
  z.duplicates.forEach(function (n) { problems.push('the zip carries ' + n + ' more than once'); });
  stale.forEach(function (n) { problems.push('zip member ' + n + ' differs from stix/' + n); });
  missing.forEach(function (n) { problems.push('stix/' + n + ' is missing from the zip'); });
  extra.forEach(function (n) { problems.push('zip member ' + n + ' has no stix/' + n + ' beside it'); });
  return { status: problems.length ? 'FAIL' : 'PASS', reason: null, problems: problems, stale: stale, missing: missing, extra: extra,
    members: z.names.length, bundles: Object.keys(bundles).length };
}

/* The rebuild, planned and not written: { needed: bool, buf: Buffer|null, count }. needed is true only when compare() does not
   PASS and there is at least one bundle. A zip that is unreadable is planned for rebuild too: the bundles are the source of truth. */
function planRebuild(stixDir, zipName) {
  var r = compare(stixDir, zipName);
  var bundles = readBundles(stixDir), names = Object.keys(bundles);
  if (r.status === 'PASS' || !names.length) return { needed: false, buf: null, count: names.length };
  return { needed: true, buf: buildZip(names.map(function (n) { return { name: n, data: bundles[n] }; })), count: names.length };
}

/* Write the planned zip, only when compare() does not PASS (an unchanged zip is left alone). Returns { rebuilt: bool, count }. */
function rebuildIfStale(stixDir, zipName) {
  var plan = planRebuild(stixDir, zipName);
  if (plan.needed) fs.writeFileSync(path.join(stixDir, zipName || ZIP_NAME), plan.buf);
  return { rebuilt: plan.needed, count: plan.count };
}

module.exports = { ZIP_NAME: ZIP_NAME, readZip: readZip, buildZip: buildZip, readBundles: readBundles, compare: compare, planRebuild: planRebuild, rebuildIfStale: rebuildIfStale, crc32: crc32 };
