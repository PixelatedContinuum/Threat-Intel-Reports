'use strict';

/* T-1192: a 32-hex value the feed labels as a nonce, key, IV or GUID-like id is not a
   file hash, on both surfaces (viewer tables and search index). Red case: the
   sliver-open-directory aes_nonce_hex that T-1186 turned into an md5 row and an
   `md5:` index key. Controls: a real md5 keeps typing md5, and 40/64-hex are unchanged. */

var test = require('node:test');
var assert = require('node:assert');
var X = require('../lib/ioc-table-extract.js');
var G = require('../generate-ioc-index.js');
var NF = require('../lib/non-file-hash.js');

var NONCE = 'EA2A1C5A8DE1337BDA3147654051D089';
var KEY = '19721FE6E3B0CF0C320B93E0C2BE911A';
var REAL_MD5 = '0123456789abcdef0123456789abcdef';
var SHA1 = 'a'.repeat(40);
var SHA256 = 'b'.repeat(64);

var FEED = {
  host_indicators: {
    memory_indicators: [{
      indicator_type: 'aes_decryption_key', value: KEY, type: 'aes_decryption_key',
      aes_key_hex: KEY, aes_nonce_hex: NONCE,
      description: 'AES-128 key from Donut instance'
    }],
    cipher_artifacts: [{ type: '16-byte CBC-XOR IV', value: 'f6358d79df69c577d9dce6bb77fa4fa7' }],
    machine_ids: [{ type: 'Linux /etc/machine-id', value: '6e3644a97f844763a34565b865d35310' }]
  },
  file_hashes: {
    md5: [{ value: REAL_MD5, type: 'PE executable', context: 'dropper' }],
    sha1: [SHA1],
    sha256: [{ value: SHA256, type: 'Private key', context: 'key file hash' }]
  },
  config: { plugin_bsod_guid: 'c933e2c2722049c6a8047ceaae1f547f' }
};

function typed(rows, type) {
  return rows.filter(function (r) { return r.type === type; }).map(function (r) { return r.value; });
}

test('table: a nonce, key, IV, machine-id and GUID are not md5 rows', function () {
  var rows = X.summarise(FEED).rows;
  var md5 = typed(rows, 'md5');
  assert.deepStrictEqual(md5, [REAL_MD5]);
  var pat = typed(rows, 'pattern');
  [NONCE, KEY, 'f6358d79df69c577d9dce6bb77fa4fa7', '6e3644a97f844763a34565b865d35310',
   'c933e2c2722049c6a8047ceaae1f547f'].forEach(function (v) {
    assert.ok(pat.indexOf(v.toLowerCase()) > -1, v + ' keeps a row, as a pattern');
  });
});

test('table control: real md5, sha1 and sha256 (incl. file type "Private key") keep their type', function () {
  var rows = X.summarise(FEED).rows;
  assert.deepStrictEqual(typed(rows, 'md5'), [REAL_MD5]);
  assert.deepStrictEqual(typed(rows, 'sha1'), [SHA1]);
  assert.deepStrictEqual(typed(rows, 'sha256'), [SHA256]);
});

test('table control: the same nonce value under a file_hashes.md5 container is an md5', function () {
  var rows = X.summarise({ file_hashes: { md5: [NONCE] } }).rows;
  assert.deepStrictEqual(typed(rows, 'md5'), [NONCE.toLowerCase()]);
});

test('table control: an md5 inside tls_certificates stays a certificate fingerprint md5', function () {
  var rows = X.summarise({ network_indicators: { tls_certificates: [{ md5: REAL_MD5 }] } }).rows;
  assert.deepStrictEqual(typed(rows, 'md5'), [REAL_MD5]);
});

test('index: none of the labelled non-hash values is an md5: key; real hashes are', function () {
  var cat = ['entries:', '  - title: "T"', '    date: 2026-07-28', '    severity: high',
    '    report_url: /reports/t/', '    detection_url: /hunting-detections/t-detections',
    '    ioc_url: /ioc-feeds/t-iocs.json'].join('\n');
  var idx = G.build({ 't-iocs.json': FEED }, cat, {});
  var keys = Object.keys(idx.indicators);
  var md5 = keys.filter(function (k) { return k.indexOf('md5:') === 0; });
  assert.deepStrictEqual(md5, ['md5:' + REAL_MD5]);
  assert.ok(keys.indexOf('sha1:' + SHA1) > -1);
  assert.ok(keys.indexOf('sha256:' + SHA256) > -1);
  assert.strictEqual(keys.indexOf('md5:' + NONCE.toLowerCase()), -1);
});

test('predicate: hash-named fields and bare "key" file types are not matched', function () {
  assert.strictEqual(NF.declaredNotFileHash('jar_authkey_pub_md5', {}), null);
  assert.strictEqual(NF.declaredNotFileHash('hmac_key_hash', {}), null);
  assert.strictEqual(NF.declaredNotFileHash('value', { type: 'Private key' }), null);
  assert.strictEqual(NF.declaredNotFileHash('value', { type: 'PE executable' }), null);
  assert.ok(NF.declaredNotFileHash('aes_nonce_hex', {}));
  assert.ok(NF.declaredNotFileHash('value', { type: 'fofa_api_key' }));
});
