'use strict';

/* One definition of "this 32-hex value is not a file hash", shared by
   lib/ioc-table-extract.js (the /ioc-feeds/<slug>/ viewer tables) and
   generate-ioc-index.js (the search index), so the two surfaces cannot disagree
   (T-1192; the same split T-0899 R4-07 made for entry labels).

   WHY. ioc-classify.js types any 32-hex string as md5, which is right for a file
   hash and wrong for an AES nonce, a key, an IV or a GUID-like id that happens to
   be 32 hex. Both surfaces present an md5 row as a blockable file hash, so a
   nonce read as an md5 is a row a defender can paste into a blocklist. T-1186
   hit it: sliver-open-directory's corrected `aes_nonce_hex` became an md5 row and
   an `md5:` index key.

   THE FEED'S OWN LABEL DECIDES, NOT A LIST OF VALUES. Two declarations are read:
     1. the leaf field name (`aes_nonce_hex`, `key_hex`, `plugin_bsod_guid`);
     2. the `type` / `indicator_type` the entry declares beside its `value`
        (`aes_decryption_key`, `16-byte CBC-XOR IV`, `Linux /etc/machine-id`,
        `fofa_api_key`).
   `type` on a real file hash is a FILE-kind description in the corpus ("PE
   executable", "Python script", "Private key" for the hash of a key file), so the
   type test matches only the words that name an identifier or secret, never a bare
   "key".

   NARROW ON PURPOSE. It applies to the md5 shape only: a 40 or 64 hex value under
   a key field is the same defect class but the brief for T-1192 was the 32-hex
   case, and sha1/sha256 rows are unchanged. A field named for a hash
   (`..._md5`, `..._sha256`, `..._hash`, `fingerprint`) is never matched, so
   `jar_authkey_pub_md5` and `hmac_key_hash` keep their shape's verdict. `imphash`
   and `ja3` fields are not matched either: they are hunting hashes of a kind, a
   separate decision, left open by task T-1192. */

var NON_HASH_KEY_RX =
  /(?:^|_)(?:nonce|iv|guid|uuid|salt|key|keys)(?:_hex|_b64|_bytes)?$/i;
var HASH_NAMED_KEY_RX = /(?:md5|sha1|sha256|hash|fingerprint|thumbprint|imphash)$/i;

var NON_HASH_TYPE_RX =
  /(?:^|[^a-z0-9])(?:nonce|iv|guid|uuid|machine-id|aes_decryption_key|api[_ ]?key)(?:$|[^a-z0-9])/i;

function typeDeclared(holder) {
  if (!holder || typeof holder !== 'object' || Array.isArray(holder)) return null;
  var f = ['type', 'indicator_type'];
  for (var i = 0; i < f.length; i++) {
    var t = holder[f[i]];
    if (typeof t === 'string' && NON_HASH_TYPE_RX.test(t)) return t.trim();
  }
  return null;
}

/* Returns a short human label ("AES nonce hex", "aes_decryption_key") when the
   md5-shaped value at field `key`, inside object `holder`, is declared as
   something other than a file hash; otherwise null. */
function declaredNotFileHash(key, holder) {
  if (typeof key === 'string' && key && !HASH_NAMED_KEY_RX.test(key) &&
      NON_HASH_KEY_RX.test(key)) {
    return key.replace(/_/g, ' ');
  }
  return typeDeclared(holder);
}

module.exports = {
  declaredNotFileHash: declaredNotFileHash,
  NON_HASH_KEY_RX: NON_HASH_KEY_RX,
  NON_HASH_TYPE_RX: NON_HASH_TYPE_RX
};
