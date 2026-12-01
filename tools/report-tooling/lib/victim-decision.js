'use strict';

/* Reads the decision line check_victim_naming.py --publish prints, for the pre-commit hook.

   --publish exits 0 on four paths. Only `ALLOW, <n> identifier(s) verified` means the gate
   verified something. The others (NOT APPLICABLE, an explicit empty declaration, LEGACY EXEMPT)
   say in their own line that nothing was verified, so the hook must not label them PASS
   (T-0804 S8-01). A non-zero exit is a refusal. */

function statusFor(exitCode, text) {
  if (exitCode !== 0) return 'FAIL';
  return /publish gate: ALLOW, \d+ identifier/.test(String(text || '')) ? 'PASS' : 'NOT CHECKED';
}

module.exports = { statusFor: statusFor };
