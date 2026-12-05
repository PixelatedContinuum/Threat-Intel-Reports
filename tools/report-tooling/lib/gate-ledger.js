'use strict';

/* The check ledger of a browser gate (check-browser-wire.js, both modes), held apart so `npm test` can prove its verdicts without a browser (T-0500.1.7.4 fix-r2, review finding S1).

   chk(name, pass, n, unit, detail)  one check with its denominator. n is how many things it examined. A check that examined none (n not above zero) is NOT CHECKED, whatever `pass` says:
                                     homelab-soc/docs/gate-honesty-contract.md, "Every gate reports the number of items it verified, and returns NOT CHECKED at zero". It used to be
                                     mapped to FAIL, which reported an unexercised surface as a defect of the page and made a run with nothing to look at read as a broken site.
   plain(name, pass, detail)         one check with no denominator: a property of one rendered element (is this control painted, is the console clean). No count of items is the thing
                                     examined, and writing n=1 for every probe would fill the [n=] column with a constant and hide the true zero. It is PASS or FAIL only; a check that
                                     could not run is `skipped`, which keeps NOT CHECKED meaning "not exercised", never "examined nothing".
   skipped(name, why)                a check that could not run: NOT CHECKED.
   verdict()                         FAIL (exit 1) if any check FAILed, else NOT CHECKED (exit 2) if any was NOT CHECKED, else PASS (exit 0). A FAIL outranks a NOT CHECKED.
                                     A run that recorded no check at all is NOT CHECKED too, never a PASS over "of 0 checks": nothing was examined (T-0842 R7-03; a typo'd
                                     check-browser-sweep.js --only value reaches it, matching none of that gate's ONLY guards). */

/* uncaught(label, e, fails): the ONE mapping from an error that escaped a browser gate's own handling to its verdict
   (T-0899, T-0842 notes-F7b "one mapping in the shared layer"). An error nobody handled is the gate's instrument
   failing, not a finding about the site: it is NOT CHECKED (exit 2), tagged by lib/cdp.js (e.notChecked) or not;
   an untagged one also prints its stack, since nothing else names it. If checks had already FAILed (`fails` > 0)
   that real finding outranks the outage and the verdict stays FAIL (exit 1), the same rule verdict() applies.
   Returns { code, line }; the caller prints the line and exits with the code. A check that FAILs on purpose never
   reaches here: it is recorded as a FAIL row, not thrown. */
function uncaught(label, e, fails) {
  var msg = (e && e.message) || String(e);
  var tail = e && !e.notChecked && e.stack ? '\n' + e.stack : '';
  if (fails > 0) {
    return { code: 1, line: 'FAIL  ' + fails + ' check(s) FAILed before ' + label + ' stopped on an error it could not handle (the rest is NOT CHECKED): ' + msg + tail };
  }
  return { code: 2, line: 'NOT CHECKED  ' + label + ' stopped before finishing: ' + msg + tail };
}

function makeLedger(log) {
  var checks = [];
  log = log || function () {};
  function label(verdict) {
    return verdict === 'PASS' ? 'PASS  ' : verdict === 'FAIL' ? 'FAIL  ' : 'NOT CHECKED  ';
  }
  function chk(name, pass, n, unit, detail) {
    var verdict = pass ? 'PASS' : 'FAIL';
    if (!(n > 0)) { verdict = 'NOT CHECKED'; detail = 'ZERO DENOMINATOR: nothing was examined. ' + (detail || ''); }
    checks.push({ name: name, verdict: verdict });
    log('   ' + label(verdict) + name + '  [n=' + (n || 0) + ' ' + unit + ']');
    if (detail) log('         ' + detail);
  }
  function plain(name, pass, detail) {
    var verdict = pass ? 'PASS' : 'FAIL';
    checks.push({ name: name, verdict: verdict });
    log('   ' + label(verdict) + name + '  [no denominator]');
    if (detail) log('         ' + detail);
  }
  function skipped(name, why) {
    checks.push({ name: name, verdict: 'NOT CHECKED' });
    log('   NOT CHECKED  ' + name);
    log('         ' + why);
  }
  function verdict() {
    // The run-level zero rule: a run with no recorded check examined nothing, so it is NOT
    // CHECKED (the row-level rule above, held by the run as well).
    if (!checks.length) return { verdict: 'NOT CHECKED', code: 2, fails: 0, notChecked: 0, passes: 0, total: 0 };
    var fails = checks.filter(function (c) { return c.verdict === 'FAIL'; }).length;
    var ncs = checks.filter(function (c) { return c.verdict === 'NOT CHECKED'; }).length;
    return { verdict: fails ? 'FAIL' : ncs ? 'NOT CHECKED' : 'PASS', code: fails ? 1 : ncs ? 2 : 0, fails: fails, notChecked: ncs, passes: checks.length - fails - ncs, total: checks.length };
  }
  return { checks: checks, chk: chk, plain: plain, skipped: skipped, verdict: verdict };
}

module.exports = { makeLedger: makeLedger, uncaught: uncaught };
