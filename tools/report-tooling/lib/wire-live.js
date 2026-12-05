'use strict';

/* The LIVE run's verdict (T-0632), held apart from check-browser-wire.js so `npm test` can prove it
   without a browser or a live corpus, the way lib/gate-ledger.js holds the BUILT verdict.

   Why it needed holding apart: the LIVE branch counted every false as a failure, so a NOT CHECKED
   written as check(name, false) came out as FAIL (exit 1) and told the reader the Wire was broken. On
   2026-11-19 the only "failure" of a 15/16 run was "no empty day inside the current window to
   exercise": the corpus had no quiet day, so the empty state could not be driven at all. The gate
   honesty contract (homelab-soc/docs/gate-honesty-contract.md) makes that NOT CHECKED, its own state,
   beside PASS and FAIL, with a FAIL outranking it.

   quietDay(ledger, quiet, message)  the empty-state branch. `quiet` is the first empty day inside the
                                    window (built.gaps[0]) or null; `message` is the page's own
                                    [data-filter-empty-msg] text when there was a day to drive.
   finish(ledger, log)              the summary line (all three counts) and the exit code: FAIL 1,
                                    NOT CHECKED 2, PASS 0, from the ledger's verdict().

   LIVE drives the Headlines tab only (lib/wire-harness.js `build` takes the first [data-filter-grid]);
   the nKEVs and CVEs tabs are BUILT mode's. */

var QUIET = 'a quiet day inside the window says so and names the date';

function quietDay(ledger, quiet, message) {
  if (!quiet) {
    ledger.skipped(QUIET, 'every day in the corpus currently carries at least one item, so the empty ' +
      'state could not be driven: NOT CHECKED, not a defect of the page');
    return;
  }
  ledger.chk(QUIET, /quiet some days/.test(message), 1, 'quiet day', message);
}

function finish(ledger, log) {
  var V = ledger.verdict();
  log('\n' + V.verdict + '  /wire/ in a real browser  (' + V.passes + ' PASS, ' + V.fails +
    ' FAIL, ' + V.notChecked + ' NOT CHECKED, of ' + V.total + ' checks)');
  return V.code;
}

/* T-0842 (card R8-07): a live page with no topic chip (.hl-chip-btn) - a redesign, or a
   corpus with no labels. The em/rem comparison reads the chip's computed fontSize as
   its baseline; with no chip the probe threw and the run's top-level handler ended it
   as "FAIL gate crashed" with no check name. A missing page element is a page fact,
   not an instrument failure (T-0678) and not a gate crash: the comparison could not
   run, which is NOT CHECKED with the fact named, the contract's third state. Held here
   so `npm test` proves the decision without a browser (the T-0632 pattern). */
function chipAbsent(ledger) {
  ledger.skipped('the date control is sized in em like its neighbours, not rem',
    'no topic chip (.hl-chip-btn) on the page, so the em/rem comparison could not run');
}

/* T-0913 A8 (T-0842 F8 note): the rest of runLive's unguarded probes, in the R8-07 style. Each of these controls is read or written by
   page.evaluate with no check that it is there, so a page missing one threw into the top-level "FAIL gate crashed" handler (uncounted,
   unnamed). probeControls asks once which of them are present; need() records the check that cannot run as a NOT CHECKED naming the
   missing element and tells the caller to skip the read. A page fact, not an instrument failure (T-0678). */
var PROBES = {
  date: '[data-filter-date]',
  clear: '[data-filter-date-clear]',
  count: '[data-filter-count]',
  empty: '[data-filter-empty-msg]',
  search: '.hl-filter__search'
};

async function probeControls(page) {
  var expr = '(function(){var q={};var p=' + JSON.stringify(PROBES) + ';for(var k in p)q[k]=!!document.querySelector(p[k]);return q;})()';
  return await page.json(expr);
}

function need(ledger, present, key, checkName) {
  if (present && present[key]) return true;
  ledger.skipped(checkName, 'no ' + PROBES[key] + ' on the page, so this check could not read it: NOT CHECKED, not a defect of the page');
  return false;
}

module.exports = { quietDay: quietDay, finish: finish, chipAbsent: chipAbsent, probeControls: probeControls, need: need, PROBES: PROBES };
