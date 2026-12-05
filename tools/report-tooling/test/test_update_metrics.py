#!/usr/bin/env python3
"""update-metrics.py must never write _data/metrics.yml on a run that could not
read the publication status (NOT CHECKED, exit 2) or that had a feed fail to
parse (FAIL, exit 1). On 2026-08-19 the proxy fallback this guards against
counted an embargoed campaign into the public home-page totals (T-0842 R5-01).

Each case runs the real script through a symlink inside a scratch repo, so the
script's own REPO discovery points at the scratch tree and the real
_data/metrics.yml is never touched.
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLING = os.path.dirname(HERE)  # the real tools/report-tooling
SCRIPT = os.path.join(TOOLING, "update-metrics.py")

DETECTION_MD = "---\ntitle: Example\ndate: 2026-01-01\n---\nrule demo_rule { strings: $a = \"x\" condition: $a }\n"
IOC_JSON = '{"sha256": ["aaaa", "bbbb"]}'

# A minimal stand-in for lib/catalog-status.js: resolve() returns the same
# shape the real module does, so the script takes its published-status path.
STUB_CATALOG_STATUS = (
    "module.exports = { resolve: function () {\n"
    "  return { status: { 'example-iocs.json': 'published' }, conflicts: [] };\n"
    "} };\n"
)
STUB_IOC_INDEX = "module.exports = { readUnlisted: function () { return {}; } };\n"


def make_scratch(with_status_lib, feeds=None):
    """A scratch repo skeleton. Returns (root, metrics_path, script_path)."""
    root = tempfile.mkdtemp(prefix="hl-update-metrics-test-")
    import atexit
    atexit.register(lambda: _cleanup(root))
    tooling = os.path.join(root, "tools", "report-tooling")
    os.makedirs(os.path.join(tooling, "lib"))
    os.makedirs(os.path.join(root, "_data"))
    os.makedirs(os.path.join(root, "hunting-detections"))
    os.makedirs(os.path.join(root, "ioc-feeds"))
    script_path = os.path.join(tooling, "update-metrics.py")
    os.symlink(SCRIPT, script_path)
    with open(os.path.join(root, "hunting-detections", "example-detections.md"), "w") as fh:
        fh.write(DETECTION_MD)
    for name, text in (feeds or {"example-iocs.json": IOC_JSON}).items():
        with open(os.path.join(root, "ioc-feeds", name), "w") as fh:
            fh.write(text)
    if with_status_lib:
        with open(os.path.join(tooling, "lib", "catalog-status.js"), "w") as fh:
            fh.write(STUB_CATALOG_STATUS)
        with open(os.path.join(tooling, "generate-ioc-index.js"), "w") as fh:
            fh.write(STUB_IOC_INDEX)
        with open(os.path.join(root, "_data", "catalog.yml"), "w") as fh:
            fh.write("entries: []\n")
    return root, os.path.join(root, "_data", "metrics.yml"), script_path


def _cleanup(root):
    import shutil
    shutil.rmtree(root, ignore_errors=True)


def run(script_path):
    p = subprocess.run([sys.executable, script_path], capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout + p.stderr


class NotCheckedCase(unittest.TestCase):
    def test_no_write_and_exit_2_when_status_unreadable(self):
        root, metrics, script_path = make_scratch(with_status_lib=False)
        rc, out = run(script_path)
        self.assertIn("NOT CHECKED", out)
        self.assertEqual(rc, 2, "a NOT CHECKED publication status must exit 2, not write metrics:\n" + out)
        self.assertFalse(os.path.exists(metrics), "metrics.yml must not be written when the status was NOT CHECKED:\n" + out)


class CleanRunCase(unittest.TestCase):
    def test_writes_metrics_on_a_readable_status(self):
        root, metrics, script_path = make_scratch(with_status_lib=True)
        rc, out = run(script_path)
        # Positive control: the run took the catalog-status path at all.
        self.assertIn("publication status from catalog-status.js", out)
        self.assertEqual(rc, 0, out)
        self.assertTrue(os.path.exists(metrics), out)
        with open(metrics) as fh:
            text = fh.read()
        self.assertIn("detection_rules: 1", text)
        self.assertIn("iocs: 2", text)


class IndicatorKeysCase(unittest.TestCase):
    def test_wallet_and_host_keys_count_and_ports_do_not(self):
        # T-0884: six indicator keys the docstring categories name were missed.
        feed = ('{"sha256": ["aaaa"], "host_indicators": ["h1"], "network_indicators": ["n1"],'
                ' "c2_endpoints": ["c1"], "wallets": ["w1"], "monero_wallets": ["m1"],'
                ' "crypto_wallets": ["x1"], "ports": [443, 8080], "listening_ports": [22]}')
        root, metrics, script_path = make_scratch(with_status_lib=True, feeds={"example-iocs.json": feed})
        rc, out = run(script_path)
        self.assertEqual(rc, 0, out)
        with open(metrics) as fh:
            text = fh.read()
        # 1 hash + 6 newly counted keys; the three ports are not indicators alone.
        self.assertIn("iocs: 7\n", text, text)


class ContextEntriesCase(unittest.TestCase):
    def test_entries_marked_as_victim_or_defender_context_are_not_counted(self):
        # T-0884 review: a victim organisation and a defender-context host sat in
        # host_indicators / network_indicators. A shared proxy marked "not
        # operator-owned" is still an indicator and stays counted.
        feed = ('{"host_indicators": [{"value": "Acme", "type": "victim_organization"},'
                ' {"value": "/etc/x", "type": "file_path"}],'
                ' "network_indicators": [{"value": "192.0.2.1", "context": "DEFENDER CONTEXT, NOT operator-controlled."},'
                ' {"value": "192.0.2.2", "context": "Compromised third party, NOT operator infrastructure."},'
                ' {"value": "192.0.2.3", "context": "Operator-shared infrastructure, not operator-owned."}]}')
        root, metrics, script_path = make_scratch(with_status_lib=True, feeds={"example-iocs.json": feed})
        rc, out = run(script_path)
        self.assertEqual(rc, 0, out)
        with open(metrics) as fh:
            text = fh.read()
        self.assertIn("iocs: 2\n", text, text)


class FailedFeedCase(unittest.TestCase):
    def test_no_write_and_exit_1_when_a_feed_fails_to_parse(self):
        feeds = {"example-iocs.json": IOC_JSON, "broken-iocs.json": "{not json"}
        root, metrics, script_path = make_scratch(with_status_lib=True, feeds=feeds)
        rc, out = run(script_path)
        self.assertIn("FAIL", out)
        self.assertIn("broken-iocs.json", out)
        self.assertEqual(rc, 1, "a feed that failed to parse must exit 1, not write metrics:\n" + out)
        self.assertFalse(os.path.exists(metrics), "metrics.yml must not be written when a feed failed to parse:\n" + out)


if __name__ == "__main__":
    unittest.main()
