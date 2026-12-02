#!/usr/bin/env python3
"""validate-misp-feed.py must reject duplicate lines in hashes.csv (T-0842 R5-05).

The docstring used to promise a line-for-line comparison while the code
compared two sets, so a hand-edited duplicate line passed silently. The fix
rejects duplicate lines on disk outright and words the docstring as sets.

PyMISP is not importable in any local environment, so each case runs the real
script (through a symlink into a scratch repo, so its own ROOT discovery lands
in the scratch tree) with a stub `pymisp` module on PYTHONPATH implementing
just the MISPEvent surface the validator touches. The duplicate-line check is
the script's own logic; the stub only feeds it realistic event data.
"""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLING = os.path.dirname(HERE)  # the real tools/report-tooling
SCRIPT = os.path.join(TOOLING, "validate-misp-feed.py")

UUID = "11111111-2222-4333-8444-555555555555"
ENTRY = {"info": "Example event", "date": "2026-01-01", "analysis": "0",
         "threat_level_id": "1", "timestamp": "1", "Tag": []}
EVENT = {"Event": {"uuid": UUID, "info": "Example event", "date": "2026-01-01",
                   "analysis": "0", "threat_level_id": "1", "timestamp": "1",
                   "Attribute": [{"type": "domain", "value": "a.test",
                                  "uuid": "11111111-2222-4333-8444-666666666666"}]}}
HASH_LINE = "md5:a.test,%s" % UUID

STUB_PYMISP = '''"""Test stub: the minimum MISPEvent surface validate-misp-feed.py touches."""
__version__ = "stub-0"


class _Attr(object):
    def __init__(self, d):
        self.type = d.get("type")
        self.value = d.get("value")

    def hash_values(self, alg):
        return ["%s:%s" % (alg, self.value)]


class MISPEvent(object):
    def __init__(self):
        self.uuid = None
        self.attributes = []
        self.manifest = {}

    def from_dict(self, **raw):
        ev = raw.get("Event", raw)
        self.uuid = ev.get("uuid")
        self.attributes = [_Attr(a) for a in ev.get("Attribute", [])]
        self.manifest = {self.uuid: {
            "info": ev.get("info"), "date": ev.get("date"),
            "analysis": ev.get("analysis"),
            "threat_level_id": ev.get("threat_level_id"),
            "timestamp": ev.get("timestamp"), "Tag": ev.get("Tag", [])}}
        return self
'''


def make_scratch(hash_lines):
    """A scratch repo with a one-event MISP feed. Returns (env, script_path)."""
    root = tempfile.mkdtemp(prefix="hl-validate-misp-test-")
    atexit.register(lambda: shutil.rmtree(root, ignore_errors=True))
    tooling = os.path.join(root, "tools", "report-tooling")
    feed = os.path.join(root, "feeds", "misp")
    os.makedirs(tooling)
    os.makedirs(feed)
    script_path = os.path.join(tooling, "validate-misp-feed.py")
    os.symlink(SCRIPT, script_path)
    with open(os.path.join(feed, "manifest.json"), "w") as fh:
        json.dump({UUID: ENTRY}, fh)
    with open(os.path.join(feed, UUID + ".json"), "w") as fh:
        json.dump(EVENT, fh)
    with open(os.path.join(feed, "hashes.csv"), "w") as fh:
        fh.write("".join(line + "\n" for line in hash_lines))
    stub = os.path.join(root, "stub")
    os.makedirs(os.path.join(stub, "pymisp"))
    with open(os.path.join(stub, "pymisp", "__init__.py"), "w") as fh:
        fh.write(STUB_PYMISP)
    env = dict(os.environ)
    env["PYTHONPATH"] = stub
    return env, script_path


def run(env, script_path):
    p = subprocess.run([sys.executable, script_path], capture_output=True,
                      text=True, env=env, timeout=120)
    return p.returncode, p.stdout + p.stderr


class DuplicateHashLineCase(unittest.TestCase):
    def test_duplicate_line_in_hashes_csv_fails(self):
        env, script_path = make_scratch([HASH_LINE, HASH_LINE])
        rc, out = run(env, script_path)
        self.assertEqual(rc, 1, "a duplicate line in hashes.csv must FAIL, not pass as a deduped set:\n" + out)
        self.assertIn("FAIL", out)
        self.assertIn("duplicate", out)


class CleanFeedCase(unittest.TestCase):
    def test_a_well_formed_feed_passes(self):
        env, script_path = make_scratch([HASH_LINE])
        rc, out = run(env, script_path)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)


if __name__ == "__main__":
    unittest.main()
