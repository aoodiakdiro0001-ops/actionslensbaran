import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import actionslensbaran as al


CLEAN_WF = """name: CI
permissions:
  contents: read
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo "clean"
"""

RISKY_WF = """name: Risky
permissions: write-all
on: [pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          echo "${{ github.event.pull_request.title }}"
"""


class TestActionsLensBaran(unittest.TestCase):
    def test_clean_workflow_has_zero_findings(self):
        res = al.audit_workflow_text(CLEAN_WF, "clean.yml")
        self.assertEqual(res["jobs_found"], 1)
        self.assertEqual(res["findings"], [])

    def test_risky_workflow_catches_all_core_issues(self):
        res = al.audit_workflow_text(RISKY_WF, "risky.yml")
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("write-all-permissions", rules)
        self.assertIn("unpinned-action", rules)
        self.assertIn("script-injection", rules)
        self.assertIn("missing-timeout", rules)
        self.assertIn("missing-concurrency", rules)

    def test_missing_permissions_detected(self):
        wf = "name: Simple\non: push\njobs:\n  run:\n    runs-on: ubuntu-latest\n"
        res = al.audit_workflow_text(wf)
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("missing-permissions", rules)
        self.assertIn("missing-timeout", rules)

    def test_local_and_docker_uses_not_flagged_as_unpinned(self):
        wf = """name: Local
permissions:
  contents: read
concurrency:
  group: a
jobs:
  j:
    timeout-minutes: 5
    steps:
      - uses: ./local/action
      - uses: docker://alpine:3.19
"""
        res = al.audit_workflow_text(wf)
        self.assertEqual(res["findings"], [])

    def test_cli_scan_dir_json_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(RISKY_WF, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = al.main(["scan", tmp, "--json", "--fail-on", "high"])
            self.assertEqual(code, 1)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["files_scanned"], 1)
            self.assertGreaterEqual(data["totals"]["high"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
