import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forkwatch.checks.workflows import WorkflowAuditor

PIN = "0123456789abcdef0123456789abcdef01234567"


def rules(findings):
    return [f["rule_id"] for f in findings]


class WorkflowAuditTests(unittest.TestCase):
    def setUp(self):
        self.aud = WorkflowAuditor({})

    def test_safe_workflow_has_no_findings(self):
        text = f"""
name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{PIN}
      - uses: actions/setup-python@{PIN}
      - run: echo "hello ${{{{ github.sha }}}}"
"""
        self.assertEqual(self.aud.audit(".github/workflows/ci.yml", text), [])

    def test_untrusted_expression_only_in_run(self):
        text = f"""
name: ci
on: issue_comment
jobs:
  x:
    runs-on: ubuntu-latest
    env:
      SAFE_ENV: "${{{{ github.event.issue.title }}}}"
    steps:
      - uses: actions/checkout@{PIN}
      - run: echo "${{{{ github.event.issue.title }}}}"
"""
        findings = self.aud.audit(".github/workflows/ci.yml", text)
        self.assertEqual(rules(findings), ["WF_UNTRUSTED_INTERPOLATION"])
        self.assertEqual(findings[0]["line"], 11)
        self.assertEqual(findings[0]["certainty"], "exact")

    def test_pull_request_target_head_checkout_escalates_to_critical(self):
        text = f"""
name: pr
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: echo "${{{{ secrets.TOKEN }}}}"
"""
        findings = self.aud.audit(".github/workflows/pr.yml", text)
        by_rule = {f["rule_id"]: f for f in findings}
        self.assertIn("WF_PULL_REQUEST_TARGET", by_rule)
        self.assertEqual(by_rule["WF_PR_TARGET_HEAD_CHECKOUT"]["severity"], "critical")
        self.assertIn("secrets referenced", by_rule["WF_PR_TARGET_HEAD_CHECKOUT"]["details"]["escalated_by"])
        self.assertIn("WF_WRITE_ALL_PERMISSIONS", by_rule)
        # actions/checkout is first-party => medium, not high
        self.assertEqual(by_rule["WF_UNPINNED_ACTION"]["severity"], "medium")

    def test_third_party_unpinned_high_and_pinned_ignored(self):
        text = f"""
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: thirdparty/action@v2
      - uses: thirdparty/action@{PIN}
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.20
      - uses: docker://alpine@sha256:{'a' * 64}
"""
        findings = self.aud.audit(".github/workflows/a.yml", text)
        unpinned = [f for f in findings if f["rule_id"] == "WF_UNPINNED_ACTION"]
        self.assertEqual(len(unpinned), 1)
        self.assertEqual(unpinned[0]["severity"], "high")
        docker = [f for f in findings if f["rule_id"] == "WF_UNPINNED_DOCKER_IMAGE"]
        self.assertEqual(len(docker), 1)
        self.assertEqual(docker[0]["severity"], "medium")

    def test_self_hosted_runner(self):
        text = "on: push\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo hi\n"
        findings = self.aud.audit(".github/workflows/a.yml", text)
        self.assertIn("WF_SELF_HOSTED_RUNNER", rules(findings))

    def test_yaml_parse_error_does_not_silently_pass(self):
        text = "on: [push\njobs:\n  a:\n    steps:\n      - uses: evil/action@main\n      - run: echo ${{ github.event.pull_request.title }}\n"
        findings = self.aud.audit(".github/workflows/bad.yml", text)
        rs = rules(findings)
        self.assertIn("WF_YAML_PARSE_ERROR", rs)
        self.assertIn("WF_UNPINNED_ACTION", rs)
        self.assertIn("WF_UNTRUSTED_INTERPOLATION", rs)
        for f in findings:
            if f["rule_id"] != "WF_YAML_PARSE_ERROR":
                self.assertEqual(f["certainty"], "heuristic")

    def test_parse_error_still_distinguishes_script_context(self):
        # Fallback can only say an untrusted expression is present; it must not
        # claim script-context certainty.
        text = "on: [push\njobs:\n  a:\n    env:\n      X: '${{ github.event.issue.title }}'\n"
        findings = self.aud.audit(".github/workflows/bad.yml", text)
        self.assertIn("WF_YAML_PARSE_ERROR", rules(findings))

    def test_oversized_workflow_flagged(self):
        aud = WorkflowAuditor({"max_file_bytes": 10})
        findings = aud.audit(".github/workflows/big.yml", "on: push\njobs: {}\n" + "#" * 100)
        self.assertIn("WF_TOO_LARGE_TO_AUDIT", rules(findings))


if __name__ == "__main__":
    unittest.main()
