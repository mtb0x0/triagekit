"""Exercise aggregate counts and fail-safe behavior with inert synthetic data."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest

from summarize_security_results import main


class SecuritySummaryTests(unittest.TestCase):
    def run_report(self, scanner, report):
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            with redirect_stdout(stdout), redirect_stderr(stderr):
                result = main([scanner, str(path)])
        output = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn("SYNTHETIC_SENSITIVE_VALUE", output)
        return result, output

    def test_trivy_counts_without_printing_matches(self):
        result, output = self.run_report("trivy", {"Results": [
            {"Vulnerabilities": [{"Title": "SYNTHETIC_SENSITIVE_VALUE"}],
             "Secrets": [{"Match": "SYNTHETIC_SENSITIVE_VALUE"}]},
            {"Misconfigurations": [{}, {}]},
        ]})
        self.assertEqual(result, 0)
        self.assertIn("Vulnerabilities: 1", output)
        self.assertIn("Secrets: 1", output)
        self.assertIn("Misconfigurations: 2", output)

    def test_semgrep_counts_without_printing_matches(self):
        result, output = self.run_report("semgrep", {
            "results": [{"extra": {"lines": "SYNTHETIC_SENSITIVE_VALUE"}}],
            "errors": [],
        })
        self.assertEqual(result, 0)
        self.assertIn("Findings: 1", output)

    def test_semgrep_errors_fail_without_leaking(self):
        result, output = self.run_report("semgrep", {
            "results": [],
            "errors": [{"message": "SYNTHETIC_SENSITIVE_VALUE"}],
        })
        self.assertEqual(result, 1)
        self.assertNotIn("Findings: 0", output)

    def test_missing_results_are_not_claimed_clean(self):
        result, output = self.run_report("trivy", {"unexpected": "SYNTHETIC_SENSITIVE_VALUE"})
        self.assertEqual(result, 1)
        self.assertNotIn("Vulnerabilities: 0", output)

    def test_invalid_category_is_not_claimed_clean(self):
        result, output = self.run_report("trivy", {"Results": [{"Secrets": 0}]})
        self.assertEqual(result, 1)
        self.assertNotIn("Secrets: 0", output)

    def test_valid_empty_result_counts(self):
        result, output = self.run_report("trivy", {"Results": []})
        self.assertEqual(result, 0)
        self.assertIn("Vulnerabilities: 0", output)


if __name__ == "__main__":
    unittest.main()
