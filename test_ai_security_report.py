import os
import unittest

from ai_security_report import OpenAIReporter, SecurityReportAggregator


class AISecurityReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.aggregator = SecurityReportAggregator()
        self.tmp_root = os.path.join(os.getcwd(), ".tmp_test_ai_security_report")
        os.makedirs(self.tmp_root, exist_ok=True)

    def tearDown(self) -> None:
        if os.path.isdir(self.tmp_root):
            for root, dirs, files in os.walk(self.tmp_root, topdown=False):
                for name in files:
                    try:
                        os.remove(os.path.join(root, name))
                    except OSError:
                        pass
                for name in dirs:
                    try:
                        os.rmdir(os.path.join(root, name))
                    except OSError:
                        pass
            try:
                os.rmdir(self.tmp_root)
            except OSError:
                pass

    def test_parses_safety_json(self) -> None:
        tmp = os.path.join(self.tmp_root, "case_safety")
        os.makedirs(tmp, exist_ok=True)
        report_path = os.path.join(tmp, "safety-report.json")
        with open(report_path, "w", encoding="utf-8") as handle:
            handle.write(
                """
{
  "vulnerabilities": [
    {
      "vulnerability_id": "12345",
      "package_name": "requests",
      "analyzed_version": "2.19.0",
      "advisory": "CVE test advisory",
      "severity": "high"
    }
  ]
}
"""
            )

        findings = self.aggregator.load_findings_from_dir(tmp)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("safety", finding.tool)
        self.assertEqual("sca", finding.category)
        self.assertEqual("high", finding.severity)
        self.assertEqual("requirements.txt", finding.file_path)

    def test_parses_bandit_text_with_pointer(self) -> None:
        tmp = os.path.join(self.tmp_root, "case_bandit")
        os.makedirs(tmp, exist_ok=True)
        report_path = os.path.join(tmp, "bandit-report.txt")
        with open(report_path, "w", encoding="utf-8") as handle:
            handle.write(
                ">> Issue: [B101:assert_used] Use of assert detected. file.py:42 Severity: Medium\n"
            )

        findings = self.aggregator.load_findings_from_dir(tmp)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("bandit", finding.tool)
        self.assertEqual("file.py", finding.file_path)
        self.assertEqual(42, finding.line)
        self.assertEqual("medium", finding.severity)

    def test_delta_and_fallback_contains_code_pointers(self) -> None:
        current_dir = os.path.join(self.tmp_root, "case_delta_current")
        baseline_dir = os.path.join(self.tmp_root, "case_delta_baseline")
        os.makedirs(current_dir, exist_ok=True)
        os.makedirs(baseline_dir, exist_ok=True)

        with open(os.path.join(current_dir, "bandit-report.txt"), "w", encoding="utf-8") as handle:
            handle.write(
                ">> Issue: weak cryptography crypto.py:10 Severity: High\n"
            )
        with open(os.path.join(baseline_dir, "bandit-report.txt"), "w", encoding="utf-8") as handle:
            handle.write(
                ">> Issue: old issue legacy.py:8 Severity: Low\n"
            )

        current = self.aggregator.load_findings_from_dir(current_dir)
        baseline = self.aggregator.load_findings_from_dir(baseline_dir)
        delta = self.aggregator.compute_delta(current=current, baseline=baseline)
        text = self.aggregator.build_fallback_report(delta)

        self.assertEqual(1, len(delta.new))
        self.assertEqual(1, len(delta.resolved))
        self.assertIn("crypto.py:10", text)

    def test_change_view_sections_for_attack_surface_trust_and_permissions(self) -> None:
        current_dir = os.path.join(self.tmp_root, "case_change_current")
        baseline_dir = os.path.join(self.tmp_root, "case_change_baseline")
        os.makedirs(current_dir, exist_ok=True)
        os.makedirs(baseline_dir, exist_ok=True)

        with open(os.path.join(current_dir, "bandit-report.txt"), "w", encoding="utf-8") as handle:
            handle.write(
                "Unauthenticated public endpoint exposed /api/admin/report api.py:77 Severity: High\n"
            )
            handle.write(
                "New outbound call to https://partner.example.com webhook.py:33 Severity: Medium\n"
            )

        with open(os.path.join(baseline_dir, "bandit-report.txt"), "w", encoding="utf-8") as handle:
            handle.write(
                "Authentication required for /api/admin/report api.py:77 Severity: Low\n"
            )

        current = self.aggregator.load_findings_from_dir(current_dir)
        baseline = self.aggregator.load_findings_from_dir(baseline_dir)
        delta = self.aggregator.compute_delta(current=current, baseline=baseline)
        view = self.aggregator.compute_security_change_view(current=current, baseline=baseline, delta=delta)
        text = self.aggregator.build_fallback_report(delta)

        self.assertTrue(any("/api/admin/report" in item for item in view.attack_surface_after))
        self.assertTrue(any("partner.example.com" in item for item in view.trust_boundaries_introduced))
        self.assertTrue(view.permissions_expanded)
        self.assertIn("Superficie de ataque antes / despues", text)
        self.assertIn("Nuevas fronteras de confianza introducidas", text)
        self.assertIn("Permisos ampliados/reducidos", text)

    def test_prompt_includes_comparison_labels(self) -> None:
        current_dir = os.path.join(self.tmp_root, "case_prompt_current")
        os.makedirs(current_dir, exist_ok=True)
        with open(os.path.join(current_dir, "bandit-report.txt"), "w", encoding="utf-8") as handle:
            handle.write("Public endpoint /api/test app.py:10 Severity: High\n")

        current = self.aggregator.load_findings_from_dir(current_dir)
        delta = self.aggregator.compute_delta(current=current, baseline=[])
        view = self.aggregator.compute_security_change_view(current=current, baseline=[], delta=delta)

        reporter = OpenAIReporter(api_key="x", model="gpt-5-mini", base_url="https://example.com/v1")
        prompt = reporter._build_prompt(
            delta,
            view,
            baseline_label="previous_pull_request",
            current_label="new_pull_request",
        )
        self.assertIn("previous_pull_request", prompt)
        self.assertIn("new_pull_request", prompt)


if __name__ == "__main__":
    unittest.main()
