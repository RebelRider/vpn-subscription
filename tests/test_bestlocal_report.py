from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import regional_scheduler
from scripts import bestlocal_report as report


class DailyReportTests(unittest.TestCase):
    def test_rollup_moscow_midnight_legacy_rows_and_delivery_replay(self):
        now = datetime.fromisoformat("2026-11-30T00:15:00+03:00").timestamp()
        yesterday = now - 20 * 60
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            ledger = path / "regional-run-history.jsonl"
            ledger.write_text("invalid\n" + "\n".join(map(json.dumps, [{
                "at": yesterday, "outcome": "no_qualifiers", "qualified": 0,
                "summary": {"tested_candidates": 100, "candidate_counts": {"first_observed": 5, "secret://x": 1},
                            "service_gates": {"chatgpt_fail": 4, "youtube_not_tested": 10}},
            }, {"at": now, "outcome": "published", "qualified": 1, "summary": {"tested_candidates": 30}}])))
            events = [
                {"at": yesterday, "observed_at": yesterday, "exit_code": 1, "dry_run": False, "sources": 2, "candidates": 4},
                {"at": now, "observed_at": yesterday, "exit_code": 0, "dry_run": False, "sources": 2, "candidates": 4, "reused_pending": True},
                {"at": now, "exit_code": 0, "dry_run": True, "sources": 20, "candidates": 27},
                {"at": now, "exit_code": 0, "dry_run": False, "sources": 9, "candidates": 12},
            ]
            (path / "execution-history.json").write_text(json.dumps(events))
            status = {"generated_at": yesterday, "candidates": 11, "final_tested": 3,
                      "discovery": {"github_search": "rate_limited", "discovered_sources": 0}}
            with patch.object(report, "cloud_results", return_value=[status, status]):
                output = report.build_report(path, path, path, 2, now=now)
            first, second = output["days"]["2026-11-29"], output["days"]["2026-11-30"]
            self.assertEqual(first["mac"]["checks"], {"tested": 100, "qualified": 0})
            self.assertEqual(first["mac"]["candidate_counts"], {"first_observed": 5})
            self.assertEqual(first["gemma"]["observations"], {"sources": 2, "candidates": 4})
            self.assertEqual(second["gemma"]["observations"], {"sources": 9, "candidates": 12})
            self.assertEqual(second["gemma"]["attempts"], {"completed": 2, "replayed": 1})
            self.assertEqual(first["github"]["successful_publications"], 1)
            self.assertEqual(first["github"]["github_search"], {"rate_limited": 1})
            self.assertNotIn("secret", json.dumps(output))
            self.assertIn("не тестировалось 10", report.render(output))


if __name__ == "__main__":
    unittest.main()
