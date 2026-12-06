import importlib.util
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scheduler = load("regional_scheduler", ROOT / "scripts/regional_scheduler.py")
installer = load("install_local_automation", ROOT / "scripts/install_local_automation.py")


class SchedulerTests(unittest.TestCase):
    def test_secondary_status_survives_each_ordinary_scheduler_poll(self):
        now = time.time()
        state = {"serbia": {"last_poll_at": now - 30, "exit_code": 0}}
        normalized, recovered = scheduler.normalize_scheduler_state(state, now)
        self.assertEqual(normalized["serbia"], state["serbia"])
        self.assertFalse(recovered)
        for invalid in ({"last_poll_at": now, "exit_code": True}, {"last_poll_at": float("nan"), "exit_code": 0},
                        {"last_poll_at": now + 1000, "exit_code": 0}, {"last_poll_at": now, "exit_code": 0, "extra": "untrusted"}):
            with self.subTest(invalid=invalid):
                normalized, recovered = scheduler.normalize_scheduler_state({"serbia": invalid}, now)
                self.assertNotIn("serbia", normalized)
                self.assertTrue(recovered)

    def test_registered_sources_are_not_confused_with_attempts_during_outage(self):
        status = {"diagnostics": [], "input": {"nodes": 0, "regional_summary": {
            "source_count": 28, "source_counts": {"registered": 101, "attempted": 27, "deferred": 74},
            "discovery": {"fetched_sources": 0, "source_failures": 27}}}}
        summary = scheduler.safe_summary(scheduler.validation_summary(status))
        self.assertEqual(summary["sources"]["known"], 101)
        self.assertEqual(summary["sources"]["attempted"], 27)
        self.assertEqual(summary["sources"]["deferred"], 74)

    def test_secondary_runtime_is_reserved_before_main_freshness_deadline(self):
        # Worst case: Serbia starts just before main becomes due. Both owned
        # jobs may consume their full budgets; the next poll still fits six h.
        for count in (0, 2, 9, 10, 12):
            elapsed = (scheduler.validation_interval({"last_local_qualified": count})
                       + scheduler.SECONDARY_DEADLINE_SECONDS + scheduler.JOB_DEADLINE_SECONDS
                       + scheduler.POLL_SECONDS)
            self.assertLess(elapsed, scheduler.REVALIDATE_SECONDS)

    def test_inactivity_disabled_workflow_recovers_with_existing_auth(self):
        runner = mock.Mock()
        runner.run.side_effect = [scheduler.CommandFailure("dispatch", 1, "workflow disabled"),
                                  (0, "disabled_inactivity\n"), (0, ""), (0, "")]
        with tempfile.TemporaryDirectory() as temporary:
            state = {"last_local_qualified": 1}
            scheduler.dispatch_replenishment(runner, state, Path(temporary) / "state.json", time.time(), "small pool")
        self.assertEqual(runner.run.call_count, 4)
        self.assertEqual(runner.run.call_args_list[2].args[0], ["gh", "workflow", "enable", "build.yml"])
        self.assertIn("last_replenishment_dispatched_at", state)

    def test_manual_workflow_disable_and_unavailable_recovery_are_not_overridden(self):
        for result in ((0, "disabled_manually"), scheduler.CommandFailure("status", 1, "GitHub unavailable")):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as temporary:
                runner = mock.Mock()
                runner.run.side_effect = [scheduler.CommandFailure("dispatch", 1, "unavailable"), result]
                state = {"last_local_qualified": 1}
                scheduler.dispatch_replenishment(runner, state, Path(temporary) / "state.json", time.time(), "small pool")
                self.assertEqual(runner.run.call_count, 2)
                self.assertNotIn("last_replenishment_dispatched_at", state)
                self.assertGreater(state["next_replenishment_retry_at"], 0)

    def test_small_pool_accelerates_unchanged_input_without_bypassing_backoff(self):
        state = {"last_validated_signature": "same", "last_attempt_signature": "same", "last_validated_at": 100}
        for count, interval in ((0, 3600), (1, 3600), (2, 3600), (3, 7200), (9, 7200), (10, scheduler.VALIDATION_DUE_SECONDS)):
            with self.subTest(count=count):
                state["last_local_qualified"] = count
                self.assertFalse(scheduler.validation_due(state, "same", 100 + interval - 1))
                self.assertTrue(scheduler.validation_due(state, "same", 100 + interval))
                state["next_retry_at"] = 100 + interval + 60
                self.assertFalse(scheduler.validation_due(state, "same", 100 + interval))
                state.pop("next_retry_at")

    def test_two_remaining_servers_receive_hourly_bounded_replenishment(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json";runner = mock.Mock()
            now = time.time();state = {"last_local_qualified": 2, "last_replenishment_dispatched_at": now}
            scheduler.dispatch_replenishment(runner, state, path, now + 3599, "small pool")
            runner.run.assert_not_called()
            scheduler.dispatch_replenishment(runner, state, path, now + 3600, "small pool")
            self.assertEqual(runner.run.call_count, 1)
            scheduler.dispatch_replenishment(runner, state, path, now + 3601, "small pool")
            self.assertEqual(runner.run.call_count, 1)

    def test_validator_javascript_update_revalidates_unchanged_best50(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary);(repo / "scripts").mkdir()
            (repo / "config.json").write_text("{}")
            path = repo / "scripts/browser_probe.js";path.write_text("version1")
            runner = mock.Mock(repo=repo)
            runner.git.side_effect = lambda *args: json.dumps({"generated_at": time.time() - 10}) if args[0] == "show" else "same-pool"
            first, _ = scheduler.input_metadata(runner)
            path.write_text("version2")
            second, _ = scheduler.input_metadata(runner)
            self.assertNotEqual(first, second)
            self.assertTrue(scheduler.validation_due({"last_validated_signature": first, "last_validated_at": time.time()}, second, time.time()))

    def test_validator_swift_update_revalidates_unchanged_best50(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary);(repo / "scripts").mkdir()
            (repo / "config.json").write_text("{}")
            path = repo / "scripts/native_webkit_probe.swift";path.write_text("version1")
            runner = mock.Mock(repo=repo)
            generated = time.time() - 10
            runner.git.side_effect = lambda *args: json.dumps({"generated_at": generated}) if args[0] == "show" else "same-pool"
            first, _ = scheduler.input_metadata(runner)
            path.write_text("version2")
            second, _ = scheduler.input_metadata(runner)
            self.assertNotEqual(first, second)
            now = time.time()
            self.assertTrue(scheduler.validation_due({"last_validated_signature": first, "last_validated_at": now}, second, now))

    def test_six_hour_revalidation_and_changed_input(self):
        state = {"last_validated_signature": "same", "last_validated_at": 100, "last_attempt_signature": "same"}
        self.assertFalse(scheduler.validation_due(state, "same", 101))
        self.assertTrue(scheduler.validation_due(state, "same", 100 + 6 * 3600))
        self.assertTrue(scheduler.validation_due(state, "changed", 101))
        state.update(next_retry_at=1000, last_attempt_signature="changed")
        self.assertFalse(scheduler.validation_due(state, "changed", 101))
        self.assertTrue(scheduler.validation_due(state, "newer", 101))

    def test_timestamp_accepts_real_iso_and_legacy_numeric(self):
        now = time.time()
        self.assertAlmostEqual(scheduler.parse_timestamp(datetime.fromtimestamp(now, timezone.utc).isoformat(), "local"), now, places=5)
        self.assertEqual(scheduler.parse_timestamp(100, "legacy"), 100)
        for invalid in (None, "2026-01-01T12:00:00", float("nan"), time.time() + 1000, "not-a-date"):
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError):
                scheduler.parse_timestamp(invalid, "test")

    def test_all_proxy_protocols_and_json_credentials_redacted(self):
        for scheme in ("vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic", "socks5"):
            self.assertNotIn("credential", scheduler.redact(scheme + "://credential@host"))
        self.assertNotIn("auth-value", scheduler.redact("Authorization: Bearer auth-value"))
        value = scheduler.redact('{"password": "long secret here", "api_key": "sensitive", "uuid": "private-id"}')
        for secret in ("long secret here", "sensitive", "private-id"):
            self.assertNotIn(secret, value)

    def test_input_rejects_nonfinite_timestamp(self):
        runner = mock.Mock()
        runner.git.side_effect = ["main-commit", "blob", '{"generated_at": NaN}']
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            scheduler.input_metadata(runner)

    def test_backoff_is_exponential_and_bounded(self):
        self.assertEqual(scheduler.retry_delay(1, 0.5), 60)
        self.assertEqual(scheduler.retry_delay(3, 0.5), 240)
        self.assertEqual(scheduler.retry_delay(100, 0.5), 3600)

    def test_redaction(self):
        value = scheduler.redact("vless://uuid@endpoint password=secret https://user:pass@github.com/repo ghp_abcdef TOKEN=abc")
        for secret in ["uuid", "secret", "user:pass", "ghp_abcdef", "TOKEN=abc"]:
            self.assertNotIn(secret, value)

    def test_supervised_command_timeout_cleans_only_owned_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = scheduler.Runner(Path(temporary), time.monotonic() + 10)
            started = time.monotonic()
            with self.assertRaises(scheduler.CommandFailure) as raised:
                runner.run([sys.executable, "-c", "import time; time.sleep(30)"], "owned timeout test", timeout=0.3)
            self.assertEqual(raised.exception.returncode, 124)
            self.assertLess(time.monotonic() - started, 6)
            self.assertIsNone(runner.active)

    def test_supervisor_reaps_child_when_parent_is_gone(self):
        with tempfile.TemporaryDirectory() as temporary:
            pid_path = Path(temporary) / "pid"
            command = [sys.executable, "-c", "import os,time; open(" + repr(str(pid_path)) + ",'w').write(str(os.getpid())); time.sleep(30)"]
            proc = subprocess.Popen([sys.executable, str(ROOT / "scripts/regional_scheduler.py"), "--supervise", "2147483000", "10", "--", *command], start_new_session=True)
            try:
                self.assertEqual(proc.wait(timeout=6), 124)
                if pid_path.exists():
                    pid = int(pid_path.read_text())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()

    def test_successful_command_output_preserved(self):
        runner = scheduler.Runner(ROOT, time.monotonic() + 10)
        self.assertEqual(runner.run([sys.executable, "-c", "print('healthy')"], "test"), (0, "healthy\n"))

    def test_failed_empty_run_preserves_published_state_and_artifact(self):
        for probe_code in (2, 1):
            with self.subTest(probe_exit=probe_code), tempfile.TemporaryDirectory() as temporary:
                now = time.time()
                calls = []
                class FakeRunner:
                    def __init__(self, repo, deadline): self.repo = repo
                    def git(self, *args, **kwargs):
                        return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
                    def fetch(self): pass
                    def run(self, command, label, *args, **kwargs):
                        calls.append(command)
                        return (probe_code, "LOCAL QUALIFIED: 0; publication health fetch unavailable\n") if "scripts/local_probe.py" in command else (0, "")
                    def stop(self): pass
                repo = Path(temporary) / "runtime"
                state_dir = Path(temporary) / "state"
                (repo / "output").mkdir(parents=True)
                state_dir.mkdir()
                artifact = repo / "output/best-local.txt"
                artifact.write_text("last-known-good")
                (repo / "output/local-status.json").write_text(json.dumps({"generated_at": datetime.fromtimestamp(now, timezone.utc).isoformat(), "stability": {"qualified": 0}, "nodes": [], "diagnostics": [{"services": {"chatgpt": {"attempts": 1, "passed": 0}}}]}))
                state_path = state_dir / "regional-scheduler-status.json"
                scheduler.atomic_json(state_path, {"last_published_at": now - 100, "last_published_count": 3})
                with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("changed", now)):
                    self.assertEqual(scheduler.run_scheduler(repo, state_dir), 1)
                state = scheduler.load_state(state_path)
                self.assertEqual(state["last_published_count"], 3)
                self.assertEqual(state["last_published_at"], now - 100)
                self.assertEqual(state["last_local_qualified"], 0)
                self.assertEqual(state["last_service_totals"]["chatgpt"]["attempts"], 1)
                self.assertEqual(state["last_service_totals"]["chatgpt"]["passed"], 0)
                self.assertTrue(any(command[:3] == ["gh", "workflow", "run"] for command in calls))
                self.assertFalse(state["running"])
                self.assertEqual(artifact.read_text(), "last-known-good")

    def test_nonzero_probe_without_fresh_status_does_not_record_or_dispatch(self):
        now = time.time()
        calls = []
        class FakeRunner:
            def __init__(self, repo, deadline): self.repo = repo
            def git(self, *args, **kwargs): return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
            def fetch(self): pass
            def run(self, command, label, *args, **kwargs): calls.append(command); return 1, "GitHub unavailable"
            def stop(self): pass
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            (repo / "output").mkdir()
            (repo / "output/local-status.json").write_text(json.dumps({"generated_at": now - 100, "stability": {"qualified": 0}, "nodes": []}))
            state_dir = repo / "state"
            with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("input", now)):
                self.assertEqual(scheduler.run_scheduler(repo, state_dir), 1)
            state = scheduler.load_state(state_dir / "regional-scheduler-status.json")
            self.assertNotIn("last_local_qualified", state)
            self.assertIn("no fresh local result", state["last_error"])
            self.assertFalse(any(command[:3] == ["gh", "workflow", "run"] for command in calls))

    def test_stale_input_blocks_probe_and_dispatches(self):
        calls = []
        class FakeRunner:
            def __init__(self, repo, deadline): self.repo = repo
            def git(self, *args, **kwargs): return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
            def fetch(self): pass
            def run(self, command, *args, **kwargs): calls.append(command); return 0, ""
            def stop(self): pass
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("stale", time.time() - 19 * 3600)):
                self.assertEqual(scheduler.run_scheduler(path, path / "state"), 1)
            self.assertTrue(any(command[:3] == ["gh", "workflow", "run"] for command in calls))
            self.assertFalse(any("scripts/local_probe.py" in command for command in calls))

    def test_success_failure_and_interruption_keep_publication_truthful(self):
        for outcome in ("success", "publication-failed", "interrupted"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temporary:
                now = time.time()
                directory = Path(temporary)
                (directory / "output").mkdir()
                (directory / "output/local-status.json").write_text(json.dumps({"generated_at": datetime.fromtimestamp(now, timezone.utc).isoformat(), "stability": {"qualified": 12}, "nodes": [{}] * 12,
                    "publication": {"health_status": "published" if outcome == "success" else "failed", "subscription_status": "published" if outcome == "success" else "failed"},
                    "diagnostics": [{"services": {"chatgpt": {"passed": 1, "attempts": 2}}}]}))
                state_dir = directory / "state"
                state_path = state_dir / "regional-scheduler-status.json"
                scheduler.atomic_json(state_path, {"last_published_at": now - 100, "last_published_count": 3, "running": True})
                class FakeRunner:
                    def __init__(self, repo, deadline): self.repo = repo
                    def git(self, *args, **kwargs): return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
                    def fetch(self): pass
                    def run(self, command, *args, **kwargs):
                        if outcome == "interrupted": raise KeyboardInterrupt
                        return (0, "published") if outcome == "success" else (1, "GitHub temporarily unavailable")
                    def stop(self): pass
                with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("new", now)):
                    code = scheduler.run_scheduler(directory, state_dir)
                state = scheduler.load_state(state_path)
                self.assertFalse(state["running"])
                self.assertIn("recovered_interrupted_at", state)
                if outcome == "success":
                    self.assertEqual(code, 0)
                    self.assertEqual(state["last_published_count"], 12)
                    self.assertAlmostEqual(state["last_published_validation_at"], now, places=5)
                    self.assertEqual(state["last_service_totals"]["chatgpt"]["attempts"], 2)
                    self.assertEqual(state["last_service_totals"]["chatgpt"]["passed"], 1)
                    self.assertFalse(state["published_stale"])
                    self.assertEqual(state["last_validated_signature"], "new")
                    self.assertEqual(state["next_retry_at"], 0)
                else:
                    self.assertEqual(code, 1)
                    self.assertEqual(state["last_published_count"], 3)
                    self.assertEqual(state["last_published_at"], now - 100)
                    self.assertGreater(state["next_retry_at"], now)
                    if outcome == "publication-failed":
                        self.assertEqual(state["last_completed_validation_signature"], "new")
                        self.assertEqual(state["last_validated_signature"], "new")
                        self.assertEqual(state["health"], "publication_failed")
                    else:
                        self.assertNotIn("last_completed_validation_signature", state)

    def test_empty_pool_replenishment_is_hourly_and_bounded(self):
        runner = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            now = time.time()
            state = {"last_local_qualified": 0, "last_replenishment_dispatched_at": now}
            path = Path(temporary) / "status.json"
            scheduler.dispatch_replenishment(runner, state, path, now + 3599, "empty")
            self.assertEqual(runner.run.call_count, 0)
            scheduler.dispatch_replenishment(runner, state, path, now + 3600, "empty")
            self.assertEqual(runner.run.call_count, 1)
            scheduler.dispatch_replenishment(runner, state, path, now + 3601, "empty")
            self.assertEqual(runner.run.call_count, 1)

    def test_replenishment_dispatch_throttled(self):
        runner = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            state = {}
            path = Path(temporary) / "status.json"
            now = time.time()
            scheduler.dispatch_replenishment(runner, state, path, now, "empty")
            scheduler.dispatch_replenishment(runner, state, path, now + 100, "empty")
            self.assertEqual(runner.run.call_count, 1)

    def test_failed_replenishment_retries_before_six_hours_and_then_throttles_success(self):
        runner = mock.Mock()
        runner.run.side_effect = [scheduler.CommandFailure("dispatch", 1, "temporary GitHub error"),
                                  (0, "active"), (0, ""), (0, "")]
        now = time.time()
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(scheduler.random, "random", return_value=0.5):
            path = Path(temporary) / "state.json"
            state = {}
            scheduler.dispatch_replenishment(runner, state, path, now, "empty")
            self.assertNotIn("last_replenishment_dispatched_at", state)
            self.assertEqual(state["next_replenishment_retry_at"], now + 60)
            scheduler.dispatch_replenishment(runner, state, path, now + 30, "empty")
            self.assertEqual(runner.run.call_count, 2)
            scheduler.dispatch_replenishment(runner, state, path, now + 61, "empty")
            self.assertEqual(runner.run.call_count, 3)
            self.assertEqual(state["last_replenishment_dispatched_at"], now + 61)
            self.assertEqual(state["next_replenishment_retry_at"], 0)
            self.assertNotIn("last_replenishment_error", state)
            scheduler.dispatch_replenishment(runner, state, path, now + 100, "empty")
            self.assertEqual(runner.run.call_count, 3)
            scheduler.dispatch_replenishment(runner, state, path, now + 61 + 6 * 3600, "empty")
            self.assertEqual(runner.run.call_count, 4)

    def test_unchanged_successful_input_retries_pending_low_pool_dispatch(self):
        now = time.time()
        calls = []
        class FakeRunner:
            def __init__(self, repo, deadline): self.repo = repo
            def git(self, *args, **kwargs): return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
            def fetch(self): pass
            def run(self, command, *args, **kwargs): calls.append(command); return 0, ""
            def stop(self): pass
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            state_dir = path / "state"
            scheduler.atomic_json(state_dir / "regional-scheduler-status.json", {"last_validated_signature": "same", "last_validated_at": now - 100, "last_local_qualified": 2, "next_replenishment_retry_at": now - 10})
            with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("same", now)):
                self.assertEqual(scheduler.run_scheduler(path, state_dir), 0)
            self.assertTrue(any(command[:3] == ["gh", "workflow", "run"] for command in calls))
            self.assertFalse(any("scripts/local_probe.py" in command for command in calls))

    def test_owned_logs_rotate_without_touching_unrelated_logs(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "regional-refresh.log").write_text("old log")
            unrelated = directory / "unrelated.log"
            unrelated.write_text("keep")
            scheduler.rotate_logs(directory, limit=3)
            self.assertEqual((directory / "regional-refresh.log.1").read_text(), "old log")
            self.assertEqual(unrelated.read_text(), "keep")

    def test_kernel_lock_skips_overlap_without_modifying_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with (directory / "regional-scheduler.lock").open("a+") as lock:
                scheduler.fcntl.flock(lock, scheduler.fcntl.LOCK_EX | scheduler.fcntl.LOCK_NB)
                self.assertEqual(scheduler.run_scheduler(directory, directory), 0)
            self.assertFalse((directory / "regional-scheduler-status.json").exists())

    def test_installer_is_scoped_and_preserves_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            repo = home / "runtime"
            (repo / "scripts").mkdir(parents=True)
            (repo / "scripts/regional_scheduler.py").write_text("# test")
            (repo / "scripts/verygood.py").write_text("# test")
            (repo / "scripts/bestlocal_report.py").write_text("# test")
            plist = home / "Library/LaunchAgents" / f"{installer.LABEL}.plist"
            plist.parent.mkdir(parents=True)
            plist.write_bytes(plistlib.dumps({"EnvironmentVariables": {"EXISTING_AUTH_SETTING": "preserved"}}))
            with mock.patch.object(installer.subprocess, "run") as run:
                installer.install(home, repo, Path(sys.executable), load=False)
            run.assert_not_called()
            value = plistlib.loads(plist.read_bytes())
            self.assertEqual(value["StartCalendarInterval"], [{"Minute": minute} for minute in range(0, 60, 5)])
            for name in ("verygood", "bestlocal-report"):
                wrapper = home / ".local/bin" / name
                self.assertEqual(wrapper.stat().st_mode & 0o777, 0o700)
                self.assertIn(str(repo / "scripts" / (name.replace("-", "_") + ".py")), wrapper.read_text())
            self.assertEqual(value["EnvironmentVariables"]["EXISTING_AUTH_SETTING"], "preserved")
            self.assertTrue(value["RunAtLoad"])
            self.assertEqual(value["Label"], installer.LABEL)
            launcher = home / "Library/Application Support/best50-vpn/regional-bootstrap.sh"
            self.assertIn("regional_scheduler.py", launcher.read_text())
            self.assertNotIn("git fetch", launcher.read_text())


class CompletedValidationContractTests(unittest.TestCase):
    def run_case(self, publication, *, qualified=0, exitcode=2, idle_check=False):
        now = time.time()
        calls = []
        class FakeRunner:
            def __init__(self, repo, deadline): self.repo = repo
            def git(self, *args, **kwargs): return "" if args[0] == "status" else "main" if args[0] == "branch" else "sha"
            def fetch(self): pass
            def stop(self): pass
            def run(self, command, *args, **kwargs):
                calls.append(command)
                return (exitcode, "completed") if "scripts/local_probe.py" in command else (0, "")
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory); state_dir = repo / "state"; (repo / "output").mkdir()
            artifact = repo / "output/best-local.txt"; artifact.write_text("retained")
            status = {"generated_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
                      "input": {"nodes": 100, "regional_summary": {"source_count": 34, "discovery": {"discovered_sources": 2, "fetched_sources": 30, "source_failures": 4}}},
                      "stability": {"qualified": qualified, "rounds": 5}, "nodes": [{}] * qualified,
                      "publication": publication,
                      "diagnostics": [{"protocol": "shadowsocks", "outcome": "inconclusive",
                          "browser_check": {"attempted": True, "qualified": False, "reason": "cloudflare-challenge-inconclusive"},
                          "rejection_reasons": ["service-requirements-failed"],
                          "services": {"chatgpt": {"attempts": 1, "passed": 0}}}]}
            (repo / "output/local-status.json").write_text(json.dumps(status))
            state_path = state_dir / "regional-scheduler-status.json"
            scheduler.atomic_json(state_path, {"last_published_at": now - 100, "last_published_validation_at": now - 30000,
                                               "last_published_count": 2, "consecutive_failures": 97, "next_retry_at": now - 1})
            with mock.patch.object(scheduler, "Runner", FakeRunner), mock.patch.object(scheduler, "input_metadata", return_value=("unchanged", now)):
                code = scheduler.run_scheduler(repo, state_dir)
                state = scheduler.load_scheduler_state(state_path)
                if idle_check:
                    calls.clear()
                    self.assertEqual(scheduler.run_scheduler(repo, state_dir), 0)
                    self.assertFalse(any("scripts/local_probe.py" in command for command in calls))
                    self.assertEqual(scheduler.load_scheduler_state(state_path)["health"], "no_qualifiers")
            history = [json.loads(line) for line in (state_dir / "regional-run-history.jsonl").read_text().splitlines()]
            self.assertEqual(artifact.read_text(), "retained")
            return now, code, state, history

    def test_completed_empty_run_resets_97_false_failures_and_keeps_hourly_cadence(self):
        for marker in ("published", "unchanged", "superseded"):
            with self.subTest(health=marker):
                now, code, state, history = self.run_case({"health_status": marker, "subscription_status": "retained"}, idle_check=True)
                self.assertEqual(code, 0)
                self.assertEqual(state["health"], "no_qualifiers")
                self.assertEqual(state["consecutive_failures"], 0)
                self.assertEqual(state["next_retry_at"], 0)
                self.assertEqual(state["last_published_count"], 2)
                self.assertEqual(state["last_published_at"], now - 100)
                self.assertTrue(state["published_stale"])
                self.assertEqual(state["last_completed_validation_signature"], "unchanged")
                completed = state["last_completed_validation_at"]
                self.assertFalse(scheduler.validation_due(state, "unchanged", completed + 3599))
                self.assertTrue(scheduler.validation_due(state, "unchanged", completed + 3600))
                self.assertEqual(len(history), 1)
                self.assertEqual(history[0]["outcome"], "no_qualifiers")
                self.assertEqual(history[0]["summary"]["protocols"], {"shadowsocks": 1})
                self.assertEqual(history[0]["summary"]["validation_outcomes"], {"inconclusive": 1})
                self.assertEqual(history[0]["summary"]["browser_reasons"], {"cloudflare-challenge-inconclusive": 1})
                self.assertEqual(history[0]["summary"]["sources"]["discovered_sources"], 2)

    def test_failed_or_missing_health_publication_is_distinct_and_retryable(self):
        for publication in ({}, {"health_status": "failed"}):
            with self.subTest(publication=publication):
                now, code, state, history = self.run_case(publication)
                self.assertEqual(code, 1)
                self.assertEqual(state["health"], "publication_failed")
                self.assertEqual(state["last_completed_validation_signature"], "unchanged")
                self.assertEqual(state["last_published_validation_at"], now - 30000)
                self.assertFalse(scheduler.validation_due(state, "unchanged", state["next_retry_at"] - 1))
                self.assertTrue(scheduler.validation_due(state, "unchanged", state["next_retry_at"]))
                self.assertEqual(history[0]["outcome"], "publication_failed")

    def test_verified_subscription_survives_following_health_publication_failure(self):
        now, code, state, history = self.run_case({"subscription_status": "published", "health_status": "failed"}, qualified=12, exitcode=1)
        self.assertEqual(code, 1)
        self.assertEqual(state["last_published_count"], 12)
        self.assertAlmostEqual(state["last_published_validation_at"], now, places=5)
        self.assertFalse(state["published_stale"])
        self.assertEqual(state["last_outcome"], "publication_failed")
        self.assertEqual(state["last_health_publication_status"], "failed")

    def test_exit_zero_without_verified_transaction_cannot_advance_publication(self):
        now, code, state, history = self.run_case({"health_status": "published"}, qualified=12, exitcode=0)
        self.assertEqual(code, 1)
        self.assertEqual(state["last_published_count"], 2)
        self.assertEqual(state["last_published_validation_at"], now - 30000)
        self.assertEqual(state["last_subscription_publication_status"], "unconfirmed")

    def test_history_is_bounded_retained_and_contains_only_closed_metadata(self):
        now = time.time()
        state = {"last_outcome": "no_qualifiers", "last_stage": "validation", "last_local_qualified": 0,
                 "last_completed_validation_at": now, "last_scheduler_started_at": now - 1,
                 "last_validation_summary": {"tested_candidates": 100, "protocols": {"shadowsocks": 1, "vless://secret@host": 4},
                     "browser_reasons": {"password=secret": 2}, "raw_config": "never-store-this"},
                 "last_service_totals": {"chatgpt": {"passed": 0, "attempts": 1, "all_round_candidates": 0, "password": "private"}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.jsonl"
            with mock.patch.object(scheduler, "RUN_HISTORY_RECORDS", 3), mock.patch.object(scheduler, "RUN_HISTORY_BYTES", 2000):
                for offset in (-31 * 86400, -20, -10, -5, 0):
                    scheduler.append_run_history(path, state, now=now + offset)
                records = [json.loads(line) for line in path.read_text().splitlines()]
                self.assertEqual(len(records), 3)
                self.assertTrue(all(item["at"] > now - 30 for item in records))
                self.assertLessEqual(path.stat().st_size, 2000)
                self.assertNotIn("secret", path.read_text())
                self.assertNotIn("private", path.read_text())
                self.assertNotIn("raw_config", path.read_text())
                with mock.patch.object(scheduler, "RUN_HISTORY_BYTES", 500):
                    scheduler.append_run_history(path, state, now=now + 1)
                    self.assertLessEqual(path.stat().st_size, 500)

    def test_rotation_keeps_seven_backups_and_protects_foreign_files(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory); log = directory / "regional-refresh.log"
            for number in range(10):
                log.write_text(str(number)); scheduler.rotate_logs(directory, limit=0)
            self.assertEqual((directory / "regional-refresh.log.1").read_text(), "9")
            self.assertEqual((directory / "regional-refresh.log.7").read_text(), "3")
            self.assertFalse((directory / "regional-refresh.log.8").exists())

    def test_latency_prefixed_transport_errors_keep_their_actual_cause(self):
        summary = scheduler.validation_summary({"diagnostics": [{
            "protocol": "trojan", "outcome": "fail",
            "rejection_reasons": ["latency-proxy-request-timeout", "latency-candidate-deadline",
                "latency-destination-name-resolution-failed", "latency-routing-no-route",
                "latency-destination-tls-failed", "latency-destination-certificate-invalid",
                "latency-configuration-invalid", "latency-protocol-handshake-failed",
                "latency-socks-connection-failed", "latency-browser-runtime-unavailable",
                "latency-service-requirements-failed", "latency-above-500", "latency-invalid-timing"],
        }]})
        self.assertEqual(summary["validation_outcomes"], {"fail": 1})
        self.assertEqual(summary["rejection_categories"], {"timeout": 2, "dns": 1, "routing": 1,
            "tls": 2, "configuration": 1, "protocol": 1, "proxy": 1, "browser": 1,
            "services": 1, "latency": 2})

    def test_gate_summary_distinguishes_latency_failure_from_unmeasured_services(self):
        summary = scheduler.validation_summary({
            "diagnostics": [{"rejection_reasons": ["insufficient-latency-samples"],
                             "services": {"chatgpt": {"attempts": 1, "passed": 0, "evidence": [{"outcome": "inconclusive"}]},
                                          "youtube": {"attempts": 1, "passed": 0, "evidence": [{"outcome": "fail"}]}}}],
            "input": {"regional_summary": {"discovery": {"github_search": "cooldown"},
                                          "discovery_candidates": {"first_from_github": 17}}},
        })
        self.assertEqual(scheduler.safe_summary(summary), summary)
        self.assertEqual(summary["latency_gates"], {"insufficient-latency-samples": 1})
        self.assertEqual(summary["service_gates"], {"chatgpt_inconclusive": 1, "youtube_fail": 1, "instagram_not_tested": 1})
        self.assertEqual(summary["candidate_counts"], {"first_from_github": 17})
        self.assertEqual(summary["github_search"], "cooldown")

    def test_only_network_git_commands_require_control_plane(self):
        for args in (["fetch"], ["-C", "/tmp/runtime", "-c", "a=b", "push"], ["ls-remote", "origin"]):
            self.assertTrue(scheduler.network_git(args))
        for args in (["rev-parse", "origin/main"], ["-C", "/tmp/fetch", "show", "HEAD"], ["merge", "--ff-only"]):
            self.assertFalse(scheduler.network_git(args))


class OrphanGitLockRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name) / "runtime"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=self.repo, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.gitdir = (self.repo / ".git").resolve()
        self.now = time.time()
        self.actual_run = subprocess.run

    def old_lock(self, relative, content=b"orphan\n"):
        path = self.gitdir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        os.utime(path, (self.now - 3 * 3600,) * 2)
        return path

    def lsof_only(self, action):
        def run(command, **kwargs):
            if command[0] == "/usr/sbin/lsof":
                return action(command, kwargs)
            return self.actual_run(command, **kwargs)
        return mock.patch.object(scheduler.subprocess, "run", side_effect=run)

    @unittest.skipUnless(scheduler._system_lsof(), "system lsof is not installed")
    def test_verified_orphan_recovers_real_git_operation_without_discarding_changes(self):
        tracked = self.repo / "tracked.txt"
        tracked.write_text("original\n")
        self.actual_run(["git", "add", "tracked.txt"], cwd=self.repo, check=True)
        tracked.write_text("working change\n")
        lock = self.old_lock("index.lock")
        blocked = self.actual_run(["git", "add", "tracked.txt"], cwd=self.repo,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotEqual(blocked.returncode, 0)
        result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
        self.assertEqual(result["removed"], 1)
        self.assertFalse(lock.exists())
        self.actual_run(["git", "add", "tracked.txt"], cwd=self.repo, check=True)
        self.assertEqual(tracked.read_text(), "working change\n")
        self.assertEqual(subprocess.check_output(["git", "show", ":tracked.txt"], cwd=self.repo), b"working change\n")

    @unittest.skipUnless(scheduler._system_lsof(), "system lsof is not installed")
    def test_real_open_handle_is_preserved_even_when_older_than_deadline(self):
        path = self.old_lock("index.lock")
        with path.open("rb"):
            result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
        self.assertEqual(result["removed"], 0)
        self.assertEqual(result["active"], 1)
        self.assertTrue(path.exists())

    def test_active_fresh_symlink_foreign_hardlinked_oversized_and_unknown_locks_survive(self):
        active = self.old_lock("index.lock")
        fresh = self.old_lock("shallow.lock")
        os.utime(fresh, (self.now,) * 2)
        outside = Path(self.temporary.name) / "unrelated-user-file"
        outside.write_bytes(b"keep")
        symlink = self.gitdir / "refs/heads/main.lock"
        symlink.symlink_to(outside)
        foreign = self.old_lock("packed-refs.lock")
        foreign_identity = (foreign.stat().st_dev, foreign.stat().st_ino)
        hardlinked = self.old_lock("FETCH_HEAD.lock")
        os.link(hardlinked, Path(self.temporary.name) / "second-link")
        huge = self.old_lock("refs/remotes/origin/main.lock")
        with huge.open("r+b") as stream:
            stream.truncate(4 * 1024 * 1024 + 1)
        os.utime(huge, (self.now - 3 * 3600,) * 2)
        unknown = self.old_lock("config.lock")
        real_fstat = os.fstat
        def foreign_owner(descriptor):
            item = real_fstat(descriptor)
            if (item.st_dev, item.st_ino) == foreign_identity:
                return SimpleNamespace(st_mode=item.st_mode, st_uid=os.getuid() + 1,
                                       st_nlink=item.st_nlink, st_size=item.st_size,
                                       st_mtime=item.st_mtime, st_mtime_ns=item.st_mtime_ns)
            return item
        def open_handle(command, kwargs):
            self.assertEqual(Path(command[-1]), active)
            self.assertEqual(command[1:5], ["-nP", "-t", "--", str(active)])
            self.assertEqual(kwargs["timeout"], 5)
            return subprocess.CompletedProcess(command, 0, b"12345\n", b"")
        with mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"), \
             mock.patch.object(scheduler.os, "fstat", side_effect=foreign_owner), self.lsof_only(open_handle):
            result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
        self.assertEqual(result["removed"], 0)
        self.assertEqual(result["active"], 1)
        for path in (active, fresh, symlink, foreign, hardlinked, huge, unknown):
            self.assertTrue(path.exists())
        self.assertEqual(outside.read_bytes(), b"keep")

    def test_only_explicit_allowlist_can_be_reclaimed(self):
        allowed = [self.old_lock(name) for name in scheduler.RECOVERABLE_GIT_LOCKS]
        unknown = self.old_lock("refs/heads/user-branch.lock")
        def no_handles(command, kwargs):
            return subprocess.CompletedProcess(command, 1, b"", b"")
        with mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"), self.lsof_only(no_handles):
            result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
        self.assertEqual(result["removed"], len(allowed))
        self.assertTrue(all(not path.exists() for path in allowed))
        self.assertTrue(unknown.exists())

    def test_lsof_unavailable_timeout_error_or_ambiguous_result_preserves_lock(self):
        path = self.old_lock("index.lock")
        with mock.patch.object(scheduler, "_system_lsof", return_value=None):
            self.assertEqual(scheduler.recover_orphan_git_locks(self.repo, now=self.now)["removed"], 0)
        for outcome in ((2, b"", b"permission denied"), (1, b"", b"warning"), "timeout"):
            def unavailable(command, kwargs):
                if outcome == "timeout":
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                return subprocess.CompletedProcess(command, *outcome)
            with self.subTest(outcome=outcome), \
                 mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"), self.lsof_only(unavailable):
                result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
                self.assertEqual(result["removed"], 0)
                self.assertTrue(path.exists())

    def test_inode_or_mtime_change_during_handle_check_is_not_removed(self):
        for change in ("inode", "mtime"):
            path = self.old_lock("index.lock")
            original = path.stat()
            def concurrent_change(command, kwargs):
                if change == "inode":
                    path.rename(path.with_suffix(".preserved"))
                    path.write_bytes(b"orphan\n")
                    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
                else:
                    os.utime(path, (self.now,) * 2)
                return subprocess.CompletedProcess(command, 1, b"", b"")
            with self.subTest(change=change), \
                 mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"), self.lsof_only(concurrent_change):
                result = scheduler.recover_orphan_git_locks(self.repo, now=self.now)
                self.assertEqual(result["removed"], 0)
                self.assertTrue(path.exists())
            path.unlink()

    def test_linked_metadata_and_ambient_git_dir_override_are_not_cleaned(self):
        path = self.old_lock("index.lock")
        foreign = Path(self.temporary.name) / "other"
        foreign.mkdir()
        self.actual_run(["git", "init", "-b", "main"], cwd=foreign, check=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"), \
             mock.patch.dict(os.environ, {"GIT_DIR": str(foreign / ".git")}):
            self.assertEqual(scheduler.recover_orphan_git_locks(self.repo, now=self.now)["removed"], 0)
        self.assertTrue(path.exists())
        self.gitdir.rename(self.repo / "owned-metadata")
        (self.repo / ".git").write_text("gitdir: owned-metadata\n")
        with mock.patch.object(scheduler, "_system_lsof", return_value="/usr/sbin/lsof"):
            self.assertEqual(scheduler.recover_orphan_git_locks(self.repo, now=self.now)["removed"], 0)
        self.assertTrue((self.repo / "owned-metadata/index.lock").exists())


if __name__ == "__main__":
    unittest.main()
