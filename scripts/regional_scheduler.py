#!/usr/bin/env python3
"""Locked, bounded launchd runner. Never changes macOS networking or VPN state."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from owned_temporary import cleanup_owned_temporary

POLL_SECONDS = 300
REVALIDATE_SECONDS = 6 * 3600
MAX_INPUT_AGE_SECONDS = 18 * 3600
JOB_DEADLINE_SECONDS = 90 * 60
SECONDARY_DEADLINE_SECONDS = 35 * 60
REPLENISH_SECONDS = 6 * 3600
CLOUD_CATCHUP_SECONDS = 3 * 3600
VALIDATION_DUE_SECONDS = (REVALIDATE_SECONDS - JOB_DEADLINE_SECONDS
                          - SECONDARY_DEADLINE_SECONDS - POLL_SECONDS - 5 * 60)
LOW_POOL_SIZE = 10
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_STATE_BYTES = 1024 * 1024
MAX_RETRY_FUTURE_SECONDS = 3600 + 300
RUN_HISTORY_BYTES = 2 * 1024 * 1024
RUN_HISTORY_RECORDS = 2000
RUN_HISTORY_SECONDS = 30 * 86400
LOG_BACKUPS = 7
OUTCOME_CODES = frozenset({"published", "no_qualifiers", "publication_failed", "infrastructure_failed", "interrupted", "stale_input", "recovered_interrupted"})
STAGE_CODES = frozenset({"scheduler", "input", "validation", "publication", "recovery"})
CONFIRMED_HEALTH_STATUSES = frozenset({"published", "unchanged", "superseded"})
PUBLICATION_STATUS_CODES = CONFIRMED_HEALTH_STATUSES | {"failed", "withheld_empty", "retained", "unconfirmed"}
SERVICE_NAMES = ("chatgpt", "youtube", "instagram")
SERVICE_GATE_KEYS = {f"{service}_{outcome}" for service in SERVICE_NAMES
                     for outcome in ("pass", "fail", "inconclusive", "partial", "not_tested")}
CANDIDATE_COUNT_KEYS = {"compatible", "first_observed", "from_github", "first_from_github",
                        "from_gemma_sources", "first_from_gemma_sources", "best50", "cloud_reserve",
                        "collected", "invalid"}
GITHUB_SEARCH_STATES = {"completed", "cooldown", "not_due", "rate_limited", "budget", "failed", "partial"}
RECOVERABLE_GIT_LOCKS = (
    "index.lock", "shallow.lock", "FETCH_HEAD.lock", "packed-refs.lock",
    "refs/heads/main.lock", "refs/remotes/origin/main.lock", "refs/remotes/origin/regional.lock",
)


def redact(value: str) -> str:
    # Treat every URI scheme as potentially credential-bearing, including all
    # supported proxy protocols and any future additions.
    value = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s'\"]+", "<url>", value)
    value = re.sub(r"(?i)\b(?:Bearer|Basic)\s+[^\s,;]+", "<redacted>", value)
    value = re.sub(
        r"(?i)((?:[\"']?)(?:token|password|authorization|secret|uuid|private[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token)(?:[\"']?)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,}]+)",
        r"\1<redacted>", value,
    )
    value = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b", "<redacted>", value)
    return value


def parse_timestamp(value, description: str) -> float:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            timestamp = float(value)
        elif isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("missing timezone")
            timestamp = parsed.timestamp()
        else:
            raise ValueError("missing timestamp")
        if not math.isfinite(timestamp) or timestamp <= 0 or timestamp > time.time() + 300:
            raise ValueError("nonfinite or future timestamp")
        return timestamp
    except (ValueError, TypeError, OverflowError):
        raise RuntimeError(f"{description} timestamp is missing, invalid, or future") from None


def log(message: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "[regional-scheduler]", redact(message), flush=True)


def stored_error(exc: BaseException) -> str:
    # Keep recoverable errors within the same schema the next poll validates.
    return re.sub(r"[\x00-\x20]+", " ", redact(str(exc) or "interrupted")).strip()[:3000]


def atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(data, handle, sort_keys=True, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def rotate_logs(directory: Path, limit: int = 5 * 1024 * 1024, *, names=None) -> None:
    # launchd opens the new path next run; the current descriptor keeps writing
    # its rotated inode. Only these two BestLocal-owned files are eligible.
    selected = ("regional-refresh.log", "regional-refresh-error.log") if names is None else names
    allowed = {"regional-refresh.log", "regional-refresh-error.log", "source-research.log", "source-research-error.log",
               "qwen-discovery.log", "qwen-discovery-error.log"}
    if any(name not in allowed for name in selected):
        raise ValueError("Only BestLocal operational logs may be rotated")
    for name in selected:
        path = directory / name
        if path.is_file() and not path.is_symlink() and path.stat().st_size > limit:
            for number in range(LOG_BACKUPS, 1, -1):
                previous = directory / (name + f".{number - 1}")
                if previous.is_file() and not previous.is_symlink():
                    os.replace(previous, directory / (name + f".{number}"))
            os.replace(path, directory / (name + ".1"))


def validation_summary(status: dict) -> dict:
    """Closed, credential-free categories, never configuration text or source URLs."""
    from service_probe import BROWSER_REASON_CODES
    diagnostics = status.get("diagnostics", [])
    diagnostics = diagnostics[:150] if isinstance(diagnostics, list) else []
    protocols, outcomes, reasons, browsers = Counter(), Counter(), Counter(), Counter()
    latency, services = Counter(), Counter()
    stability = status.get("stability")
    rounds = stability.get("rounds", 5) if isinstance(stability, dict) else 5
    for item in diagnostics:
        if not isinstance(item, dict):
            continue
        protocol = item.get("protocol")
        protocols[protocol if isinstance(protocol, str) and protocol in {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks"} else "unknown"] += 1
        outcome = item.get("outcome", item.get("validation_outcome"))
        outcomes[outcome if isinstance(outcome, str) and outcome in {"pass", "fail", "inconclusive"} else "unknown"] += 1
        for reason in item.get("rejection_reasons", [])[:32] if isinstance(item.get("rejection_reasons"), list) else []:
            text = reason.lower() if isinstance(reason, str) else ""
            category = next((category for token, category in (
                ("timeout", "timeout"), ("deadline", "timeout"),
                ("dns", "dns"), ("name-resolution", "dns"),
                ("routing", "routing"), ("no-route", "routing"),
                ("tls", "tls"), ("certificate", "tls"), ("ssl", "tls"),
                ("config", "configuration"), ("protocol", "protocol"), ("socks", "proxy"),
                ("proxy", "proxy"), ("browser", "browser"), ("service", "services"),
                ("latency", "latency"),
            ) if token in text), "other")
            reasons[category] += 1
        rejection = item.get("rejection_reasons")
        for reason in ("insufficient-latency-samples", "latency-not-below-500ms"):
            if isinstance(rejection, list) and reason in rejection:
                latency[reason] += 1
        sample = item.get("services")
        for name in SERVICE_NAMES:
            service = sample.get(name) if isinstance(sample, dict) else None
            service = service if isinstance(service, dict) else {}
            attempts, passed = service.get("attempts", 0), service.get("passed", 0)
            evidence = service.get("evidence")
            outcomes_seen = [row.get("outcome") for row in evidence[:5] if isinstance(row, dict)] if isinstance(evidence, list) else []
            if type(attempts) is not int or not 1 <= attempts <= 5:
                service_outcome = "not_tested"
            elif "fail" in outcomes_seen:
                service_outcome = "fail"
            elif "inconclusive" in outcomes_seen or (type(passed) is int and passed < attempts):
                service_outcome = "inconclusive"
            elif type(rounds) is int and type(passed) is int and attempts == passed == rounds:
                service_outcome = "pass"
            else:
                service_outcome = "partial"
            services[f"{name}_{service_outcome}"] += 1
        browser = item.get("browser_check")
        if isinstance(browser, dict) and browser.get("attempted"):
            reason = browser.get("reason")
            browsers["passed" if browser.get("qualified") is True else reason if isinstance(reason, str) and reason in BROWSER_REASON_CODES else "other"] += 1
        else:
            browsers["not_attempted"] += 1
    def count(value, maximum=100000):
        return value if type(value) is int and 0 <= value <= maximum else 0
    regional = status.get("input", {}).get("regional_summary", {}) if isinstance(status.get("input"), dict) else {}
    regional = regional if isinstance(regional, dict) else {}
    discovery = regional.get("discovery", {})
    discovery = discovery if isinstance(discovery, dict) else {}
    source_counts = regional.get("source_counts", {})
    source_counts = source_counts if isinstance(source_counts, dict) else {}
    candidates = regional.get("discovery_candidates")
    candidates = candidates if isinstance(candidates, dict) else {}
    search = discovery.get("github_search")
    return {"tested_candidates": len(diagnostics), "input_candidates": count(status.get("input", {}).get("nodes"), 150) if isinstance(status.get("input"), dict) else 0,
            "protocols": dict(protocols), "validation_outcomes": dict(outcomes),
            "rejection_categories": dict(reasons), "browser_reasons": dict(browsers),
            "latency_gates": dict(latency), "service_gates": dict(services),
            "candidate_counts": {name: count(candidates[name] if name in candidates else regional[name])
                                 for name in CANDIDATE_COUNT_KEYS if name in candidates or name in regional},
            **({"github_search": search} if isinstance(search, str) and search in GITHUB_SEARCH_STATES else {}),
            "sources": {"known": count(source_counts.get("registered", regional.get("source_count"))),
                        **{name: count(source_counts[name]) for name in ("attempted", "deferred") if name in source_counts},
                        **{name: count(discovery.get(name)) for name in ("discovered_sources", "fetched_sources", "source_failures")}}}


def safe_summary(value) -> dict:
    """Rebuild persisted aggregates from a closed schema before reuse or logging."""
    from service_probe import BROWSER_REASON_CODES
    value = value if isinstance(value, dict) else {}
    def counts(item, allowed):
        return {key: count for key, count in item.items() if key in allowed and type(count) is int and 0 <= count <= 100000} if isinstance(item, dict) else {}
    result = {name: value[name] for name in ("tested_candidates", "input_candidates") if type(value.get(name)) is int and 0 <= value[name] <= 150}
    search = value.get("github_search")
    if isinstance(search, str) and search in GITHUB_SEARCH_STATES:
        result["github_search"] = search
    for name, allowed in {
        "protocols": {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "socks", "unknown"},
        "validation_outcomes": {"pass", "fail", "inconclusive", "unknown"},
        "rejection_categories": {"latency", "timeout", "dns", "routing", "tls", "configuration", "protocol", "proxy", "services", "browser", "other"},
        "browser_reasons": BROWSER_REASON_CODES | {"passed", "not_attempted", "other"},
        "sources": {"known", "attempted", "deferred", "discovered_sources", "fetched_sources", "source_failures"},
        "candidate_counts": CANDIDATE_COUNT_KEYS,
        "latency_gates": {"insufficient-latency-samples", "latency-not-below-500ms"},
        "service_gates": SERVICE_GATE_KEYS,
    }.items():
        if name in value or name not in {"candidate_counts", "latency_gates", "service_gates"}:
            result[name] = counts(value.get(name), allowed)
    return result


def safe_service_totals(value) -> dict:
    result = {}
    for name in ("chatgpt", "youtube", "instagram"):
        item = value.get(name) if isinstance(value, dict) else None
        if (isinstance(item, dict) and all(type(item.get(key)) is int for key in ("attempts", "passed", "all_round_candidates"))
                and 0 <= item["passed"] <= item["attempts"] <= 750 and 0 <= item["all_round_candidates"] <= 150):
            result[name] = {key: item[key] for key in ("attempts", "passed", "all_round_candidates")}
    return result


def append_run_history(path: Path, state: dict, *, now: float | None = None) -> None:
    """Atomic bounded ledger; only scheduler-owned nonsecret event metadata enters."""
    now = time.time() if now is None else now
    fresh = (state.get("last_stage") in {"validation", "publication"}
             and type(state.get("last_completed_validation_at")) in (int, float)
             and state["last_completed_validation_at"] >= state.get("last_scheduler_started_at", 0) - 5)
    record = {"schema": 1, "at": now, "outcome": state.get("last_outcome", "infrastructure_failed"),
              "stage": state.get("last_stage", "scheduler"), "qualified": state.get("last_local_qualified") if fresh else None,
              "completed_at": state.get("last_completed_validation_at"),
              "published_validation_at": state.get("last_published_validation_at"),
              "services": safe_service_totals(state.get("last_service_totals")) if fresh else {},
              "summary": safe_summary(state.get("last_validation_summary")) if fresh else {}}
    # Rebuild, rather than copying unknown historical JSON keys or arbitrary text.
    if record["outcome"] not in OUTCOME_CODES or record["stage"] not in STAGE_CODES:
        raise ValueError("Unknown run ledger category")
    for key in ("completed_at", "published_validation_at"):
        if type(record.get(key)) not in (int, float) or not math.isfinite(record[key]) or not 0 < record[key] <= now + 300:
            record[key] = None
    if type(record.get("qualified")) is not int or not 0 <= record["qualified"] <= 50:
        record["qualified"] = None
    records = []
    if path.is_file() and not path.is_symlink():
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - RUN_HISTORY_BYTES))
            if size > RUN_HISTORY_BYTES:
                stream.readline()
            for raw in stream:
                try:
                    old = json.loads(raw)
                    stamp = old.get("at")
                    if (type(stamp) not in (int, float) or not math.isfinite(stamp)
                            or not now - RUN_HISTORY_SECONDS <= stamp <= now + 300
                            or old.get("outcome") not in OUTCOME_CODES or old.get("stage") not in STAGE_CODES):
                        continue
                    # Only our fixed schema survives: unknown data is discarded.
                    if set(old) != set(record):
                        continue
                    old["services"] = safe_service_totals(old.get("services"))
                    old["summary"] = safe_summary(old.get("summary"))
                    for key in ("completed_at", "published_validation_at"):
                        if type(old.get(key)) not in (int, float) or not math.isfinite(old[key]) or not 0 < old[key] <= now + 300:
                            old[key] = None
                    if type(old.get("qualified")) is not int or not 0 <= old["qualified"] <= 50:
                        old["qualified"] = None
                    records.append(old)
                except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
                    continue
    records.append(record)
    encoded = [json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n" for item in records[-RUN_HISTORY_RECORDS:]]
    while encoded and sum(map(len, encoded)) > RUN_HISTORY_BYTES:
        encoded.pop(0)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.writelines(encoded); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _system_lsof() -> str | None:
    # Use the OS tool, never an executable supplied by a source or shell PATH.
    for name in ("/usr/sbin/lsof", "/usr/bin/lsof", "/sbin/lsof", "/bin/lsof"):
        if Path(name).is_file() and os.access(name, os.X_OK):
            return name
    return None


def recover_orphan_git_locks(repo: Path, *, now: float | None = None) -> dict:
    """Reclaim only verified orphan metadata in the dedicated normal clone.

    Caller holds the scheduler's kernel lock. Dirty files and Git history are
    never repaired or discarded. Unknown or inconclusive lock state is retained.
    """
    result = {"examined": 0, "removed": 0, "active": 0, "skipped": 0, "failed": 0}
    now = time.time() if now is None else now
    lsof = _system_lsof()
    if not lsof or not math.isfinite(now):
        result["skipped"] = len(RECOVERABLE_GIT_LOCKS)
        return result
    try:
        expected = repo / ".git"
        info = expected.lstat()
        # Shared/linked worktrees and ambient GIT_DIR overrides are outside
        # this dedicated-runtime recovery scope.
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            return result
        resolved = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=repo,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False)
        if resolved.returncode or len(resolved.stdout) > 4096:
            return result
        gitdir = Path(os.fsdecode(resolved.stdout.strip()))
        if not gitdir.is_absolute() or gitdir != expected.resolve():
            return result
    except (OSError, ValueError, subprocess.SubprocessError):
        result["failed"] += 1
        return result

    def safe_parents(relative):
        current = gitdir.lstat()
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.getuid()
                or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
            return False
        parent = gitdir
        for part in Path(relative).parts[:-1]:
            parent = parent / part
            item = parent.lstat()
            if not stat.S_ISDIR(item.st_mode) or item.st_uid != os.getuid():
                return False
        return True

    def snapshot(path):
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            item = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.getuid() or item.st_nlink != 1
                or item.st_size > 4 * 1024 * 1024 or now - item.st_mtime <= 2 * 3600):
            return None
        return item.st_dev, item.st_ino, item.st_uid, item.st_nlink, item.st_size, item.st_mtime_ns

    for relative in RECOVERABLE_GIT_LOCKS:
        path = gitdir / relative
        try:
            if not safe_parents(relative):
                continue
            before = snapshot(path)
            result["examined"] += 1
            if before is None:
                result["skipped"] += 1
                continue
            # Our inspection descriptor is already closed, so it cannot make
            # an orphan appear active to lsof.
            handles = subprocess.run([lsof, "-nP", "-t", "--", str(path)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False)
            if handles.returncode == 0 or handles.stdout.strip():
                result["active"] += 1
                continue
            if handles.returncode != 1 or handles.stderr.strip():
                result["failed"] += 1
                continue
            if not safe_parents(relative) or snapshot(path) != before:
                result["skipped"] += 1
                continue
            final = path.lstat()
            if (not stat.S_ISREG(final.st_mode)
                    or (final.st_dev, final.st_ino, final.st_uid, final.st_nlink,
                        final.st_size, final.st_mtime_ns) != before):
                result["skipped"] += 1
                continue
            path.unlink()
            result["removed"] += 1
        except FileNotFoundError:
            continue
        except OSError:
            result["skipped"] += 1
        except (ValueError, subprocess.SubprocessError):
            result["failed"] += 1
    return result


def _read_state(path: Path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_STATE_BYTES + 1)
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("state exceeds size limit")
    return json.loads(raw)


def load_state(path: Path) -> dict:
    try:
        value = _read_state(path)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, UnicodeError, RecursionError):
        return {}


def normalize_scheduler_state(value, now: float | None = None) -> tuple[dict, list[str]]:
    """Recover diagnostic state without inventing validation/publication evidence.

    Past event times must be finite positive epochs, permitting at most five
    minutes of clock skew. Retry deadlines may be zero or at most one hour plus
    that skew in the future. Invalid fields are discarded, so corrupted retry
    state cannot suppress future work. Unknown fields are not trusted.
    """
    now = time.time() if now is None else now
    if not isinstance(value, dict):
        return {}, ["state-object"]
    timestamps = {
        "last_validated_at", "last_published_at", "last_published_validation_at",
        "last_local_result_at", "last_attempt_at", "last_failure_at",
        "last_scheduler_started_at", "last_scheduler_finished_at",
        "last_input_checked_at", "input_generated_at", "recovered_interrupted_at",
        "last_replenishment_dispatched_at", "last_replenishment_attempt_at",
        "state_recovered_at",
        "last_completed_validation_at",
    }
    retries = {"next_retry_at", "next_replenishment_retry_at"}
    counters = {"consecutive_failures": 1000, "replenishment_consecutive_failures": 1000,
                "last_local_qualified": 50, "last_published_count": 50,
                "last_published_fresh_count": 50, "last_published_retained_count": 2,
                "pid": 2 ** 31 - 1, "poll_seconds": 86400,
                "revalidate_seconds": 7 * 86400, "validation_due_seconds": 7 * 86400,
                "state_recovery_count": 1000000}
    strings = {"last_validated_signature", "last_attempt_signature", "input_signature",
               "last_completed_validation_signature", "health", "last_error", "last_replenishment_error"}
    ages = {"published_age_seconds", "published_validation_age_seconds", "input_age_seconds"}
    normalized, recovered = {}, []
    for name, item in value.items():
        valid = False
        number = (isinstance(item, int) and not isinstance(item, bool)) or (isinstance(item, float) and math.isfinite(item))
        if name in timestamps:
            valid = number and 0 < item <= now + 300
        elif name in retries:
            valid = number and 0 <= item <= now + MAX_RETRY_FUTURE_SECONDS
        elif name in counters:
            valid = isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= counters[name]
        elif name in strings:
            maximum = 3000 if "error" in name else 256
            valid = isinstance(item, str) and len(item) <= maximum and not any(ord(char) < 32 for char in item)
        elif name in {"running", "published_stale"}:
            valid = isinstance(item, bool)
        elif name in ages:
            valid = item is None or (number and -300 <= item <= now)
        elif name == "last_service_totals":
            valid = isinstance(item, dict) and set(item) == {"chatgpt", "youtube", "instagram"}
            if valid:
                for total in item.values():
                    if (not isinstance(total, dict) or set(total) != {"attempts", "passed", "all_round_candidates"}
                            or any(not isinstance(count, int) or isinstance(count, bool) for count in total.values())
                            or not 0 <= total["passed"] <= total["attempts"] <= 750
                            or not 0 <= total["all_round_candidates"] <= 150):
                        valid = False
                        break
        elif name == "last_validation_summary":
            valid = isinstance(item, dict) and safe_summary(item) == item
        elif name == "last_outcome":
            valid = item in OUTCOME_CODES if isinstance(item, str) else False
        elif name == "last_stage":
            valid = item in STAGE_CODES if isinstance(item, str) else False
        elif name in {"last_health_publication_status", "last_subscription_publication_status"}:
            valid = item in PUBLICATION_STATUS_CODES if isinstance(item, str) else False
        elif name == "serbia":
            valid = (isinstance(item, dict) and set(item) == {"last_poll_at", "exit_code"}
                     and type(item["last_poll_at"]) in (int, float) and math.isfinite(item["last_poll_at"])
                     and 0 < item["last_poll_at"] <= now + 300
                     and type(item["exit_code"]) is int and -255 <= item["exit_code"] <= 255)
        if valid:
            normalized[name] = item
        else:
            recovered.append(name if name in timestamps | retries | set(counters) | strings | ages | {"running", "published_stale", "last_service_totals"} else "unknown-field")
    # This is derived evidence, never a trusted persisted assertion of freshness.
    validation = normalized.get("last_published_validation_at")
    normalized["published_stale"] = not validation or now - validation > REVALIDATE_SECONDS
    return normalized, sorted(set(recovered))


def load_scheduler_state(path: Path, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    try:
        value = _read_state(path)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, UnicodeError, RecursionError):
        value = None
    state, recovered = normalize_scheduler_state(value, now)
    if recovered:
        state["state_recovered_at"] = now
        state["state_recovery_count"] = min(state.get("state_recovery_count", 0) + 1, 1000000)
        log("Recovered invalid scheduler state fields: " + ", ".join(recovered))
    return state


def retry_delay(failures: int, jitter: float | None = None) -> float:
    base = min(3600, 60 * 2 ** min(max(failures - 1, 0), 6))
    return min(3600, base * (0.8 + 0.4 * (random.random() if jitter is None else jitter)))


def validation_interval(state: dict) -> int:
    count = state.get("last_local_qualified")
    if type(count) is int and 0 <= count < LOW_POOL_SIZE:
        return 3600 if count <= 2 else 2 * 3600
    return VALIDATION_DUE_SECONDS


def validation_due(state: dict, signature: str, now: float) -> bool:
    if state.get("last_outcome") == "publication_failed" and now >= state.get("next_retry_at", 0):
        return True
    if signature != state.get("last_validated_signature"):
        return now >= state.get("next_retry_at", 0) or signature != state.get("last_attempt_signature")
    return now - state.get("last_validated_at", 0) >= validation_interval(state) and now >= state.get("next_retry_at", 0)


class CommandFailure(RuntimeError):
    def __init__(self, label: str, returncode: int, detail: str = ""):
        super().__init__(f"{label} failed (exit {returncode})" + (": " + redact(detail[-3000:]) if detail else ""))
        self.returncode = returncode


def supervise(parent_pid: int, seconds: float, command: list[str]) -> int:
    """Watch parent liveness and reap only the command group we create."""
    stopped = False
    def stop(_signum, _frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + seconds
    timed_out = False
    try:
        while process.poll() is None:
            if stopped or os.getppid() != parent_pid or time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.1)
    finally:
        # The group ID belongs to this exact child; no global process matching.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
    return 124 if timed_out else process.returncode


class Runner:
    def __init__(self, repo: Path, deadline: float):
        self.repo = repo
        self.deadline = deadline
        self.active: subprocess.Popen | None = None
        self.environment: dict[str, str] = {}
        self.last_stderr = ""
        self.last_output_metadata: dict = {}

    def run(self, command: list[str], label: str, timeout: float = 90, *, check: bool = True,
            separate_stderr: bool = False) -> tuple[int, str]:
        self.last_stderr, self.last_output_metadata = "", {}
        remaining = min(timeout, self.deadline - time.monotonic())
        if remaining <= 0:
            raise CommandFailure("job deadline", 124)
        environment = os.environ.copy()
        environment.update({"GIT_TERMINAL_PROMPT": "0", "GH_PROMPT_DISABLED": "1", **self.environment})
        # Ignore ambient proxy variables for loopback proxy tests. No system settings change.
        validator = any(script in command for script in ("scripts/local_probe.py", "scripts/serbia_pipeline.py"))
        if validator:
            for key in list(environment):
                if key.lower() in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}:
                    environment.pop(key)
        helper = self.repo / "scripts/control_plane.py"
        executable = Path(command[0]).name
        if sys.platform == "darwin" and helper.is_file() and (
            executable == "gh" or (executable == "git" and network_git(command[1:])) or validator
        ):
            command = [sys.executable, str(helper), "--", *command]
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error:
            process = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--supervise", str(os.getpid()), str(remaining), "--", *command],
                cwd=self.repo, env=environment, stdin=subprocess.DEVNULL,
                stdout=output, stderr=error if separate_stderr else subprocess.STDOUT, start_new_session=True,
            )
            self.active = process
            exceeded = False
            try:
                while process.poll() is None:
                    if time.monotonic() >= self.deadline or output.tell() + error.tell() > MAX_OUTPUT_BYTES:
                        exceeded = True
                        self.stop()
                        break
                    time.sleep(0.1)
                process.wait(timeout=5)
            finally:
                self.stop()
            stdout_size, stderr_size = output.tell(), error.tell()
            exceeded = exceeded or stdout_size + stderr_size > MAX_OUTPUT_BYTES
            output.seek(0)
            captured_stdout = output.read(MAX_OUTPUT_BYTES)
            error.seek(0)
            captured_stderr = error.read(max(0, MAX_OUTPUT_BYTES - len(captured_stdout)))
            self.last_stderr = captured_stderr.decode(errors="replace")
            self.last_output_metadata = {
                "stdout_bytes": stdout_size, "stderr_bytes": stderr_size,
                "stdout_sha256": hashlib.sha256(captured_stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(captured_stderr).hexdigest(),
                "stdout_truncated": stdout_size > len(captured_stdout),
                "stderr_truncated": stderr_size > len(captured_stderr),
            }
            detail = captured_stdout.decode(errors="replace")
            code = 124 if exceeded else process.returncode
            if check and code:
                raise CommandFailure(label, code, detail)
            return code, detail

    def stop(self) -> None:
        if self.active is None:
            return
        process = self.active
        self.active = None
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            pass
        # Also remove descendants left behind after their immediate parent exited.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)

    def git(self, *arguments: str, timeout: float = 90) -> str:
        return self.run(["git", *arguments], "git " + arguments[0], timeout)[1].strip()

    def fetch(self) -> None:
        for attempt in range(3):
            try:
                self.git("fetch", "--quiet", "origin", "main")
                return
            except CommandFailure:
                if attempt == 2:
                    raise
                delay = min(5 * 2 ** attempt + random.random() * 3, self.deadline - time.monotonic())
                if delay <= 0:
                    raise
                log(f"Git fetch retry {attempt + 1}/2 in {delay:.1f}s")
                time.sleep(delay)


def network_git(arguments: list[str]) -> bool:
    # Local rev-parse/show/merge/worktree must not depend on network routing.
    args = iter(arguments)
    for arg in args:
        if arg in {"-C", "-c", "--git-dir", "--work-tree"}:
            next(args, None)
        elif not arg.startswith("-"):
            return arg in {"fetch", "ls-remote", "push"}
    return False


def input_metadata(runner: Runner, commit: str | None = None) -> tuple[str, float]:
    commit = commit or runner.git("rev-parse", "origin/main")
    blob = runner.git("rev-parse", f"{commit}:output/best50.txt")
    status = json.loads(runner.git("show", f"{commit}:output/status.json"))
    generated = parse_timestamp(status.get("generated_at"), "Best50 generated_at")
    # Relevant code changes also require validation even if Best50 stays the same.
    digest = hashlib.sha256(blob.encode())
    for optional_ref in (f"{commit}:output/qualified-all.txt",
                         "origin/regional:sources/primary-sources.json"):
        try:
            digest.update(runner.git("rev-parse", "--verify", optional_ref).encode())
        except CommandFailure:
            # Older checkouts may not have a catalog or the larger cloud pool.
            continue
    scripts = runner.repo / "scripts"
    for path in sorted([*scripts.glob("*.py"), *scripts.glob("*.js"), *scripts.glob("*.swift")]):
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    digest.update((runner.repo / "config.json").read_bytes())
    return digest.hexdigest(), float(generated)


def dispatch_replenishment(runner: Runner, state: dict, state_path: Path, now: float, reason: str) -> None:
    # Critical pools (at most two unique servers) need hourly exploration.
    # Other supplemental dispatches retain the six-hour limit; the ordinary
    # two-hour cloud schedule remains independent.
    count = state.get("last_local_qualified")
    age = state.get("input_age_seconds")
    overdue = type(age) in (int, float) and age >= CLOUD_CATCHUP_SECONDS
    interval = 3600 if overdue or (type(count) is int and 0 <= count <= 2) else REPLENISH_SECONDS
    if now - state.get("last_replenishment_dispatched_at", 0) < interval:
        return
    if now < state.get("next_replenishment_retry_at", 0):
        return
    state["last_replenishment_attempt_at"] = now
    atomic_json(state_path, state)
    try:
        command = ["gh", "workflow", "run", "build.yml", "--ref", "main"]
        try:
            runner.run(command, "candidate replenishment dispatch", 60)
        except CommandFailure:
            # A long-lived public repository can have its schedule disabled by
            # GitHub inactivity policy. Respect deliberate manual disabling.
            _, workflow_state = runner.run(
                ["gh", "api", "repos/{owner}/{repo}/actions/workflows/build.yml", "--jq", ".state"],
                "primary workflow recovery status", 60,
            )
            if workflow_state.strip() != "disabled_inactivity":
                raise
            runner.run(["gh", "workflow", "enable", "build.yml"], "primary workflow inactivity recovery", 60)
            runner.run(command, "recovered candidate replenishment dispatch", 60)
            log("Recovered primary workflow disabled by GitHub inactivity policy")
        state.update({"last_replenishment_dispatched_at": now, "replenishment_consecutive_failures": 0, "next_replenishment_retry_at": 0})
        state.pop("last_replenishment_error", None)
        log(f"Candidate replenishment requested: {reason}")
    except (OSError, CommandFailure) as exc:
        previous = state.get("replenishment_consecutive_failures", 0)
        failures = previous + 1 if isinstance(previous, int) and 0 <= previous <= 1000 else 1
        delay = retry_delay(failures)
        state.update({"last_replenishment_error": stored_error(exc), "replenishment_consecutive_failures": failures, "next_replenishment_retry_at": now + delay})
        log(f"WARNING: candidate replenishment dispatch unavailable: {exc}; retry eligible in {delay:.0f}s")
    atomic_json(state_path, state)


def run_secondary_profiles(repo: Path, state_dir: Path) -> dict:
    """A secondary profile has its own due/retry state and cannot veto main.

    Called under the existing scheduler lock on every poll, including a main
    skip or failure. The child still shares the validator resource lock.
    """
    if not (repo / "scripts/serbia_pipeline.py").is_file():
        return {}
    child = Runner(repo, time.monotonic() + SECONDARY_DEADLINE_SECONDS + 60)
    geoip = state_dir / "geoip"
    child.environment = {"BEST50_CITY_DB_IPV4": str(geoip / "dbip-city-ipv4.csv.gz"),
                         "BEST50_CITY_DB_IPV6": str(geoip / "dbip-city-ipv6.csv.gz")}
    try:
        code, output = child.run([sys.executable, "scripts/serbia_pipeline.py", "--repo", str(repo),
                                  "--state-dir", str(state_dir / "serbia")],
                                 "Serbia validation/publication", timeout=SECONDARY_DEADLINE_SECONDS, check=False)
        for line in output.splitlines()[-12:]:
            log("Serbia: " + line)
        return {"last_poll_at": time.time(), "exit_code": code}
    except Exception as exc:
        log("Serbia deferred independently: " + redact(str(exc)))
        return {"last_poll_at": time.time(), "exit_code": 1}
    finally:
        child.stop()


def run_scheduler(repo: Path, state_dir: Path) -> int:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_path = state_dir / "regional-scheduler-status.json"
    # Kernel locks disappear on crash; never unlink a live lock inode.
    with (state_dir / "regional-scheduler.lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("Another scheduler owns the runtime; skipped overlap")
            return 0
        try:
            git_locks = recover_orphan_git_locks(repo)
            if git_locks["removed"] or git_locks["failed"]:
                log(f"Owned Git lock recovery: removed={git_locks['removed']} deferred={git_locks['failed']}")
            cleanup = cleanup_owned_temporary(state_dir / "temporary", repos=[repo])
            if cleanup["removed"] or cleanup["failed"]:
                log(f"Owned temporary recovery: removed={cleanup['removed']} deferred={cleanup['failed']}")
            if state_dir == (Path.home() / "Library/Application Support/best50-vpn").resolve():
                rotate_logs(Path.home() / "Library/Logs/best50-vpn")
        except (OSError, ValueError, RuntimeError):
            log("WARNING: optional owned temporary/log cleanup deferred")
        now = time.time()
        state = load_scheduler_state(state_path, now)
        if state.get("running"):
            log("Recovering interrupted prior run; process supervision already bounds owned children")
            state["recovered_interrupted_at"] = now
            try:
                append_run_history(state_dir / "regional-run-history.jsonl", {**state, "last_outcome": "recovered_interrupted", "last_stage": "recovery"}, now=now)
            except (OSError, ValueError, TypeError):
                log("WARNING: run history recovery record deferred")
        state.update({"running": True, "last_scheduler_started_at": now, "pid": os.getpid(), "poll_seconds": POLL_SECONDS, "revalidate_seconds": REVALIDATE_SECONDS, "validation_due_seconds": VALIDATION_DUE_SECONDS})
        atomic_json(state_path, state)
        runner = Runner(repo, time.monotonic() + JOB_DEADLINE_SECONDS)
        def interrupted(_signum, _frame):
            raise KeyboardInterrupt
        original_handlers = {s: signal.signal(s, interrupted) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        stage, failure_outcome, history_needed = "scheduler", "infrastructure_failed", False
        interrupted_run = False
        try:
            if runner.git("status", "--porcelain"):
                raise RuntimeError("Production runtime is dirty; refusing self-update")
            if runner.git("branch", "--show-current") != "main":
                raise RuntimeError("Production runtime must be on main")
            runner.fetch()
            runtime_sha = runner.git("rev-parse", "origin/main")
            runner.git("merge", "--ff-only", "--quiet", runtime_sha)
            if runner.git("rev-parse", "HEAD") != runtime_sha:
                raise RuntimeError("Runtime main differs from the fetched snapshot after fast-forward")
            stage = "input"
            try:
                # Gemma admits sources independently on regional. Fetch that
                # catalog before deciding whether there is anything new to test.
                runner.git("fetch", "--quiet", "--no-tags", "origin", "regional", timeout=30)
            except CommandFailure:
                log("Regional source catalog refresh unavailable; using cached sources")
            signature, generated = input_metadata(runner, runtime_sha)
            now = time.time()
            age = now - generated
            state.update({"input_generated_at": generated, "input_age_seconds": age, "input_signature": signature, "last_input_checked_at": now})
            if age < -300 or age > MAX_INPUT_AGE_SECONDS:
                failure_outcome = "stale_input"
                dispatch_replenishment(runner, state, state_path, now, "stale or invalid Best50 timestamp")
                raise RuntimeError(f"Best50 age {age / 3600:.1f}h is outside permitted freshness (18h)")
            if age >= CLOUD_CATCHUP_SECONDS:
                dispatch_replenishment(runner, state, state_path, now, "cloud schedule is overdue")
            if not validation_due(state, signature, now):
                known_count = state.get("last_local_qualified")
                if isinstance(known_count, int) and 0 <= known_count < LOW_POOL_SIZE:
                    dispatch_replenishment(runner, state, state_path, now, f"only {known_count} local qualifiers; retry pending dispatch")
                state["health"] = ("waiting_retry" if now < state.get("next_retry_at", 0) else
                                   "no_qualifiers" if state.get("last_outcome") == "no_qualifiers" else "current")
                log(f"Input current; state={state['health']}; validation interval={validation_interval(state)}s; changed input remains expedited")
                return 0
            state.update({"last_attempt_at": now, "last_attempt_signature": signature, "health": "validating"})
            stage, history_needed = "validation", True
            atomic_json(state_path, state)
            geoip = state_dir / "geoip"
            runner.environment = {"BEST50_CITY_DB_IPV4": str(geoip / "dbip-city-ipv4.csv.gz"), "BEST50_CITY_DB_IPV6": str(geoip / "dbip-city-ipv6.csv.gz")}
            if (repo / "scripts/update_exit_geoip.py").is_file():
                geo_code, _ = runner.run([sys.executable, "scripts/update_exit_geoip.py", "--state-dir", str(state_dir), "--max-age-days", "7"], "exit GeoIP cache refresh", 180, check=False)
                if geo_code:
                    log("WARNING: GeoIP refresh failed; existing cache retained")
            code, output = runner.run([sys.executable, "scripts/local_probe.py", "--interface", "en0", "--rounds", "5",
                                       "--minimum-successes", "5", "--publish", "--upstream-sha", runtime_sha],
                                      "local validation/publication", timeout=80 * 60, check=False)
            for line in output.splitlines()[-100:]:
                log(line)
            try:
                local_status = load_state(repo / "output/local-status.json")
                qualified = local_status.get("stability", {}).get("qualified", len(local_status.get("nodes", [])))
                if not isinstance(qualified, int) or isinstance(qualified, bool) or not 0 <= qualified <= 50 or qualified != len(local_status.get("nodes", [])):
                    raise RuntimeError("Invalid local validation status")
                generated_at = parse_timestamp(local_status.get("generated_at"), "local validation")
                if generated_at < now - 5:
                    raise RuntimeError("Local validation status is missing, stale, or has invalid timestamp")
                service_totals = {name: {"attempts": 0, "passed": 0, "all_round_candidates": 0} for name in SERVICE_NAMES}
                rounds = local_status.get("stability", {}).get("rounds", 5)
                for diagnostic in local_status.get("diagnostics", []):
                    for name, total in service_totals.items():
                        service = diagnostic.get("services", {}).get(name, {})
                        attempts, passed = service.get("attempts", 0), service.get("passed", 0)
                        if isinstance(attempts, int) and isinstance(passed, int) and 0 <= passed <= attempts <= 5:
                            total["attempts"] += attempts
                            total["passed"] += passed
                            total["all_round_candidates"] += int(attempts == passed == rounds)
                state.update({"last_local_result_at": generated_at, "last_local_qualified": qualified, "last_service_totals": service_totals,
                              "last_completed_validation_at": generated_at, "last_completed_validation_signature": signature,
                              "last_validated_at": generated_at, "last_validated_signature": signature,
                              "last_validation_summary": validation_summary(local_status)})
                for name, total in service_totals.items():
                    log(f"Service {name}: {total['passed']}/{total['attempts']} successful HTTPS checks; {total['all_round_candidates']} candidates passed every round")
            except (RuntimeError, TypeError, AttributeError, ValueError):
                if code not in (0, 2):
                    raise CommandFailure("local validation/publication; no fresh local result", code, output) from None
                raise
            if qualified < LOW_POOL_SIZE:
                dispatch_replenishment(runner, state, state_path, time.time(), f"only {qualified} local qualifiers")
            stage, failure_outcome = "publication", "publication_failed"
            publication = local_status.get("publication", {})
            publication = publication if isinstance(publication, dict) else {}
            health_status = publication.get("health_status")
            subscription_status = publication.get("subscription_status")
            health_status = health_status if isinstance(health_status, str) else None
            subscription_status = subscription_status if isinstance(subscription_status, str) else None
            state["last_health_publication_status"] = health_status if health_status in CONFIRMED_HEALTH_STATUSES | {"failed"} else "unconfirmed"
            state["last_subscription_publication_status"] = (subscription_status if subscription_status in {"published", "failed", "retained"}
                                                              else "withheld_empty" if qualified == 0 else "unconfirmed")
            if qualified > 0 and code != 2 and subscription_status == "published":
                # A verified subscription transaction is independent of whether
                # the following diagnostic-health transaction succeeds.
                retained = local_status.get("retained_nodes", [])
                retained_count = len(retained) if isinstance(retained, list) else 0
                total = local_status.get("published_total", qualified)
                if type(total) is not int or total != qualified + retained_count or not 0 <= retained_count <= 2:
                    raise RuntimeError("Invalid published fresh/retained inventory")
                state.update({"last_published_validation_at": generated_at, "last_published_at": time.time(),
                              "last_published_count": total, "last_published_fresh_count": qualified,
                              "last_published_retained_count": retained_count})
            if code not in (0, 2) or health_status not in CONFIRMED_HEALTH_STATUSES or (qualified > 0 and subscription_status != "published"):
                raise CommandFailure("regional publication failed or unconfirmed after completed validation", code or 1)
            if qualified == 0:
                state.update({"consecutive_failures": 0, "next_retry_at": 0, "health": "no_qualifiers",
                              "last_outcome": "no_qualifiers", "last_stage": "validation"})
                state.pop("last_error", None)
                log("Validation completed: no qualifying servers; health published; last-known-good subscription retained")
                return 0
            if code == 2:
                raise CommandFailure("inconsistent empty-result exit with nonempty validation", 2)
            state.update({"consecutive_failures": 0, "next_retry_at": 0, "health": "published", "last_outcome": "published", "last_stage": "publication"})
            state.pop("last_error", None)
            log(f"Local validation and publication complete: {qualified} freshly verified; {state.get('last_published_retained_count', 0)} protected historical entries retained")
            return 0
        except (Exception, KeyboardInterrupt) as exc:
            interrupted_run = isinstance(exc, KeyboardInterrupt)
            previous_failures = state.get("consecutive_failures", 0)
            failures = previous_failures + 1 if isinstance(previous_failures, int) and 0 <= previous_failures <= 1000 else 1
            delay = retry_delay(failures)
            outcome = "interrupted" if isinstance(exc, KeyboardInterrupt) else failure_outcome
            state.update({"consecutive_failures": failures, "next_retry_at": time.time() + delay, "last_error": stored_error(exc), "last_failure_at": time.time(),
                          "health": "publication_failed" if outcome == "publication_failed" else "failed", "last_outcome": outcome, "last_stage": stage})
            history_needed = True
            log(f"ERROR: {str(exc) or 'interrupted'}; retry eligible in {delay:.0f}s; published artifact preserved")
            return 1
        finally:
            runner.stop()
            if not interrupted_run:
                try:
                    state["serbia"] = run_secondary_profiles(repo, state_dir)
                except KeyboardInterrupt:
                    state["serbia"] = {"last_poll_at": time.time(), "exit_code": 130}
            state["validation_due_seconds"] = validation_interval(state)
            state.update({"running": False, "last_scheduler_finished_at": time.time()})
            published = state.get("last_published_at")
            state["published_age_seconds"] = time.time() - published if published else None
            validation_time = state.get("last_published_validation_at")
            state["published_validation_age_seconds"] = time.time() - validation_time if validation_time else None
            state["published_stale"] = not validation_time or time.time() - validation_time > REVALIDATE_SECONDS
            atomic_json(state_path, state)
            if history_needed:
                try:
                    append_run_history(state_dir / "regional-run-history.jsonl", state)
                except (OSError, ValueError, TypeError):
                    log("WARNING: compact run history write deferred; validation/publication state retained")
            for sig, handler in original_handlers.items():
                signal.signal(sig, handler)


def main() -> int:
    if len(sys.argv) >= 6 and sys.argv[1] == "--supervise":
        return supervise(int(sys.argv[2]), float(sys.argv[3]), sys.argv[5:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(os.environ.get("BEST50_REPO", str(Path.home() / "best50-vpn-regional-runtime"))))
    parser.add_argument("--state-dir", type=Path, default=Path.home() / "Library/Application Support/best50-vpn")
    args = parser.parse_args()
    return run_scheduler(args.repo.resolve(), args.state_dir.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
