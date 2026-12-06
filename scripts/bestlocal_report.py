#!/usr/bin/env python3
"""Daily, credential-free BestLocal analytics (Europe/Moscow)."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
import subprocess
import time

from regional_scheduler import (
    GITHUB_SEARCH_STATES, OUTCOME_CODES, RUN_HISTORY_BYTES, SERVICE_NAMES,
    parse_timestamp, safe_service_totals, safe_summary,
)
from subscription_presentation import TITLE_TIMEZONE

GEMMA_HISTORY_BYTES = 512 * 1024
CLOUD_COUNTERS = ("candidates", "parse_valid", "first_seen_in_probe_history",
                  "first_pass_working", "final_tested", "final_stable")


def _read(path: Path, limit: int) -> bytes:
    try:
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as stream:
                data = stream.read(limit + 1)
            if len(data) <= limit:
                return data
    except OSError:
        pass
    return b""


def _json(raw: bytes):
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _stamp(value, now):
    return value if type(value) in (int, float) and 0 < value <= now + 300 else None


def _day(epoch):
    return datetime.fromtimestamp(epoch, TITLE_TIMEZONE).date().isoformat()


def _count(record, key, maximum=100000):
    value = record.get(key)
    return value if type(value) is int and 0 <= value <= maximum else None


def _add(target, key, counts):
    total = target.setdefault(key, Counter())
    for name, count in counts.items():
        total[name] += count


def _git(repo, *args):
    try:
        return subprocess.check_output(["git", *args], cwd=repo, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return b""


def cloud_results(repo: Path, start: float):
    commits = _git(repo, "log", f"--since-as-filter=@{int(start)}", "--max-count=300",
                   "--format=%H", "refs/remotes/origin/main", "--", "output/status.json")
    for sha in commits.decode("ascii", errors="ignore").splitlines():
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha):
            continue
        raw = _git(repo, "show", f"{sha}:output/status.json")
        status = _json(raw) if len(raw) <= 4 * 1024 * 1024 else None
        if isinstance(status, dict):
            yield status


def build_report(state_dir: Path, gemma_dir: Path, repo: Path, days: int = 3, *, now=None) -> dict:
    now = time.time() if now is None else now
    today = datetime.fromtimestamp(now, TITLE_TIMEZONE).replace(hour=0, minute=0, second=0, microsecond=0)
    results = {(today - timedelta(days=offset)).date().isoformat(): {"mac": {}, "github": {}, "gemma": {}}
               for offset in range(days)}
    for raw in _read(state_dir / "regional-run-history.jsonl", RUN_HISTORY_BYTES).splitlines():
        row = _json(raw)
        if not isinstance(row, dict) or not (at := _stamp(row.get("at"), now)):
            continue
        day = results.get(_day(at))
        outcome = row.get("outcome")
        if day is None or not isinstance(outcome, str) or outcome not in OUTCOME_CODES:
            continue
        mac = day["mac"]
        _add(mac, "runs_by_outcome", {outcome: 1})
        summary = safe_summary(row.get("summary"))
        if "tested_candidates" not in summary:
            continue
        _add(mac, "checks", {"tested": summary["tested_candidates"], "qualified": _count(row, "qualified", 50) or 0})
        for field in ("protocols", "validation_outcomes", "sources", "candidate_counts", "rejection_categories",
                      "latency_gates", "service_gates", "browser_reasons"):
            if field in summary:
                _add(mac, field, summary[field])
        if "github_search" in summary:
            _add(mac, "github_search", {summary["github_search"]: 1})
        for service, totals in safe_service_totals(row.get("services")).items():
            _add(mac, "service_rounds", {f"{service}_{key}": count for key, count in totals.items()})

    seen_cloud_times = set()
    for row in cloud_results(repo, (today - timedelta(days=days - 1)).timestamp()):
        try:
            at = parse_timestamp(row.get("generated_at"), "cloud build")
        except RuntimeError:
            continue
        day = results.get(_day(at))
        if day is None or at in seen_cloud_times:
            continue
        seen_cloud_times.add(at)
        github = day["github"]
        github["successful_publications"] = github.get("successful_publications", 0) + 1
        _add(github, "checks", {key: count for key in CLOUD_COUNTERS if (count := _count(row, key)) is not None})
        discovery = row.get("discovery")
        if isinstance(discovery, dict):
            _add(github, "sources", {key: count for key in ("discovered_sources", "fetched_sources", "source_failures")
                                     if (count := _count(discovery, key)) is not None})
            state = discovery.get("github_search")
            if isinstance(state, str) and state in GITHUB_SEARCH_STATES:
                _add(github, "github_search", {state: 1})

    history = _json(_read(gemma_dir / "execution-history.json", GEMMA_HISTORY_BYTES))
    seen_observations = set()
    for row in history if isinstance(history, list) else []:
        if not isinstance(row, dict) or row.get("dry_run") is not False or not (at := _stamp(row.get("at"), now)):
            continue
        day = results.get(_day(at))
        if day is not None:
            code = row.get("exit_code")
            _add(day["gemma"], "attempts", {"completed" if code == 0 else "busy" if code == 75 else "failed": 1})
            if row.get("reused_pending") is True:
                _add(day["gemma"], "attempts", {"replayed": 1})
        observed = _stamp(row.get("observed_at"), now)
        if observed is None and (row.get("exit_code") != 0 or "observed_at" in row):
            continue
        # Older successful rows were logged only at completion. New rows carry
        # the original inference checkpoint time so delivery retries count once.
        original_time = observed or at
        discovery_day = results.get(_day(original_time))
        if discovery_day is None or original_time in seen_observations:
            continue
        seen_observations.add(original_time)
        _add(discovery_day["gemma"], "observations",
             {key: count for key in ("sources", "candidates", "model_tool_actions")
              if (count := _count(row, key)) is not None})
    return {"timezone": "Europe/Moscow", "days": results}


def _metric(row, name):
    return str(row[name]) if name in row else "—"


def render(report: dict) -> str:
    lines = ["BestLocal · сутки по Москве. Повторные проверки входят в счёт; «—» = нет данных."]
    for day, sections in report["days"].items():
        mac, github, gemma = (sections[key] for key in ("mac", "github", "gemma"))
        checks, found = mac.get("checks", {}), mac.get("candidate_counts", {})
        latency, services = mac.get("latency_gates"), mac.get("service_gates")
        lines += [f"\n{day}",
                  f"  Mac: проверено {_metric(checks, 'tested')}, прошло {_metric(checks, 'qualified')}; "
                  f"исходы запусков: {dict(mac.get('runs_by_outcome', {}))}",
                  f"  Новые для локальной истории: {_metric(found, 'first_observed')} "
                  f"(из GitHub-фидов: {_metric(found, 'first_from_github')}; "
                  f"из фидов Gemma: {_metric(found, 'first_from_gemma_sources')}; группы пересекаются)."]
        if latency is not None:
            lines.append(f"  Задержка: ≥500 мс — {latency.get('latency-not-below-500ms', 0)}, "
                         f"мало замеров — {latency.get('insufficient-latency-samples', 0)}.")
        if services:
            for name in SERVICE_NAMES:
                lines.append(f"  {name}: отказ {services.get(name + '_fail', 0)}, "
                             f"неопределённо {services.get(name + '_inconclusive', 0)}, "
                             f"частично {services.get(name + '_partial', 0)}, "
                             f"не тестировалось {services.get(name + '_not_tested', 0)}.")
        cloud, cloud_sources = github.get("checks", {}), github.get("sources", {})
        lines.append(f"  GitHub Actions: выпусков {_metric(github, 'successful_publications')}; "
                     f"новых источников {_metric(cloud_sources, 'discovered_sources')}, "
                     f"получено {_metric(cloud, 'candidates')}, новых для истории пробы {_metric(cloud, 'first_seen_in_probe_history')}, "
                     f"финально проверено {_metric(cloud, 'final_tested')}, прошло {_metric(cloud, 'final_stable')}.")
        for label, section in (("GitHub Actions", github), ("Mac", mac)):
            if "github_search" in section:
                lines.append(f"  Поиск по GitHub ({label}): {dict(section['github_search'])}.")
        observations = gemma.get("observations", {})
        lines.append(f"  Gemma (Mac): источников {_metric(observations, 'sources')}, "
                     f"кандидатов {_metric(observations, 'candidates')}, "
                     f"действий модели {_metric(observations, 'model_tool_actions')}; "
                     f"попытки: {dict(gemma.get('attempts', {}))}.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(prog="bestlocal-report", description=__doc__)
    parser.add_argument("--days", type=int, default=3, help="Calendar days including today (1–7)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable counters")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--state-dir", type=Path, default=Path.home() / "Library/Application Support/best50-vpn")
    parser.add_argument("--gemma-dir", type=Path, default=Path.home() / "AI/Gemma/gemma_vpn_discovery")
    args = parser.parse_args()
    if not 1 <= args.days <= 7:
        parser.error("--days must be in 1..7")
    report = build_report(args.state_dir, args.gemma_dir, args.repo, args.days)
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
