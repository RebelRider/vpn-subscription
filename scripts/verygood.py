#!/usr/bin/env python3
"""Copy a numbered entry from the published BestLocal snapshot to Handmade."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import quote, unquote

from owned_temporary import DEFAULT_PARENT, temporary_directory
from protocols import SUPPORTED_SCHEMES, b64
from regional_scheduler import Runner

SOURCE = "output/best-local.txt"
DESTINATION = "output/best-local-handmade.txt"
REMOTE_REF = "refs/remotes/origin/regional"
BRANCH = "refs/heads/regional"
URL = f"https://raw.githubusercontent.com/RebelRider/vpn-subscription/regional/{DESTINATION}"
HEADER = "#profile-title: BL VPN Handmade\n#profile-update-interval: 1\n# Manually selected, not automatically revalidated.\n"
MAX_BYTES = 1024 * 1024
RANK = re.compile(r"\|([1-9][0-9]{0,5})\|(?=\s*(?:\[[^\[\]]+\])?\s*$)")
LEGACY_RANK = re.compile(r"\|\s*([1-9][0-9]{0,5})\s*(?=$|\|\s*\[[^\[\]]+\]$)")


def split_link(link: str) -> tuple[str, str, dict | None]:
    """Get transport identity and display label without normalizing credentials."""
    scheme, sep, body = link.partition("://")
    if not sep or scheme.lower() not in SUPPORTED_SCHEMES or not body or len(link) > 16384:
        raise ValueError("Invalid subscription entry")
    if any(ord(char) <= 32 or ord(char) == 127 for char in link):
        raise ValueError("Invalid subscription entry")
    raw, _, fragment = link.partition("#")
    if scheme.lower() == "vmess":
        data = json.loads(b64(body.split("#", 1)[0]))
        if not isinstance(data, dict) or not isinstance(data.get("ps"), str):
            raise ValueError("Invalid VMess entry")
        label = data.pop("ps")
        return "vmess://" + json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False), label, data
    return raw, unquote(fragment), None


def label_rank(label: str) -> re.Match:
    match = RANK.search(label) or LEGACY_RANK.search(label)
    if match is None or any(ord(char) < 32 or ord(char) == 127 for char in label):
        raise ValueError("Missing or invalid server number in the published label")
    return match


def read_entries(text: str) -> list[tuple[str, str, str]]:
    entries = []
    for link in text.splitlines():
        if not link.strip() or link.lstrip().startswith("#"):
            continue
        identity, label, _ = split_link(link)
        label_rank(label)
        entries.append((link, identity, label))
    return entries


def renumber(link: str, rank: int) -> str:
    identity, label, vmess = split_link(link)
    start, end = label_rank(label).span(1)
    label = label[:start] + str(rank) + label[end:]
    if vmess is not None:
        payload = json.dumps({**vmess, "ps": label}, separators=(",", ":"), ensure_ascii=False)
        return "vmess://" + base64.b64encode(payload.encode()).decode()
    # Keep Happ's literal leading flag emoji and preserve the transport bytes.
    prefix = label[:2] if all(0x1F1E6 <= ord(char) <= 0x1F1FF for char in label[:2]) else ""
    return identity + "#" + prefix + quote(label[len(prefix):], safe="")


def read_blob(runner: Runner, revision: str, path: str) -> str | None:
    if not runner.git("ls-tree", revision, "--", path):
        return None
    oid = runner.git("rev-parse", f"{revision}:{path}")
    if runner.git("cat-file", "-t", oid) != "blob" or int(runner.git("cat-file", "-s", oid)) > MAX_BYTES:
        raise ValueError("Subscription blob is invalid or too large")
    return runner.git("cat-file", "blob", oid)


def refresh(runner: Runner) -> str:
    runner.git("fetch", "--quiet", "--no-tags", "origin", "regional")
    return runner.git("rev-parse", "--verify", REMOTE_REF)


def change_subscription(repo: Path, *, rank: int | None = None, list_only=False,
                        temporary_parent: Path = DEFAULT_PARENT) -> tuple[int | None, str]:
    runner = Runner(repo, time.monotonic() + 180)
    try:
        base = refresh(runner)
        selected = None
        if list_only or rank is not None:
            published = read_blob(runner, base, SOURCE)
            if published is None:
                raise ValueError("The published main Happ subscription was not found")
            entries = read_entries(published)
            if list_only:
                return None, "\n".join(label for _, _, label in entries)
            matches = [entry for entry in entries if int(label_rank(entry[2])[1]) == rank]
            if len(matches) != 1:
                raise ValueError(f"No unique server numbered {rank} in current BestLocal; use verygood --list")
            selected = matches[0]

        # Resolve the selected node once. If a cloud or regional writer wins
        # the race, retry against its new base without reinterpreting the rank.
        for attempt in range(3):
            original = read_blob(runner, base, DESTINATION)
            if original is not None and selected is None:
                return None, "Handmade is already published"
            saved = read_entries(original or "")
            for number, (_, identity, label) in enumerate(saved, 1):
                if int(label_rank(label)[1]) != number:
                    raise ValueError("Handmade entries are not in insertion order")
                if selected is not None and identity == selected[1]:
                    return number, "Already in Handmade"
            number = len(saved) + 1 if selected is not None else None
            updated = (original.rstrip("\n") + "\n" if original is not None else HEADER)
            if selected is not None:
                updated += renumber(selected[0], number) + "\n"
            if len(updated.encode()) > MAX_BYTES:
                raise ValueError("Handmade subscription reached its size limit")
            with temporary_directory(prefix="bestlocal-handmade-", parent=temporary_parent, repo=repo) as directory:
                checkout = Path(directory) / "checkout"
                runner.git("worktree", "add", "--detach", str(checkout), base)
                path = checkout / DESTINATION
                if path.parent.is_symlink() or path.is_symlink():
                    raise ValueError("Unsafe Handmade path")
                path.parent.mkdir(exist_ok=True)
                path.write_text(updated, encoding="utf-8")
                runner.git("-C", str(checkout), "add", "-f", DESTINATION)
                runner.git("-C", str(checkout), "-c", "user.name=best50-bot", "-c",
                           "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                           "commit", "-m", "chore: update Handmade Happ subscription")
                code, _ = runner.run(["git", "-C", str(checkout), "push", "origin", f"HEAD:{BRANCH}"],
                                     "Handmade publication", timeout=45, check=False)
                if code == 0:
                    return number, "Published in Handmade" if selected is not None else "Handmade published"
            if attempt < 2:
                base = refresh(runner)
        raise RuntimeError("Handmade could not be published; the remote subscription was not overwritten")
    finally:
        runner.stop()


def main() -> int:
    parser = argparse.ArgumentParser(prog="verygood", description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("rank", nargs="?", type=int)
    mode.add_argument("--list", action="store_true", help="Show the numbers and names currently published")
    mode.add_argument("--init", action="store_true", help="Publish the empty Handmade subscription once")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    if args.rank is not None and not 1 <= args.rank <= 999999:
        parser.error("Use a positive number shown by verygood --list")
    try:
        number, message = change_subscription(args.repo.resolve(), rank=args.rank, list_only=args.list)
        if args.list:
            print(message or "The main subscription contains no entries")
        else:
            print(f"{message}{f' |{number}|' if number is not None else ''}: {URL}")
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        # Do not expose Git subprocess output or source URI/JSON parsing errors.
        if type(exc) is ValueError and str(exc).startswith("No unique server numbered "):
            print(str(exc), file=sys.stderr)
        else:
            print("Handmade operation failed. Check GitHub access and the published subscriptions.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
