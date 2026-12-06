import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

from scripts import regional_scheduler  # Makes the executable script imports available.
from scripts import verygood


SOURCE = "hy2://fixture-password@8.8.8.8:443?sni=example.com&obfs=salamander&obfs-password=test"
DE = "🇩🇪 DE, Frankfurt am Main  |4|   [8.8.8.8]"


def link(label, base=SOURCE):
    return base + "#" + quote(label, safe="")


class VeryGoodTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name).resolve()
        self.repo = directory / "repo"
        self.repo.mkdir()
        self.parent = directory / "temporary"
        self.git("init", "--bare", str(directory / "remote.git"))
        self.git("init", "-b", "regional")
        self.git("config", "user.name", "Tests")
        self.git("config", "user.email", "tests@example.com")
        self.git("remote", "add", "origin", str(directory / "remote.git"))
        (self.repo / "output").mkdir()
        (self.repo / verygood.SOURCE).write_text("#profile-title: BL VPN\n" + link(DE) + "\n")
        (self.repo / "output/best-local-Serbia.txt").write_text("unchanged\n")
        self.git("add", "output")
        self.git("commit", "-m", "published subscriptions")
        self.git("push", "origin", "HEAD:regional")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, stderr=subprocess.DEVNULL, text=True).strip()

    def change(self, **args):
        return verygood.change_subscription(self.repo, temporary_parent=self.parent, **args)

    def remote_text(self, path):
        self.git("fetch", "origin", "regional")
        return self.git("show", f"origin/regional:{path}")

    def test_init_and_append_are_idempotent_and_preserve_other_feeds(self):
        self.change()
        self.assertIn("BL VPN Handmade", self.remote_text(verygood.DESTINATION))
        self.assertEqual(self.change(rank=4)[0], 1)
        self.assertEqual(self.change(rank=4)[0], 1)
        saved = self.remote_text(verygood.DESTINATION)
        self.assertEqual(verygood.read_entries(saved)[0][1:], (SOURCE, DE.replace("|4|", "|1|")))
        self.assertTrue(verygood.read_entries(saved)[0][0].split("#")[1].startswith("🇩🇪"))
        self.assertEqual(self.remote_text("output/best-local-Serbia.txt"), "unchanged")
        self.assertIn(link(DE), self.remote_text(verygood.SOURCE))
        with self.assertRaisesRegex(ValueError, "No unique server numbered 9"):
            self.change(rank=9)

    def test_non_fast_forward_retries_use_original_node_not_new_entry_at_that_rank(self):
        self.change()
        self.git("merge", "--ff-only", "origin/regional")
        actual = verygood.Runner.run
        competitor = link(DE, SOURCE.replace("fixture-password", "replacement"))
        raced = False

        def run(runner, command, *args, **kwargs):
            nonlocal raced
            if not raced and command[0] == "git" and "push" in command:
                raced = True
                path = self.repo / verygood.SOURCE
                path.write_text(competitor + "\n")
                self.git("add", verygood.SOURCE)
                self.git("commit", "-m", "automatic publisher wins the race")
                self.git("push", "origin", "HEAD:regional")
            return actual(runner, command, *args, **kwargs)

        with patch.object(verygood.Runner, "run", run):
            self.assertEqual(self.change(rank=4)[0], 1)
        self.assertTrue(raced)
        self.assertEqual(self.remote_text(verygood.SOURCE), competitor)
        self.assertEqual(verygood.read_entries(self.remote_text(verygood.DESTINATION))[0][1], SOURCE)
        self.assertEqual(self.change(rank=4)[0], 2)

    def test_vmess_changes_only_presentation_inside_base64(self):
        data = {"add": "8.8.4.4", "id": "public-fixture", "ps": DE, "net": "ws", "path": "/p"}
        raw = "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
        updated = verygood.renumber(raw, 2)
        self.assertEqual(json.loads(base64.b64decode(updated.split("://")[1])), {**data, "ps": DE.replace("|4|", "|2|")})


if __name__ == "__main__":
    unittest.main()
