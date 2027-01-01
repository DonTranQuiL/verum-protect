#!/usr/bin/env python3
"""Offline tests for placeholder-hash rejection in the feed and promotion."""

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(".github/scripts/validate_community_feed.py")

SEQUENTIAL = "0123456789abcdef" * 4
REAL = hashlib.sha256(b"verum protect test fixture").hexdigest()
NINE = ("012345678" * 8)[:64]
TEN = ("0123456789" * 7)[:64]
BAD = [SEQUENTIAL, "0" * 64, "a" * 64, "f" * 64, NINE]


def load(root):
    spec = importlib.util.spec_from_file_location(
        "validate_community_feed_under_test",
        root / SCRIPT,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PlaceholderHashTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()

        for name in [
            ".github/scripts/validate_community_feed.py",
            ".gitignore",
            "global_whitelist.txt",
            "global_blacklist.txt",
            "maintainer_overrides.txt",
            "verified_whitelist.json",
            "pending/community_blacklist_candidates.txt",
            "pending/community_whitelist_candidates.txt",
            "pending/needs_review.txt",
        ]:
            src = ROOT / name
            if src.exists():
                dst = self.root / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)

        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit()
        self.feed = load(self.root)

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            text=True,
            stderr=subprocess.STDOUT,
        ).strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "test")
        return self.git("rev-parse", "HEAD")

    def submit(self, kind, entries):
        sid = f"vsub-{kind}-1798723389812-ade04d040348"
        path = self.root / "pending" / "submissions" / f"{sid}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"# type: {kind}\n"
            f"# submission_id: {sid}\n"
            + "".join(entry + "\n" for entry in entries)
        )
        head = self.commit()
        report = Path(self.tmp.name) / "report.json"
        subprocess.run(
            [
                sys.executable,
                str(self.root / SCRIPT),
                "--base-sha", self.base,
                "--head-sha", head,
                "--staging-inbox",
                "--report", str(report),
            ],
            cwd=self.root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        shutil.rmtree(self.root / "pending" / "submissions")
        return json.loads(report.read_text())

    def test_detects_placeholder_hashes(self):
        for digest in BAD:
            with self.subTest(digest=digest):
                self.assertTrue(self.feed.is_placeholder_sha256(digest))
                self.assertTrue(
                    self.feed.is_placeholder_sha256(digest.upper())
                )
        for digest in [REAL, TEN]:
            with self.subTest(digest=digest):
                self.assertFalse(self.feed.is_placeholder_sha256(digest))

    def test_feed_entries(self):
        for digest in BAD:
            for feed_type, value in [
                ("whitelist", f"example.exe|{digest}"),
                ("blacklist", f"example.exe|{digest.upper()}"),
                ("blacklist", digest),
                ("blacklist", f"sha256:{digest}"),
            ]:
                with self.subTest(feed_type=feed_type, value=value):
                    data = self.feed.result()
                    self.assertFalse(
                        self.feed.validate_entry(
                            value, feed_type, "line", data
                        )
                    )
                    self.assertIn(
                        "placeholder/test hash",
                        " ".join(data["errors"]),
                    )

        for feed_type in ["whitelist", "blacklist"]:
            data = self.feed.result()
            self.assertTrue(
                self.feed.validate_entry(
                    f"example.exe|{REAL}", feed_type, "line", data
                )
            )
            self.assertEqual(data["errors"], [])

        data = self.feed.result()
        self.assertTrue(
            self.feed.validate_entry(
                "example.exe", "whitelist", "line", data
            )
        )

    def test_whitelist_submissions_and_promotion(self):
        whitelist_before = (
            self.root / "global_whitelist.txt"
        ).read_bytes()
        review_before = (
            self.root / "pending" / "needs_review.txt"
        ).read_bytes()

        entries = [
            f"example{i}.exe|{digest}"
            for i, digest in enumerate(BAD)
        ]
        entries.append(f"example-extra.exe|{SEQUENTIAL}|extra")
        entries.append(f"real-example.exe|{REAL}")

        data = self.submit("whitelist", entries)
        self.assertEqual(data.get("structural_errors"), [])

        lookups = self.feed.reputation_items(data)
        self.assertEqual(
            {item["normalized"] for item in lookups},
            {REAL},
        )

        plan = self.feed.build_promotion(data)
        by_value = {
            verdict["value"]: verdict
            for verdict in plan["lines"]
        }
        for value in entries[:-1]:
            verdict = by_value[value]
            self.assertEqual(verdict["status"], "rejected")
            self.assertIn(
                "placeholder/test hash",
                " ".join(verdict["reasons"]),
            )

        # A normal hash still needs positive reputation checks.
        self.assertNotEqual(
            by_value[entries[-1]]["status"],
            "promote",
        )
        self.assertEqual(
            (self.root / "global_whitelist.txt").read_bytes(),
            whitelist_before,
        )

        review = (self.root / "pending" / "needs_review.txt").read_text()
        for digest in BAD:
            self.assertNotIn(digest, review)
        self.assertIn(REAL, review)
        for line in review_before.decode().splitlines():
            if line and not line.startswith("#"):
                self.assertIn(line.split("|")[0], review)

    def test_blacklist_submission(self):
        value = f"example.exe|{SEQUENTIAL}"
        data = self.submit("blacklist", [value])
        self.assertEqual(self.feed.reputation_items(data), [])
        plan = self.feed.build_promotion(data)
        verdict = plan["lines"][0]
        self.assertEqual(verdict["status"], "rejected")
        self.assertIn(
            "placeholder/test hash",
            " ".join(verdict["reasons"]),
        )
        self.assertNotIn(
            SEQUENTIAL,
            (
                self.root / "pending" / "community_blacklist_candidates.txt"
            ).read_text(),
        )

    def test_placeholder_is_not_carried_back(self):
        review = self.root / "pending" / "needs_review.txt"
        pending = self.root / "pending" / "community_blacklist_candidates.txt"
        with review.open("a") as handle:
            handle.write(
                f"zz-example.exe|{SEQUENTIAL}|review|old test entry\n"
            )
        with pending.open("a") as handle:
            handle.write(f"zz-example.exe|{SEQUENTIAL}\n")

        data = self.feed.result()
        self.feed.collect_all(data)
        self.assertEqual(
            sum(
                "placeholder/test hash" in error
                for error in data["errors"]
            ),
            2,
        )
        carry = self.commit()

        # Return to a clean main, carrying an older promotion branch.
        self.git("checkout", "-q", "--detach", self.base)
        plan = self.feed.build_promotion(
            self.feed.result(),
            carry_ref=carry,
        )
        self.assertNotIn(SEQUENTIAL, review.read_text())
        self.assertNotIn(SEQUENTIAL, pending.read_text())
        self.assertFalse(
            any(
                SEQUENTIAL in str(verdict)
                for verdict in plan["lines"]
            )
        )


if __name__ == "__main__":
    unittest.main()
