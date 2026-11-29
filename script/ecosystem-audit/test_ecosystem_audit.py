"""Unit tests for script/ecosystem-audit/ecosystem_audit.py (stdlib only)."""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ecosystem_audit as ea  # noqa: E402

SHA_CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"

EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF\U00002600-\U000027BF]"
)


def _create_aligned_member_repo(repo_dir: Path) -> None:
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "ci.yml").write_text(
        f"""name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  site:
    uses: Fadil369/B.I.Lab/.github/workflows/node-site.yml@v1
  security:
    uses: Fadil369/B.I.Lab/.github/workflows/healthcare-security-scan.yml@v1
  local-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT} # v7.0.1
        with:
          persist-credentials: false
      - name: Echo ref safely
        env:
          BRANCH_NAME: ${{{{ github.ref_name }}}}
        run: echo "$BRANCH_NAME"
""",
        encoding="utf-8",
    )
    (repo_dir / "SECURITY.md").write_text("# Security Policy\n", encoding="utf-8")
    (repo_dir / ".phi-scan.json").write_text('{"exclude_paths": []}\n', encoding="utf-8")
    (repo_dir / "CITATION.cff").write_text(
        'cff-version: 1.2.0\ntitle: "Synthetic BPR Hub"\n',
        encoding="utf-8",
    )
    (repo_dir / "openapi").mkdir()
    (repo_dir / "openapi" / "bpr-hub.openapi.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")
    (repo_dir / "postman").mkdir()
    (repo_dir / "postman" / "hub.postman_collection.json").write_text("{}\n", encoding="utf-8")
    (repo_dir / "trust").mkdir()
    (repo_dir / "trust" / "bpr-root.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")


def _create_drifting_member_repo(repo_dir: Path) -> None:
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "ci.yml").write_text(
        """name: Legacy CI
on: [push]
jobs:
  call-mutable:
    uses: Fadil369/B.I.Lab/.github/workflows/node-ci.yml@main
    secrets: inherit
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Unsafe echo
        run: |
          echo "${{ github.head_ref }}"
""",
        encoding="utf-8",
    )


class EcosystemAuditTest(unittest.TestCase):
    def test_aligned_member_repo_scores_100_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "aligned-hub"
            _create_aligned_member_repo(repo)
            res = ea.audit_repository(repo, role="member-repo")
            self.assertTrue(res["initialized"])
            self.assertEqual(res["score"], 100)
            self.assertEqual(res["tier"], "READY")
            self.assertEqual(res["findings"], [])
            self.assertEqual(res["workflow_adoption"]["bilab_v1_calls"], 2)
            self.assertEqual(res["workflow_adoption"]["unpinned_actions"], 0)
            self.assertEqual(res["security_posture"]["script_injections"], 0)
            self.assertTrue(res["governance"]["has_citation_cff"])
            self.assertTrue(res["governance"]["has_api_governance"])
            self.assertTrue(res["governance"]["has_trust_or_fhir"])

    def test_drifting_member_repo_flags_all_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "legacy-service"
            _create_drifting_member_repo(repo)
            res = ea.audit_repository(repo, role="member-repo")
            self.assertEqual(res["tier"], "DRIFT")
            self.assertLess(res["score"], 50)
            self.assertEqual(res["workflow_adoption"]["unpinned_actions"], 1)
            self.assertEqual(res["workflow_adoption"]["bilab_mutable_calls"], 1)
            self.assertEqual(res["security_posture"]["script_injections"], 1)
            self.assertEqual(res["security_posture"]["secrets_inherit"], 1)
            self.assertEqual(res["security_posture"]["missing_persist_credentials"], 1)
            joined = "\n".join(res["findings"])
            self.assertIn("unpinned-action:", joined)
            self.assertIn("mutable-bilab-ref:", joined)
            self.assertIn("script-injection:", joined)
            self.assertIn("secrets-inherit:", joined)
            self.assertIn("missing-persist-credentials:", joined)

    def test_uninitialized_submodule_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_aligned_member_repo(root)
            sub_dir = root / "projects" / "empty-sub"
            sub_dir.mkdir(parents=True)
            (root / ".gitmodules").write_text(
                '[submodule "projects/empty-sub"]\n'
                "\tpath = projects/empty-sub\n"
                "\turl = https://github.com/Fadil369/empty-sub.git\n",
                encoding="utf-8",
            )
            fleet = ea.audit_fleet(root, projects_dir="projects")
            self.assertEqual(fleet["summary"]["repositories_total"], 2)
            self.assertEqual(fleet["summary"]["initialized_total"], 1)
            self.assertEqual(fleet["summary"]["uninitialized_total"], 1)
            sub_entry = next(r for r in fleet["repositories"] if r["name"] == "empty-sub")
            self.assertFalse(sub_entry["initialized"])
            self.assertEqual(sub_entry["tier"], "UNINITIALIZED")
            self.assertIsNone(sub_entry["score"])
            self.assertEqual(sub_entry["submodule_url"], "https://github.com/Fadil369/empty-sub.git")

    def test_markdown_scorecard_is_bilingual_and_zero_emoji(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _create_aligned_member_repo(root)
            drift = root / "projects" / "drifting-app"
            _create_drifting_member_repo(drift)
            report = ea.audit_fleet(root, projects_dir="projects")
            md = ea.render_markdown_scorecard(report)
            self.assertIn("# BrainSAIT Ecosystem Readiness Scorecard", md)
            self.assertIn("بطاقة جاهزية منظومة BrainSAIT", md)
            self.assertIn("ملخص بالعربية", md)
            self.assertIsNone(EMOJI_RE.search(md))

    def test_cli_writes_json_and_markdown_and_enforces_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hub"
            _create_aligned_member_repo(root)
            json_out = Path(tmp) / "out" / "report.json"
            md_out = Path(tmp) / "out" / "scorecard.md"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = ea.main(
                    [
                        "--root",
                        str(root),
                        "--projects-dir",
                        "",
                        "--output",
                        str(json_out),
                        "--markdown",
                        str(md_out),
                        "--min-score",
                        "90",
                        "--fail-on-security",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())
            loaded = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["summary"]["average_score"], 100.0)

            drift_dir = Path(tmp) / "drift"
            _create_drifting_member_repo(drift_dir)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_sec = ea.main(["--root", str(drift_dir), "--projects-dir", "", "--fail-on-security"])
                self.assertEqual(rc_sec, 1)
                rc_min = ea.main(["--root", str(drift_dir), "--projects-dir", "", "--min-score", "80"])
                self.assertEqual(rc_min, 1)


if __name__ == "__main__":
    unittest.main()
