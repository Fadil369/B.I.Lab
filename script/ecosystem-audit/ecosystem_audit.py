#!/usr/bin/env python3
"""BrainSAIT Fleet Readiness Doctor: audit repositories and submodules for B.I.Lab alignment.

Zero external dependencies (Python 3.10+ stdlib only).

Audits BrainSAIT repositories and ``projects/*`` git submodules across three dimensions:
  1. Workflow Adoption (40 pts):
     - Presence of GitHub Actions workflows (.github/workflows/*.yml|*.yaml)
     - Reusable workflow adoption (Fadil369/B.I.Lab/.github/workflows/*@v1 callers or
       control-plane workflow_call definitions vs mutable @main or inline-only CI)
     - Third-party action pinning (40-char commit SHA or docker sha256 digest vs mutable tags)
  2. Security & PHI Posture (35 pts):
     - Zero ${{ ... }} expression interpolation inside run: shell blocks (or wrangler-action commands)
       and zero 'secrets: inherit'
     - Persist-credentials hygiene (persist-credentials: false on actions/checkout)
     - SECURITY.md presence
     - PHI guardrail posture (.phi-scan.json, healthcare-security-scan caller, or phi_scan.py)
  3. Research, API & Trust Governance (25 pts):
     - CITATION.cff presence and metadata sanity
     - OpenAPI 3.x specification or Postman collection governance artifacts
     - X.509 PKI trust (trust/*.pem|.cer) or synthetic FHIR R4 / BPR governance artifacts

Outputs:
  - Structured JSON report (--output PATH)
  - Bilingual EN/AR Markdown scorecard with zero emojis (--markdown PATH)
  - Concise stdout fleet summary
"""

from __future__ import annotations

import argparse
import configparser
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)
PINNED_DOCKER_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
BILAB_PREFIX = "Fadil369/B.I.Lab/"
BILAB_IMMUTABLE_OR_V1_RE = re.compile(r"^(?:v\d+(?:\.\d+){0,2}|[0-9a-f]{40})$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(.+)$")
RUN_RE = re.compile(r"^(\s*)(-\s*)?run:\s*(.*)$")
PERSIST_EXEMPT = frozenset({"release-tag-sync.yml", "claude-code.yml"})
SKIP_WALK_DIRS = frozenset(
    {
        ".git",
        ".idea",
        ".private",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "build",
        "dist",
        ".gradle",
        ".next",
        "projects",
    }
)


def _strip_yaml_comment(value: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].strip()
    return value.strip()


def parse_gitmodules(root: Path) -> dict[str, str]:
    """Return mapping of submodule relative path -> remote URL from .gitmodules."""
    gm = root / ".gitmodules"
    if not gm.is_file():
        return {}
    parser = configparser.ConfigParser()
    try:
        parser.read_string(gm.read_text(encoding="utf-8"))
    except configparser.Error:
        return {}
    out: dict[str, str] = {}
    for section in parser.sections():
        rel_path = parser.get(section, "path", fallback="").strip()
        url = parser.get(section, "url", fallback="").strip()
        if rel_path:
            out[rel_path] = url
    return out


def is_repo_initialized(repo_path: Path) -> bool:
    """Return True when a repository/submodule directory has checked-out files."""
    if not repo_path.is_dir():
        return False
    for entry in repo_path.iterdir():
        return True
    return False


def _scan_workflow_file(wf_path: Path, rel_prefix: Path) -> dict[str, Any]:
    text = wf_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    rel = str(wf_path.relative_to(rel_prefix))

    is_reusable_def = bool(re.search(r"^\s*workflow_call\s*:", text, re.MULTILINE))
    bilab_v1_calls: list[str] = []
    bilab_mutable_calls: list[str] = []
    sha_pinned_actions: list[str] = []
    unpinned_actions: list[str] = []
    script_injections: list[str] = []
    secrets_inherit: list[str] = []
    missing_persist_creds: list[str] = []
    calls_healthcare_scan = False
    calls_postman_ci = False
    calls_bpr_or_fhir = False

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        if "secrets: inherit" in stripped:
            secrets_inherit.append(f"{rel}:{idx + 1}: secrets: inherit")

        m_uses = USES_RE.match(line)
        if m_uses:
            ref = _strip_yaml_comment(m_uses.group(1)).strip("\"'")
            if ref.startswith("./"):
                pass
            elif ref.startswith(BILAB_PREFIX):
                target, _, ver = ref.rpartition("@")
                if "healthcare-security-scan.yml" in target:
                    calls_healthcare_scan = True
                if "postman-api-ci.yml" in target:
                    calls_postman_ci = True
                if "bpr-trust-fhir-verify.yml" in target or "fhir-validate.yml" in target:
                    calls_bpr_or_fhir = True
                if ver and BILAB_IMMUTABLE_OR_V1_RE.match(ver):
                    bilab_v1_calls.append(f"{rel}:{idx + 1}: {ref}")
                else:
                    bilab_mutable_calls.append(f"{rel}:{idx + 1}: {ref}")
            elif ref.startswith("docker://"):
                if PINNED_DOCKER_RE.match(ref):
                    sha_pinned_actions.append(ref)
                else:
                    unpinned_actions.append(f"{rel}:{idx + 1}: {ref}")
            else:
                if PINNED_ACTION_RE.match(ref):
                    sha_pinned_actions.append(ref)
                else:
                    unpinned_actions.append(f"{rel}:{idx + 1}: {ref}")

            if ref.startswith("actions/checkout@") and wf_path.name not in PERSIST_EXEMPT:
                start = idx
                while start > 0 and not lines[start].lstrip().startswith("- "):
                    start -= 1
                dash_indent = len(lines[start]) - len(lines[start].lstrip(" "))
                end = idx + 1
                while end < len(lines):
                    cur = lines[end]
                    if cur.strip() and (len(cur) - len(cur.lstrip(" "))) <= dash_indent:
                        break
                    end += 1
                block = lines[start:end]
                if not any(re.match(r"^\s*persist-credentials:\s*false\b", b) for b in block):
                    missing_persist_creds.append(f"{rel}:{idx + 1}: actions/checkout missing persist-credentials: false")

            if ref.startswith("cloudflare/wrangler-action@"):
                start = idx
                while start > 0 and not lines[start].lstrip().startswith("- "):
                    start -= 1
                dash_indent = len(lines[start]) - len(lines[start].lstrip(" "))
                end = idx + 1
                while end < len(lines):
                    cur = lines[end]
                    if cur.strip() and (len(cur) - len(cur.lstrip(" "))) <= dash_indent:
                        break
                    if re.match(r"^\s*(?:command|preCommands|postCommands)\s*:.*\$\{\{", cur):
                        script_injections.append(f"{rel}:{end + 1}: wrangler-action command interpolation")
                    end += 1

            idx += 1
            continue

        m_run = RUN_RE.match(line)
        if m_run:
            key_indent = len(m_run.group(1)) + len(m_run.group(2) or "")
            rest = _strip_yaml_comment(m_run.group(3))
            if rest == "":
                idx += 1
                continue
            if rest[0] in ("|", ">"):
                idx += 1
                while idx < len(lines):
                    sub = lines[idx]
                    if not sub.strip():
                        idx += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= key_indent:
                        break
                    if "${{" in sub:
                        script_injections.append(f"{rel}:{idx + 1}: expression '${{{{' inside run: block")
                    idx += 1
                continue
            if "${{" in rest:
                script_injections.append(f"{rel}:{idx + 1}: expression '${{{{' inside run: block")
        idx += 1

    return {
        "is_reusable_def": is_reusable_def,
        "bilab_v1_calls": bilab_v1_calls,
        "bilab_mutable_calls": bilab_mutable_calls,
        "sha_pinned_actions": sha_pinned_actions,
        "unpinned_actions": unpinned_actions,
        "script_injections": script_injections,
        "secrets_inherit": secrets_inherit,
        "missing_persist_creds": missing_persist_creds,
        "calls_healthcare_scan": calls_healthcare_scan,
        "calls_postman_ci": calls_postman_ci,
        "calls_bpr_or_fhir": calls_bpr_or_fhir,
    }


def _discover_governance_files(repo_path: Path) -> dict[str, list[str]]:
    openapi_specs: list[str] = []
    postman_collections: list[str] = []
    pki_artifacts: list[str] = []
    fhir_artifacts: list[str] = []

    def walk(cur: Path, depth: int) -> None:
        if depth > 4:
            return
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if entry.is_dir():
                if name in SKIP_WALK_DIRS or (name.startswith(".") and name not in {".postman"}):
                    continue
                walk(entry, depth + 1)
                continue
            rel = str(entry.relative_to(repo_path))
            low = name.lower()
            rel_low = rel.lower()
            if (
                (rel_low.startswith("openapi/") and low.endswith((".yml", ".yaml", ".json")))
                or ("openapi" in low and low.endswith((".yml", ".yaml", ".json")))
                or (low.startswith("swagger") and low.endswith((".yml", ".yaml", ".json")))
            ):
                openapi_specs.append(rel)
            if (
                "postman_collection" in low
                or (rel_low.startswith(("postman/", ".postman/")) and low.endswith((".json", ".yml", ".yaml")))
            ):
                postman_collections.append(rel)
            if rel_low.startswith("trust/") and low.endswith((".pem", ".cer", ".crt")):
                pki_artifacts.append(rel)
            if (
                (rel_low.startswith(("fhir/", "public/assets/bpr-data/")) and low.endswith(".json"))
                or ("fhir" in low and low.endswith(".json"))
            ):
                fhir_artifacts.append(rel)

    walk(repo_path, 0)
    return {
        "openapi_specs": openapi_specs,
        "postman_collections": postman_collections,
        "pki_artifacts": pki_artifacts,
        "fhir_artifacts": fhir_artifacts,
    }


def _infer_repo_name(repo_path: Path) -> str:
    cff = repo_path / "CITATION.cff"
    if cff.is_file():
        text = cff.read_text(encoding="utf-8", errors="replace")
        m = re.search(
            r'^\s*repository-code:\s*["\']?https?://[^/\s"\']+/[^/\s"\']+/([^/\s"\']+?)["\']?\s*$',
            text,
            re.MULTILINE,
        )
        if m:
            return re.sub(r"\.git$", "", m.group(1))
    return repo_path.resolve().name


def audit_repository(
    repo_path: Path,
    *,
    name: str | None = None,
    role: str = "member-repo",
    submodule_url: str = "",
) -> dict[str, Any]:
    """Audit a single repository path and compute its 0-100 readiness scorecard."""
    repo_name = name or _infer_repo_name(repo_path)
    if not is_repo_initialized(repo_path):
        return {
            "name": repo_name,
            "path": str(repo_path),
            "role": role,
            "submodule_url": submodule_url,
            "initialized": False,
            "score": None,
            "tier": "UNINITIALIZED",
            "workflow_adoption": {},
            "security_posture": {},
            "governance": {},
            "findings": [],
            "recommendations": [
                "Initialize submodule checkout via 'git submodule update --init --recursive' to audit repository contents."
            ],
        }

    wf_dir = repo_path / ".github" / "workflows"
    wf_files: list[Path] = []
    if wf_dir.is_dir():
        wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))

    reusable_defs = 0
    bilab_v1_calls: list[str] = []
    bilab_mutable_calls: list[str] = []
    sha_pinned_actions: list[str] = []
    unpinned_actions: list[str] = []
    script_injections: list[str] = []
    secrets_inherit: list[str] = []
    missing_persist_creds: list[str] = []
    calls_healthcare_scan = False
    calls_postman_ci = False
    calls_bpr_or_fhir = False

    for wf in wf_files:
        res = _scan_workflow_file(wf, repo_path)
        if res["is_reusable_def"]:
            reusable_defs += 1
        bilab_v1_calls.extend(res["bilab_v1_calls"])
        bilab_mutable_calls.extend(res["bilab_mutable_calls"])
        sha_pinned_actions.extend(res["sha_pinned_actions"])
        unpinned_actions.extend(res["unpinned_actions"])
        script_injections.extend(res["script_injections"])
        secrets_inherit.extend(res["secrets_inherit"])
        missing_persist_creds.extend(res["missing_persist_creds"])
        calls_healthcare_scan = calls_healthcare_scan or res["calls_healthcare_scan"]
        calls_postman_ci = calls_postman_ci or res["calls_postman_ci"]
        calls_bpr_or_fhir = calls_bpr_or_fhir or res["calls_bpr_or_fhir"]

    is_control_plane = role == "control-plane" or (
        reusable_defs >= 3 and (repo_path / "script" / "phi-scan" / "phi_scan.py").is_file()
    )
    effective_role = "control-plane" if is_control_plane else role

    has_security_md = (repo_path / "SECURITY.md").is_file() or (
        repo_path / ".github" / "SECURITY.md"
    ).is_file()
    has_phi_scan_json = (repo_path / ".phi-scan.json").is_file()
    has_phi_guardrail = (
        has_phi_scan_json
        or calls_healthcare_scan
        or (repo_path / "script" / "phi-scan" / "phi_scan.py").is_file()
    )

    citation_file = repo_path / "CITATION.cff"
    has_citation_cff = False
    if citation_file.is_file():
        cff_text = citation_file.read_text(encoding="utf-8", errors="replace")
        has_citation_cff = ("cff-version:" in cff_text) and ("title:" in cff_text)

    gov_files = _discover_governance_files(repo_path)
    has_api_governance = bool(
        gov_files["openapi_specs"]
        or gov_files["postman_collections"]
        or calls_postman_ci
        or (repo_path / "script" / "api-readiness" / "openapi_readiness.py").is_file()
        or (repo_path / ".github" / "workflows" / "postman-api-ci.yml").is_file()
    )
    has_trust_or_fhir = bool(
        gov_files["pki_artifacts"]
        or gov_files["fhir_artifacts"]
        or calls_bpr_or_fhir
        or (repo_path / "script" / "bpr-verify" / "bpr_verify.py").is_file()
    )

    # Dimension 1: Workflow Adoption (40 pts)
    wf_presence_pts = 10 if wf_files else 0
    if effective_role == "control-plane":
        reusable_pts = 15 if reusable_defs > 0 else 0
    elif bilab_v1_calls and not bilab_mutable_calls:
        reusable_pts = 15
    elif bilab_v1_calls or bilab_mutable_calls:
        reusable_pts = 8
    else:
        reusable_pts = 0

    if not wf_files:
        pin_pts = 0
    elif not unpinned_actions:
        pin_pts = 15
    else:
        pin_pts = max(0, 15 - 5 * len(unpinned_actions))

    workflow_score = wf_presence_pts + reusable_pts + pin_pts

    # Dimension 2: Security & PHI Posture (35 pts)
    injection_pts = 15 if (wf_files and not script_injections and not secrets_inherit) else (
        10 if (not wf_files and not script_injections and not secrets_inherit) else 0
    )
    persist_pts = 5 if (wf_files and not missing_persist_creds) else 0
    security_md_pts = 7 if has_security_md else 0
    phi_pts = 8 if has_phi_guardrail else 0
    security_score = injection_pts + persist_pts + security_md_pts + phi_pts

    # Dimension 3: Research, API & Trust Governance (25 pts)
    citation_pts = 10 if has_citation_cff else 0
    api_pts = 8 if has_api_governance else 0
    trust_pts = 7 if has_trust_or_fhir else 0
    governance_score = citation_pts + api_pts + trust_pts

    total_score = workflow_score + security_score + governance_score
    if total_score >= 80:
        tier = "READY"
    elif total_score >= 50:
        tier = "PARTIAL"
    else:
        tier = "DRIFT"

    findings: list[str] = []
    recommendations: list[str] = []

    for hit in unpinned_actions:
        findings.append(f"unpinned-action: {hit}")
    if unpinned_actions:
        recommendations.append(
            "Pin third-party GitHub Actions to 40-char commit SHAs with trailing '# vX.Y.Z' comments or delegate to Fadil369/B.I.Lab@v1."
        )

    for hit in bilab_mutable_calls:
        findings.append(f"mutable-bilab-ref: {hit}")
    if bilab_mutable_calls:
        recommendations.append(
            "Replace mutable @main B.I.Lab workflow references with @v1 or a pinned 40-char commit SHA."
        )

    for hit in script_injections:
        findings.append(f"script-injection: {hit}")
    if script_injections:
        recommendations.append(
            "Move all '${{ ... }}' expressions out of 'run:' blocks into step 'env:' variables."
        )

    for hit in secrets_inherit:
        findings.append(f"secrets-inherit: {hit}")
    if secrets_inherit:
        recommendations.append("Replace 'secrets: inherit' with explicit secret mappings.")

    for hit in missing_persist_creds:
        findings.append(f"missing-persist-credentials: {hit}")
    if missing_persist_creds:
        recommendations.append("Set 'persist-credentials: false' on every 'actions/checkout' step.")

    if effective_role != "control-plane" and not bilab_v1_calls:
        recommendations.append(
            "Adopt Fadil369/B.I.Lab/.github/workflows/*@v1 reusable workflows instead of standalone CI YAML."
        )
    if not has_security_md:
        recommendations.append("Add SECURITY.md documenting vulnerability disclosure and zero-PHI policy.")
    if not has_phi_guardrail:
        recommendations.append(
            "Add .phi-scan.json and wire Fadil369/B.I.Lab/.github/workflows/healthcare-security-scan.yml@v1."
        )
    if not has_citation_cff:
        recommendations.append("Add CITATION.cff with valid cff-version, title, authors, and ORCID metadata.")

    return {
        "name": repo_name,
        "path": str(repo_path),
        "role": effective_role,
        "submodule_url": submodule_url,
        "initialized": True,
        "score": total_score,
        "tier": tier,
        "workflow_adoption": {
            "score": workflow_score,
            "max_score": 40,
            "workflow_files": len(wf_files),
            "reusable_definitions": reusable_defs,
            "bilab_v1_calls": len(bilab_v1_calls),
            "bilab_mutable_calls": len(bilab_mutable_calls),
            "sha_pinned_actions": len(sha_pinned_actions),
            "unpinned_actions": len(unpinned_actions),
        },
        "security_posture": {
            "score": security_score,
            "max_score": 35,
            "has_security_md": has_security_md,
            "has_phi_scan_json": has_phi_scan_json,
            "has_phi_guardrail": has_phi_guardrail,
            "script_injections": len(script_injections),
            "secrets_inherit": len(secrets_inherit),
            "missing_persist_credentials": len(missing_persist_creds),
        },
        "governance": {
            "score": governance_score,
            "max_score": 25,
            "has_citation_cff": has_citation_cff,
            "has_api_governance": has_api_governance,
            "has_trust_or_fhir": has_trust_or_fhir,
            "openapi_specs": gov_files["openapi_specs"],
            "postman_collections": gov_files["postman_collections"],
            "pki_artifacts": gov_files["pki_artifacts"],
            "fhir_artifacts": gov_files["fhir_artifacts"],
        },
        "findings": findings,
        "recommendations": recommendations,
    }


def audit_fleet(
    root: Path,
    *,
    projects_dir: str = "projects",
    extra_repos: list[Path] | None = None,
    include_root: bool = True,
) -> dict[str, Any]:
    """Audit the root repository plus discovered projects/* submodules and extra_repos."""
    root = root.resolve()
    gitmodules = parse_gitmodules(root)

    proj_root: Path | None = None
    if projects_dir:
        candidate = Path(projects_dir)
        if not candidate.is_absolute():
            candidate = root / candidate
        if candidate.is_dir():
            proj_root = candidate

    results: list[dict[str, Any]] = []
    if include_root:
        root_role = "control-plane" if (proj_root is not None or gitmodules) else "member-repo"
        results.append(audit_repository(root, role=root_role))

    seen_paths: set[Path] = {root}
    if proj_root is not None:
        discovered_dirs: dict[str, Path] = {}
        for entry in sorted(proj_root.iterdir(), key=lambda p: p.name):
            if entry.is_dir() and not entry.name.startswith("."):
                discovered_dirs[entry.name] = entry
        for rel_sub, _url in sorted(gitmodules.items()):
            sub_path = root / rel_sub
            if sub_path.parent.resolve() == proj_root.resolve():
                discovered_dirs.setdefault(sub_path.name, sub_path)

        for proj_name, proj_path in sorted(discovered_dirs.items()):
            resolved_proj = proj_path.resolve()
            if resolved_proj in seen_paths:
                continue
            seen_paths.add(resolved_proj)
            try:
                rel_key = str(proj_path.relative_to(root))
            except ValueError:
                rel_key = proj_name
            results.append(
                audit_repository(
                    proj_path,
                    name=proj_name,
                    role="member-repo",
                    submodule_url=gitmodules.get(rel_key, ""),
                )
            )

    for extra in extra_repos or []:
        resolved_extra = extra.resolve()
        if resolved_extra in seen_paths:
            continue
        seen_paths.add(resolved_extra)
        results.append(audit_repository(extra, name=resolved_extra.name, role="member-repo"))

    initialized_repos = [r for r in results if r["initialized"]]
    scores = [int(r["score"]) for r in initialized_repos if r["score"] is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0

    total_unpinned = sum(
        r["workflow_adoption"].get("unpinned_actions", 0) for r in initialized_repos
    )
    total_injections = sum(
        r["security_posture"].get("script_injections", 0) for r in initialized_repos
    )
    total_secrets_inherit = sum(
        r["security_posture"].get("secrets_inherit", 0) for r in initialized_repos
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "repositories_total": len(results),
            "initialized_total": len(initialized_repos),
            "uninitialized_total": len(results) - len(initialized_repos),
            "ready_total": sum(1 for r in initialized_repos if r["tier"] == "READY"),
            "partial_total": sum(1 for r in initialized_repos if r["tier"] == "PARTIAL"),
            "drift_total": sum(1 for r in initialized_repos if r["tier"] == "DRIFT"),
            "average_score": avg_score,
            "total_unpinned_actions": total_unpinned,
            "total_script_injections": total_injections,
            "total_secrets_inherit": total_secrets_inherit,
        },
        "repositories": results,
    }


def render_markdown_scorecard(report: dict[str, Any]) -> str:
    """Render a bilingual EN/AR Markdown scorecard with zero emojis."""
    s = report["summary"]
    lines: list[str] = [
        "# BrainSAIT Ecosystem Readiness Scorecard",
        "",
        "**بطاقة جاهزية منظومة BrainSAIT وفحص الانجراف المعياري**",
        "",
        "Automated governance, workflow adoption, PHI security posture, and research/API readiness audit "
        "across `Fadil369/B.I.Lab` and indexed BrainSAIT repositories.",
        "",
        "**ملخص بالعربية:** تقرير فحص آلي يقيس مدى التزام مستودعات BrainSAIT بمسارات العمل القياسية "
        "(`Fadil369/B.I.Lab@v1`) وتثبيت الإصدارات عبر بصمة SHA، وضوابط الأمان وحماية البيانات الصحية "
        "(`.phi-scan.json` و`SECURITY.md` ومنع حقن الأوامر في `run:`)، وحوكمة البحث العلمي وواجهات "
        "البرمجة وشهادات الثقة (`CITATION.cff` وOpenAPI/Postman وPKI/FHIR).",
        "",
        "## Fleet Summary / ملخص المنظومة",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Generated (UTC) | `{report['generated_at']}` |",
        f"| Repositories audited | `{s['repositories_total']}` (`{s['initialized_total']}` initialized, `{s['uninitialized_total']}` uninitialized) |",
        f"| Average readiness score | `{s['average_score']} / 100` |",
        f"| Tier distribution | `READY: {s['ready_total']}`, `PARTIAL: {s['partial_total']}`, `DRIFT: {s['drift_total']}` |",
        f"| Unpinned third-party actions | `{s['total_unpinned_actions']}` |",
        f"| Shell script-injection findings | `{s['total_script_injections']}` |",
        "",
        "## Repository Scorecard / جدول تقييم المستودعات",
        "",
        "| Repository | Role | Score | Tier | B.I.Lab @v1 | Unpinned Actions | Run Injection | Security & PHI | Research / API / Trust |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for repo in report["repositories"]:
        if not repo["initialized"]:
            lines.append(
                f"| `{repo['name']}` | `{repo['role']}` | `N/A` | `UNINITIALIZED` | `-` | `-` | `-` | `-` | `-` |"
            )
            continue
        wa = repo["workflow_adoption"]
        sp = repo["security_posture"]
        gv = repo["governance"]
        bilab_col = (
            f"defs:{wa['reusable_definitions']}"
            if repo["role"] == "control-plane"
            else f"v1:{wa['bilab_v1_calls']} / mutable:{wa['bilab_mutable_calls']}"
        )
        sec_col = (
            f"SEC:{'yes' if sp['has_security_md'] else 'no'}, "
            f"PHI:{'yes' if sp['has_phi_guardrail'] else 'no'}"
        )
        gov_col = (
            f"CFF:{'yes' if gv['has_citation_cff'] else 'no'}, "
            f"API:{'yes' if gv['has_api_governance'] else 'no'}, "
            f"PKI/FHIR:{'yes' if gv['has_trust_or_fhir'] else 'no'}"
        )
        lines.append(
            f"| `{repo['name']}` | `{repo['role']}` | `{repo['score']}/100` | `{repo['tier']}` | "
            f"`{bilab_col}` | `{wa['unpinned_actions']}` | `{sp['script_injections']}` | "
            f"`{sec_col}` | `{gov_col}` |"
        )

    lines.extend(["", "## Findings & Recommendations / الملاحظات والتوصيات", ""])
    any_notes = False
    for repo in report["repositories"]:
        if not repo["findings"] and not repo["recommendations"]:
            continue
        any_notes = True
        lines.append(f"### `{repo['name']}` (`{repo['tier']}`)")
        for finding in repo["findings"][:10]:
            lines.append(f"- Finding: `{finding}`")
        if len(repo["findings"]) > 10:
            lines.append(f"- Finding: `... and {len(repo['findings']) - 10} additional finding(s)`")
        for rec in repo["recommendations"]:
            lines.append(f"- Action: {rec}")
        lines.append("")

    if not any_notes:
        lines.append("All audited repositories meet every governance, security, and workflow standard.")
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="BrainSAIT Fleet Readiness Doctor: audit repositories and submodules for B.I.Lab alignment."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Root repository directory to audit (default: current directory).",
    )
    parser.add_argument(
        "--projects-dir",
        default="projects",
        help="Submodule directory relative to --root (set '' to disable submodule discovery).",
    )
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="Additional repository path to include in the audit (repeatable).",
    )
    parser.add_argument(
        "--skip-root",
        action="store_true",
        help="Audit only --projects-dir and --repo targets without auditing --root itself.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional path to write the JSON scorecard report.",
    )
    parser.add_argument(
        "--markdown",
        default="",
        help="Optional path to write the bilingual EN/AR Markdown scorecard.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Exit 1 if any initialized repository scores below this threshold (0-100).",
    )
    parser.add_argument(
        "--fail-on-security",
        action="store_true",
        help="Exit 1 if any initialized repository has unpinned actions, run: script injection, or secrets: inherit.",
    )

    args = parser.parse_args(argv)
    root_path = Path(args.root)
    if not root_path.is_dir():
        sys.stderr.write(f"ecosystem_audit: root directory does not exist: {root_path}\n")
        return 2

    report = audit_fleet(
        root_path,
        projects_dir=args.projects_dir,
        extra_repos=[Path(p) for p in args.repo],
        include_root=not args.skip_root,
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.markdown:
        md_path = Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_scorecard(report), encoding="utf-8")

    s = report["summary"]
    sys.stdout.write(
        f"ecosystem_audit: {s['repositories_total']} repo(s) "
        f"({s['initialized_total']} initialized, {s['uninitialized_total']} uninitialized) | "
        f"avg={s['average_score']}/100 | READY={s['ready_total']} PARTIAL={s['partial_total']} DRIFT={s['drift_total']} | "
        f"unpinned={s['total_unpinned_actions']} injections={s['total_script_injections']}\n"
    )
    for r in report["repositories"]:
        score_str = f"{r['score']}/100" if r["score"] is not None else "N/A"
        sys.stdout.write(f"  - {r['name']} [{r['role']}]: {r['tier']} ({score_str})\n")

    if args.fail_on_security and (
        s["total_unpinned_actions"] > 0
        or s["total_script_injections"] > 0
        or s["total_secrets_inherit"] > 0
    ):
        return 1

    if args.min_score > 0:
        for r in report["repositories"]:
            if r["initialized"] and r["score"] is not None and r["score"] < args.min_score:
                return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
