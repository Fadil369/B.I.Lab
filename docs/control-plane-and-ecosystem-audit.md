# Control-Plane Convention Guardrail & Fleet Readiness Doctor

Standard-library control-plane enforcement (`script/guard_workflows.py`) and cross-repository
ecosystem drift auditing (`script/ecosystem-audit/ecosystem_audit.py`) for `Fadil369/B.I.Lab` and
indexed BrainSAIT repositories.

**ملخص بالعربية:** أدوات الحوكمة المركزية وفحص جاهزية المنظومة لمكتبة `Fadil369/B.I.Lab` باستخدام
مكتبة بايثون القياسية فقط دون اعتماديات خارجية: تتحقق أداة `guard_workflows.py` من التزام جميع
مسارات العمل بتثبيت معرّفات SHA بطول 40 محرفاً وتعليقات الإصدار وأذونات القراءة فقط ومنع
`secrets: inherit`، بينما تفحص أداة `ecosystem_audit.py` مستودعات BrainSAIT الفرعية في `projects/`
لإصدار بطاقة جاهزية ثنائية اللغة (JSON وMarkdown) ترصد تبنّي `@v1` وضوابط الأمان وحماية البيانات
الصحية وحوكمة البحث العلمي وواجهات البرمجة وشهادات الثقة.

---

## Components

| Path | Kind | Purpose |
| --- | --- | --- |
| [`script/guard_workflows.py`](../script/guard_workflows.py) | Stdlib CLI | Validates reusable and caller workflows against `CLAUDE.md` conventions; resolves and remediates Dependabot tag bumps to 40-char commit SHAs. |
| [`script/test_guard_workflows.py`](../script/test_guard_workflows.py) | Unit tests | Synthetic fixture test suite covering all 7 convention checks, tag detection, and SHA remediation. |
| [`.github/workflows/dependabot-sha-pin.yml`](../.github/workflows/dependabot-sha-pin.yml) | Internal CI | Runs on `dependabot/**` pull requests and `workflow_dispatch` to block unpinned tag bumps and print exact SHA replacements in `$GITHUB_STEP_SUMMARY`. |
| [`script/ecosystem-audit/ecosystem_audit.py`](../script/ecosystem-audit/ecosystem_audit.py) | Stdlib CLI | Audits `B.I.Lab` and `projects/*` submodules across workflow adoption, security/PHI posture, and research/API/PKI governance. |
| [`script/ecosystem-audit/test_ecosystem_audit.py`](../script/ecosystem-audit/test_ecosystem_audit.py) | Unit tests | Unit test suite covering aligned repos, drifting repos, uninitialized submodules, and bilingual zero-emoji scorecard rendering. |
| [`.github/workflows/ecosystem-drift-check.yml`](../.github/workflows/ecosystem-drift-check.yml) | Internal CI | Weekly scheduled (`0 6 * * 1`) and `workflow_dispatch` fleet drift audit uploading JSON and bilingual Markdown scorecard artifacts. |

---

## 1. Control-Plane Guardrail (`script/guard_workflows.py`)

`guard_workflows.py` enforces seven repository conventions across `.github/workflows/*.yml` and
`examples/*.yml`:

1. Reusable workflows (`on: workflow_call`) start with `# BrainSAIT reusable workflow: <summary>`.
2. Every external `uses:` is pinned to a 40-character hexadecimal commit SHA (or `docker://...@sha256:<64-hex>`), while `./...` and `Fadil369/B.I.Lab/...` references are permitted.
3. Reusable workflows declare top-level `permissions: contents: read` only, granting broader scopes per job.
4. Every `actions/checkout` step sets `persist-credentials: false` (exemptions: `release-tag-sync.yml`, and `claude-code.yml` `[guess]`).
5. `secrets: inherit` is forbidden everywhere.
6. Every `workflow_call` input is typed, `kebab-case`, and defines a `default:` unless marked `required: true`.
7. Every SHA-pinned third-party action carries a trailing version comment (`# vX.Y.Z`).

### CLI usage

```sh
# Validate all workflows and example callers (run in CI and script/ci-local.sh)
python3 script/guard_workflows.py check --include-examples

# Detect unpinned tag references without modifying files (exit 1 if any found)
python3 script/guard_workflows.py fix --check --include-examples

# Resolve specific tag references to 40-char commit SHAs via git ls-remote
python3 script/guard_workflows.py resolve "actions/checkout@v7.0.1"

# Auto-remediate tag-based uses: in place and optionally commit
python3 script/guard_workflows.py fix --include-examples --commit
```

---

## 2. Fleet Readiness Doctor (`script/ecosystem-audit/ecosystem_audit.py`)

`ecosystem_audit.py` inspects the control-plane checkout and `projects/*` submodules (plus any
explicit `--repo` path) and computes a deterministic 0-100 readiness score across three pillars:

- **Workflow Adoption (40 points):** presence of `.github/workflows/`, adoption of
  `Fadil369/B.I.Lab/.github/workflows/*@v1` (flagging mutable `@main` references), and 40-char SHA
  pinning on third-party actions.
- **Security & PHI Posture (35 points):** zero `${{ ... }}` interpolation inside `run:` blocks and
  `wrangler-action` commands, zero `secrets: inherit`, `persist-credentials: false` on checkouts,
  `SECURITY.md` presence, and `.phi-scan.json` / `healthcare-security-scan.yml` coverage.
- **Research, API & Trust Governance (25 points):** `CITATION.cff` metadata, OpenAPI / Postman
  contract presence, and X.509 PKI (`trust/*.pem`) or synthetic FHIR R4 / BPR governance artifacts.

### Readiness tiers

- `READY` (`80-100`): aligned with BrainSAIT workflow, security, and governance baselines.
- `PARTIAL` (`50-79`): partially migrated; actionable recommendations listed per repository.
- `DRIFT` (`0-49`): inline unpinned workflows, shell-injection patterns, or missing core security guardrails.
- `UNINITIALIZED`: submodule pointer registered in `.gitmodules` whose working tree is not checked out locally.

### CLI usage

```sh
python3 script/ecosystem-audit/ecosystem_audit.py \
  --root . \
  --projects-dir projects \
  --output /tmp/ecosystem-audit-report.json \
  --markdown /tmp/ecosystem-scorecard.md
```
