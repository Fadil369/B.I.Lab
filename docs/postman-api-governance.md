# Postman API Contract, Governance, MCP Testing & Agent AI-Readiness

Reusable GitHub Actions workflow and standard-library contract auditor for OpenAPI 3.0 / 3.1
specifications, Postman Collections (v2.1 JSON exports and Git-native v3 YAML directories), and
Model Context Protocol (MCP) server test suites across BrainSAIT repositories.

> **Scope note.** Automated contract readiness scoring, schema linting, behavioral test execution,
> and heuristic PHI/IBAN checks strengthen engineering hygiene and agent tool reliability. They do
> not by themselves constitute HIPAA, Saudi PDPL, SCFHS, or NPHIES certification. Statements marked
> **[guess]** indicate engineering assumptions not verified against an external regulatory spec.

**ملخص بالعربية:** إطار عمل قابل لإعادة الاستخدام في مستودعات BrainSAIT لفحص عقود الواجهات البرمجية
(`OpenAPI 3.x`) ومجموعات `Postman` بالإصدارين `v2.1` و`v3` (بما يشمل طلبات `HTTP` وخوادم `MCP`)،
وقياس جاهزيتها لوكلاء الذكاء الاصطناعي من 0 إلى 100 دون الحاجة إلى اتصال سحابي، مع التحقق من عدم
تسرب أرقام الهوية الوطنية أو الإقامة أو الآيبان السعودي أو الرموز السرية داخل الأمثلة، وتشغيل فحوص
الحوكمة والاختبارات السلوكية والنشر الآمن بعد الدمج عبر `Postman CLI`.

---

## Architecture & Gate Separation

Following Postman's CI integration and AI-readiness principles, `postman-api-ci.yml` keeps
contract readiness, structural/governance lint, behavioral HTTP/MCP execution, and post-merge
workspace publication in separate, distinguishable gates:

```mermaid
flowchart LR
  PR["Pull Request or Push"] --> Offline["contract-readiness (openapi_readiness.py)"]
  PR --> Gates["postman-gates (Postman CLI)"]
  Gates --> Lint["collection lint / spec lint"]
  Gates --> CloudReady["spec / collection ai-readiness"]
  Gates --> Run["collection run --output postman-runs"]
  Offline --> Gate["Postman API governance gate"]
  Gates --> Gate
  Offline --> Pub["workspace-publish (push only, never PR)"]
  Gates --> Pub
  Pub --> Gate
```

| File | Kind | Purpose |
|---|---|---|
| [`.github/workflows/postman-api-ci.yml`](../.github/workflows/postman-api-ci.yml) | Reusable (`workflow_call`) | Runs offline `contract-readiness`, Postman CLI lint/AI-readiness/HTTP+MCP collection runs, optional post-merge `workspace push`, and a unified branch-protection gate. |
| [`.github/workflows/api-readiness-tests.yml`](../.github/workflows/api-readiness-tests.yml) | Internal CI | Runs `test_openapi_readiness.py` across Python 3.10 and 3.13 plus `phi_scan.py --fail-on medium`. |
| [`script/api-readiness/openapi_readiness.py`](../script/api-readiness/openapi_readiness.py) | Stdlib Python CLI | Zero-dependency OpenAPI 3.x and Postman v2.1/v3 AI-readiness and healthcare governance auditor (`0-100` score + JSON and Markdown reports). |
| [`.agents/skills/bilab-api-governance/SKILL.md`](../.agents/skills/bilab-api-governance/SKILL.md) | Agent skill | Guides AI coding agents when authoring OpenAPI specs, Postman v3 collections, MCP tests, and CI callers. |
| [`examples/postman-api-governance.yml`](../examples/postman-api-governance.yml) | Example caller | Ready-to-copy caller workflow consuming `postman-api-ci.yml@v1`. |

---

## Quick start

Add `.github/workflows/api-governance.yml` to the calling repository (also available in
[`examples/postman-api-governance.yml`](../examples/postman-api-governance.yml)):

```yaml
name: API Governance

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  api-governance:
    uses: Fadil369/B.I.Lab/.github/workflows/postman-api-ci.yml@v1
    permissions:
      contents: read
    with:
      spec-path: openapi/service.openapi.yaml
      collection-path: postman/collections/service
      min-score: 80
      run-collection-tests: false
      publish-on-merge: false
    secrets:
      POSTMAN_API_KEY: ${{ secrets.POSTMAN_API_KEY }}
      tools-token: ${{ secrets.BILAB_READ_TOKEN }}
```

Require the single status check **Postman API governance gate** in branch protection rules.

---

## Reusable Workflow Reference (`postman-api-ci.yml`)

### Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `working-directory` | `string` | `"."` | Relative directory containing OpenAPI or Postman artifacts. |
| `spec-path` | `string` | `""` | Path (relative to `working-directory`) to an OpenAPI 3.x `.yaml`/`.yml`/`.json` spec (`""` skips spec gates). |
| `collection-path` | `string` | `""` | Path (relative to `working-directory`) to a Postman v2.1 JSON file or v3 directory (`""` skips collection gates). |
| `environment-path` | `string` | `""` | Optional Postman environment file or UID passed to `postman collection run -e`. |
| `globals-path` | `string` | `""` | Optional Postman globals file passed to `postman collection run -g`. |
| `workspace-id` | `string` | `""` | Optional Postman Workspace ID for `postman spec lint --workspace-id` and `postman workspace lint`. |
| `min-score` | `number` | `80` | Minimum passing AI-readiness score (`0` to `100`). |
| `run-offline-readiness` | `boolean` | `true` | Run `openapi_readiness.py` (requires no `POSTMAN_API_KEY`). |
| `run-postman-lint` | `boolean` | `true` | Run structural and governance lint via Postman CLI. |
| `run-postman-ai-readiness` | `boolean` | `true` | Run `postman spec/collection ai-readiness --min-score` when authenticated and supported by the CLI. |
| `run-collection-tests` | `boolean` | `true` | Execute `postman collection run` against an isolated target or mock server when `collection-path` is set. |
| `allow-stdio-mcp` | `boolean` | `false` | Pass `--allow-stdio` to `postman collection run` for trusted local stdio MCP requests. |
| `install-dependencies` | `boolean` | `false` | Run `postman dependency install` prior to `postman collection run`. |
| `target-base-url` | `string` | `""` | Optional target URL injected as `--env-var base_url=<url>`. |
| `publish-on-merge` | `boolean` | `false` | Run `postman workspace push -y` on `push` events after gates succeed (never runs on PRs). |
| `node-version` | `string` | `"24"` | Node.js version used to install `postman-cli`. |
| `postman-cli-version` | `string` | `"latest"` | npm dist-tag or exact version for `postman-cli`. |
| `artifact-retention-days` | `number` | `30` | Retention days for `api-readiness-report` and `postman-runs` artifacts. |
| `artifact-suffix` | `string` | `""` | Optional suffix for artifact names when invoking the workflow multiple times in one run. |
| `tools-ref` | `string` | `"v1"` | Git ref of `Fadil369/B.I.Lab` to check out `script/api-readiness` from. |

### Secrets

| Secret | Required | Purpose |
|---|---|---|
| `POSTMAN_API_KEY` | optional | Enables `postman login --with-api-key` for workspace governance lint, hosted `ai-readiness`, workspace run uploads, and post-merge `workspace push`. Without it, offline `contract-readiness`, local `collection lint`, and local `collection run` still execute. |
| `MCP_BEARER_TOKEN` | optional | Passed via `--env-var token=...` and `--env-var MCP_TOKEN=...` for authenticated HTTP or SSE MCP test runs without storing credentials in Git. |
| `tools-token` | optional | Token with `contents: read` on `Fadil369/B.I.Lab` (only needed while `B.I.Lab` is private). |

---

## Offline AI-Readiness & Healthcare Governance (`openapi_readiness.py`)

`script/api-readiness/openapi_readiness.py` uses only the Python 3.10+ standard library (including
a deterministic YAML 1.2 subset parser) so every pull request gets an immediate `0-100` score and
bucket (`Limited`: `0-44`, `Fair`: `45-64`, `Good`: `65-84`, `Excellent`: `85-100`) even on forked
PRs or environments without `POSTMAN_API_KEY`.

### Scoring pillars & rules

| Pillar (25 pts each) | Rules | What is measured |
|---|---|---|
| 1. Operation discoverability | `AIR000`, `AIR001`, `AIR002` | Non-empty paths/requests, unique `operationId` or request `name`, and >= 20 chars of `summary`/`description` (>= 15 chars per Postman request) plus API-level context. |
| 2. Input determinism | `AIR003`, `AIR004`, `AIR005` | Explicit parameter and `requestBody` schema types (with local `#/components/...` `$ref` resolution), valid JSON/MCP request envelopes, and concrete synthetic examples. |
| 3. Error recovery guidance | `AIR006`, `AIR007`, `AIR008`, `AIR012` | Explicit `4xx` client error responses, `429` / `5xx` retryable responses, structured error schemas (`application/problem+json`, FHIR `OperationOutcome`, or `{code, message, details}`), and `isError` assertions on MCP `tools/call` requests. |
| 4. Auth & Healthcare safety | `AIR009`, `AIR010`, `AIR011` | Declared `components.securitySchemes` + `security` binding (or collection `auth`), `https://` transport, FHIR/JSON media types, zero hardcoded live bearer/API keys, and zero unmasked Luhn-valid Saudi National ID (`1xxxxxxxxx` **[guess: Luhn mod-10]**), Iqama (`2xxxxxxxxx`), or non-zero Saudi IBAN (`SA\d{22}`). |

Any unmasked PHI or hardcoded credential violation (`AIR011`) masks the matched value in output
(`SA********************34`), drops the `auth_and_healthcare_safety` pillar to `0/25`, and forces a
nonzero exit code (`1`) regardless of `--min-score`.

### Local CLI usage

```bash
python3 script/api-readiness/openapi_readiness.py \
  --spec openapi/bpr-hub-api.openapi.yaml \
  --collection postman/bpr-hub.postman_collection.json \
  --min-score 80 \
  --output api-readiness-report.json
```

Exit codes: `0` = passed, `1` = score below `--min-score` or safety violation, `2` = CLI/parse error.

---

## Git-Native Postman v3 & MCP Testing Notes

1. **Local v3 collection reporters:** Running a Git-native v3 directory under `postman/collections/`
   supports only the `cli` reporter (`-r junit` or `-r html` exits `1` without executing requests).
   `postman-api-ci.yml` detects `--output` support and passes `-r cli --output postman-runs`,
   uploading the generated YAML run summary and per-request execution logs as the `postman-runs`
   workflow artifact.
2. **MCP `tools/call` assertions:** Unlike one-shot `postman mcp tools call`, `postman collection run`
   does not fail a run automatically when an MCP tool returns `result.isError: true`. Every saved
   `mcp-request` executing `tools/call` must assert `pm.expect(pm.response.result.isError).to.not.equal(true)`
   inside its `afterResponse` script (`AIR012`).
3. **Safe workspace publication:** `workspace-publish` runs `postman workspace push -y` only when
   `publish-on-merge: true` and `github.event_name == 'push'`, after `contract-readiness` and
   `postman-gates` pass. It uses Postman's default create/update strategy and never enables
   `--push-strategy force-sync`, avoiding accidental deletion of workspace entities managed elsewhere.
4. **Synthetic healthcare fixtures only:** Use `SA0000000000000000000000` for synthetic Saudi IBANs,
   `1000000000` for placeholder 10-digit IDs, `0500000000` for mobile numbers, and `@example.org` /
   `@example.com` addresses in OpenAPI and Postman examples.
