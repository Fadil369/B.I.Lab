---
name: bilab-api-governance
description: Author, audit, and wire OpenAPI 3.x contracts, Postman v2.1/v3 collections, MCP tool tests, and Agent AI-Readiness CI gates across BrainSAIT repositories using Fadil369/B.I.Lab. Use when adding or reviewing REST, FHIR R4, NPHIES, or MCP server contracts, improving AI-readiness scores, or configuring postman-api-ci.yml@v1.
---

# BrainSAIT API Governance, MCP Testing & Agent AI-Readiness

**ملخص بالعربية:** مهارة موحدة لحوكمة عقود الواجهات البرمجية (OpenAPI 3.x ومجموعات Postman v2.1/v3 واختبارات خوادم MCP) وقياس جاهزيتها لوكلاء الذكاء الاصطناعي مع ضمان خلو الأمثلة من البيانات الصحية المحمية أو الهوية الوطنية أو الإقامة أو رقم الآيبان السعودي غير المقنّع.

## When to use

- Designing or reviewing an OpenAPI 3.0 / 3.1 contract (`openapi/*.openapi.yaml`) for a BrainSAIT service, mobile SDK (`:core-fhir`), or web portal.
- Authoring or linting Postman v2.1 JSON exports or Git-native Postman v3 collections (`postman/collections/<name>/`), including HTTP and MCP (`$kind: mcp-request`) workflows.
- Enforcing deterministic AI-readiness thresholds (`--min-score 80`) and KSA healthcare safety rules locally or in GitHub Actions via `Fadil369/B.I.Lab/.github/workflows/postman-api-ci.yml@v1`.

## Core workflow

1. **Audit offline first (zero cloud credentials required):**
   ```bash
   python3 script/api-readiness/openapi_readiness.py \
     --spec openapi/service.openapi.yaml \
     --collection postman/collections/service \
     --min-score 80 \
     --output api-readiness-report.json
   ```
   Confirm `overall_score >= 80` (`Good` or `Excellent`), `confidence: high`, and `phi_violations: []`.

2. **Close contract gaps across the four 25-point governance pillars:**
   - **Discoverability (`AIR001`-`AIR002`, 25 pts):** Give every OpenAPI operation a unique `operationId` and >= 20 characters of `summary`/`description` explaining when an agent should select the operation and what side effects it has. Give every Postman request a unique `name` and >= 15 characters of `description`.
   - **Input determinism (`AIR003`-`AIR005`, 25 pts):** Declare explicit `schema.type` (or `enum`/`oneOf`/`$ref`) on every parameter and `requestBody`, and include concrete synthetic examples (`PRAC-0001`, `clinician@example.org`, `0500000000`, `SA0000000000000000000000`). Quote `{{variables}}` in Postman v3 YAML (`url: '{{base_url}}/v1/practitioners'`).
   - **Error recovery (`AIR006`-`AIR008`, `AIR012`, 25 pts):** Document explicit `4xx` client errors, `429` rate limits, and `5xx`/`default` server failures using structured schemas (`application/problem+json`, FHIR `OperationOutcome`, or `{code, message, details}`). In Postman collections, save `4xx`/`5xx` example responses or `pm.test` error assertions.
   - **Auth & Healthcare safety (`AIR009`-`AIR011`, 25 pts):** Bind `components.securitySchemes` via `security` (or `security: []` on intentionally public read-only endpoints), enforce `https://` server URLs, never commit live tokens (`Bearer ...`, `PMAK-...`), and keep zero unmasked Luhn-valid Saudi National IDs (`1xxxxxxxxx`), Iqamas (`2xxxxxxxxx`), or non-zero Saudi IBANs (`SA\d{22}`) in examples.

3. **Author MCP requests safely (`mcp-testing` & `collection-schema-v3` rules):**
   - Each `*.request.yaml` with `$kind: mcp-request` requires `transport: sse` (`url` + `headers`) or `transport: stdio` (`command` + `env`).
   - `postman collection run` does **not** fail automatically when an MCP `tools/call` returns `isError: true`; always assert `pm.expect(pm.response.result.isError).to.not.equal(true)` in `afterResponse` (`AIR012`).
   - Assert `tools/list`, `prompts/list`, and `resources/list` inside `afterConnect`, not `afterResponse`.
   - Local v3 collections under `postman/collections/` support only the `cli` reporter (`-r junit` or `-r html` exits 1 before running); persist results with `--output postman-runs`.

4. **Separate CI gates in `.github/workflows/` (`ci-integration` rules):**
   - Call `Fadil369/B.I.Lab/.github/workflows/postman-api-ci.yml@v1` (see `examples/postman-api-governance.yml`).
   - Keep offline contract readiness (`contract-readiness`), Postman CLI lint/readiness/behavioral tests (`postman-gates`), and post-merge workspace synchronization (`workspace-publish`) separate so failures pinpoint contract quality vs runtime behavior.
   - Enable `publish-on-merge: true` only when `push` to `main` should update the shared Postman workspace (`postman workspace push -y` with default create/update strategy, never on pull requests and never `force-sync` without explicit deletion review).

5. **Run repository PHI scan before committing:**
   ```bash
   python3 script/phi-scan/phi_scan.py --root . --fail-on medium
   ```
