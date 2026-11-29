"""Unit tests for script/api-readiness/openapi_readiness.py.

All test data is synthetic and constructed dynamically at runtime so repository
PHI scans remain 100% clean.

Run: python3 -m unittest -v script/api-readiness/test_openapi_readiness.py
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "openapi_readiness.py"
_SPEC = importlib.util.spec_from_file_location("openapi_readiness", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
oar = importlib.util.module_from_spec(_SPEC)
sys.modules["openapi_readiness"] = oar
_SPEC.loader.exec_module(oar)


def _make_luhn(prefix9: str) -> str:
    for d in "0123456789":
        candidate = prefix9 + d
        if oar.luhn_valid(candidate):
            return candidate
    raise AssertionError("unreachable")


# Constructed dynamically so static source files never carry PHI-shaped literals.
SYN_SAUDI_NID = _make_luhn("108273645")
SYN_IQAMA = _make_luhn("239184756")
SYN_IBAN = "SA" + "44" + "20000001234567891234"
SAFE_IBAN_PLACEHOLDER = "SA" + ("0" * 22)


EXCELLENT_OPENAPI_YAML = """\
openapi: 3.1.0
info:
  title: Synthetic BPR Provider Verification API
  version: 1.0.0
  description: >-
    Synthetic healthcare provider lookup and FHIR R4 verification endpoints
    designed for deterministic AI agent tool use.
servers:
  - url: https://api.example.org/v1
security:
  - bearerAuth: []
paths:
  /practitioners/{practitionerId}:
    get:
      operationId: getPractitionerById
      summary: Fetch a synthetic provider trust record by opaque practitioner identifier
      description: Returns a FHIR-aligned practitioner summary with X.509 trust status.
      parameters:
        - name: practitionerId
          in: path
          required: true
          schema:
            type: string
          example: PRAC-0001
      responses:
        '200':
          description: Practitioner trust record found
          content:
            application/fhir+json:
              schema:
                $ref: '#/components/schemas/PractitionerRecord'
              example:
                resourceType: Practitioner
                id: PRAC-0001
                trustStatus: NOT_ASSESSED
                payoutIban: SA0000000000000000000000
        '404':
          description: Practitioner record was not found
          content:
            application/problem+json:
              schema:
                $ref: '#/components/schemas/ProblemDetails'
        '429':
          description: Rate limit exceeded; honour Retry-After header before retrying
          content:
            application/problem+json:
              schema:
                $ref: '#/components/schemas/ProblemDetails'
        '503':
          description: Upstream registry temporarily unavailable
          content:
            application/problem+json:
              schema:
                $ref: '#/components/schemas/ProblemDetails'
  /practitioners/verify:
    post:
      operationId: verifyPractitionerCredential
      summary: Validate a synthetic signed clinician credential bundle
      description: Verifies certificate chain and returns neutral governance status.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [bundleId, issuer]
              properties:
                bundleId:
                  type: string
                  example: BUNDLE-0001
                issuer:
                  type: string
                  example: CN=BrainSAIT Synthetic Root CA
            example:
              bundleId: BUNDLE-0001
              issuer: CN=BrainSAIT Synthetic Root CA
      responses:
        '200':
          description: Verification completed deterministically
          content:
            application/json:
              schema:
                type: object
                properties:
                  verified:
                    type: boolean
              example:
                verified: true
        '400':
          description: Malformed credential payload
          content:
            application/problem+json:
              schema:
                $ref: '#/components/schemas/ProblemDetails'
        '500':
          description: Internal verification failure
          content:
            application/problem+json:
              schema:
                $ref: '#/components/schemas/ProblemDetails'
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    PractitionerRecord:
      type: object
      properties:
        resourceType:
          type: string
        id:
          type: string
        trustStatus:
          type: string
        payoutIban:
          type: string
    ProblemDetails:
      type: object
      required: [code, message]
      properties:
        code:
          type: string
        message:
          type: string
        details:
          type: string
"""


WEAK_OPENAPI_YAML = """\
openapi: 3.0.3
info:
  title: Minimal Unannotated API
  version: 0.1.0
servers:
  - url: http://insecure.example.org/api
paths:
  /items:
    post:
      parameters:
        - name: filter
          in: query
      requestBody:
        content:
          application/json:
            schema: {}
      responses:
        '200':
          description: ok
"""


class TestYamlSubsetParser(unittest.TestCase):
    def test_parses_block_scalars_flow_maps_and_sequences(self) -> None:
        doc = oar.parse_yaml_subset(EXCELLENT_OPENAPI_YAML)
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertIn("deterministic AI agent tool use", doc["info"]["description"])
        self.assertEqual(doc["servers"][0]["url"], "https://api.example.org/v1")
        post_op = doc["paths"]["/practitioners/verify"]["post"]
        req_schema = post_op["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(req_schema["required"], ["bundleId", "issuer"])

    def test_rejects_malformed_yaml_mapping_line(self) -> None:
        bad_yaml = "openapi: 3.1.0\ninfo:\n  invalid_line_without_colon\n  title: Test\n"
        with self.assertRaises(oar.ContractParseError):
            oar.parse_yaml_subset(bad_yaml)


class TestOpenApiReadiness(unittest.TestCase):
    def test_excellent_spec_scores_high_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "bpr.openapi.yaml"
            spec_path.write_text(EXCELLENT_OPENAPI_YAML, encoding="utf-8")
            audit = oar.audit_openapi_spec(spec_path, min_score=85)
            self.assertTrue(audit.passed)
            self.assertGreaterEqual(audit.score, 90)
            self.assertEqual(audit.bucket, "Excellent")
            self.assertEqual(audit.confidence, "high")
            self.assertEqual(audit.phi_violations, [])
            self.assertEqual(audit.operation_count, 2)

    def test_weak_spec_identifies_discoverability_determinism_error_and_auth_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "weak.openapi.yaml"
            spec_path.write_text(WEAK_OPENAPI_YAML, encoding="utf-8")
            audit = oar.audit_openapi_spec(spec_path, min_score=80)
            self.assertFalse(audit.passed)
            self.assertLess(audit.score, 45)
            self.assertEqual(audit.bucket, "Limited")
            rules = {g.rule for g in audit.gaps}
            self.assertIn("AIR001", rules)  # missing operationId
            self.assertIn("AIR002", rules)  # missing summary/description
            self.assertIn("AIR003", rules)  # untyped parameter
            self.assertIn("AIR004", rules)  # untyped requestBody
            self.assertIn("AIR006", rules)  # missing 4xx
            self.assertIn("AIR008", rules)  # missing structured error schema
            self.assertIn("AIR009", rules)  # missing securitySchemes
            self.assertIn("AIR010", rules)  # plaintext http:// server

    def test_unmasked_saudi_nid_iqama_or_iban_fails_safety_and_masks_output(self) -> None:
        leaked_yaml = EXCELLENT_OPENAPI_YAML.replace(
            SAFE_IBAN_PLACEHOLDER, f"{SYN_IBAN} / {SYN_SAUDI_NID} / {SYN_IQAMA}"
        )
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "leaked.openapi.yaml"
            spec_path.write_text(leaked_yaml, encoding="utf-8")
            # Even with min_score=10, unmasked PHI violations MUST fail the gate!
            audit = oar.audit_openapi_spec(spec_path, min_score=10)
            self.assertFalse(audit.passed)
            self.assertEqual(audit.dimensions["auth_and_healthcare_safety"]["score"], 0)
            kinds = {v.kind for v in audit.phi_violations}
            self.assertIn("saudi-iban", kinds)
            self.assertIn("saudi-national-id-or-iqama", kinds)
            serialized = json.dumps(audit.to_dict())
            self.assertNotIn(SYN_SAUDI_NID, serialized)
            self.assertNotIn(SYN_IQAMA, serialized)
            self.assertNotIn(SYN_IBAN, serialized)


class TestPostmanCollectionReadiness(unittest.TestCase):
    def test_postman_v21_collection_audit(self) -> None:
        collection_v21 = {
            "info": {
                "name": "BPR Hub API Collection",
                "description": "Runnable HTTP contract checks for the BrainSAIT Provider Registry Hub.",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
            },
            "auth": {
                "type": "bearer",
                "bearer": [{"key": "token", "value": "{{API_TOKEN}}", "type": "string"}],
            },
            "item": [
                {
                    "name": "Get Android Release Manifest",
                    "request": {
                        "method": "GET",
                        "url": {"raw": "{{base_url}}/bpr-android-releases.json"},
                        "description": "Fetches signed release APK SHA-256 digests and version metadata.",
                    },
                    "response": [
                        {"name": "200 OK", "code": 200, "body": '{"suite":"brainsait-clinical-android"}'},
                        {"name": "404 Not Found", "code": 404, "body": '{"code":"NOT_FOUND","message":"Missing"}'},
                    ],
                    "event": [
                        {
                            "listen": "test",
                            "script": {
                                "type": "text/javascript",
                                "exec": [
                                    "pm.test('status 200', () => pm.response.to.have.status(200));",
                                ],
                            },
                        }
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            col_path = Path(tmp) / "bpr-hub.postman_collection.json"
            col_path.write_text(json.dumps(collection_v21), encoding="utf-8")
            audit = oar.audit_postman_collection(col_path, min_score=80)
            self.assertTrue(audit.passed)
            self.assertGreaterEqual(audit.score, 90)
            self.assertEqual(audit.version, "2.1")

    def test_postman_v3_directory_with_http_and_mcp_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            col_dir = Path(tmp) / "postman" / "collections" / "clinical-mcp"
            (col_dir / ".resources" / "get-status.resources" / "examples").mkdir(parents=True)

            (col_dir / ".resources" / "definition.yaml").write_text(
                "$kind: collection\n"
                "name: Clinical Assistant HTTP and MCP Suite\n"
                "description: Git-native Postman v3 collection covering HTTP and MCP tool contracts.\n"
                "auth:\n"
                "  type: bearer\n"
                "  credentials:\n"
                "    - key: token\n"
                "      value: '{{TOKEN}}'\n",
                encoding="utf-8",
            )

            (col_dir / "get-status.request.yaml").write_text(
                "$kind: http-request\n"
                "method: GET\n"
                "url: '{{base_url}}/health'\n"
                "description: Checks clinical assistant service readiness and FHIR profile version.\n"
                "order: 1000\n"
                "scripts:\n"
                "  - type: afterResponse\n"
                "    language: text/javascript\n"
                "    code: |-\n"
                "      pm.test('200 OK', () => pm.response.to.have.status(200));\n",
                encoding="utf-8",
            )

            (col_dir / ".resources" / "get-status.resources" / "examples" / "503.example.yaml").write_text(
                "$kind: http-example\n"
                "name: 503 Unavailable\n"
                "response:\n"
                "  statusCode: 503\n"
                "  statusText: Service Unavailable\n"
                "  body:\n"
                "    type: json\n"
                "    content: '{\"code\":\"UNAVAILABLE\",\"message\":\"Retry after 5s\"}'\n",
                encoding="utf-8",
            )

            # MCP request WITH isError check -> should score high
            (col_dir / "call-fhir-lookup.request.yaml").write_text(
                "$kind: mcp-request\n"
                "transport: sse\n"
                "url: '{{mcp_url}}/sse'\n"
                "description: Invokes lookup_practitioner MCP tool with synthetic ID and checks isError.\n"
                "message: |-\n"
                '  {"method": "tools/call", "params": {"name": "lookup_practitioner", "arguments": {"id": "PRAC-1"}}}\n'
                "scripts:\n"
                "  - type: afterResponse\n"
                "    language: text/javascript\n"
                "    code: |-\n"
                "      pm.test('tool succeeded without error', () => {\n"
                "        pm.expect(pm.response.result.isError).to.not.equal(true);\n"
                "      });\n"
                "order: 2000\n",
                encoding="utf-8",
            )

            audit = oar.audit_postman_collection(col_dir, min_score=85)
            self.assertTrue(audit.passed)
            self.assertEqual(audit.version, "3.0")
            self.assertEqual(audit.operation_count, 2)
            self.assertGreaterEqual(audit.score, 90)

            # Now remove isError assertion from MCP tools/call -> AIR012 gap should be flagged!
            (col_dir / "call-fhir-lookup.request.yaml").write_text(
                "$kind: mcp-request\n"
                "transport: sse\n"
                "url: '{{mcp_url}}/sse'\n"
                "description: Invokes lookup_practitioner MCP tool without checking tool isError.\n"
                "message: |-\n"
                '  {"method": "tools/call", "params": {"name": "lookup_practitioner", "arguments": {"id": "PRAC-1"}}}\n'
                "scripts:\n"
                "  - type: afterResponse\n"
                "    language: text/javascript\n"
                "    code: |-\n"
                "      pm.test('has result object', () => pm.expect(pm.response.result).to.be.an('object'));\n"
                "order: 2000\n",
                encoding="utf-8",
            )
            audit_missing_is_error = oar.audit_postman_collection(col_dir, min_score=85)
            self.assertIn("AIR012", {g.rule for g in audit_missing_is_error.gaps})


class TestCliEndToEnd(unittest.TestCase):
    def test_cli_writes_json_and_markdown_summary_and_returns_expected_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = root / "api.openapi.yaml"
            spec.write_text(EXCELLENT_OPENAPI_YAML, encoding="utf-8")
            report_json = root / "out" / "api-readiness-report.json"
            summary_md = root / "out" / "summary.md"

            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                rc = oar.main(
                    [
                        "--spec",
                        str(spec),
                        "--min-score",
                        "85",
                        "--output",
                        str(report_json),
                        "--markdown-summary",
                        str(summary_md),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("[PASS]", buf_out.getvalue())
            loaded = json.loads(report_json.read_text(encoding="utf-8"))
            self.assertTrue(loaded["passed"])
            self.assertGreaterEqual(loaded["overall_score"], 90)
            md_text = summary_md.read_text(encoding="utf-8")
            self.assertIn("BrainSAIT API AI-Readiness & Governance Report", md_text)

            # Failing threshold returns exit code 1
            weak_spec = root / "weak.openapi.yaml"
            weak_spec.write_text(WEAK_OPENAPI_YAML, encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc_fail = oar.main(["--spec", str(weak_spec), "--min-score", "80"])
            self.assertEqual(rc_fail, 1)

            # Missing arguments returns exit code 2
            with redirect_stderr(io.StringIO()):
                rc_usage = oar.main([])
            self.assertEqual(rc_usage, 2)


if __name__ == "__main__":
    unittest.main()
