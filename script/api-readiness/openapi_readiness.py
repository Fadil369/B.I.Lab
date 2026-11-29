#!/usr/bin/env python3
"""Deterministic Agent AI-Readiness & Healthcare API Governance auditor.

Audits OpenAPI 3.0 / 3.1 specifications (JSON or YAML subset) and Postman
Collections (v2.1 JSON exports and Git-native v3 YAML directories, including
HTTP and MCP requests) using only the Python 3.10+ standard library.

Four 25-point governance pillars (0-100 total score):
  1. Operation discoverability (25): unique operationId / request identity and
     clear summary/description context for AI tool selection.
  2. Input determinism (25): typed parameter and requestBody schemas (or valid
     MCP JSON-RPC envelopes) plus concrete synthetic examples.
  3. Error recovery guidance (25): explicit 4xx, 429, and 5xx error responses
     with structured error schemas or saved error examples so agents recover
     deterministically instead of guessing.
  4. Auth & Healthcare safety (25): declared securitySchemes / collection auth,
     FHIR / JSON media types, HTTPS transport, hardcoded-token prevention, and
     zero unmasked Saudi National ID / Iqama / IBAN values in examples.

Usage:
  python3 script/api-readiness/openapi_readiness.py \\
    --spec openapi/service.openapi.yaml \\
    --collection postman/collections/service \\
    --min-score 80 \\
    --output api-readiness-report.json

Exit codes:
  0  Every audited artifact meets --min-score with zero healthcare safety violations
  1  At least one artifact scored below --min-score or triggered a PHI/secret violation
  2  CLI usage error, missing path, or unparseable contract artifact

Examples (synthetic only):
  >>> score_to_bucket(92)
  'Excellent'
  >>> score_to_bucket(75)
  'Good'
  >>> mask_sensitive("SA0000000000000000000000")
  'SA********************00'
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING_METHODS = {"post", "put", "patch"}
JSON_LIKE_MEDIA_RE = re.compile(
    r"(?i)^application/(?:json|fhir\+json|problem\+json|[a-z0-9.+-]+\+json)(?:\s*;.*)?$"
)

# Saudi National ID (1xxxxxxxxx) or Iqama (2xxxxxxxxx), 10 digits passing Luhn.
SAUDI_ID_RE = re.compile(r"(?<![\d.])([12]\d{9})(?![\d.])")
# Saudi IBAN: SA + 22 digits (compact or grouped in 4s).
SA_IBAN_RE = re.compile(r"(?<![A-Za-z0-9])(SA\d{2}(?:[\s-]?\d{4}){5})(?![A-Za-z0-9])")
# Likely live bearer / API key literals in auth or example headers (excluding {{var}}).
LIVE_TOKEN_RE = re.compile(
    r"(?i)\b(?:Bearer\s+(?!\{\{|\$\{|<|REDACTED|SYNTHETIC|EXAMPLE|test[-_]|mock[-_]|dummy)"
    r"[A-Za-z0-9._~+/=-]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|PMAK-[A-Za-z0-9-]{20,})"
)
TEMPLATE_VAR_RE = re.compile(r"\{\{[^{}]+\}\}")
STRUCTURED_ERROR_KEYS = {
    "error",
    "errors",
    "code",
    "status",
    "title",
    "detail",
    "details",
    "message",
    "issue",
    "diagnostics",
    "resourceType",
    "retryAfter",
    "retry_after",
}


# ---------------------------------------------------------------------------
# Helpers: masking, Luhn, buckets
# ---------------------------------------------------------------------------

def luhn_valid(number: str) -> bool:
    """Return True if ``number`` (digits only) satisfies Luhn mod-10."""
    if not number.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(number)):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def is_repetitive_digits(digits: str) -> bool:
    """Return True for synthetic placeholders such as 1000000000 or 2222222222."""
    core = digits[-8:] if len(digits) >= 8 else digits
    return len(set(core)) <= 2


def mask_sensitive(value: str) -> str:
    """Mask sensitive values so console output and JSON reports never leak PHI."""
    cleaned = value.strip()
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    return cleaned[:2] + "*" * (len(cleaned) - 4) + cleaned[-2:]


def score_to_bucket(score: int | float) -> str:
    """Map a 0-100 readiness score to Postman-aligned readiness buckets."""
    if score >= 85:
        return "Excellent"
    if score >= 65:
        return "Good"
    if score >= 45:
        return "Fair"
    return "Limited"


# ---------------------------------------------------------------------------
# Zero-dependency YAML 1.2 subset + JSON parser
# ---------------------------------------------------------------------------

class ContractParseError(ValueError):
    """Raised when an OpenAPI or Postman YAML/JSON file cannot be parsed."""


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_brace = 0
    depth_bracket = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if not in_single and not in_double:
            if ch == "{":
                depth_brace += 1
            elif ch == "}":
                depth_brace = max(0, depth_brace - 1)
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]":
                depth_bracket = max(0, depth_bracket - 1)
            elif ch == sep and depth_brace == 0 and depth_bracket == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    parts.append("".join(buf).strip())
    return parts


def _find_mapping_colon(text: str) -> int:
    """Return index of top-level mapping ':' or -1 if ``text`` is a scalar."""
    in_single = False
    in_double = False
    escaped = False
    depth_brace = 0
    depth_bracket = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                depth_brace += 1
            elif ch == "}":
                depth_brace = max(0, depth_brace - 1)
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]":
                depth_bracket = max(0, depth_bracket - 1)
            elif ch == ":" and depth_brace == 0 and depth_bracket == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    return idx
    return -1


def _parse_scalar(token: str) -> Any:
    val = token.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",") if item != ""]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for pair in _split_top_level(inner, ","):
            if not pair:
                continue
            colon = _find_mapping_colon(pair)
            if colon == -1:
                # Fallback for compact JSON-style {"a":1} without space after colon
                if ":" in pair:
                    k_raw, _, v_raw = pair.partition(":")
                    out[str(_parse_scalar(k_raw))] = _parse_scalar(v_raw)
                continue
            k_raw = pair[:colon].strip()
            v_raw = pair[colon + 1 :].strip()
            out[str(_parse_scalar(k_raw))] = _parse_scalar(v_raw)
        return out
    if re.fullmatch(r"-?(?:0|[1-9]\d*)", val):
        try:
            return int(val)
        except ValueError:
            return val
    if re.fullmatch(r"-?(?:0|[1-9]\d*)\.\d+(?:[eE][+-]?\d+)?", val):
        try:
            return float(val)
        except ValueError:
            return val
    return val


def parse_yaml_subset(text: str) -> Any:
    """Parse a clean YAML 1.2 subset (or JSON, which is valid YAML 1.2) into Python objects."""
    stripped_doc = text.lstrip("\ufeff").strip()
    if not stripped_doc:
        return {}
    if stripped_doc[0] in ("{", "["):
        try:
            return json.loads(stripped_doc)
        except json.JSONDecodeError:
            pass

    raw_lines = text.splitlines()
    total = len(raw_lines)

    def next_significant(idx: int) -> tuple[int, int, str] | None:
        while idx < total:
            raw = raw_lines[idx]
            cleaned = _strip_yaml_comment(raw)
            s = cleaned.strip()
            if not s or s in ("---", "..."):
                idx += 1
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            return idx, indent, s
        return None

    def parse_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        chomp = "clip"
        if "-" in style:
            chomp = "strip"
        elif "+" in style:
            chomp = "keep"
        folded = style.startswith(">")

        collected: list[str] = []
        block_indent: int | None = None
        idx = start_idx
        while idx < total:
            raw = raw_lines[idx]
            if raw.strip() == "":
                collected.append("")
                idx += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            if indent >= block_indent:
                collected.append(raw[block_indent:])
            else:
                collected.append(raw.lstrip(" "))
            idx += 1

        if block_indent is None:
            return "", idx

        trailing_empty = 0
        while collected and collected[-1] == "":
            collected.pop()
            trailing_empty += 1

        if folded:
            paragraphs: list[str] = []
            cur: list[str] = []
            for ln in collected:
                if ln == "":
                    if cur:
                        paragraphs.append(" ".join(cur))
                        cur = []
                    paragraphs.append("")
                elif ln.startswith(" "):
                    if cur:
                        paragraphs.append(" ".join(cur))
                        cur = []
                    paragraphs.append(ln)
                else:
                    cur.append(ln)
            if cur:
                paragraphs.append(" ".join(cur))
            body = "\n".join(paragraphs)
        else:
            body = "\n".join(collected)

        if chomp == "strip":
            return body, idx
        if chomp == "keep":
            suffix = "\n" * (trailing_empty + (1 if body else 0))
            return body + suffix, idx
        return (body + "\n") if body else "", idx

    def parse_node(start_idx: int, min_indent: int) -> tuple[Any, int]:
        nxt = next_significant(start_idx)
        if nxt is None:
            return None, total
        idx, indent, content = nxt
        if indent < min_indent:
            return None, idx
        if content == "-" or content.startswith("- "):
            return parse_sequence(idx, indent)
        if _find_mapping_colon(content) != -1:
            return parse_mapping(idx, indent)
        return _parse_scalar(content), idx + 1

    def parse_sequence(start_idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        idx = start_idx
        while True:
            nxt = next_significant(idx)
            if nxt is None:
                break
            line_idx, indent, content = nxt
            if indent < seq_indent or indent != seq_indent:
                break
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].lstrip(" ")
            if rest == "":
                val, idx = parse_node(line_idx + 1, seq_indent + 1)
                items.append(val)
                continue
            if rest[0] in ("|", ">") and re.fullmatch(r"[|>][+-]?\d*", rest):
                val, idx = parse_block_scalar(line_idx + 1, seq_indent, rest)
                items.append(val)
                continue
            colon = _find_mapping_colon(rest)
            if colon != -1:
                # Inline mapping start inside sequence item: `- key: val`
                key = str(_parse_scalar(rest[:colon].strip()))
                val_part = rest[colon + 1 :].strip()
                entry_indent = seq_indent + 2
                item_map: dict[str, Any] = {}
                if val_part == "":
                    sub_nxt = next_significant(line_idx + 1)
                    if sub_nxt is not None and sub_nxt[1] > entry_indent:
                        sub_val, next_idx = parse_node(line_idx + 1, entry_indent + 1)
                    elif (
                        sub_nxt is not None
                        and sub_nxt[1] == entry_indent
                        and (sub_nxt[2] == "-" or sub_nxt[2].startswith("- "))
                    ):
                        sub_val, next_idx = parse_sequence(line_idx + 1, entry_indent)
                    else:
                        sub_val, next_idx = None, line_idx + 1
                    item_map[key] = sub_val
                elif val_part[0] in ("|", ">") and re.fullmatch(r"[|>][+-]?\d*", val_part):
                    sub_val, next_idx = parse_block_scalar(line_idx + 1, entry_indent, val_part)
                    item_map[key] = sub_val
                else:
                    item_map[key] = _parse_scalar(val_part)
                    next_idx = line_idx + 1

                # Additional keys aligned at >= seq_indent + 1
                cont_nxt = next_significant(next_idx)
                if cont_nxt is not None and cont_nxt[1] > seq_indent:
                    extra_indent = cont_nxt[1]
                    if _find_mapping_colon(cont_nxt[2]) != -1 and not cont_nxt[2].startswith("- "):
                        extra_map, next_idx = parse_mapping(next_idx, extra_indent)
                        item_map.update(extra_map)
                items.append(item_map)
                idx = next_idx
            else:
                items.append(_parse_scalar(rest))
                idx = line_idx + 1
        return items, idx

    def parse_mapping(start_idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        idx = start_idx
        while True:
            nxt = next_significant(idx)
            if nxt is None:
                break
            line_idx, indent, content = nxt
            if indent < map_indent or indent != map_indent:
                break
            if content == "-" or content.startswith("- "):
                break
            colon = _find_mapping_colon(content)
            if colon == -1:
                raise ContractParseError(
                    f"YAML syntax error on line {line_idx + 1}: expected 'key: value', got {content!r}"
                )
            key = str(_parse_scalar(content[:colon].strip()))
            val_part = content[colon + 1 :].strip()
            if val_part == "":
                sub_nxt = next_significant(line_idx + 1)
                if sub_nxt is None or sub_nxt[1] < map_indent:
                    mapping[key] = None
                    idx = line_idx + 1
                elif sub_nxt[1] == map_indent and (sub_nxt[2] == "-" or sub_nxt[2].startswith("- ")):
                    # Indentationless YAML sequence under mapping key
                    sub_val, idx = parse_sequence(line_idx + 1, map_indent)
                    mapping[key] = sub_val
                elif sub_nxt[1] == map_indent:
                    mapping[key] = None
                    idx = line_idx + 1
                else:
                    sub_val, idx = parse_node(line_idx + 1, map_indent + 1)
                    mapping[key] = sub_val
            elif val_part[0] in ("|", ">") and re.fullmatch(r"[|>][+-]?\d*", val_part):
                sub_val, idx = parse_block_scalar(line_idx + 1, map_indent, val_part)
                mapping[key] = sub_val
            else:
                mapping[key] = _parse_scalar(val_part)
                idx = line_idx + 1
        return mapping, idx

    result, end_idx = parse_node(0, 0)
    trailing = next_significant(end_idx)
    if trailing is not None:
        raise ContractParseError(
            f"YAML syntax error on line {trailing[0] + 1}: unexpected indentation or unparsed line {trailing[2]!r}"
        )
    return result


def load_yaml_or_json(path: Path) -> Any:
    """Load a JSON or YAML file using stdlib only."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ContractParseError(f"{path}: unable to read file: {exc}") from exc

    if path.suffix.lower() == ".json":
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractParseError(f"{path}: invalid JSON: {exc}") from exc

    return parse_yaml_subset(raw)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Gap:
    rule: str
    dimension: str
    severity: str
    target: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "dimension": self.dimension,
            "severity": self.severity,
            "target": self.target,
            "message": self.message,
        }


@dataclass
class PhiViolation:
    kind: str
    location: str
    masked: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "location": self.location,
            "masked": self.masked,
            "message": self.message,
        }


@dataclass
class ArtifactAudit:
    path: str
    kind: str
    version: str
    title: str
    operation_count: int
    score: int
    bucket: str
    confidence: str
    documentation_coverage: float
    passed: bool
    dimensions: dict[str, dict[str, int]]
    phi_violations: list[PhiViolation] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "version": self.version,
            "title": self.title,
            "operation_count": self.operation_count,
            "score": self.score,
            "bucket": self.bucket,
            "confidence": self.confidence,
            "documentation_coverage": round(self.documentation_coverage, 3),
            "passed": self.passed,
            "dimensions": self.dimensions,
            "phi_violations": [v.to_dict() for v in self.phi_violations],
            "gaps": [g.to_dict() for g in self.gaps],
        }


# ---------------------------------------------------------------------------
# PHI & credential safety scan over contract payloads
# ---------------------------------------------------------------------------

def _iter_strings(obj: Any, prefix: str = "$") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.extend(_iter_strings(v, f"{prefix}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_iter_strings(item, f"{prefix}[{idx}]"))
    return found


def scan_contract_safety(data: Any, label_prefix: str = "$") -> list[PhiViolation]:
    """Scan contract values/examples for unmasked Saudi National ID/Iqama, Saudi IBAN, or live tokens."""
    violations: list[PhiViolation] = []
    for loc, text in _iter_strings(data, label_prefix):
        iban_spans: list[tuple[int, int]] = []
        for m_iban in SA_IBAN_RE.finditer(text):
            raw_iban = m_iban.group(1)
            iban_spans.append((m_iban.start(1), m_iban.end(1)))
            digits = re.sub(r"\D", "", raw_iban)
            # Allow all-zero placeholder SA0000000000000000000000 or single repeated digit
            if len(set(digits[2:])) <= 1:
                continue
            violations.append(
                PhiViolation(
                    kind="saudi-iban",
                    location=loc,
                    masked=mask_sensitive(raw_iban),
                    message="Unmasked Saudi IBAN in API contract/example; use SA0000000000000000000000.",
                )
            )

        for m_nid in SAUDI_ID_RE.finditer(text):
            if any(s <= m_nid.start(1) and m_nid.end(1) <= e for s, e in iban_spans):
                continue
            nid = m_nid.group(1)
            if not luhn_valid(nid) or is_repetitive_digits(nid):
                continue
            violations.append(
                PhiViolation(
                    kind="saudi-national-id-or-iqama",
                    location=loc,
                    masked=mask_sensitive(nid),
                    message="Unmasked Luhn-valid Saudi National ID or Iqama in contract/example.",
                )
            )

        for m_tok in LIVE_TOKEN_RE.finditer(text):
            tok = m_tok.group(0)
            violations.append(
                PhiViolation(
                    kind="hardcoded-credential",
                    location=loc,
                    masked=mask_sensitive(tok),
                    message="Possible hardcoded live token/key in contract; replace with {{VARIABLE}}.",
                )
            )
    return violations


# ---------------------------------------------------------------------------
# OpenAPI 3.0 / 3.1 AI-Readiness & Governance Auditor
# ---------------------------------------------------------------------------

def _resolve_local_ref(doc: dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 8 or not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return node
    resolved = _resolve_local_ref(doc, cur, depth + 1)
    if isinstance(resolved, dict):
        merged = dict(resolved)
        for k, v in node.items():
            if k != "$ref":
                merged[k] = v
        return merged
    return resolved


def _schema_is_typed(doc: dict[str, Any], schema: Any, depth: int = 0) -> bool:
    if depth > 6 or not isinstance(schema, dict):
        return False
    resolved = _resolve_local_ref(doc, schema)
    if not isinstance(resolved, dict):
        return False
    if any(k in resolved for k in ("type", "enum", "const", "properties")):
        return True
    for comb in ("oneOf", "anyOf", "allOf"):
        variants = resolved.get(comb)
        if isinstance(variants, list) and variants:
            return any(_schema_is_typed(doc, v, depth + 1) for v in variants)
    return False


def _has_example_in_schema_or_media(doc: dict[str, Any], media_obj: dict[str, Any]) -> bool:
    if "example" in media_obj and media_obj["example"] is not None:
        return True
    examples = media_obj.get("examples")
    if isinstance(examples, dict) and examples:
        return True
    schema = _resolve_local_ref(doc, media_obj.get("schema"))
    if isinstance(schema, dict):
        if "example" in schema and schema["example"] is not None:
            return True
        s_examples = schema.get("examples")
        if isinstance(s_examples, list) and s_examples:
            return True
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            return any(
                isinstance(_resolve_local_ref(doc, p), dict)
                and (
                    "example" in _resolve_local_ref(doc, p)
                    or "examples" in _resolve_local_ref(doc, p)
                    or "default" in _resolve_local_ref(doc, p)
                    or "enum" in _resolve_local_ref(doc, p)
                )
                for p in props.values()
            )
    return False


def _error_response_is_structured(doc: dict[str, Any], resp_obj: Any) -> bool:
    resolved = _resolve_local_ref(doc, resp_obj)
    if not isinstance(resolved, dict):
        return False
    content = resolved.get("content")
    if not isinstance(content, dict) or not content:
        return False
    for media_type, media_obj in content.items():
        if not isinstance(media_obj, dict):
            continue
        if "problem+json" in str(media_type).lower() or "fhir+json" in str(media_type).lower():
            if _schema_is_typed(doc, media_obj.get("schema")):
                return True
        schema = _resolve_local_ref(doc, media_obj.get("schema"))
        if isinstance(schema, dict):
            props = schema.get("properties")
            if isinstance(props, dict) and (set(props.keys()) & STRUCTURED_ERROR_KEYS):
                return True
            for comb in ("oneOf", "anyOf", "allOf"):
                subs = schema.get(comb)
                if isinstance(subs, list):
                    for sub in subs:
                        sub_r = _resolve_local_ref(doc, sub)
                        if isinstance(sub_r, dict) and isinstance(sub_r.get("properties"), dict):
                            if set(sub_r["properties"].keys()) & STRUCTURED_ERROR_KEYS:
                                return True
    return False


def audit_openapi_spec(path: Path, min_score: int | float = 80) -> ArtifactAudit:
    """Audit an OpenAPI 3.0 / 3.1 document for AI-Readiness & Healthcare API Governance."""
    doc = load_yaml_or_json(path)
    if not isinstance(doc, dict):
        raise ContractParseError(f"{path}: OpenAPI root must be a mapping/object")

    oas_version = str(doc.get("openapi") or "")
    if not oas_version.startswith("3."):
        raise ContractParseError(
            f"{path}: expected OpenAPI 3.x ('openapi: 3.0.x' or '3.1.x'), got {oas_version!r}"
        )

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("title") or path.stem)
    paths_obj = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}

    operations: list[tuple[str, str, dict[str, Any], list[Any]]] = []
    for route, path_item in paths_obj.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if isinstance(op, dict):
                operations.append((method.upper(), str(route), op, path_params))

    gaps: list[Gap] = []
    phi_violations = scan_contract_safety(doc, label_prefix="openapi")

    if not operations:
        gaps.append(
            Gap(
                rule="AIR000",
                dimension="discoverability",
                severity="high",
                target=str(path),
                message="OpenAPI specification defines zero HTTP operations under 'paths'.",
            )
        )
        dims = {
            "discoverability": {"score": 0, "max_score": 25},
            "input_determinism": {"score": 0, "max_score": 25},
            "error_recovery": {"score": 0, "max_score": 25},
            "auth_and_healthcare_safety": {"score": 0, "max_score": 25},
        }
        return ArtifactAudit(
            path=str(path),
            kind="openapi",
            version=oas_version,
            title=title,
            operation_count=0,
            score=0,
            bucket="Limited",
            confidence="low",
            documentation_coverage=0.0,
            passed=False,
            dimensions=dims,
            phi_violations=phi_violations,
            gaps=gaps,
        )

    op_count = len(operations)

    # 1. Discoverability (25 pts)
    seen_op_ids: set[str] = set()
    op_id_ok = 0
    doc_ok = 0
    for method, route, op, _ in operations:
        target = f"{method} {route}"
        op_id = op.get("operationId")
        if isinstance(op_id, str) and op_id.strip():
            if op_id in seen_op_ids:
                gaps.append(
                    Gap("AIR001", "discoverability", "high", target, f"Duplicate operationId '{op_id}'.")
                )
            else:
                seen_op_ids.add(op_id)
                op_id_ok += 1
        else:
            gaps.append(
                Gap("AIR001", "discoverability", "high", target, "Missing operationId for agent tool naming.")
            )

        summary = str(op.get("summary") or "").strip()
        desc = str(op.get("description") or "").strip()
        combined_len = len(summary) + len(desc)
        if combined_len >= 20:
            doc_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR002",
                    "discoverability",
                    "medium",
                    target,
                    "Operation lacks sufficient summary/description context (>= 20 chars) for tool selection.",
                )
            )

    info_desc_bonus = 3 if len(str(info.get("description") or "").strip()) >= 20 else 1
    doc_coverage = doc_ok / op_count
    discoverability_score = round(
        12 * (op_id_ok / op_count) + 10 * doc_coverage + info_desc_bonus
    )
    discoverability_score = max(0, min(25, discoverability_score))

    # 2. Input determinism (25 pts)
    typed_ops = 0
    example_ops = 0
    json_media_seen = False
    non_json_body_without_reason = 0

    for method, route, op, path_params in operations:
        target = f"{method} {route}"
        op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
        all_params = list(path_params) + list(op_params)

        params_typed = True
        params_have_example = True
        for raw_p in all_params:
            p = _resolve_local_ref(doc, raw_p)
            if not isinstance(p, dict):
                params_typed = False
                continue
            p_schema = _resolve_local_ref(doc, p.get("schema"))
            if not _schema_is_typed(doc, p_schema):
                params_typed = False
                gaps.append(
                    Gap(
                        "AIR003",
                        "input_determinism",
                        "high",
                        target,
                        f"Parameter '{p.get('name', '?')}' is missing an explicit schema type.",
                    )
                )
            has_p_ex = (
                "example" in p
                or "examples" in p
                or (
                    isinstance(p_schema, dict)
                    and any(k in p_schema for k in ("example", "examples", "default", "enum"))
                )
            )
            if not has_p_ex:
                params_have_example = False

        body_typed = True
        body_has_example = True
        req_body = _resolve_local_ref(doc, op.get("requestBody"))
        if isinstance(req_body, dict):
            content = req_body.get("content")
            if not isinstance(content, dict) or not content:
                body_typed = False
                body_has_example = False
                gaps.append(
                    Gap("AIR004", "input_determinism", "high", target, "requestBody defines no media-type content.")
                )
            else:
                any_typed = False
                any_ex = False
                for mt, mt_obj in content.items():
                    if JSON_LIKE_MEDIA_RE.match(str(mt)):
                        json_media_seen = True
                    else:
                        non_json_body_without_reason += 1
                    if isinstance(mt_obj, dict):
                        if _schema_is_typed(doc, mt_obj.get("schema")):
                            any_typed = True
                        if _has_example_in_schema_or_media(doc, mt_obj):
                            any_ex = True
                body_typed = any_typed
                body_has_example = any_ex
                if not body_typed:
                    gaps.append(
                        Gap("AIR004", "input_determinism", "high", target, "requestBody schema lacks explicit types.")
                    )
                if not body_has_example:
                    gaps.append(
                        Gap(
                            "AIR005",
                            "input_determinism",
                            "medium",
                            target,
                            "requestBody lacks concrete synthetic example payload.",
                        )
                    )
        elif method.lower() in MUTATING_METHODS and not all_params:
            # Check response examples as evidence for parameterless POST actions if no body is needed
            pass

        # Also inspect 2xx response media types + examples when operation takes no inputs
        responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
        resp_has_example = False
        for code_str, r_raw in responses.items():
            if str(code_str).startswith("2"):
                r_obj = _resolve_local_ref(doc, r_raw)
                if isinstance(r_obj, dict) and isinstance(r_obj.get("content"), dict):
                    for mt, mt_obj in r_obj["content"].items():
                        if JSON_LIKE_MEDIA_RE.match(str(mt)):
                            json_media_seen = True
                        if isinstance(mt_obj, dict) and _has_example_in_schema_or_media(doc, mt_obj):
                            resp_has_example = True

        if params_typed and body_typed:
            typed_ops += 1

        if all_params or isinstance(req_body, dict):
            if params_have_example and body_has_example:
                example_ops += 1
            elif not params_have_example and isinstance(req_body, dict) and body_has_example:
                example_ops += 0.5  # type: ignore[assignment]
            else:
                if not params_have_example:
                    gaps.append(
                        Gap(
                            "AIR005",
                            "input_determinism",
                            "low",
                            target,
                            "One or more parameters lack example/default/enum values for deterministic calls.",
                        )
                    )
        else:
            if resp_has_example:
                example_ops += 1
            else:
                gaps.append(
                    Gap(
                        "AIR005",
                        "input_determinism",
                        "low",
                        target,
                        "Parameterless operation has no 2xx response example to anchor output expectations.",
                    )
                )

    input_score = round(15 * (typed_ops / op_count) + 10 * (example_ops / op_count))
    input_score = max(0, min(25, input_score))

    # 3. Error recovery guidance (25 pts)
    ops_with_4xx = 0
    ops_with_5xx_or_429 = 0
    ops_with_structured_err = 0

    for method, route, op, _ in operations:
        target = f"{method} {route}"
        responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
        has_4xx = False
        has_5xx_or_429 = False
        has_structured = False
        for status_key, resp_val in responses.items():
            sk = str(status_key).upper()
            is_err = sk == "DEFAULT" or sk.startswith("4") or sk.startswith("5")
            if not is_err:
                continue
            if sk.startswith("4"):
                has_4xx = True
            if sk == "429" or sk.startswith("5") or sk == "DEFAULT":
                has_5xx_or_429 = True
            if _error_response_is_structured(doc, resp_val):
                has_structured = True

        if has_4xx:
            ops_with_4xx += 1
        else:
            gaps.append(
                Gap(
                    "AIR006",
                    "error_recovery",
                    "high",
                    target,
                    "Missing explicit 4xx client error response (e.g. 400/401/404/422).",
                )
            )
        if has_5xx_or_429:
            ops_with_5xx_or_429 += 1
        else:
            gaps.append(
                Gap(
                    "AIR007",
                    "error_recovery",
                    "medium",
                    target,
                    "Missing 429 rate-limit or 5xx/default server error response for retry logic.",
                )
            )
        if has_structured:
            ops_with_structured_err += 1
        else:
            gaps.append(
                Gap(
                    "AIR008",
                    "error_recovery",
                    "high",
                    target,
                    "Error responses lack a structured schema (code/message/OperationOutcome/problem+json).",
                )
            )

    error_score = round(
        9 * (ops_with_4xx / op_count)
        + 6 * (ops_with_5xx_or_429 / op_count)
        + 10 * (ops_with_structured_err / op_count)
    )
    error_score = max(0, min(25, error_score))

    # 4. Auth & Healthcare safety (25 pts)
    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    sec_schemes = (
        components.get("securitySchemes")
        if isinstance(components.get("securitySchemes"), dict)
        else {}
    )
    has_root_security = "security" in doc and isinstance(doc.get("security"), list)
    all_ops_declare_security = all("security" in op for _, _, op, _ in operations)

    auth_pts = 0
    if sec_schemes and (has_root_security or all_ops_declare_security):
        auth_pts = 10
    elif sec_schemes:
        auth_pts = 7
        gaps.append(
            Gap(
                "AIR009",
                "auth_and_healthcare_safety",
                "medium",
                str(path),
                "components.securitySchemes is defined, but neither root nor per-operation 'security' binds it.",
            )
        )
    elif has_root_security and doc.get("security") == []:
        # Explicitly declared public read-only catalog/manifest API
        if all(m == "GET" for m, _, _, _ in operations):
            auth_pts = 8
        else:
            auth_pts = 3
            gaps.append(
                Gap(
                    "AIR009",
                    "auth_and_healthcare_safety",
                    "high",
                    str(path),
                    "Mutating operations exist without declared components.securitySchemes.",
                )
            )
    else:
        gaps.append(
            Gap(
                "AIR009",
                "auth_and_healthcare_safety",
                "high",
                str(path),
                "Missing components.securitySchemes; agents cannot determine required authentication.",
            )
        )

    # Server HTTPS & media-type hygiene (5 pts)
    servers = doc.get("servers") if isinstance(doc.get("servers"), list) else []
    https_ok = False
    insecure_server = False
    for srv in servers:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            u = srv["url"].strip()
            if u.startswith("https://") or u.startswith("{{") or u.startswith("{"):
                https_ok = True
            elif u.startswith("http://") and not (
                "localhost" in u or "127.0.0.1" in u
            ):
                insecure_server = True
                gaps.append(
                    Gap(
                        "AIR010",
                        "auth_and_healthcare_safety",
                        "high",
                        u,
                        "Non-TLS 'http://' server URL declared; healthcare APIs require HTTPS.",
                    )
                )
    transport_media_pts = 0
    if https_ok and not insecure_server:
        transport_media_pts += 3
    elif not servers:
        gaps.append(
            Gap(
                "AIR010",
                "auth_and_healthcare_safety",
                "low",
                str(path),
                "No 'servers' array declared with HTTPS base URL.",
            )
        )
    if json_media_seen or non_json_body_without_reason == 0:
        transport_media_pts += 2

    # PHI / Secret cleanliness (10 pts; any violation zeros out safety pillar and fails gate)
    if phi_violations:
        safety_score = 0
        for pv in phi_violations:
            gaps.append(
                Gap(
                    "AIR011",
                    "auth_and_healthcare_safety",
                    "high",
                    pv.location,
                    pv.message,
                )
            )
    else:
        safety_score = max(0, min(25, auth_pts + transport_media_pts + 10))

    total_score = discoverability_score + input_score + error_score + safety_score
    confidence = "high" if op_count >= 1 and doc_coverage >= 0.5 else "medium"
    passed = (total_score >= min_score) and (len(phi_violations) == 0)

    dimensions = {
        "discoverability": {"score": discoverability_score, "max_score": 25},
        "input_determinism": {"score": input_score, "max_score": 25},
        "error_recovery": {"score": error_score, "max_score": 25},
        "auth_and_healthcare_safety": {"score": safety_score, "max_score": 25},
    }

    return ArtifactAudit(
        path=str(path),
        kind="openapi",
        version=oas_version,
        title=title,
        operation_count=op_count,
        score=total_score,
        bucket=score_to_bucket(total_score),
        confidence=confidence,
        documentation_coverage=doc_coverage,
        passed=passed,
        dimensions=dimensions,
        phi_violations=phi_violations,
        gaps=gaps,
    )


# ---------------------------------------------------------------------------
# Postman Collection v2.1 (JSON) & v3 (Git-Native YAML Directory) Auditor
# ---------------------------------------------------------------------------

@dataclass
class NormalizedPostmanRequest:
    name: str
    protocol: str  # "http" | "mcp" | other
    method_or_transport: str
    url_or_target: str
    description: str
    has_typed_or_valid_input: bool
    has_success_example_or_test: bool
    has_error_example_or_recovery_test: bool
    has_mcp_is_error_assertion: bool
    has_auth_inherited_or_local: bool
    insecure_http: bool


def _extract_v21_requests(
    items: list[Any],
    inherited_auth: bool,
    inherited_desc: str,
    out: list[NormalizedPostmanRequest],
) -> None:
    for item in items:
        if not isinstance(item, dict):
            continue
        local_auth = inherited_auth or isinstance(item.get("auth"), dict)
        name = str(item.get("name") or "").strip()
        desc_raw = item.get("description")
        if isinstance(desc_raw, dict):
            desc = str(desc_raw.get("content") or "").strip()
        else:
            desc = str(desc_raw or "").strip()

        if isinstance(item.get("item"), list):
            _extract_v21_requests(item["item"], local_auth, desc or inherited_desc, out)
            continue

        req = item.get("request")
        if not isinstance(req, dict):
            continue
        req_auth = local_auth or isinstance(req.get("auth"), dict)
        req_desc_raw = req.get("description")
        if isinstance(req_desc_raw, dict):
            req_desc = str(req_desc_raw.get("content") or "").strip()
        else:
            req_desc = str(req_desc_raw or "").strip()
        effective_desc = req_desc or desc

        method = str(req.get("method") or "GET").upper()
        url_field = req.get("url")
        if isinstance(url_field, dict):
            raw_url = str(url_field.get("raw") or "")
        else:
            raw_url = str(url_field or "")

        insecure_http = raw_url.startswith("http://") and not (
            "localhost" in raw_url or "127.0.0.1" in raw_url
        )

        # Input determinism check
        input_valid = bool(raw_url)
        body = req.get("body")
        if isinstance(body, dict) and body.get("mode") == "raw":
            raw_body = str(body.get("raw") or "").strip()
            if raw_body:
                sanitized = TEMPLATE_VAR_RE.sub('"__var__"', raw_body)
                try:
                    json.loads(sanitized)
                except json.JSONDecodeError:
                    # Only penalize if JSON header/options indicate JSON
                    opts = body.get("options")
                    if isinstance(opts, dict) and str(opts.get("raw", {}).get("language", "")).lower() == "json":
                        input_valid = False
        elif method in {"POST", "PUT", "PATCH"} and not isinstance(body, dict):
            input_valid = False

        # Saved responses (examples) & test events
        saved_responses = item.get("response") if isinstance(item.get("response"), list) else []
        has_2xx_ex = False
        has_err_ex = False
        for resp in saved_responses:
            if not isinstance(resp, dict):
                continue
            code = resp.get("code")
            if isinstance(code, int):
                if 200 <= code < 300:
                    has_2xx_ex = True
                elif code >= 400:
                    has_err_ex = True

        events = item.get("event") if isinstance(item.get("event"), list) else []
        test_code_chunks: list[str] = []
        for ev in events:
            if isinstance(ev, dict) and ev.get("listen") == "test":
                scr = ev.get("script")
                if isinstance(scr, dict) and isinstance(scr.get("exec"), list):
                    test_code_chunks.append("\n".join(str(x) for x in scr["exec"]))
                elif isinstance(scr, dict) and isinstance(scr.get("exec"), str):
                    test_code_chunks.append(scr["exec"])
        test_code = "\n".join(test_code_chunks)
        has_test = "pm.test" in test_code or "pm.expect" in test_code
        has_err_test = bool(
            re.search(r"(?:4\d\d|5\d\d|error|problem|OperationOutcome|status)", test_code)
            and has_test
        )

        out.append(
            NormalizedPostmanRequest(
                name=name,
                protocol="http",
                method_or_transport=method,
                url_or_target=raw_url,
                description=effective_desc,
                has_typed_or_valid_input=input_valid,
                has_success_example_or_test=has_2xx_ex or has_test,
                has_error_example_or_recovery_test=has_err_ex or has_err_test,
                has_mcp_is_error_assertion=True,
                has_auth_inherited_or_local=req_auth,
                insecure_http=insecure_http,
            )
        )


def _audit_postman_v21_file(path: Path, min_score: int | float) -> ArtifactAudit:
    data = load_yaml_or_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        raise ContractParseError(f"{path}: invalid Postman Collection v2.1 JSON (missing 'info' object)")

    info = data["info"]
    title = str(info.get("name") or path.stem)
    schema_url = str(info.get("schema") or "v2.1.0")
    version = "2.1" if "v2.1" in schema_url else schema_url
    col_desc = str(info.get("description") or "").strip()
    root_auth = isinstance(data.get("auth"), dict)
    items = data.get("item") if isinstance(data.get("item"), list) else []

    requests: list[NormalizedPostmanRequest] = []
    _extract_v21_requests(items, root_auth, col_desc, requests)
    phi_violations = scan_contract_safety(data, label_prefix="collection")
    return _score_postman_requests(
        path=path,
        version=version,
        title=title,
        collection_desc=col_desc,
        has_collection_auth=root_auth,
        requests=requests,
        phi_violations=phi_violations,
        min_score=min_score,
    )


def _audit_postman_v3_dir(path: Path, min_score: int | float) -> ArtifactAudit:
    def_file = path / ".resources" / "definition.yaml"
    col_def: dict[str, Any] = {}
    if def_file.is_file():
        loaded = load_yaml_or_json(def_file)
        if isinstance(loaded, dict):
            col_def = loaded

    title = str(col_def.get("name") or path.name)
    col_desc = str(col_def.get("description") or "").strip()
    root_auth = col_def.get("auth") is not None

    all_parsed_docs: dict[str, Any] = {"definition": col_def}
    req_files = sorted(
        p for p in path.rglob("*.request.yaml") if ".resources" not in p.relative_to(path).parts
    )

    requests: list[NormalizedPostmanRequest] = []
    for rf in req_files:
        rel_rf = rf.relative_to(path)
        rdata = load_yaml_or_json(rf)
        if not isinstance(rdata, dict):
            raise ContractParseError(f"{rf}: request YAML must be a mapping")
        all_parsed_docs[str(rel_rf)] = rdata

        kind = str(rdata.get("$kind") or "http-request")
        stem = rf.name[: -len(".request.yaml")]
        name = str(rdata.get("name") or stem).strip()
        desc = str(rdata.get("description") or "").strip()

        # Check folder-level definition inheritance
        folder_auth = root_auth
        cur_parent = rf.parent
        while cur_parent != path and cur_parent.is_relative_to(path):
            f_def_path = cur_parent / ".resources" / "definition.yaml"
            if f_def_path.is_file():
                f_def = load_yaml_or_json(f_def_path)
                if isinstance(f_def, dict) and f_def.get("auth") is not None:
                    folder_auth = True
            cur_parent = cur_parent.parent

        req_auth = folder_auth or (rdata.get("auth") is not None)

        # Locate saved examples under .resources/<stem>.resources/examples/*.example.yaml
        ex_dir = rf.parent / ".resources" / f"{stem}.resources" / "examples"
        has_2xx_ex = False
        has_err_ex = False
        if ex_dir.is_dir():
            for ex_file in sorted(ex_dir.glob("*.example.yaml")):
                ex_data = load_yaml_or_json(ex_file)
                all_parsed_docs[str(ex_file.relative_to(path))] = ex_data
                if isinstance(ex_data, dict) and isinstance(ex_data.get("response"), dict):
                    sc = ex_data["response"].get("statusCode")
                    if isinstance(sc, int):
                        if 200 <= sc < 300:
                            has_2xx_ex = True
                        elif sc >= 400:
                            has_err_ex = True

        scripts = rdata.get("scripts") if isinstance(rdata.get("scripts"), list) else []
        script_code = "\n".join(
            str(s.get("code") or "") for s in scripts if isinstance(s, dict)
        )
        has_pm_test = "pm.test" in script_code or "pm.expect" in script_code

        if kind == "mcp-request":
            transport = str(rdata.get("transport") or "")
            target = str(rdata.get("url") or rdata.get("command") or "")
            insecure_http = target.startswith("http://") and not (
                "localhost" in target or "127.0.0.1" in target
            )
            msg = rdata.get("message")
            msg_valid = False
            is_tools_call = False
            if isinstance(msg, str) and msg.strip():
                sanitized = TEMPLATE_VAR_RE.sub("__var__", msg)
                try:
                    parsed_msg = json.loads(sanitized)
                    msg_valid = isinstance(parsed_msg, dict) and bool(parsed_msg.get("method"))
                    is_tools_call = isinstance(parsed_msg, dict) and parsed_msg.get("method") == "tools/call"
                except json.JSONDecodeError:
                    msg_valid = False
            elif msg is None:
                # Connect-only server inspection request (afterConnect)
                msg_valid = any(
                    isinstance(s, dict) and s.get("type") == "afterConnect" for s in scripts
                )

            # Per mcp-testing skill: collection run only fails on tool error if test asserts isError!
            has_is_error_check = (not is_tools_call) or ("isError" in script_code)
            has_err_recovery = has_err_ex or ("isError" in script_code) or ("pm.response.error" in script_code)

            # Headers with Authorization count as auth on sse MCP requests
            headers = rdata.get("headers")
            has_hdr_auth = False
            if isinstance(headers, list):
                has_hdr_auth = any(
                    isinstance(h, dict) and str(h.get("key") or "").lower() == "authorization"
                    for h in headers
                )
            elif isinstance(headers, dict):
                has_hdr_auth = any(str(k).lower() == "authorization" for k in headers)

            requests.append(
                NormalizedPostmanRequest(
                    name=name,
                    protocol="mcp",
                    method_or_transport=transport or "missing-transport",
                    url_or_target=target,
                    description=desc or (f"MCP {transport} request" if desc else ""),
                    has_typed_or_valid_input=bool(transport in {"stdio", "sse"} and target and msg_valid),
                    has_success_example_or_test=has_pm_test or has_2xx_ex,
                    has_error_example_or_recovery_test=has_err_recovery,
                    has_mcp_is_error_assertion=has_is_error_check,
                    has_auth_inherited_or_local=req_auth or has_hdr_auth or transport == "stdio",
                    insecure_http=insecure_http,
                )
            )
        else:
            method = str(rdata.get("method") or "GET").upper()
            url_str = str(rdata.get("url") or "")
            insecure_http = url_str.startswith("http://") and not (
                "localhost" in url_str or "127.0.0.1" in url_str
            )
            body = rdata.get("body")
            input_valid = bool(url_str)
            if isinstance(body, dict) and body.get("type") == "json":
                content_str = str(body.get("content") or "").strip()
                if content_str:
                    sanitized = TEMPLATE_VAR_RE.sub('"__var__"', content_str)
                    try:
                        json.loads(sanitized)
                    except json.JSONDecodeError:
                        input_valid = False
                else:
                    input_valid = False
            elif method in {"POST", "PUT", "PATCH"} and not isinstance(body, dict):
                input_valid = False

            has_err_test = has_err_ex or bool(
                has_pm_test
                and re.search(r"(?:4\d\d|5\d\d|error|problem|OperationOutcome)", script_code)
            )

            requests.append(
                NormalizedPostmanRequest(
                    name=name,
                    protocol="http",
                    method_or_transport=method,
                    url_or_target=url_str,
                    description=desc,
                    has_typed_or_valid_input=input_valid,
                    has_success_example_or_test=has_2xx_ex or has_pm_test,
                    has_error_example_or_recovery_test=has_err_test,
                    has_mcp_is_error_assertion=True,
                    has_auth_inherited_or_local=req_auth,
                    insecure_http=insecure_http,
                )
            )

    phi_violations = scan_contract_safety(all_parsed_docs, label_prefix="collection-v3")
    return _score_postman_requests(
        path=path,
        version="3.0",
        title=title,
        collection_desc=col_desc,
        has_collection_auth=root_auth,
        requests=requests,
        phi_violations=phi_violations,
        min_score=min_score,
    )


def _score_postman_requests(
    path: Path,
    version: str,
    title: str,
    collection_desc: str,
    has_collection_auth: bool,
    requests: list[NormalizedPostmanRequest],
    phi_violations: list[PhiViolation],
    min_score: int | float,
) -> ArtifactAudit:
    gaps: list[Gap] = []
    if not requests:
        gaps.append(
            Gap("AIR000", "discoverability", "high", str(path), "Postman collection contains zero requests.")
        )
        dims = {
            "discoverability": {"score": 0, "max_score": 25},
            "input_determinism": {"score": 0, "max_score": 25},
            "error_recovery": {"score": 0, "max_score": 25},
            "auth_and_healthcare_safety": {"score": 0, "max_score": 25},
        }
        return ArtifactAudit(
            path=str(path),
            kind="postman-collection",
            version=version,
            title=title,
            operation_count=0,
            score=0,
            bucket="Limited",
            confidence="low",
            documentation_coverage=0.0,
            passed=False,
            dimensions=dims,
            phi_violations=phi_violations,
            gaps=gaps,
        )

    n = len(requests)
    seen_names: set[str] = set()
    named_ok = 0
    desc_ok = 0
    valid_input_ok = 0
    ex_or_test_ok = 0
    err_recovery_ok = 0
    mcp_assert_ok = 0
    auth_ok = 0
    insecure_count = 0

    for req in requests:
        target = f"[{req.protocol.upper()}] {req.name or '<unnamed>'}"
        norm_name = req.name.lower()
        if req.name and norm_name not in seen_names:
            seen_names.add(norm_name)
            named_ok += 1
        else:
            gaps.append(
                Gap("AIR001", "discoverability", "medium", target, "Request name is missing or duplicated.")
            )

        if len(req.description) >= 15:
            desc_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR002",
                    "discoverability",
                    "medium",
                    target,
                    "Request lacks a description (>= 15 chars) explaining purpose and inputs.",
                )
            )

        if req.has_typed_or_valid_input:
            valid_input_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR004",
                    "input_determinism",
                    "high",
                    target,
                    "Request URL/transport or JSON/MCP payload is missing or malformed.",
                )
            )

        if req.has_success_example_or_test:
            ex_or_test_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR005",
                    "input_determinism",
                    "medium",
                    target,
                    "Request has neither saved 2xx response examples nor behavioral pm.test assertions.",
                )
            )

        if req.has_error_example_or_recovery_test:
            err_recovery_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR006",
                    "error_recovery",
                    "medium",
                    target,
                    "No saved 4xx/5xx error example or error/isError assertion for agent recovery.",
                )
            )

        if req.has_mcp_is_error_assertion:
            mcp_assert_ok += 1
        else:
            gaps.append(
                Gap(
                    "AIR012",
                    "error_recovery",
                    "high",
                    target,
                    "MCP tools/call request does not assert pm.response.result.isError in afterResponse.",
                )
            )

        if req.has_auth_inherited_or_local:
            auth_ok += 1
        if req.insecure_http:
            insecure_count += 1
            gaps.append(
                Gap(
                    "AIR010",
                    "auth_and_healthcare_safety",
                    "high",
                    target,
                    "Plaintext 'http://' URL used outside localhost; use HTTPS or '{{base_url}}'.",
                )
            )

    doc_cov = desc_ok / n
    col_desc_pts = 3 if len(collection_desc) >= 20 else 1
    discoverability_score = max(0, min(25, round(12 * (named_ok / n) + 10 * doc_cov + col_desc_pts)))
    input_score = max(0, min(25, round(14 * (valid_input_ok / n) + 11 * (ex_or_test_ok / n))))
    error_score = max(
        0, min(25, round(17 * (err_recovery_ok / n) + 8 * (mcp_assert_ok / n)))
    )

    if phi_violations:
        safety_score = 0
        for pv in phi_violations:
            gaps.append(Gap("AIR011", "auth_and_healthcare_safety", "high", pv.location, pv.message))
    else:
        auth_pts = 10 if (has_collection_auth or auth_ok == n) else round(10 * (auth_ok / n))
        if auth_pts < 10:
            gaps.append(
                Gap(
                    "AIR009",
                    "auth_and_healthcare_safety",
                    "medium",
                    str(path),
                    "Collection or one or more requests lack explicit auth configuration (even 'noauth' for public endpoints).",
                )
            )
        tls_pts = 5 if insecure_count == 0 else 0
        safety_score = max(0, min(25, auth_pts + tls_pts + 10))

    total_score = discoverability_score + input_score + error_score + safety_score
    confidence = "high" if doc_cov >= 0.5 else "medium"
    passed = (total_score >= min_score) and (len(phi_violations) == 0)

    dimensions = {
        "discoverability": {"score": discoverability_score, "max_score": 25},
        "input_determinism": {"score": input_score, "max_score": 25},
        "error_recovery": {"score": error_score, "max_score": 25},
        "auth_and_healthcare_safety": {"score": safety_score, "max_score": 25},
    }

    return ArtifactAudit(
        path=str(path),
        kind="postman-collection",
        version=version,
        title=title,
        operation_count=n,
        score=total_score,
        bucket=score_to_bucket(total_score),
        confidence=confidence,
        documentation_coverage=doc_cov,
        passed=passed,
        dimensions=dimensions,
        phi_violations=phi_violations,
        gaps=gaps,
    )


def audit_postman_collection(path: Path, min_score: int | float = 80) -> ArtifactAudit:
    """Audit either a Postman v2.1 JSON file or a Git-native Postman v3 collection directory."""
    if path.is_dir():
        return _audit_postman_v3_dir(path, min_score=min_score)
    if path.is_file():
        return _audit_postman_v21_file(path, min_score=min_score)
    raise ContractParseError(f"{path}: Postman collection path does not exist")


# ---------------------------------------------------------------------------
# Multi-artifact orchestration, reporting, and CLI
# ---------------------------------------------------------------------------

def audit_artifacts(
    specs: list[Path],
    collections: list[Path],
    min_score: int | float = 80,
) -> dict[str, Any]:
    """Audit all supplied OpenAPI specs and Postman collections and return the full report dict."""
    results: list[ArtifactAudit] = []
    for sp in specs:
        if not sp.is_file():
            raise ContractParseError(f"{sp}: OpenAPI spec file not found")
        results.append(audit_openapi_spec(sp, min_score=min_score))

    for col in collections:
        if not col.exists():
            raise ContractParseError(f"{col}: Postman collection path not found")
        results.append(audit_postman_collection(col, min_score=min_score))

    if not results:
        raise ContractParseError("No OpenAPI specs or Postman collections provided.")

    overall_score = round(sum(r.score for r in results) / len(results))
    passed = all(r.passed for r in results)
    confidences = {r.confidence for r in results}
    if "low" in confidences:
        confidence = "low"
    elif "medium" in confidences:
        confidence = "medium"
    else:
        confidence = "high"

    return {
        "tool": "bilab-api-readiness",
        "version": __version__,
        "min_score": min_score,
        "passed": passed,
        "overall_score": overall_score,
        "overall_bucket": score_to_bucket(overall_score),
        "confidence": confidence,
        "artifacts": [r.to_dict() for r in results],
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a clean GitHub Step Summary table (strictly zero emojis)."""
    lines = [
        "### BrainSAIT API AI-Readiness & Governance Report",
        "",
        f"- **Overall score:** `{report['overall_score']}/100` (`{report['overall_bucket']}`)",
        f"- **Minimum required score:** `{report['min_score']}`",
        f"- **Confidence:** `{report['confidence']}`",
        f"- **Gate status:** `{'PASS' if report['passed'] else 'FAIL'}`",
        "",
        "| Artifact | Kind | Ops | Discoverability | Determinism | Error Recovery | Auth & Safety | Total | Bucket | Status |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for art in report["artifacts"]:
        d = art["dimensions"]
        status = "PASS" if art["passed"] else "FAIL"
        lines.append(
            f"| `{art['path']}` | `{art['kind']} (v{art['version']})` | {art['operation_count']} "
            f"| {d['discoverability']['score']}/25 "
            f"| {d['input_determinism']['score']}/25 "
            f"| {d['error_recovery']['score']}/25 "
            f"| {d['auth_and_healthcare_safety']['score']}/25 "
            f"| **{art['score']}/100** | `{art['bucket']}` | **{status}** |"
        )
    all_gaps = [
        (art["path"], g)
        for art in report["artifacts"]
        for g in art.get("gaps", [])
    ]
    if all_gaps:
        lines.extend(["", "#### Top Measured Gaps", ""])
        for art_path, g in all_gaps[:15]:
            lines.append(
                f"- **[{g['rule']}]** `{art_path}` (`{g['target']}`, {g['severity']}): {g['message']}"
            )
    return "\n".join(lines) + "\n"


def _expand_cli_paths(raw_items: list[str] | None) -> list[Path]:
    out: list[Path] = []
    if not raw_items:
        return out
    for entry in raw_items:
        for token in entry.split(","):
            cleaned = token.strip()
            if cleaned:
                out.append(Path(cleaned))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit OpenAPI 3.x specs and Postman v2.1/v3 collections for AI-Readiness & Healthcare Governance."
    )
    parser.add_argument(
        "--spec",
        action="append",
        default=[],
        help="Path to OpenAPI 3.0/3.1 YAML or JSON file (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--collection",
        action="append",
        default=[],
        help="Path to Postman Collection v2.1 JSON file or v3 directory (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=80.0,
        help="Minimum passing AI-readiness score from 0 to 100 (default: 80).",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional path to write the structured JSON readiness report.",
    )
    parser.add_argument(
        "--markdown-summary",
        default="",
        help="Optional path (e.g. $GITHUB_STEP_SUMMARY) to append a Markdown report table.",
    )

    args = parser.parse_args(argv)
    if not (0.0 <= args.min_score <= 100.0):
        sys.stderr.write("openapi_readiness: --min-score must be between 0 and 100\n")
        return 2

    specs = _expand_cli_paths(args.spec)
    collections = _expand_cli_paths(args.collection)
    if not specs and not collections:
        sys.stderr.write(
            "openapi_readiness: provide at least one --spec or --collection path\n"
        )
        return 2

    try:
        report = audit_artifacts(specs=specs, collections=collections, min_score=args.min_score)
    except ContractParseError as exc:
        sys.stderr.write(f"openapi_readiness: error: {exc}\n")
        return 2

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.markdown_summary:
        md_path = Path(args.markdown_summary)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        with md_path.open("a", encoding="utf-8") as handle:
            handle.write(render_markdown_summary(report))

    gate_word = "PASS" if report["passed"] else "FAIL"
    sys.stdout.write(
        f"[{gate_word}] overall_score={report['overall_score']}/100 "
        f"bucket={report['overall_bucket']} min_score={report['min_score']:g} "
        f"confidence={report['confidence']} artifacts={len(report['artifacts'])}\n"
    )
    for art in report["artifacts"]:
        art_word = "PASS" if art["passed"] else "FAIL"
        sys.stdout.write(
            f"  - [{art_word}] {art['path']} ({art['kind']} v{art['version']}): "
            f"score={art['score']}/100 bucket={art['bucket']} "
            f"ops={art['operation_count']} doc_coverage={art['documentation_coverage']:.0%} "
            f"phi_violations={len(art['phi_violations'])} gaps={len(art['gaps'])}\n"
        )

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
