"""Strict JSON Schema Contract inference and Breaking-Change Diff Detector."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class SchemaDiff:
    severity: str  # "CRITICAL" | "WARNING"
    code: str
    path: str
    expected: str
    actual: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def json_type_of(value: Any) -> str:
    """Return the strict JSON type name for a Python value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _merge_schemas(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Merge two inferred schemas (used when inferring homogeneous/heterogeneous array items)."""
    type_a = a.get("type", "any")
    type_b = b.get("type", "any")

    if type_a == "any":
        return dict(b)
    if type_b == "any":
        return dict(a)

    # Nullability promotion
    if type_a == "null" and type_b != "null":
        merged = dict(b)
        merged["nullable"] = True
        return merged
    if type_b == "null" and type_a != "null":
        merged = dict(a)
        merged["nullable"] = True
        return merged

    nullable = bool(a.get("nullable") or b.get("nullable"))

    # Numeric widening: integer + number -> number
    if {type_a, type_b} == {"integer", "number"}:
        return {"type": "number", "nullable": nullable}

    if type_a == type_b:
        if type_a == "object":
            props_a = a.get("properties", {})
            props_b = b.get("properties", {})
            all_keys = sorted(set(props_a.keys()) | set(props_b.keys()))
            merged_props: Dict[str, Any] = {}
            for k in all_keys:
                if k in props_a and k in props_b:
                    merged_props[k] = _merge_schemas(props_a[k], props_b[k])
                elif k in props_a:
                    merged_props[k] = dict(props_a[k])
                else:
                    merged_props[k] = dict(props_b[k])
            req_a = set(a.get("required", []))
            req_b = set(b.get("required", []))
            return {
                "type": "object",
                "nullable": nullable,
                "required": sorted(req_a & req_b),
                "properties": merged_props,
            }
        if type_a == "array":
            items_a = a.get("items", {"type": "any", "nullable": True})
            items_b = b.get("items", {"type": "any", "nullable": True})
            return {
                "type": "array",
                "nullable": nullable,
                "items": _merge_schemas(items_a, items_b),
            }
        return {"type": type_a, "nullable": nullable}

    # Truly heterogeneous union
    types: List[str] = []
    for t in (type_a, type_b):
        if isinstance(t, list):
            types.extend(t)
        else:
            types.append(t)
    unique_types = sorted(set(types))
    return {"type": unique_types, "nullable": nullable}


def infer_schema(value: Any, *, max_array_sample: int = 50) -> Dict[str, Any]:
    """Infer a strict JSON Schema Contract from a live JSON payload."""
    t = json_type_of(value)
    if t == "null":
        return {"type": "null", "nullable": True}

    if t == "object":
        properties: Dict[str, Any] = {}
        for k in sorted(value.keys()):
            properties[k] = infer_schema(value[k], max_array_sample=max_array_sample)
        return {
            "type": "object",
            "nullable": False,
            "required": sorted(value.keys()),
            "properties": properties,
        }

    if t == "array":
        if not value:
            return {
                "type": "array",
                "nullable": False,
                "items": {"type": "any", "nullable": True},
            }
        sample = value[:max_array_sample]
        item_schema = infer_schema(sample[0], max_array_sample=max_array_sample)
        for elem in sample[1:]:
            item_schema = _merge_schemas(
                item_schema, infer_schema(elem, max_array_sample=max_array_sample)
            )
        return {
            "type": "array",
            "nullable": False,
            "items": item_schema,
        }

    return {"type": t, "nullable": False}


def _type_matches(expected_type: Any, actual_type: str) -> bool:
    if expected_type == "any":
        return True
    if isinstance(expected_type, list):
        if actual_type in expected_type:
            return True
        if actual_type == "integer" and "number" in expected_type:
            return True
        return False
    if expected_type == actual_type:
        return True
    # JSON Schema: an integer is a valid number, but a float (number) is NOT a valid integer
    if expected_type == "number" and actual_type == "integer":
        return True
    return False


def _fmt_type(expected_type: Any) -> str:
    if isinstance(expected_type, list):
        return "|".join(expected_type)
    return str(expected_type)


def diff_against_contract(
    contract: Dict[str, Any],
    payload: Any,
    *,
    path: str = "$",
    max_array_check: int = 25,
) -> List[SchemaDiff]:
    """Compare a live JSON payload against a pinned contract and return all regressions/diffs."""
    diffs: List[SchemaDiff] = []
    expected_type = contract.get("type", "any")
    nullable = bool(contract.get("nullable", False))
    actual_type = json_type_of(payload)

    # 1. Null regression check
    if actual_type == "null":
        if expected_type == "null" or nullable or expected_type == "any":
            return diffs
        diffs.append(
            SchemaDiff(
                severity="CRITICAL",
                code="NULL_REGRESSION",
                path=path,
                expected=f"{_fmt_type(expected_type)} (non-null)",
                actual="null",
                message=f"{path}: {_fmt_type(expected_type)} -> null",
                remediation=(
                    f"Field '{path}' previously returned non-null {_fmt_type(expected_type)} "
                    f"and is now null. Check upstream serialization or accept new contract if nullable is intentional."
                ),
            )
        )
        return diffs

    # 2. Type flip check
    if not _type_matches(expected_type, actual_type):
        diffs.append(
            SchemaDiff(
                severity="CRITICAL",
                code="TYPE_CHANGED",
                path=path,
                expected=_fmt_type(expected_type),
                actual=actual_type,
                message=f"{path}: {_fmt_type(expected_type)} -> {actual_type}",
                remediation=(
                    f"Breaking type change at '{path}' ({_fmt_type(expected_type)} -> {actual_type}). "
                    f"Downstream parsers may crash. Roll back upstream or click 'Accept New Contract'."
                ),
            )
        )
        return diffs

    # 3. Object structural check
    if expected_type == "object" and isinstance(payload, dict):
        expected_props: Dict[str, Any] = contract.get("properties", {})
        required_keys = set(contract.get("required", []))
        actual_keys = set(payload.keys())

        # Missing required fields -> CRITICAL
        for req_key in sorted(required_keys):
            if req_key not in actual_keys:
                child_path = f"{path}.{req_key}"
                exp_t = _fmt_type(expected_props.get(req_key, {}).get("type", "any"))
                diffs.append(
                    SchemaDiff(
                        severity="CRITICAL",
                        code="FIELD_REMOVED",
                        path=child_path,
                        expected=f"{exp_t} (required)",
                        actual="missing",
                        message=f"{child_path}: required {exp_t} field removed",
                        remediation=(
                            f"Required field '{child_path}' was removed from response. "
                            f"Verify API release or accept new baseline if deprecation was planned."
                        ),
                    )
                )

        # Recurse into present expected fields
        for key in sorted(expected_props.keys()):
            if key in payload:
                child_path = f"{path}.{key}"
                diffs.extend(
                    diff_against_contract(
                        expected_props[key],
                        payload[key],
                        path=child_path,
                        max_array_check=max_array_check,
                    )
                )

        # Unexpected new fields -> WARNING
        for extra_key in sorted(actual_keys - set(expected_props.keys())):
            child_path = f"{path}.{extra_key}"
            extra_type = json_type_of(payload[extra_key])
            diffs.append(
                SchemaDiff(
                    severity="WARNING",
                    code="UNEXPECTED_FIELD",
                    path=child_path,
                    expected="not in contract",
                    actual=extra_type,
                    message=f"{child_path}: unexpected new {extra_type} field added",
                    remediation=(
                        f"New field '{child_path}' ({extra_type}) appeared. "
                        f"If additive and expected, click 'Accept New Contract' to pin it."
                    ),
                )
            )

    # 4. Array item checks
    elif expected_type == "array" and isinstance(payload, list):
        item_contract = contract.get("items")
        if item_contract and item_contract.get("type") != "any":
            for idx, elem in enumerate(payload[:max_array_check]):
                elem_diffs = diff_against_contract(
                    item_contract,
                    elem,
                    path=f"{path}[{idx}]",
                    max_array_check=max_array_check,
                )
                diffs.extend(elem_diffs)
                # Avoid flooding thousands of identical diffs on large arrays
                if len(diffs) >= 40:
                    break

    return diffs


def flatten_schema_paths(
    contract: Optional[Dict[str, Any]], *, path: str = "$", required: bool = True
) -> List[Dict[str, Any]]:
    """Flatten a contract schema into a list of field rows for UI inspection."""
    if not contract:
        return []

    rows: List[Dict[str, Any]] = []
    t = _fmt_type(contract.get("type", "any"))
    nullable = bool(contract.get("nullable", False))
    rows.append(
        {
            "path": path,
            "type": t,
            "nullable": nullable,
            "required": required,
        }
    )

    if contract.get("type") == "object":
        props = contract.get("properties", {})
        req_set = set(contract.get("required", []))
        for k in sorted(props.keys()):
            rows.extend(
                flatten_schema_paths(
                    props[k], path=f"{path}.{k}", required=(k in req_set)
                )
            )
    elif contract.get("type") == "array":
        items = contract.get("items")
        if items:
            rows.extend(flatten_schema_paths(items, path=f"{path}[]", required=True))

    return rows
