"""Unit tests for JSON Schema Contract inference and Breaking-Change Diff Detector."""

import unittest

from contractwatch.schema_engine import (
    diff_against_contract,
    flatten_schema_paths,
    infer_schema,
)


class TestSchemaEngine(unittest.TestCase):
    def test_infer_nested_object_and_types(self) -> None:
        sample = {
            "id": 42,
            "active": True,
            "price": 29.99,
            "currency": "USD",
            "meta": {"region": "us-east", "retries": 3},
        }
        schema = infer_schema(sample)
        self.assertEqual(schema["type"], "object")
        self.assertEqual(schema["properties"]["id"]["type"], "integer")
        self.assertEqual(schema["properties"]["active"]["type"], "boolean")
        self.assertEqual(schema["properties"]["price"]["type"], "number")
        self.assertEqual(schema["properties"]["currency"]["type"], "string")
        self.assertEqual(schema["properties"]["meta"]["properties"]["region"]["type"], "string")
        self.assertIn("price", schema["required"])

    def test_infer_array_merges_optional_nullable_and_numeric(self) -> None:
        sample = {
            "items": [
                {"id": 1, "amount": 10, "note": "first", "extra": "a"},
                {"id": 2, "amount": 12.5, "note": None},
            ]
        }
        schema = infer_schema(sample)
        item_schema = schema["properties"]["items"]["items"]
        self.assertEqual(item_schema["type"], "object")
        # integer + number widens to number
        self.assertEqual(item_schema["properties"]["amount"]["type"], "number")
        # string + null promotes nullable=True
        self.assertEqual(item_schema["properties"]["note"]["type"], "string")
        self.assertTrue(item_schema["properties"]["note"]["nullable"])
        # 'extra' was only in first element -> optional (not in required)
        self.assertIn("id", item_schema["required"])
        self.assertNotIn("extra", item_schema["required"])

    def test_detect_field_removed_critical(self) -> None:
        contract = infer_schema({"data": {"id": 1, "price": 19.5, "currency": "USD"}})
        live = {"data": {"id": 1, "price": 19.5}}
        diffs = diff_against_contract(contract, live)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0].severity, "CRITICAL")
        self.assertEqual(diffs[0].code, "FIELD_REMOVED")
        self.assertEqual(diffs[0].path, "$.data.currency")

    def test_detect_type_flip_critical(self) -> None:
        contract = infer_schema({"data": {"price": 19.99, "active": True}})
        live = {"data": {"price": "19.99", "active": 1}}
        diffs = diff_against_contract(contract, live)
        codes = {(d.path, d.code, d.severity) for d in diffs}
        self.assertIn(("$.data.price", "TYPE_CHANGED", "CRITICAL"), codes)
        self.assertIn(("$.data.active", "TYPE_CHANGED", "CRITICAL"), codes)
        price_diff = [d for d in diffs if d.path == "$.data.price"][0]
        self.assertIn("$.data.price: number -> string", price_diff.message)

    def test_detect_null_regression_critical_and_allow_nullable(self) -> None:
        contract = infer_schema({"user": {"email": "a@b.com", "nickname": None}})
        # email becomes null -> CRITICAL; nickname stays null -> OK
        live = {"user": {"email": None, "nickname": None}}
        diffs = diff_against_contract(contract, live)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0].severity, "CRITICAL")
        self.assertEqual(diffs[0].code, "NULL_REGRESSION")
        self.assertEqual(diffs[0].path, "$.user.email")

    def test_detect_unexpected_field_warning(self) -> None:
        contract = infer_schema({"status": "ok"})
        live = {"status": "ok", "debug_trace_id": "abc-123"}
        diffs = diff_against_contract(contract, live)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0].severity, "WARNING")
        self.assertEqual(diffs[0].code, "UNEXPECTED_FIELD")
        self.assertEqual(diffs[0].path, "$.debug_trace_id")

    def test_detect_array_item_regression(self) -> None:
        contract = infer_schema({"items": [{"sku": "A1", "qty": 5}]})
        live = {"items": [{"sku": "A1", "qty": 5}, {"sku": "B2", "qty": "five"}]}
        diffs = diff_against_contract(contract, live)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0].severity, "CRITICAL")
        self.assertEqual(diffs[0].path, "$.items[1].qty")

    def test_flatten_schema_paths(self) -> None:
        contract = infer_schema({"data": {"price": 9.99}})
        rows = flatten_schema_paths(contract)
        paths = [r["path"] for r in rows]
        self.assertIn("$", paths)
        self.assertIn("$.data", paths)
        self.assertIn("$.data.price", paths)


if __name__ == "__main__":
    unittest.main()
