"""Regression checks for the coverage gate, independently of native runner availability."""

import copy
import unittest

from jsonschema import Draft202012Validator

import catalog
import conformance
import exchange


class CompletenessTests(unittest.TestCase):
    def setUp(self):
        self.manifest = catalog.check()
        extension = dict(exchange.fixtures())
        self.rows = [[] for _ in conformance.LANGS]
        for key, case in self.manifest["cases"].items():
            if key in extension:
                continue
            for i, lang in enumerate(conformance.LANGS):
                success, skip = [
                    ("Passed", "NotExecuted"),
                    ("passed", "skipped"),
                    ("ok", "ignored"),
                    ("ok", "skipped"),
                    ("pass", "skip"),
                ][i]
                status = skip if lang in case.get("notApplicable", []) else success
                self.rows[i].append((conformance.names(key)[i], status))

    def test_missing_duplicate_and_silent_skip(self):
        conformance.reconcile(self.manifest, self.rows)
        for i in range(len(self.rows)):
            for change in ("missing", "duplicate", "skip"):
                with self.subTest(language=i, change=change):
                    rows = copy.deepcopy(self.rows)
                    first = rows[i][0]
                    if change == "missing":
                        rows[i].pop(0)
                    elif change == "duplicate":
                        rows[i].append(first)
                    else:
                        rows[i][0] = (first[0], "ignored")
                    with self.assertRaises(ValueError):
                        conformance.reconcile(self.manifest, rows)

    def test_same_id_is_scoped_by_section(self):
        for group in ("invalidHeaders", "invalidInputs"):
            self.assertIn(
                f"totp-http-auth-vectors.json/{group}/empty-login",
                self.manifest["cases"],
            )

    def test_schema_rejects_empty_sections(self):
        for family in catalog.RULES:
            spec = catalog.schema(family)
            validator = Draft202012Validator(spec["properties"]["vectors"])
            self.assertFalse(validator.is_valid([]))


if __name__ == "__main__":
    unittest.main()
