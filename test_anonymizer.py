import contextlib
import csv
import hashlib
import hmac
import io
import json
import tempfile
import unittest
from pathlib import Path

from csv_anonymizer import anonymize_csv, generate_key, load_policy, transform_rows
from csv_anonymizer.cli import main

KEY = bytes(range(32))  # Synthetic public test key. Never use for real data.


class AnonymizerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_actions_and_known_hmac_vector(self):
        policy = {"id": "hmac", "name": "drop", "city": "redact", "amount": "keep"}
        row = {"id": "001", "name": "Synthetic Name", "city": "Synthetic City", "amount": "10"}
        result = next(transform_rows([row], policy, key=KEY))
        expected = hmac.new(KEY, b'["id","001"]', hashlib.sha256).hexdigest()
        self.assertEqual(result, {"id": expected, "city": "[REDACTED]", "amount": "10"})
        self.assertEqual(row["name"], "Synthetic Name")

    def test_key_and_column_separation(self):
        policy = {"a": "hmac", "b": "hmac"}
        row = {"a": "same", "b": "same"}
        first = next(transform_rows([row], policy, key=KEY))
        second = next(transform_rows([row], policy, key=b"x" * 32))
        self.assertNotEqual(first["a"], first["b"])
        self.assertNotEqual(first["a"], second["a"])
        self.assertEqual(first, next(transform_rows([row], policy, key=KEY)))

    def test_blanks_and_exact_whitespace(self):
        policy = {"id": "hmac", "city": "redact"}
        values = list(
            transform_rows(
                [{"id": "", "city": ""}, {"id": "a", "city": " "}, {"id": " a ", "city": ""}],
                policy,
                key=KEY,
            )
        )
        self.assertEqual(values[0], {"id": "", "city": ""})
        self.assertNotEqual(values[1]["id"], values[2]["id"])
        self.assertEqual(values[1]["city"], "[REDACTED]")

    def test_invalid_policies_keys_and_rows(self):
        cases = [
            ({}, None),
            ({"x": "drop"}, None),
            ({"x": "hash"}, None),
            ({"x": []}, None),
            ({" ": "keep"}, None),
            ({"x": "hmac"}, b"short"),
            ({"x": "hmac"}, "x" * 32),
            ({"x": "hmac"}, b"x" * 4097),
        ]
        for policy, key in cases:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                list(transform_rows([], policy, key=key))
        for row in [{"x": "a", "unexpected": "sensitive"}, {}, {"x": 12}]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                list(transform_rows([row], {"x": "keep"}))

    def test_duplicate_policy_json_and_bad_encoding(self):
        path = self.root / "policy.json"
        for content in ['{"id":"keep","id":"drop"}', "[]", "{bad json}"]:
            path.write_text(content)
            with self.subTest(content=content), self.assertRaises(ValueError):
                load_policy(path)
        path.write_bytes(b"\xff")
        with self.assertRaises(ValueError):
            load_policy(path)

    def test_csv_unicode_multiline_order_and_bom(self):
        source, out = self.root / "in.csv", self.root / "out.csv"
        source.write_bytes('\ufeffnote;id;phone\n"héllo\nworld";001;0555000001\n'.encode("utf-8"))
        count = anonymize_csv(
            source, out, {"phone": "drop", "id": "hmac", "note": "keep"}, key=KEY, delimiter=";"
        )
        self.assertEqual(count, 1)
        with out.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            self.assertEqual(reader.fieldnames, ["note", "id"])
            self.assertEqual(next(reader)["note"], "héllo\nworld")
        self.assertNotIn("0555000001", out.read_text())

    def test_header_only_and_schema_drift(self):
        source, out = self.root / "in.csv", self.root / "out.csv"
        source.write_text("id,phone\n")
        self.assertEqual(anonymize_csv(source, out, {"id": "keep", "phone": "drop"}), 0)
        self.assertEqual(out.read_text(), "id\n")
        with self.assertRaises(ValueError):
            anonymize_csv(source, out, {"id": "keep"})

    def test_bad_csv_preserves_output_and_leaks_no_values(self):
        source, out = self.root / "in.csv", self.root / "out.csv"
        out.write_text("previous")
        private = "PRIVATE_CUSTOMER"
        for content in [
            f"id\na\n{private},extra\n",
            f"id,id\n{private},x\n",
            f'id\n"{private}\n',
            "",
        ]:
            source.write_text(content)
            with self.subTest(content=content), self.assertRaises(ValueError) as caught:
                anonymize_csv(source, out, {"id": "keep"})
            self.assertNotIn(private, str(caught.exception))
            self.assertEqual(out.read_text(), "previous")

    def test_key_generation_does_not_overwrite(self):
        path = self.root / "key.bin"
        generate_key(path)
        first = path.read_bytes()
        self.assertEqual(len(first), 32)
        with self.assertRaises(FileExistsError):
            generate_key(path)
        self.assertEqual(path.read_bytes(), first)

    def test_cli_success_and_protected_inputs(self):
        source, out = self.root / "in.csv", self.root / "out.csv"
        policy, key = self.root / "policy.json", self.root / "key.bin"
        source.write_text("id,phone\n001,0555000001\n")
        policy.write_text(json.dumps({"id": "hmac", "phone": "drop"}))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["keygen", str(key)]), 0)
            argv = ["anonymize", str(source), "--policy", str(policy), "--key-file", str(key)]
            self.assertEqual(main(argv + ["-o", str(out)]), 0)
        with contextlib.redirect_stderr(io.StringIO()):
            for protected in [source, policy, key]:
                self.assertEqual(main(argv + ["-o", str(protected)]), 2)
            self.assertEqual(
                main(["anonymize", str(source), "--policy", str(policy), "-o", str(out)]), 2
            )


if __name__ == "__main__":
    unittest.main()
