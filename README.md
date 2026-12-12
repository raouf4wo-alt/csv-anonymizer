# CSV Anonymizer

Remove sensitive customer columns, redact values or replace them with keyed
HMAC-SHA256 pseudonyms. All processing is local and streaming. Every input
column must have an explicit policy: a newly added export column causes an
error instead of silently leaking customer information.

**Pseudonymization is not a guarantee of anonymity.** Kept fields, rare order
patterns and external information can identify people. HMAC tokens preserve
linkability within a column and key. Review the complete output before sharing,
keep keys private and minimize retained fields. This tool does not certify
compliance with any privacy law.

## Install and run

From this repository checkout (Python 3.10+):

```sh
python -m pip install .
csv-anonymizer keygen private-key.bin
csv-anonymizer anonymize examples/customers.csv -o safe.csv --policy examples/policy.json --key-file private-key.bin
python -m csv_anonymizer --help
```

`keygen` creates 32 cryptographically random bytes and refuses to overwrite an
existing path. Restrict the key's filesystem permissions, especially on Windows
where inherited ACLs apply; do not commit or share it. For real keys, store the
file outside the repository. Use the same key to join pseudonyms from exports
with the same column names, or different keys to separate datasets.

The example policy is a JSON object mapping **every exact input header** to one
of `keep`, `drop`, `redact` or `hmac`:

```json
{
  "order_id": "hmac",
  "customer_name": "drop",
  "phone": "drop",
  "email": "drop",
  "city": "redact",
  "expected_amount": "keep",
  "status": "keep"
}
```

`drop` removes the column entirely. `redact` emits `[REDACTED]` for non-empty
values. `hmac` emits a full lowercase 64-character SHA-256 digest using a secret
key (32–4096 bytes). Tokens are separated by exact column name and exact cell
value; whitespace, case and Unicode normalization are preserved. Identical
values in different columns produce different tokens. Blank cells remain blank
and retain missingness. `keep` copies a value exactly, including any sensitive
content or spreadsheet expressions: only retain fields you reviewed.

Unknown actions, missing column policies, policies for absent headers,
duplicate JSON keys and dropping every column are errors. No raw input values
are included in parser errors. Duplicate/blank CSV headers, ragged records and
malformed quoting are rejected. Input is UTF-8 with optional BOM by default;
use `--encoding` and `--delimiter` for other exports. Output is UTF-8 comma CSV,
with retained columns in the original order. It is intended for machine import;
kept spreadsheet formulas are not neutralized.

Exit codes: **0** success; **2** invalid configuration/input, argument or I/O
error. Output replacement is atomic; a failed run preserves an existing output.
Output cannot alias the input, policy or key file. Existing output files are
replaced on success. Policies never send data to a service or infer column
sensitivity. Keep source files private and inspect retained free-text fields.

## Python API

```python
from csv_anonymizer import anonymize_csv, load_policy

policy = load_policy("examples/policy.json")
with open("private-key.bin", "rb") as stream:
    key = stream.read()
count = anonymize_csv("examples/customers.csv", "safe.csv", policy, key=key)
print(count)
```

`transform_rows(rows, policy, key=...)` transforms an iterable of dictionaries
without files. It validates each row against the full policy and yields new
dictionaries. No key is needed if the policy has no `hmac` action. Memory usage
is proportional to the largest record, not total rows.

## Development

Python 3.10 or newer. No runtime dependencies; all data stays local.

```sh
python -m pip install -e . build ruff
python -m unittest discover -v
ruff check .
ruff format --check .
python -m build
```

CI tests Python 3.10, 3.12 and 3.15 on Windows/Linux, runs lint and format
checks, builds wheel and source distributions and checks the installed wheel
outside the checkout. See [CONTRIBUTING.md](CONTRIBUTING.md),
[ROADMAP.md](ROADMAP.md) and [LICENSE](LICENSE). All examples are synthetic.
This early release has no claimed adoption or registry publication.
