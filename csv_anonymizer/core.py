"""Fail-closed column policies and keyed, column-separated pseudonyms."""

import csv
import hashlib
import hmac
import json
import os
import secrets

from ._io import atomic_text, protect_outputs

ACTIONS = frozenset({"keep", "drop", "redact", "hmac"})


def validate_policy(policy, key=None):
    if not isinstance(policy, dict) or not policy:
        raise ValueError("policy must be a non-empty JSON object")
    for column, action in policy.items():
        if not isinstance(column, str) or not column.strip():
            raise ValueError("policy columns must be non-empty strings")
        if not isinstance(action, str) or action not in ACTIONS:
            raise ValueError("policy actions must be keep, drop, redact or hmac")
    if all(action == "drop" for action in policy.values()):
        raise ValueError("policy must retain at least one column")
    if "hmac" in policy.values() and (not isinstance(key, bytes) or not 32 <= len(key) <= 4096):
        raise ValueError("hmac requires a secret key containing 32 to 4096 bytes")


def _unique_pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate key in policy JSON")
        result[name] = value
    return result


def load_policy(path):
    """Load strict JSON without accepting silently overwritten duplicate keys."""
    try:
        with open(path, encoding="utf-8-sig") as stream:
            policy = json.load(stream, object_pairs_hook=_unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Cannot decode policy JSON") from exc
    # Validate syntax without requiring the caller's secret at load time.
    validate_policy(policy, b"\0" * 32)
    return policy


def transform_rows(rows, policy, *, key=None):
    """Yield transformed dictionaries, rejecting missing and unexpected columns."""
    validate_policy(policy, key)
    policy = dict(policy)
    for row in rows:
        if set(row) != set(policy):
            raise ValueError("every CSV column must match an explicit policy entry")
        result = {}
        for column, value in row.items():
            if not isinstance(value, str):
                raise ValueError("CSV values must be strings")
            action = policy[column]
            if action == "drop":
                continue
            if action == "redact":
                value = "[REDACTED]" if value else ""
            elif action == "hmac" and value:
                message = json.dumps(
                    [column, value], ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
                value = hmac.new(key, message, hashlib.sha256).hexdigest()
            result[column] = value
        yield result


def anonymize_csv(source, output, policy, *, key=None, delimiter=",", encoding="utf-8-sig"):
    """Stream a CSV to an atomic output, requiring policies for all headers."""
    validate_policy(policy, key)
    if len(delimiter) != 1 or delimiter in "\r\n\0":
        raise ValueError("delimiter must be one non-newline character")
    protect_outputs([source], [output])
    count = 0
    try:
        with open(source, encoding=encoding, newline="") as stream, atomic_text(output) as out:
            reader = csv.DictReader(stream, delimiter=delimiter, strict=True)
            headers = reader.fieldnames or []
            if not headers or any(not header.strip() for header in headers):
                raise ValueError("CSV headers must be non-empty")
            if len(headers) != len(set(headers)):
                raise ValueError("CSV headers must be unique")
            if set(headers) != set(policy):
                raise ValueError("every CSV column must match an explicit policy entry")
            writer = csv.DictWriter(out, fieldnames=[h for h in headers if policy[h] != "drop"])
            writer.writeheader()

            def checked_rows():
                for row in reader:
                    if None in row or any(value is None for value in row.values()):
                        raise ValueError(f"CSV line {reader.line_num}: incorrect number of fields")
                    yield row

            for row in transform_rows(checked_rows(), policy, key=key):
                writer.writerow(row)
                count += 1
    except (csv.Error, UnicodeError, LookupError) as exc:
        raise ValueError("Cannot decode CSV; check encoding, delimiter and quoting") from exc
    return count


def generate_key(path):
    """Create a fresh 32-byte key, refusing to overwrite any existing path."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(secrets.token_bytes(32))
    except BaseException:
        os.unlink(path)
        raise
