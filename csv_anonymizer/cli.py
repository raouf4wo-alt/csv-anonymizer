"""Local CSV data minimization with explicit policies and optional secret keys."""

import argparse
import sys
from pathlib import Path

from ._io import protect_outputs
from .core import anonymize_csv, generate_key, load_policy


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    keys = sub.add_parser("keygen", help="Create a new 32-byte key without overwriting")
    keys.add_argument("path", type=Path)
    convert = sub.add_parser("anonymize", help="Apply an explicit policy to every column")
    convert.add_argument("input", type=Path)
    convert.add_argument("-o", "--output", type=Path, required=True)
    convert.add_argument("--policy", type=Path, required=True)
    convert.add_argument("--key-file", type=Path)
    convert.add_argument("--delimiter", default=",")
    convert.add_argument("--encoding", default="utf-8-sig")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            generate_key(args.path)
            print("Created a new secret key; keep it private")
            return 0
        sources = [args.input, args.policy] + ([args.key_file] if args.key_file else [])
        protect_outputs(sources, [args.output])
        policy = load_policy(args.policy)
        key = None
        if args.key_file:
            with args.key_file.open("rb") as stream:
                key = stream.read(4097)
        count = anonymize_csv(
            args.input,
            args.output,
            policy,
            key=key,
            delimiter=args.delimiter,
            encoding=args.encoding,
        )
        print(f"Processed {count} records")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
