# Contributing

Discuss focused bugs or improvements in an issue with synthetic fixtures only.
Never attach real customer data, keys or private policy files. Read the privacy
limitations in README.md and document how changes affect retained information.

```sh
python -m pip install -e . build ruff
python -m unittest discover -v
ruff check .
ruff format --check .
python -m build
```

Maintain Python 3.10 support and add regression tests, particularly for schema
drift, token separation, output preservation and accidental information leaks.
Do not replace keyed pseudonyms with unkeyed hashes. Keep transformations
separate from file and CLI concerns. Explain compatibility and privacy impact.

AI assistance is allowed with author review, relevant testing and disclosure of
substantial assistance. Authors must understand and verify all changes; never
fabricate testing or adoption. Contributions are licensed under MIT.
