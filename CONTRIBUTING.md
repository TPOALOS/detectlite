# Contributing

Thanks for helping defenders. detectlite is deliberately small: standard library only, Python 3.9+, read-only.

## Ground rules

- **Defensive only.** Rules detect behaviour; they never contain working exploit payloads beyond the minimal strings needed to
  recognise an attack in a log, and the tool never executes, fetches or decodes-and-runs anything.
- **No new runtime dependencies.** If something needs a third-party package, it probably belongs outside this project.
- **Synthetic data only** in tests, examples and rule `tests:` blocks: documentation IP ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24), `example.com` / `example.test`, made-up user names. Never paste real logs.

## Adding or changing a rule

1. Put it under `detectlite/rules/<area>/` with a fresh UUID `id`, `status`, `level`, `description`, ATT&CK `tags`,
   `falsepositives` and a `tests:` block with at least one `match` and one near-miss `nomatch` example.
2. `python3 -m detectlite validate` must report 0 errors and 0 warnings.
3. `python3 -m detectlite test` must pass.
4. `python3 -m unittest` must pass; the suite also checks that no bundled rule fires on the benign synthetic corpus in
   `tests/test_bundled_rules.py`. If your rule fires there, tighten it or add the benign case to its `nomatch` examples.

## Changing the engine

- Add tests next to the change (`tests/test_<module>.py`), including hostile input where it applies.
- Keep output deterministic and keep type hints compatible with Python 3.9 (`from __future__ import annotations`, no `match`).
- Run the suite on the oldest and newest Python you have: `python3.9 -m unittest` and `python3 -m unittest`.

## Pull requests

Describe what the change detects or fixes, how you tested it, and any false positives you expect. Small focused pull requests
are reviewed fastest.
