# Changelog

## 1.0.1

- Published to PyPI.
- Packaging: SPDX licence metadata (`license = "MIT"`), which setuptools will require from February 2027.
- Packaging: rule files are declared explicitly, so all 42 rules ship in the wheel.

## 1.0.0

First release.

- Safe YAML-subset parser (no anchors, aliases, tags or merge keys; depth, size and node limits)
- Sigma-compatible (subset) rule engine: selections, modifiers, wildcards, full condition grammar, `count()` aggregations with sliding `timeframe`
- Native extensions: `sequence:` correlation rules and embedded `tests:` examples
- Inputs: JSON Lines, JSON arrays, CSV, auth.log/secure, nginx combined, generic syslog; gzip; size caps
- Commands: `run` (text, JSON, SARIF), `validate`, `list`, `explain`, `attack-coverage`, `test`
- 42 bundled defensive rules for SSH, sudo/su, account changes, Linux command lines and web access logs
