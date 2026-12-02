# Changelog

## 1.1.0

- `journalctl -o json` output is understood: records get the same fields and logsource as auth.log and syslog lines, so the bundled rules apply.
- RFC 5424 syslog lines are parsed.
- Auth logs from OpenSSH 9.8 and later (`sshd-session`) are recognised when the format is guessed from the content.
- Fix: logs piped through stdin (`cat auth.log | detectlite run -`) were read as JSON and produced 0 alerts. Stdin, and files whose name gives no hint, are now recognised from their first lines.
- A file of which no line could be parsed now gets a warning naming the format it was read as.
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
