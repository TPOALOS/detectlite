# Security policy

## Supported versions

Security fixes go into the latest released version.

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public issue for anything that could be abused before
a fix is available.

Useful reports include the detectlite version, Python version, the rule or log input that triggers the problem (synthetic
data only, please) and what happened.

## In scope

- Anything that makes detectlite execute, evaluate or fetch content from a rule or a log
- Crashes, hangs or unbounded memory/CPU use caused by a rule file or log file (for example a YAML construct, a regex that
  slips past the ReDoS guard, or a log line that defeats the size caps)
- Terminal escape or control-character injection through rule or log content in text output
- Following symlinks during directory scans, or non-atomic writes of output files

## Out of scope

- Detection gaps and false positives in the bundled rules: these are heuristics; please open a normal issue or pull request
- The detection logic of rules you choose to load (a rule that alerts on everything, or on nothing, is working as written)

We aim to acknowledge reports within a week and to credit reporters who want to be credited.
