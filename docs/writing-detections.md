# Writing detections for detectlite

A good detection is narrow, explained, and tested. This page is the short version of how to get there.

## 1. Start from the question, not the log line

Write down what behaviour you want to catch and why it matters ("a source that fails SSH logins for many different accounts
is spraying passwords"). That sentence becomes the `description`, and it tells you which events and fields you need.

## 2. Find the fields

Each input format produces fixed field names (see the README table). For JSON Lines, the field names are whatever your
exporter writes; nested objects are reachable with dotted paths (`process.parent.name`). When in doubt, run a catch-all rule
and look at the `event` object in `--json` output.

## 3. Write the smallest selection that is still meaningful

```yaml
detection:
  selection:
    EventType: ssh_accepted
    User: root
  condition: selection
```

- Prefer equality and `startswith`/`endswith` over `contains`; prefer `contains` over `re`.
- Put known-good activity in a separate `filter_*` selection and use `selection and not 1 of filter_*`; it documents the
  exception and is easy to extend.
- Use `|all` when every value must be present, `|cased` only when case really matters.
- For "many of X from one Y", use an aggregation: `selection | count() by SrcIp > 10` with a `timeframe`. For "many different
  X", count a field: `count(User)`.
- For "A then B", write two rules and a `sequence:` rule that references them; mark building blocks `generate: false`.

## 4. Keep regexes safe

Rule regexes run on attacker-controlled text. detectlite rejects nested quantifiers such as `(\w+\s?)+` and quantified
alternations whose branches overlap such as `(a|ab)*`, and warns about `.*.*`-style patterns. Use character classes
(`[\s+]+`) instead of alternations of single characters, bound repetitions where you can, and anchor with `\b` or `^`.
Remember that `re` is case-sensitive unless you add `|i`.

## 5. Add tests that could fail

```yaml
tests:
  match:
    - {EventType: ssh_accepted, User: root, SrcIp: 203.0.113.77}
  nomatch:
    - {EventType: ssh_accepted, User: alice, SrcIp: 198.51.100.7}   # the near miss
```

A `nomatch` example should be the most similar benign event you can think of. For aggregations and sequences, an example can
be a list of events; add timestamps when the window matters.

## 6. Validate, test, then run on clean data

```bash
detectlite validate my-rules/
detectlite test --require-tests my-rules/
detectlite run -r my-rules/ --year 2026 /var/log/auth.log.1
```

Read every alert from a known-clean day before you rely on the rule, and record what you learn in `falsepositives`.

## 7. Map to ATT&CK honestly

Tag the technique the behaviour actually demonstrates (`attack.t1110.003`) and the tactic (`attack.credential_access`). Use
`detectlite explain RULE` to see how the mapping reads to someone else. If nothing fits, a tactic tag alone is better than a
wrong technique.
