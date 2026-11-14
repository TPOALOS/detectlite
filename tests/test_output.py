"""Tests for rendering, sanitising and the explain/coverage helpers."""

import json
import textwrap
import unittest

from detectlite.engine import Alert
from detectlite.explain import coverage, explain_rule, find_rule, format_duration, render_coverage_markdown
from detectlite.output import alert_to_dict, build_summary, render_json, render_sarif, render_text, sanitize, truncate_event
from detectlite.rules import compile_rule
from detectlite.yamlsubset import loads

RULE = compile_rule(loads(textwrap.dedent("""
    title: Demo rule
    id: demo
    level: high
    description: Demo description
    tags: [attack.t1110.001]
    falsepositives: [Typos]
    detection:
      selection: {User: root}
      condition: selection
""")), "demo.yml")


def make_alert(**kw):
    base = dict(rule=RULE, kind="event", ts=1794736801.0, source="auth.log", line=3,
                event={"User": "root", "Msg": "x"}, matched=["selection"])
    base.update(kw)
    return Alert(**base)


class SanitizeTests(unittest.TestCase):
    def test_ansi_escape(self):
        self.assertEqual(sanitize("a\x1b[31mb"), "a\\x1b[31mb")

    def test_newline_and_cr(self):
        self.assertEqual(sanitize("a\r\nb"), "a\\x0d\\x0ab")

    def test_bidi_and_zero_width(self):
        self.assertEqual(sanitize("x‮y​z"), "x\\u202ey\\u200bz")

    def test_c1_controls(self):
        self.assertEqual(sanitize("a\x9bb"), "a\\x9bb")

    def test_limit(self):
        self.assertEqual(sanitize("abcdef", 3), "abc...")

    def test_non_string(self):
        self.assertEqual(sanitize(5), "5")


class RenderTests(unittest.TestCase):
    def summary(self, alerts):
        return build_summary(alerts, {"events": 10, "files": 1}, 1, False)

    def test_text_contains_essentials(self):
        alerts = [make_alert()]
        text = render_text(alerts, self.summary(alerts), ["w1"])
        self.assertIn("[HIGH] Demo rule", text)
        self.assertIn("auth.log:3", text)
        self.assertIn("T1110.001 Brute Force: Password Guessing", text)
        self.assertIn("1 alert(s) (high: 1)", text)
        self.assertIn("warning: w1", text)

    def test_text_aggregation_and_sequence(self):
        agg = make_alert(kind="aggregation", group={"SrcIp": "203.0.113.5"}, count=6, first_ts=1794736790.0)
        seq = make_alert(kind="sequence", group={"SrcIp": "203.0.113.5"},
                         steps=[{"rule": "a", "title": "Step A", "ts": 1794736790.0, "source": "auth.log", "line": 1}])
        text = render_text([agg, seq], self.summary([agg, seq]), [])
        self.assertIn("count: 6 for SrcIp=203.0.113.5", text)
        self.assertIn("Step A", text)

    def test_json_is_valid_and_ascii(self):
        alerts = [make_alert(event={"Msg": "café \x1b"})]
        out = render_json(alerts, self.summary(alerts), [])
        self.assertTrue(out.isascii())
        doc = json.loads(out)
        self.assertEqual(doc["alerts"][0]["timestamp"], "2026-11-15T10:00:01Z")
        self.assertEqual(doc["alerts"][0]["event"]["Msg"], "café \x1b")

    def test_alert_dict_keys_stable(self):
        keys = set(alert_to_dict(make_alert()))
        self.assertTrue({"rule_id", "level", "kind", "timestamp", "source", "line", "attack", "event"} <= keys)

    def test_sarif_levels(self):
        doc = json.loads(render_sarif([make_alert()], [RULE]))
        result = doc["runs"][0]["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["ruleIndex"], 0)
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "8.0")

    def test_sarif_empty(self):
        doc = json.loads(render_sarif([], [RULE]))
        self.assertEqual(doc["runs"][0]["results"], [])

    def test_truncate_event(self):
        big = {f"k{i}": "x" * 5000 for i in range(100)}
        out = truncate_event(big)
        self.assertEqual(len(out), 65)
        self.assertTrue(out["k0"].endswith("..."))
        self.assertEqual(truncate_event({"n": float("nan"), "d": {"a": [1, {"b": {"c": {"d": {"e": 1}}}}]}})["n"], None)


class ExplainTests(unittest.TestCase):
    def test_explain_text(self):
        text = explain_rule(RULE)
        self.assertIn("field 'User' equals 'root'", text)
        self.assertIn("Typos", text)

    def test_find_rule(self):
        self.assertIs(find_rule([RULE], "demo"), RULE)
        self.assertIs(find_rule([RULE], "demo RULE"), RULE)
        self.assertIs(find_rule([RULE], "emo r"), RULE)
        self.assertIsNone(find_rule([RULE], "absent"))

    def test_format_duration(self):
        self.assertEqual([format_duration(x) for x in (30, 300, 7200, 86400, 90)], ["30s", "5m", "2h", "1d", "90s"])

    def test_coverage(self):
        cov = coverage([RULE])
        self.assertEqual(cov["techniques_covered"], 1)
        cred = [t for t in cov["matrix"] if t["tactic"] == "credential_access"][0]
        self.assertEqual(cred["techniques"][0]["rules"], ["demo"])
        self.assertIn("| Credential Access (TA0006) | T1110.001 |", render_coverage_markdown(cov))

    def test_coverage_places_techniques_under_their_own_tactics(self):
        r = compile_rule(loads("title: x\nid: x\ntags: [attack.t1021.004, attack.t1136.001]\n"
                               "detection: {s: {A: 1}, condition: s}"))
        cov = coverage([r])
        placed = {t["tactic"]: [x["id"] for x in t["techniques"]] for t in cov["matrix"] if t["techniques"]}
        self.assertEqual(placed, {"persistence": ["T1136.001"], "lateral_movement": ["T1021.004"]})

    def test_display_path_for_bundled_rules(self):
        import os
        from detectlite.rules import bundled_rules_dir, display_path
        p = os.path.join(bundled_rules_dir(), "auth", "x.yml")
        self.assertEqual(display_path(p), "bundled:auth/x.yml")
        self.assertEqual(display_path("mine/r.yml"), "mine/r.yml")


if __name__ == "__main__":
    unittest.main()
