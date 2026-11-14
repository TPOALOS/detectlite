"""Tests for rule compilation, loading and the detection engine."""

import os
import shutil
import tempfile
import textwrap
import unittest

from detectlite.engine import Engine, rule_applies, with_dependencies
from detectlite.events import Event
from detectlite.rules import RuleError, compile_rule, link_rules, load_rules, parse_duration
from detectlite.yamlsubset import loads


def rule(text, path="<t>"):
    return compile_rule(loads(textwrap.dedent(text)), path)


def ev(fields, ts=None, logsource=None, line=1):
    return Event(fields, ts, "<t>", line, logsource or {})


def alerts_for(rules, events, visible=None):
    engine = Engine(rules, visible=visible)
    return list(engine.run(events))


BRUTE = """
title: brute
id: brute-1
name: brute
level: high
detection:
  selection:
    EventType: fail
  timeframe: 1m
  condition: selection | count() by SrcIp > 2
"""
ACCEPT = """
title: accept
id: accept-1
name: accept
level: low
generate: false
detection:
  selection:
    EventType: ok
  condition: selection
"""
SEQ = """
title: seq
id: seq-1
level: critical
sequence: [brute, accept]
within: 5m
by: SrcIp
"""


class RuleCompileTests(unittest.TestCase):
    def test_basic_metadata(self):
        r = rule("""
            title: T
            id: abc
            level: HIGH
            tags: [attack.t1110.001, attack.credential_access]
            falsepositives: [x]
            detection: {selection: {A: 1}, condition: selection}
        """)
        self.assertEqual((r.key, r.level, r.kind), ("abc", "high", "detection"))
        self.assertEqual(r.attack.techniques, ["T1110.001"])
        self.assertEqual(r.attack.tactics, ["credential_access"])

    def test_technique_implies_tactic(self):
        r = rule("title: T\ntags: [attack.t1053.003]\ndetection: {s: {A: 1}, condition: s}")
        self.assertEqual(r.attack.tactics, ["execution", "persistence", "privilege_escalation"])

    def test_key_without_id(self):
        r = rule("title: T\ndetection: {s: {A: 1}, condition: s}", "/r/x.yml")
        self.assertEqual(r.key, "/r/x.yml#0")

    def test_missing_detection(self):
        with self.assertRaises(RuleError):
            rule("title: T")

    def test_missing_condition(self):
        with self.assertRaises(RuleError):
            rule("title: T\ndetection: {s: {A: 1}}")

    def test_undefined_selection(self):
        with self.assertRaises(RuleError):
            rule("title: T\ndetection: {s: {A: 1}, condition: s and t}")

    def test_bad_timeframe(self):
        with self.assertRaises(RuleError):
            rule("title: T\ndetection: {s: {A: 1}, timeframe: soon, condition: s | count() > 1}")

    def test_condition_list(self):
        r = rule("title: T\ndetection: {a: {A: 1}, b: {B: 1}, condition: [a, b]}")
        self.assertEqual(len(r.conditions), 2)

    def test_not_a_mapping(self):
        with self.assertRaises(RuleError):
            compile_rule(["x"])

    def test_bad_tests_block(self):
        with self.assertRaises(RuleError):
            rule("title: T\ndetection: {s: {A: 1}, condition: s}\ntests: {maybe: []}")

    def test_sequence_and_detection_exclusive(self):
        with self.assertRaises(RuleError):
            rule("title: T\nsequence: [a, b]\nwithin: 1m\ndetection: {s: {A: 1}, condition: s}")

    def test_sequence_needs_within(self):
        with self.assertRaises(RuleError):
            rule("title: T\nsequence: [a, b]")

    def test_parse_duration(self):
        self.assertEqual(parse_duration("90s"), 90)
        self.assertEqual(parse_duration("5m"), 300)
        self.assertEqual(parse_duration("2h"), 7200)
        self.assertEqual(parse_duration("1d"), 86400)
        for bad in ("0m", "5", "m5", 5, "5w"):
            with self.subTest(bad=bad), self.assertRaises(RuleError):
                parse_duration(bad)


class LinkTests(unittest.TestCase):
    def test_duplicate_ids_dropped(self):
        problems = []
        out = link_rules([rule("title: A\nid: x\ndetection: {s: {A: 1}, condition: s}"),
                          rule("title: B\nid: x\ndetection: {s: {A: 1}, condition: s}")], problems)
        self.assertEqual(len(out), 1)
        self.assertIn("duplicate", problems[0].message)

    def test_unknown_sequence_reference(self):
        problems = []
        out = link_rules([rule(SEQ)], problems)
        self.assertEqual(out, [])
        self.assertIn("unknown rule", problems[0].message)

    def test_sequence_resolution(self):
        problems = []
        out = link_rules([rule(BRUTE), rule(ACCEPT), rule(SEQ)], problems)
        self.assertEqual(problems, [])
        self.assertEqual(out[2].sequence.resolved, ["brute-1", "accept-1"])

    def test_sequence_of_sequence_rejected(self):
        problems = []
        seq2 = "title: s2\nid: s2\nsequence: [seq-1, accept]\nwithin: 1m"
        link_rules([rule(BRUTE), rule(ACCEPT), rule(SEQ), rule(seq2)], problems)
        self.assertTrue(any("itself a sequence" in p.message for p in problems))


class DetectionEngineTests(unittest.TestCase):
    def test_event_alert(self):
        r = rule("title: T\nid: t\ndetection: {s: {User: root}, condition: s}")
        alerts = alerts_for([r], [ev({"User": "alice"}), ev({"User": "ROOT"}, line=2)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual((alerts[0].line, alerts[0].kind, alerts[0].matched), (2, "event", ["s"]))

    def test_filter_condition(self):
        r = rule("title: T\ndetection: {s: {C|contains: curl}, f: {C|contains: example.com}, condition: s and not f}")
        alerts = alerts_for([r], [ev({"C": "curl example.com"}), ev({"C": "curl 203.0.113.1"})])
        self.assertEqual(len(alerts), 1)

    def test_one_alert_per_event_with_multiple_conditions(self):
        r = rule("title: T\ndetection: {a: {A: 1}, b: {B: 1}, condition: [a, b]}")
        self.assertEqual(len(alerts_for([r], [ev({"A": 1, "B": 1})])), 1)

    def test_logsource_applicability(self):
        r = rule("title: T\nlogsource: {product: linux, service: auth}\ndetection: {s: {A: 1}, condition: s}")
        self.assertTrue(rule_applies(r, {}))
        self.assertTrue(rule_applies(r, {"product": "linux", "service": "auth"}))
        self.assertTrue(rule_applies(r, {"product": "Linux"}))
        self.assertFalse(rule_applies(r, {"product": "nginx", "category": "webserver"}))
        self.assertEqual(alerts_for([r], [ev({"A": 1}, logsource={"product": "nginx"})]), [])

    def test_alerts_follow_event_then_rule_order(self):
        r1 = rule("title: one\nid: r1\ndetection: {s: {A: 1}, condition: s}")
        r2 = rule("title: two\nid: r2\ndetection: {s: {A: 1}, condition: s}")
        alerts = alerts_for([r1, r2], [ev({"A": 1}, line=1), ev({"A": 1}, line=2)])
        self.assertEqual([(a.line, a.rule.key) for a in alerts], [(1, "r1"), (1, "r2"), (2, "r1"), (2, "r2")])

    def test_visible_filter(self):
        r1 = rule("title: one\nid: r1\ndetection: {s: {A: 1}, condition: s}")
        r2 = rule("title: two\nid: r2\ndetection: {s: {A: 1}, condition: s}")
        alerts = alerts_for([r1, r2], [ev({"A": 1})], visible={"r2"})
        self.assertEqual([a.rule.key for a in alerts], ["r2"])

    def test_nested_field_rule(self):
        r = rule("title: T\ndetection: {s: {process.args|contains: '-enc'}, condition: s}")
        self.assertEqual(len(alerts_for([r], [ev({"process": {"args": ["x", "-EncodedCommand"]}})])), 1)


class AggregationEngineTests(unittest.TestCase):
    def test_threshold_and_reset(self):
        r = rule(BRUTE)
        events = [ev({"EventType": "fail", "SrcIp": "203.0.113.1"}, 100 + i, line=i) for i in range(7)]
        alerts = alerts_for([r], events)
        self.assertEqual([a.line for a in alerts], [2, 5])
        self.assertEqual(alerts[0].count, 3)
        self.assertEqual(alerts[0].group, {"SrcIp": "203.0.113.1"})
        self.assertEqual(alerts[0].first_ts, 100)

    def test_sliding_window_expiry(self):
        r = rule(BRUTE)
        events = [ev({"EventType": "fail", "SrcIp": "x"}, t) for t in (0, 50, 100, 150, 200)]
        self.assertEqual(alerts_for([r], events), [])

    def test_groups_are_separate(self):
        r = rule(BRUTE)
        events = [ev({"EventType": "fail", "SrcIp": ip}, 10) for ip in ("a", "b", "a", "b", "a")]
        alerts = alerts_for([r], events)
        self.assertEqual([a.group["SrcIp"] for a in alerts], ["a"])

    def test_distinct_count(self):
        r = rule("title: T\ndetection: {s: {E: f}, condition: s | count(User) by SrcIp >= 3}")
        same = [ev({"E": "f", "SrcIp": "x", "User": "u"}) for _ in range(10)]
        self.assertEqual(alerts_for([r], same), [])
        distinct = [ev({"E": "f", "SrcIp": "x", "User": u}) for u in ("a", "b", "a", "c")]
        alerts = alerts_for([r], distinct)
        self.assertEqual(alerts[0].count, 3)

    def test_events_without_timestamp_inherit(self):
        r = rule(BRUTE)
        events = [ev({"EventType": "fail", "SrcIp": "x"}, 1000)] + [ev({"EventType": "fail", "SrcIp": "x"}) for _ in range(2)]
        alerts = alerts_for([r], events)
        self.assertEqual(alerts[0].ts, 1000)

    def test_group_memory_cap(self):
        r = rule(BRUTE)
        engine = Engine([r], max_groups=10)
        for i in range(100):
            engine.process(ev({"EventType": "fail", "SrcIp": f"ip{i}"}, 1))
        self.assertLessEqual(len(engine.windows[("brute-1", 0)]), 10)
        self.assertEqual(engine.groups_evicted, 90)

    def test_window_length_cap(self):
        r = rule("title: T\nid: t\ndetection: {s: {E: f}, condition: s | count(U) by S > 1000}")
        engine = Engine([r], max_window=50)
        for i in range(500):
            engine.process(ev({"E": "f", "S": "x", "U": f"u{i}"}, 1))
        self.assertLessEqual(len(engine.windows[("t", 0)][("x",)].items), 50)

    def test_missing_count_field_not_counted(self):
        r = rule("title: T\ndetection: {s: {E: f}, condition: s | count(User) > 0}")
        self.assertEqual(alerts_for([r], [ev({"E": "f"})]), [])


class SequenceEngineTests(unittest.TestCase):
    def setUp(self):
        problems = []
        self.rules = link_rules([rule(BRUTE), rule(ACCEPT), rule(SEQ)], problems)

    def run_events(self, events):
        return alerts_for(self.rules, events)

    def fails(self, ip, start):
        return [ev({"EventType": "fail", "SrcIp": ip}, start + i) for i in range(3)]

    def test_sequence_fires(self):
        alerts = self.run_events(self.fails("x", 0) + [ev({"EventType": "ok", "SrcIp": "x"}, 60)])
        kinds = [(a.rule.key, a.kind) for a in alerts]
        self.assertEqual(kinds, [("brute-1", "aggregation"), ("seq-1", "sequence")])
        self.assertEqual(len(alerts[1].steps), 2)
        self.assertEqual(alerts[1].group, {"SrcIp": "x"})

    def test_hidden_building_block_not_reported(self):
        alerts = self.run_events([ev({"EventType": "ok", "SrcIp": "x"}, 1)])
        self.assertEqual(alerts, [])

    def test_wrong_order(self):
        alerts = self.run_events([ev({"EventType": "ok", "SrcIp": "x"}, 0)] + self.fails("x", 1))
        self.assertNotIn("seq-1", [a.rule.key for a in alerts])

    def test_different_group(self):
        alerts = self.run_events(self.fails("x", 0) + [ev({"EventType": "ok", "SrcIp": "y"}, 60)])
        self.assertNotIn("seq-1", [a.rule.key for a in alerts])

    def test_outside_window(self):
        alerts = self.run_events(self.fails("x", 0) + [ev({"EventType": "ok", "SrcIp": "x"}, 1000)])
        self.assertNotIn("seq-1", [a.rule.key for a in alerts])

    def test_with_dependencies(self):
        seq = [r for r in self.rules if r.key == "seq-1"]
        keys = [r.key for r in with_dependencies(seq, self.rules)]
        self.assertEqual(keys, ["brute-1", "accept-1", "seq-1"])


class LoadRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="detectlite-rules-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_multi_document_file(self):
        self.write("r.yml", "title: a\nid: a\ndetection: {s: {A: 1}, condition: s}\n---\n"
                            "title: b\nid: b\ndetection: {s: {A: 1}, condition: s}\n")
        rules, problems = load_rules([self.tmp])
        self.assertEqual([r.key for r in rules], ["a", "b"])
        self.assertEqual(problems, [])

    def test_bad_yaml_reports_line(self):
        self.write("bad.yml", "title: a\nid: &x b\n")
        rules, problems = load_rules([self.tmp])
        self.assertEqual(rules, [])
        self.assertEqual(problems[0].line, 2)

    def test_non_rule_files_ignored(self):
        self.write("notes.txt", "hello")
        self.write("r.yaml", "title: a\ndetection: {s: {A: 1}, condition: s}\n")
        rules, _ = load_rules([self.tmp])
        self.assertEqual(len(rules), 1)

    def test_oversized_file(self):
        self.write("big.yml", "title: a\n" + "# pad\n" * 50000)
        rules, problems = load_rules([self.tmp], max_bytes=1000)
        self.assertEqual(rules, [])
        self.assertIn("larger", problems[0].message)

    def test_symlinked_rule_skipped(self):
        target = self.write("outside/r.yml", "title: a\ndetection: {s: {A: 1}, condition: s}\n")
        os.makedirs(os.path.join(self.tmp, "rules"))
        try:
            os.symlink(target, os.path.join(self.tmp, "rules", "link.yml"))
        except (OSError, NotImplementedError):  # pragma: no cover
            self.skipTest("symlinks unavailable")
        rules, problems = load_rules([os.path.join(self.tmp, "rules")])
        self.assertEqual(rules, [])
        self.assertIn("symlink", problems[0].message)

    def test_missing_path(self):
        rules, problems = load_rules([os.path.join(self.tmp, "nope")])
        self.assertEqual(rules, [])
        self.assertIn("cannot access", problems[0].message)


if __name__ == "__main__":
    unittest.main()


class FieldGateTests(unittest.TestCase):
    def test_gate_lists_required_fields(self):
        from detectlite.engine import field_gate
        r = rule("title: T\ndetection: {s: {a.b|contains: x, C: 1}, condition: s}")
        self.assertEqual(field_gate(r), frozenset({"a", "a.b", "C"}))

    def test_no_gate_for_negated_condition(self):
        from detectlite.engine import field_gate
        r = rule("title: T\ndetection: {f: {A: 1}, condition: not f}")
        self.assertIsNone(field_gate(r))
        self.assertEqual(len(alerts_for([r], [ev({"B": 2})])), 1)

    def test_no_gate_for_keywords_or_null(self):
        from detectlite.engine import field_gate
        self.assertIsNone(field_gate(rule("title: T\ndetection: {k: [evil], condition: k}")))
        self.assertIsNone(field_gate(rule("title: T\ndetection: {s: {A: null}, condition: s}")))
        self.assertIsNone(field_gate(rule("title: T\ndetection: {s: {A|exists: false}, condition: s}")))

    def test_gate_does_not_change_results(self):
        r = rule("title: T\ndetection: {s: {proc.cmd|contains: curl}, condition: s}")
        events = [ev({"proc": {"cmd": "curl x"}}), ev({"proc.cmd": "curl y"}), ev({"other": "curl"})]
        self.assertEqual(len(alerts_for([r], events)), 2)


class CompiledConditionTests(unittest.TestCase):
    def test_compiled_matches_interpreter(self):
        import itertools
        from detectlite.condition import evaluate, parse_condition
        names = ["a", "b", "c", "f_1", "f_2"]
        conds = ["a and not b", "a or b and c", "not (a or b) and c", "1 of f_* or all of them",
                 "2 of them and not f_1", "all of f_* and (a or not c)"]
        for cond in conds:
            parsed = parse_condition(cond, names)
            for bits in itertools.product([False, True], repeat=len(names)):
                truth = dict(zip(names, bits))
                with self.subTest(cond=cond, truth=truth):
                    self.assertEqual(parsed.fn(truth.__getitem__), evaluate(parsed.expr, truth.__getitem__))
